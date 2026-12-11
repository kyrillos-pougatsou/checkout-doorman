import type { HardwareTelemetryInput } from '../../core/src/engine/types.ts';
import { clockMs, idle, yieldTask } from './env.ts';
import type { Host } from './env.ts';
import { readPixelsAsync } from './readback.ts';
import { shortHash } from './sha256.ts';

/**
 * Wave 1 probes: hardware description, privacy-browser detection and
 * integrity checks.
 *
 * Hygiene rules every probe follows:
 *  - read-only: nothing on the page is patched, wrapped or redefined;
 *  - no access to the page's own elements: the only nodes touched are the
 *    off-screen canvases and the sandboxed frame this module creates;
 *  - a probe that cannot run leaves its field out. Absent means "not
 *    measured" and is never reported as a mismatch.
 *
 * Privacy browsers (Brave, Firefox with resistFingerprinting, Safari with
 * Advanced Fingerprinting Protection) randomise a few values on purpose. They
 * are reported through their own flags, and the values they randomise are
 * kept out of the mismatch checks, so protecting one's privacy never reads
 * as spoofing.
 */

export interface ProbeOptions {
  workerProbe: boolean;
  frameProbe: boolean;
  /** Compile the WebAssembly CPU probe; when false the typed-array fallback is used. */
  wasmProbe: boolean;
}

export interface ProbeResult {
  telemetry: HardwareTelemetryInput;
  /** WebGL2 context kept for the render challenge; null when unavailable. */
  gl: Host | null;
  viewport: number[] | null;
  glMaxTextureSize: number | null;
  glMaxViewport: number[] | null;
  wasmSimd: boolean | null;
  /** A probe stage failed unexpectedly: the report is not the full picture. */
  incomplete: boolean;
  /** Main-thread time of each probe stage, in milliseconds. */
  sliceMs: number[];
}

const PROBE_WAIT_MS = 150;

/** Globals left behind by browser automation frameworks. */
const AUTOMATION_GLOBALS = (
  '__playwright,__pw_manual,__pwInitScripts,__playwright__binding__,__puppeteer_evaluation_script__,' +
  '_phantom,__phantomas,callPhantom,__nightmare,_selenium,_Selenium_IDE_Recorder,callSelenium,' +
  '__webdriver_evaluate,__selenium_evaluate,__webdriver_script_function,__webdriver_script_func,' +
  '__webdriver_script_fn,__fxdriver_evaluate,__driver_evaluate,__driver_unwrapped,__webdriver_unwrapped,' +
  '__selenium_unwrapped,__fxdriver_unwrapped,domAutomation,domAutomationController,__lastWatirAlert'
).split(',');

const FONT_FAMILIES = (
  'Arial,Courier New,Georgia,Times New Roman,Verdana,Tahoma,Trebuchet MS,Segoe UI,Helvetica Neue,Menlo,Roboto,Ubuntu'
).split(',');

const WASM_HEADER = '0061736d01000000';
/** (func (export "f") (param f32) (result i32) local.get 0 local.get 0 f32.sub i32.reinterpret_f32) */
const WASM_NAN_PROBE = WASM_HEADER + '01060160017d017f' + '03020100' + '07050101660000' + '0a0a0108002000200093bc0b';
/** A function whose body uses one fixed-width SIMD instruction (i8x16.splat). */
const WASM_SIMD_PROBE = WASM_HEADER + '010401600000' + '03020100' + '0a090107004100fd0f1a0b';

/**
 * Runs in a dedicated worker. Besides the values compared with the window,
 * it resolves the time zone and locale there: the first `Intl` call in a
 * process loads the ICU tables, which is too slow for the main thread.
 */
const WORKER_SOURCE =
  'var n=self.navigator,o={};try{o=Intl.DateTimeFormat().resolvedOptions()}catch(e){}' +
  'self.postMessage([n.userAgent,n.platform,n.hardwareConcurrency,o.timeZone,o.locale])';

const FRAME_SOURCE =
  '<script>onmessage=function(e){e.ports[0].postMessage(' +
  '[navigator.userAgent,navigator.platform,screen.width,screen.height,devicePixelRatio])}</' +
  'script>';

function text(value: unknown, max: number): string | undefined {
  return typeof value === 'string' && value !== '' ? value.slice(0, max) : undefined;
}

function finite(value: unknown): number | undefined {
  return typeof value === 'number' && isFinite(value) ? value : undefined;
}

function hexBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  return bytes;
}

/** Looks names up with `in` and by listing own keys: no getter is invoked. */
function hasAutomationGlobals(win: Host): boolean {
  try {
    const doc = win.document;
    for (let i = 0; i < AUTOMATION_GLOBALS.length; i++) {
      const name = AUTOMATION_GLOBALS[i]!;
      if (name in win || name in doc) return true;
    }
    const holders = [win, doc];
    for (let h = 0; h < holders.length; h++) {
      const names = Object.getOwnPropertyNames(holders[h]);
      for (let i = 0; i < names.length; i++) {
        if (/^\$?cdc_|^\$chrome_asyncScriptInfo/.test(names[i]!)) return true;
      }
    }
  } catch (e) {
    // Unknown is reported as absent.
  }
  return false;
}

function readBasics(win: Host, t: HardwareTelemetryInput): void {
  const nav = win.navigator;
  const scr = win.screen || {};
  t.platform = text(nav.platform, 128);
  t.deviceMemoryGb = finite(nav.deviceMemory);
  t.hardwareConcurrency = finite(nav.hardwareConcurrency);
  t.screenWidth = finite(scr.width);
  t.screenHeight = finite(scr.height);
  t.devicePixelRatio = finite(win.devicePixelRatio);
  t.colorDepth = finite(scr.colorDepth);
  t.maxTouchPoints = finite(nav.maxTouchPoints);
  if (Array.isArray(nav.languages)) {
    const languages: string[] = [];
    for (let i = 0; i < nav.languages.length && languages.length < 16; i++) {
      const language = text(nav.languages[i], 35);
      if (language) languages.push(language);
    }
    t.languages = languages;
  }
  t.webdriver = nav.webdriver === true;
  t.automationGlobals = hasAutomationGlobals(win);
}

/**
 * Appends the rounded widths of one sample string in the families
 * `from..to` to `widths`; the first entry is the fallback face itself.
 */
function measureFonts(ctx: Host, widths: number[], from: number, to: number): void {
  const sample = 'mmMwWLliI0O&1@gq';
  if (from === 0) {
    ctx.font = '64px monospace';
    widths.push(Math.round(ctx.measureText(sample).width));
  }
  for (let i = from; i < to && i < FONT_FAMILIES.length; i++) {
    ctx.font = '64px "' + FONT_FAMILIES[i] + '",monospace';
    widths.push(Math.round(ctx.measureText(sample).width));
  }
}

/** Results of libm calls whose last bits differ between engines and platforms. */
function fpuVector(simd: boolean | null): string {
  const m = Math;
  return shortHash(
    [
      m.tan(-1e300),
      m.sinh(1),
      m.cosh(10),
      m.atanh(0.5),
      m.expm1(1),
      m.cbrt(100),
      m.log1p(10),
      m.pow(m.PI, -100),
      m.acosh(1e300),
      m.exp(1),
      m.atan2(0.5, 0.25),
    ].join(',') +
      ',' +
      simd,
  );
}

/**
 * CPU family from the sign of the NaN produced by `inf - inf`: x86 returns
 * the negative quiet NaN, ARM the positive one. WebAssembly runs the native
 * instruction; where compiling it is not possible or not wanted (a page CSP
 * without `wasm-unsafe-eval` reports every attempt) the same subtraction is
 * read back through a typed array. `WebAssembly.validate` compiles nothing
 * and is not subject to CSP, so the SIMD feature check always runs.
 */
function readCpu(win: Host, t: HardwareTelemetryInput, out: ProbeResult, compile: boolean): void {
  let bits = -1;
  try {
    const wasm = win.WebAssembly;
    out.wasmSimd = wasm.validate(hexBytes(WASM_SIMD_PROBE)) === true;
    if (compile) {
      const instance = new wasm.Instance(new wasm.Module(hexBytes(WASM_NAN_PROBE)));
      bits = instance.exports.f(Infinity) >>> 0;
    }
  } catch (e) {
    // Fall through to the typed-array reading.
  }
  if (bits === -1) {
    try {
      const float = new Float32Array(1);
      float[0] = Infinity;
      float[0] = float[0] - float[0];
      bits = new Uint32Array(float.buffer)[0]!;
    } catch (e) {
      // Left as unknown.
    }
  }
  t.wasmCpuArch = bits === 0xffc00000 ? 'x86_64' : bits === 0x7fc00000 ? 'arm64' : 'unknown';
}

/**
 * The 2D half of the known-answer read-back test.
 *
 * 256 single-pixel rectangles of distinct solid colours are drawn and read
 * back. No anti-aliasing or floating-point shading is involved, so an
 * unmodified browser returns the exact bytes. Any deviation means read-backs
 * are being altered: by a privacy browser (reported through its own flag) or
 * by a spoofing tool.
 *
 * Returns the context (reused to measure fonts) and whether bytes deviated.
 */
function canvasKnownAnswer(doc: Host): { ctx: Host; altered: boolean } {
  const canvas = doc.createElement('canvas');
  canvas.width = 16;
  canvas.height = 16;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  let altered = false;
  if (ctx) {
    for (let i = 0; i < 256; i++) {
      ctx.fillStyle = 'rgb(' + ((i * 37 + 11) & 255) + ',' + ((i * 59 + 101) & 255) + ',' + ((i * 83 + 7) & 255) + ')';
      ctx.fillRect(i & 15, i >> 4, 1, 1);
    }
    const data = ctx.getImageData(0, 0, 16, 16).data;
    for (let i = 0; i < 256 && !altered; i++) {
      altered =
        data[i * 4] !== ((i * 37 + 11) & 255) ||
        data[i * 4 + 1] !== ((i * 59 + 101) & 255) ||
        data[i * 4 + 2] !== ((i * 83 + 7) & 255) ||
        data[i * 4 + 3] !== 255;
    }
  }
  return { ctx, altered };
}

/** GPU vendor, renderer and limits; keeps a WebGL2 context for the render challenge. */
function readGpu(doc: Host, t: HardwareTelemetryInput, out: ProbeResult, gecko: boolean): void {
  const canvas = doc.createElement('canvas');
  canvas.width = 8;
  canvas.height = 8;
  const attributes = { antialias: false, depth: false, stencil: false, failIfMajorPerformanceCaveat: false };
  let gl = canvas.getContext('webgl2', attributes);
  if (gl) out.gl = gl;
  else gl = canvas.getContext('webgl', attributes);
  if (!gl) return;
  // Firefox reports the real names through the plain parameters and logs a
  // deprecation warning when the debug extension is requested.
  const info = gecko ? null : gl.getExtension('WEBGL_debug_renderer_info');
  t.gpuVendor = text(gl.getParameter(info ? info.UNMASKED_VENDOR_WEBGL : gl.VENDOR), 256);
  t.gpuRenderer = text(gl.getParameter(info ? info.UNMASKED_RENDERER_WEBGL : gl.RENDERER), 512);
  out.glMaxTextureSize = finite(gl.getParameter(gl.MAX_TEXTURE_SIZE)) || null;
  const dims = gl.getParameter(gl.MAX_VIEWPORT_DIMS);
  if (dims && dims.length === 2) out.glMaxViewport = [dims[0], dims[1]];
}

/**
 * The WebGL half of the known-answer test: a solid green clear must read
 * back as exactly (0, 255, 0, 255). Resolves to false when it cannot run.
 */
async function glReadbackAltered(gl: Host | null): Promise<boolean> {
  try {
    if (!gl) return false;
    gl.clearColor(0, 1, 0, 1);
    gl.clear(gl.COLOR_BUFFER_BIT);
    const pixels = await readPixelsAsync(gl, 8, 8);
    if (pixels) {
      for (let i = 0; i < pixels.length; i += 4) {
        if (pixels[i] !== 0 || pixels[i + 1] !== 255 || pixels[i + 2] !== 0 || pixels[i + 3] !== 255) return true;
      }
    }
  } catch (e) {
    // Not measured.
  }
  return false;
}

/** `navigator` as a dedicated worker sees it, or undefined when no worker could run. */
function workerProbe(win: Host): Promise<Host> {
  return new Promise((resolve) => {
    let url: string | null = null;
    let worker: Host = null;
    let done = false;
    const finish = (value: Host): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        if (worker) worker.terminate();
        if (url) win.URL.revokeObjectURL(url);
      } catch (e) {
        // Nothing to release.
      }
      resolve(value);
    };
    const timer = setTimeout(finish, PROBE_WAIT_MS);
    try {
      url = win.URL.createObjectURL(new win.Blob([WORKER_SOURCE], { type: 'text/javascript' }));
      worker = new win.Worker(url);
      worker.onmessage = (event: Host): void => finish(event && event.data);
      worker.onerror = (event: Host): void => {
        // A worker refused by the page's CSP must not surface as a page error.
        try {
          event.preventDefault();
        } catch (e) {
          // Ignored.
        }
        finish(undefined);
      };
    } catch (e) {
      finish(undefined);
    }
  });
}

/**
 * `navigator` and `screen` as a sandboxed frame sees them. The frame has an
 * opaque origin (no access to the page, its storage or its cookies) and
 * answers over a private MessageChannel, so the page's own `message`
 * listeners never see the exchange.
 */
function frameProbe(win: Host): Promise<Host> {
  return new Promise((resolve) => {
    const doc = win.document;
    let frame: Host = null;
    let port: Host = null;
    let done = false;
    const finish = (value: Host): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        if (port) port.close();
        if (frame && frame.parentNode) frame.parentNode.removeChild(frame);
      } catch (e) {
        // Nothing to release.
      }
      resolve(value);
    };
    const timer = setTimeout(finish, PROBE_WAIT_MS);
    try {
      const channel = new win.MessageChannel();
      port = channel.port1;
      port.onmessage = (event: Host): void => finish(event && event.data);
      frame = doc.createElement('iframe');
      frame.setAttribute('sandbox', 'allow-scripts');
      frame.setAttribute('aria-hidden', 'true');
      frame.setAttribute('tabindex', '-1');
      frame.style.cssText =
        'position:fixed;left:-9999px;top:0;width:1px;height:1px;border:0;opacity:0;pointer-events:none';
      frame.onload = (): void => {
        try {
          frame.contentWindow.postMessage(0, '*', [channel.port2]);
        } catch (e) {
          finish(undefined);
        }
      };
      frame.srcdoc = FRAME_SOURCE;
      (doc.body || doc.documentElement).appendChild(frame);
    } catch (e) {
      finish(undefined);
    }
  });
}

function braveProbe(nav: Host): Promise<boolean> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(false), PROBE_WAIT_MS);
    const settle = (value: unknown): void => {
      clearTimeout(timer);
      resolve(value === true);
    };
    try {
      if (nav.brave && typeof nav.brave.isBrave === 'function') {
        Promise.resolve(nav.brave.isBrave()).then(settle, () => settle(false));
        return;
      }
    } catch (e) {
      // Not Brave.
    }
    settle(false);
  });
}

/** Releases the GPU resources held for the render challenge. */
export function releaseGraphics(result: ProbeResult): void {
  try {
    const gl = result.gl;
    result.gl = null;
    const lose = gl && gl.getExtension('WEBGL_lose_context');
    if (lose) lose.loseContext();
  } catch (e) {
    // Already gone.
  }
}

/**
 * Runs every probe as its own short task, yielding to the page in between.
 * Never rejects; a failed probe only leaves its fields out.
 */
export async function collectProbes(win: Host, options: ProbeOptions): Promise<ProbeResult> {
  const nav = win.navigator;
  const doc = win.document;
  const telemetry: HardwareTelemetryInput = { userAgent: String(nav.userAgent || '').slice(0, 1024) };
  const out: ProbeResult = {
    telemetry,
    gl: null,
    viewport: null,
    glMaxTextureSize: null,
    glMaxViewport: null,
    wasmSimd: null,
    incomplete: false,
    sliceMs: [],
  };
  /** One stage = one task. A stage that throws marks the report as partial. */
  const stage = async (work: () => void): Promise<void> => {
    await yieldTask(win);
    const startedAt = clockMs();
    try {
      work();
    } catch (e) {
      out.incomplete = true;
    }
    out.sliceMs.push(Math.round((clockMs() - startedAt) * 10) / 10);
  };

  try {
    await idle(win);
    await stage(() => {
      readBasics(win, telemetry);
      const width = finite(win.innerWidth);
      const height = finite(win.innerHeight);
      if (width !== undefined && height !== undefined) out.viewport = [width, height];
    });

    // Started early: they wait on other threads while the stages below run.
    const brave = braveProbe(nav);
    let worker: Promise<Host> = Promise.resolve(undefined);
    let frame: Promise<Host> = Promise.resolve(undefined);
    if (options.workerProbe) {
      await stage(() => {
        worker = workerProbe(win);
      });
    }
    if (options.frameProbe) {
      await stage(() => {
        frame = frameProbe(win);
      });
    }

    let gecko = false;
    try {
      gecko = win.CSS.supports('-moz-appearance', 'none') === true;
    } catch (e) {
      // Not Gecko.
    }
    let altered = false;
    let ctx: Host = null;
    await stage(() => {
      const known = canvasKnownAnswer(doc);
      ctx = known.ctx;
      altered = known.altered;
    });
    // Resolving a font family the first time is slow; three per task.
    const widths: number[] = [];
    for (let from = 0; ctx && from < FONT_FAMILIES.length; from += 3) {
      await stage(() => measureFonts(ctx, widths, from, from + 3));
    }
    if (widths.length > FONT_FAMILIES.length) telemetry.fontVectorHash = shortHash(widths.join(','));
    await stage(() => readGpu(doc, telemetry, out, gecko));
    const glAltered = glReadbackAltered(out.gl);
    await stage(() => {
      readCpu(win, telemetry, out, options.wasmProbe);
      telemetry.fpuHash = fpuVector(out.wasmSimd);
    });

    if (await glAltered) altered = true;
    const isBrave = await brave;
    const fromWorker = await worker;
    const fromFrame = await frame;

    if (Array.isArray(fromWorker)) {
      telemetry.intlTimezone = text(fromWorker[3], 64);
      telemetry.intlLocale = text(fromWorker[4], 35);
    }
    if (!telemetry.intlTimezone) {
      await stage(() => {
        const resolved = Intl.DateTimeFormat().resolvedOptions();
        telemetry.intlTimezone = text(resolved.timeZone, 64);
        telemetry.intlLocale = text(resolved.locale, 35);
      });
    }

    const scr = win.screen || {};
    const timezone = telemetry.intlTimezone;
    // resistFingerprinting pins the time zone and reports the window as the screen.
    const rfpShape =
      (timezone === 'UTC' || timezone === 'Atlantic/Reykjavik') &&
      scr.width === win.innerWidth &&
      scr.height === win.innerHeight;
    telemetry.braveDetected = isBrave;
    telemetry.firefoxRfpDetected = gecko && (altered || rfpShape);
    telemetry.safariAfpDetected = !gecko && !isBrave && nav.vendor === 'Apple Computer, Inc.' && altered;
    telemetry.canvasWebglMismatch = altered;
    const privacy = isBrave || telemetry.firefoxRfpDetected || telemetry.safariAfpDetected;

    if (Array.isArray(fromWorker)) {
      telemetry.workerMismatch =
        fromWorker[0] !== nav.userAgent ||
        fromWorker[1] !== nav.platform ||
        (!privacy && fromWorker[2] !== nav.hardwareConcurrency);
    }
    if (Array.isArray(fromFrame)) {
      telemetry.oopifViewportMismatch =
        fromFrame[0] !== nav.userAgent ||
        fromFrame[1] !== nav.platform ||
        (!privacy &&
          (fromFrame[2] !== scr.width || fromFrame[3] !== scr.height || fromFrame[4] !== win.devicePixelRatio));
    }
  } catch (e) {
    // Whatever was collected so far is still reported, marked as partial.
    out.incomplete = true;
  }
  return out;
}
