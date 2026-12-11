import { createHash, webcrypto } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import vm from 'node:vm';
import { MessageChannel } from 'node:worker_threads';

/**
 * A synthetic browser for running the built SDK bundle inside `node:vm`.
 *
 * Everything the SDK touches is modelled just far enough to be meaningful:
 *  - `fetch` goes to a real local HTTP server and keeps a cookie jar;
 *  - `Worker` really executes the SDK's inline worker source in its own
 *    context, and the sandboxed `<iframe>` really executes its `srcdoc`
 *    script and answers over a real MessageChannel;
 *  - the 2D canvas is exact for solid 1x1 rectangles (the SDK's known-answer
 *    test) and otherwise derives pixels from the drawing commands;
 *  - the WebGL2 context derives pixels from the shader sources and uniforms,
 *    so two renders agree exactly when their inputs agree.
 *
 * It is not a browser: GLSL is never compiled here. `DOORMAN_SDK_BROWSER_BIN`
 * enables the test that runs the same bundle in a real one.
 */

export interface Json {
  [key: string]: any;
}

export interface NavigatorShape {
  userAgent: string;
  platform: string;
  hardwareConcurrency: number;
  deviceMemory?: number;
  languages: string[];
  maxTouchPoints: number;
  webdriver: boolean;
  vendor: string;
  brave?: { isBrave: () => Promise<boolean> };
}

export interface ScreenShape {
  width: number;
  height: number;
  colorDepth: number;
}

export interface BrowserOptions {
  /** Origin of the page, e.g. `http://127.0.0.1:4010`. Relative fetches resolve against it. */
  origin: string;
  navigator?: Partial<NavigatorShape>;
  screen?: Partial<ScreenShape>;
  /** `navigator` as seen from a dedicated worker; defaults to the window's. */
  workerNavigator?: Partial<NavigatorShape>;
  /** `navigator` / `screen` as seen from the sandboxed frame; default to the window's. */
  frameNavigator?: Partial<NavigatorShape>;
  frameScreen?: Partial<ScreenShape>;
  /** `false`: the Worker constructor throws, as under a CSP without `worker-src blob:`. */
  worker?: boolean;
  /** `false`: the frame's script never runs, as under a CSP without inline scripts. */
  frame?: boolean;
  /** `false`: only WebGL 1 is available. `null`: no WebGL at all. */
  webgl2?: boolean | null;
  gpuVendor?: string;
  gpuRenderer?: string;
  /** Read-backs are perturbed, as privacy browsers and canvas spoofers do. */
  canvasNoise?: boolean;
  /** `false`: compiling WebAssembly throws, as under a CSP without `wasm-unsafe-eval`. */
  wasm?: boolean;
  /** `false`: no `crypto.subtle` (plain-HTTP origin). */
  subtle?: boolean;
  /** `CSS.supports('-moz-appearance', 'none')`. */
  gecko?: boolean;
  /** Extra globals on `window`, e.g. automation leftovers. */
  globals?: Record<string, unknown>;
  /** Attributes of `document.currentScript`; null means "no current script". */
  scriptAttributes?: Record<string, string> | null;
  /** Replaces the network entirely. `null` removes `fetch`. */
  fetch?: ((url: string, init: Json) => Promise<unknown>) | null;
  /** Header added to every request, standing in for a load balancer in front of the site. */
  forwardedFor?: string;
}

export interface FetchCall {
  url: string;
  init: Json;
}

export interface SyntheticBrowser {
  /** The SDK global once the bundle has run. */
  readonly sdk: Json;
  readonly window: Json;
  readonly fetchCalls: FetchCall[];
  readonly beacons: Array<{ url: string; type: string; body: string }>;
  /** SHA-256 of the bytes each render read-back returned, in order. */
  readonly readbackHashes: string[];
  readonly stats: {
    framesAttached: number;
    framesCreated: number;
    workersCreated: number;
    workersTerminated: number;
    glContextsLost: number;
    wasmCompiles: number;
    listeners: string[];
    consoleCalls: number;
  };
  run(code: string): void;
  dispatchWindow(type: string): void;
  dispatchDocument(type: string, visibilityState?: string): void;
  /** Moves `performance.now()` forward without waiting. */
  advanceClock(ms: number): void;
  /** Cancels timers and requests still pending, so the process can exit. */
  dispose(): void;
}

const DEFAULT_NAVIGATOR: NavigatorShape = {
  userAgent:
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36',
  platform: 'Win32',
  hardwareConcurrency: 16,
  deviceMemory: 8,
  languages: ['en-US', 'en'],
  maxTouchPoints: 0,
  webdriver: false,
  vendor: 'Google Inc.',
};

const DEFAULT_SCREEN: ScreenShape = { width: 2560, height: 1440, colorDepth: 24 };

function fnv(text: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
}

/** Deterministic bytes from a description of what was drawn. */
function pixelsFrom(description: string, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let state = fnv(description) || 1;
  for (let i = 0; i < length; i++) {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    out[i] = state & 255;
  }
  return out;
}

function sha256(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

export function createSyntheticBrowser(options: BrowserOptions): SyntheticBrowser {
  const nav: NavigatorShape = { ...DEFAULT_NAVIGATOR, ...options.navigator };
  const screen: ScreenShape = { ...DEFAULT_SCREEN, ...options.screen };
  const fetchCalls: FetchCall[] = [];
  const beacons: Array<{ url: string; type: string; body: string }> = [];
  const readbackHashes: string[] = [];
  const stats: SyntheticBrowser['stats'] = {
    framesAttached: 0,
    framesCreated: 0,
    workersCreated: 0,
    workersTerminated: 0,
    glContextsLost: 0,
    wasmCompiles: 0,
    listeners: [],
    consoleCalls: 0,
  };
  const timers = new Set<NodeJS.Timeout>();
  const controllers = new Set<AbortController>();
  const ports = new Set<{ close(): void }>();
  let disposed = false;
  let clockOffset = 0;
  const cookies = new Map<string, string>();

  // -- events ---------------------------------------------------------------
  const windowListeners = new Map<string, Set<(event: Json) => void>>();
  const documentListeners = new Map<string, Set<(event: Json) => void>>();
  const listenerApi = (registry: Map<string, Set<(event: Json) => void>>, owner: string) => ({
    addEventListener(type: string, listener: (event: Json) => void) {
      stats.listeners.push(`${owner}:${type}`);
      if (!registry.has(type)) registry.set(type, new Set());
      registry.get(type)!.add(listener);
    },
    removeEventListener(type: string, listener: (event: Json) => void) {
      registry.get(type)?.delete(listener);
    },
  });

  // -- 2D canvas ------------------------------------------------------------
  const make2d = (canvas: Json): Json => {
    const exact = new Map<number, [number, number, number]>();
    const commands: string[] = [];
    const log = (name: string) => (...args: unknown[]) => {
      commands.push(`${name}(${args.join(',')})|${ctx.globalCompositeOperation}|${ctx.lineWidth}|${ctx.strokeStyle}`);
    };
    const ctx: Json = {
      fillStyle: '#000',
      strokeStyle: '#000',
      lineWidth: 1,
      lineCap: 'butt',
      globalCompositeOperation: 'source-over',
      font: '10px sans-serif',
      fillRect(x: number, y: number, w: number, h: number) {
        const rgb = /^rgb\((\d+),(\d+),(\d+)\)$/.exec(String(ctx.fillStyle));
        if (w === 1 && h === 1 && rgb) exact.set(y * canvas.width + x, [Number(rgb[1]), Number(rgb[2]), Number(rgb[3])]);
        else commands.push(`fillRect(${x},${y},${w},${h})|${typeof ctx.fillStyle === 'string' ? ctx.fillStyle : ctx.fillStyle.id}`);
      },
      createLinearGradient: (...args: number[]) => {
        const gradient = { id: `gradient(${args.join(',')})`, addColorStop: (at: number, color: string) => {
          gradient.id += `;${at}:${color}`;
        } };
        return gradient;
      },
      beginPath: log('beginPath'),
      moveTo: log('moveTo'),
      bezierCurveTo: log('bezierCurveTo'),
      arc: log('arc'),
      stroke: log('stroke'),
      fill: () => commands.push(`fill|${ctx.fillStyle}`),
      measureText: (text: string) => ({ width: 300 + (fnv(`${ctx.font}|${text}`) % 4000) / 10 }),
      getImageData(_x: number, _y: number, w: number, h: number) {
        const data = new Uint8ClampedArray(pixelsFrom(`${canvas.width}x${canvas.height}|${commands.join('\n')}`, w * h * 4));
        for (const [index, [r, g, b]] of exact) data.set([r, g, b, 255], index * 4);
        if (options.canvasNoise) for (let i = 0; i < data.length; i += 28) data[i] = data[i]! ^ 1;
        if (commands.length > 0) readbackHashes.push(sha256(new Uint8Array(data.buffer)));
        return { data };
      },
    };
    return ctx;
  };

  // -- WebGL ----------------------------------------------------------------
  const makeGl = (version: 1 | 2): Json => {
    const state = {
      sources: new Map<object, string>(),
      attached: [] as object[],
      uniforms: new Map<string, string>(),
      clear: [0, 0, 0, 0],
      framebuffer: null as object | null,
      viewport: '',
      drawn: null as string | null,
      pack: new Uint8Array(0) as Uint8Array,
      linkPolls: 0,
      fencePolls: 0,
    };
    const constants = new Map<string, number>();
    const constant = (name: string): number => {
      if (!constants.has(name)) constants.set(name, 0x8000 + constants.size);
      return constants.get(name)!;
    };
    const impl: Json = {
      getExtension(name: string) {
        if (name === 'WEBGL_debug_renderer_info') return { UNMASKED_VENDOR_WEBGL: 0x9245, UNMASKED_RENDERER_WEBGL: 0x9246 };
        if (name === 'KHR_parallel_shader_compile') return { COMPLETION_STATUS_KHR: 0x91b1 };
        if (name === 'WEBGL_lose_context') return { loseContext: () => void stats.glContextsLost++ };
        return null;
      },
      getParameter(parameter: number) {
        if (parameter === 0x9245) return options.gpuVendor ?? 'Google Inc. (NVIDIA)';
        if (parameter === 0x9246) {
          return options.gpuRenderer ?? 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 (0x00002786) Direct3D11 vs_5_0 ps_5_0, D3D11)';
        }
        if (parameter === constant('MAX_TEXTURE_SIZE')) return 16384;
        if (parameter === constant('MAX_VIEWPORT_DIMS')) return new Int32Array([32768, 32768]);
        if (parameter === constant('VENDOR')) return 'WebKit';
        if (parameter === constant('RENDERER')) return 'WebKit WebGL';
        return null;
      },
      createShader: () => ({}),
      shaderSource: (shader: object, source: string) => void state.sources.set(shader, source),
      createProgram: () => ({}),
      attachShader: (_program: object, shader: object) => void state.attached.push(shader),
      getProgramParameter(_program: object, parameter: number) {
        // Compilation "finishes" on the third poll.
        if (parameter === 0x91b1) return ++state.linkPolls >= 3;
        return true;
      },
      getUniformLocation: (_program: object, name: string) => name,
      uniform2f: (name: string, ...values: number[]) => void state.uniforms.set(name, values.join(',')),
      uniform4f: (name: string, ...values: number[]) => void state.uniforms.set(name, values.join(',')),
      uniform1i: (name: string, value: number) => void state.uniforms.set(name, String(value)),
      uniform1fv: (name: string, values: Float32Array) => void state.uniforms.set(name, Array.from(values).join(',')),
      clearColor: (...rgba: number[]) => void (state.clear = rgba),
      createFramebuffer: () => ({}),
      bindFramebuffer: (_target: number, framebuffer: object | null) => void (state.framebuffer = framebuffer),
      checkFramebufferStatus: () => constant('FRAMEBUFFER_COMPLETE'),
      viewport: (...box: number[]) => void (state.viewport = box.join(',')),
      drawArrays() {
        const sources = state.attached.map((shader) => state.sources.get(shader)).join('\n---\n');
        const uniforms = [...state.uniforms].sort().map(([name, value]) => `${name}=${value}`).join(';');
        state.drawn = `${sources}\n${uniforms}\n${state.viewport}`;
      },
      readPixels(_x: number, _y: number, w: number, h: number, _format: number, _type: number, target: unknown) {
        let bytes: Uint8Array;
        if (state.framebuffer === null) {
          bytes = new Uint8Array(w * h * 4);
          for (let i = 0; i < bytes.length; i++) bytes[i] = Math.round(state.clear[i % 4]! * 255);
        } else {
          bytes = pixelsFrom(state.drawn ?? '', w * h * 4);
        }
        if (options.canvasNoise) for (let i = 0; i < bytes.length; i += 28) bytes[i] = bytes[i]! ^ 1;
        if (state.framebuffer !== null) readbackHashes.push(sha256(bytes));
        if (target instanceof Uint8Array || ArrayBuffer.isView(target)) (target as Uint8Array).set(bytes);
        else state.pack = bytes;
      },
      getBufferSubData: (_target: number, _offset: number, out: Uint8Array) => void out.set(state.pack),
      fenceSync: () => ({}),
      // Not signalled on the first poll.
      clientWaitSync: () => (++state.fencePolls % 2 === 1 ? constant('TIMEOUT_EXPIRED') : constant('CONDITION_SATISFIED')),
      isContextLost: () => false,
      getError: () => 0,
    };
    if (version === 1) {
      for (const name of ['fenceSync', 'clientWaitSync', 'getBufferSubData', 'texStorage2D']) impl[name] = undefined;
    }
    return new Proxy(impl, {
      get(target, property) {
        if (typeof property !== 'string') return undefined;
        if (property in target) return target[property];
        if (/^[A-Z][A-Z0-9_]*$/.test(property)) return constant(property);
        return () => undefined;
      },
    });
  };

  // -- document -------------------------------------------------------------
  const runIsolated = (source: string, globals: Json): Json => {
    const context = vm.createContext(globals);
    vm.runInContext(source, context);
    return context;
  };

  const attachFrame = (frame: Json): void => {
    stats.framesAttached++;
    setImmediate(() => {
      if (disposed || frame.parentNode === null || options.frame === false) return;
      const script = /<script>([\s\S]*)<\/script>/.exec(String(frame.srcdoc));
      if (!script) return;
      const child = runIsolated(script[1]!, {
        navigator: { ...nav, ...options.frameNavigator },
        screen: { ...screen, ...options.frameScreen },
        devicePixelRatio: windowObject.devicePixelRatio,
      });
      frame.contentWindow = {
        postMessage(data: unknown, _origin: string, transfer: unknown[]) {
          child.onmessage({ data, ports: transfer });
        },
      };
      frame.onload?.();
    });
  };

  const body: Json = {
    appendChild(node: Json) {
      node.parentNode = body;
      if (node.tagName === 'IFRAME') attachFrame(node);
      return node;
    },
    removeChild(node: Json) {
      node.parentNode = null;
      if (node.tagName === 'IFRAME') stats.framesAttached--;
      return node;
    },
  };

  const documentObject: Json = {
    visibilityState: 'visible',
    body,
    documentElement: body,
    currentScript:
      options.scriptAttributes === null || options.scriptAttributes === undefined
        ? null
        : { getAttribute: (name: string) => options.scriptAttributes![name] ?? null },
    createElement(tag: string) {
      if (tag === 'canvas') {
        const canvas: Json = {
          tagName: 'CANVAS',
          width: 300,
          height: 150,
          getContext(kind: string) {
            if (kind === '2d') return make2d(canvas);
            if (kind === 'webgl2') return options.webgl2 === false || options.webgl2 === null ? null : makeGl(2);
            if (kind === 'webgl') return options.webgl2 === null ? null : makeGl(1);
            return null;
          },
        };
        return canvas;
      }
      if (tag === 'iframe') {
        stats.framesCreated++;
        const attributes: Json = {};
        return {
          tagName: 'IFRAME',
          style: {},
          parentNode: null,
          attributes,
          setAttribute: (name: string, value: string) => void (attributes[name] = value),
        };
      }
      throw new Error(`the SDK must not create <${tag}> elements`);
    },
    ...listenerApi(documentListeners, 'document'),
  };

  // -- worker ---------------------------------------------------------------
  const blobs = new Map<string, Blob>();
  class SyntheticWorker {
    onmessage: ((event: Json) => void) | null = null;
    onerror: ((event: Json) => void) | null = null;
    private terminated = false;

    constructor(url: string) {
      if (options.worker === false) throw new Error('SecurityError: worker-src blocks blob: workers');
      stats.workersCreated++;
      const blob = blobs.get(url);
      void blob?.text().then((source) => {
        if (this.terminated || disposed) return;
        runIsolated(source, {
          self: {
            navigator: { ...nav, ...options.workerNavigator },
            postMessage: (data: unknown) => setImmediate(() => !this.terminated && this.onmessage?.({ data })),
          },
        });
      });
    }

    terminate(): void {
      if (!this.terminated) stats.workersTerminated++;
      this.terminated = true;
    }
  }

  // -- network --------------------------------------------------------------
  const cookieHeader = (): string => [...cookies].map(([name, value]) => `${name}=${value}`).join('; ');
  const networkFetch = async (url: string, init: Json = {}): Promise<Response> => {
    const controller = new AbortController();
    controllers.add(controller);
    init.signal?.addEventListener('abort', () => controller.abort());
    const headers: Record<string, string> = { ...(init.headers ?? {}) };
    if (cookies.size > 0) headers.cookie = cookieHeader();
    if (options.forwardedFor) headers['x-forwarded-for'] = options.forwardedFor;
    headers['user-agent'] = nav.userAgent;
    headers.origin = options.origin;
    try {
      const response = await fetch(new URL(url, options.origin), {
        method: init.method,
        headers,
        body: init.body,
        signal: controller.signal,
      });
      for (const line of response.headers.getSetCookie()) {
        const pair = line.split(';')[0]!;
        cookies.set(pair.slice(0, pair.indexOf('=')), pair.slice(pair.indexOf('=') + 1));
      }
      return response;
    } finally {
      controllers.delete(controller);
    }
  };

  // -- window ---------------------------------------------------------------
  const hostWasm = (globalThis as Json).WebAssembly;
  const windowObject: Json = {
    document: documentObject,
    navigator: {
      ...nav,
      sendBeacon(url: string, blob: Blob) {
        void blob.text().then((text) => {
          beacons.push({ url, type: blob.type, body: text });
          if (!disposed) void networkFetch(url, { method: 'POST', headers: { 'content-type': blob.type }, body: text }).catch(() => undefined);
        });
        return true;
      },
    },
    screen,
    innerWidth: 1280,
    innerHeight: 720,
    devicePixelRatio: 1,
    performance: { now: () => performance.now() + clockOffset },
    setTimeout: (callback: () => void, ms?: number) => {
      const timer = setTimeout(() => {
        timers.delete(timer);
        if (!disposed) callback();
      }, ms);
      timers.add(timer);
      return timer;
    },
    clearTimeout: (timer: NodeJS.Timeout) => {
      timers.delete(timer);
      clearTimeout(timer);
    },
    requestIdleCallback: (callback: () => void) => windowObject.setTimeout(callback, 1),
    AbortController,
    MessageChannel: class extends MessageChannel {
      constructor() {
        super();
        ports.add(this.port1);
      }
    },
    Blob,
    URL: {
      createObjectURL(blob: Blob) {
        const url = `blob:${options.origin}/${blobs.size + 1}`;
        blobs.set(url, blob);
        return url;
      },
      revokeObjectURL: (url: string) => void blobs.delete(url),
    },
    Worker: SyntheticWorker,
    WebAssembly: {
      validate: (bytes: Uint8Array) => hostWasm.validate(bytes),
      Module: function Module(bytes: Uint8Array) {
        stats.wasmCompiles++;
        if (options.wasm === false) throw new hostWasm.CompileError('refused by the Content Security Policy');
        return new hostWasm.Module(bytes);
      },
      Instance: hostWasm.Instance,
    },
    CSS: { supports: (property: string) => options.gecko === true && property === '-moz-appearance' },
    crypto: options.subtle === false ? {} : { subtle: webcrypto.subtle },
    console: new Proxy({}, { get: () => () => void stats.consoleCalls++ }),
    ...listenerApi(windowListeners, 'window'),
    ...options.globals,
  };
  if (options.fetch !== null) {
    windowObject.fetch = (url: string, init: Json = {}) => {
      fetchCalls.push({ url, init });
      return options.fetch ? options.fetch(url, init) : networkFetch(url, init);
    };
  }

  const context = vm.createContext(windowObject);
  // `self` and `window` are the global object itself, as in a browser.
  vm.runInContext('var self = globalThis, window = globalThis;', context);

  const dispatch = (registry: Map<string, Set<(event: Json) => void>>, type: string): void => {
    for (const listener of [...(registry.get(type) ?? [])]) listener({ type });
  };

  return {
    get sdk() {
      return vm.runInContext('globalThis.CheckoutDoorman', context) as Json;
    },
    window: windowObject,
    fetchCalls,
    beacons,
    readbackHashes,
    stats,
    run(code) {
      vm.runInContext(code, context, { filename: 'sdk.js' });
    },
    dispatchWindow: (type) => dispatch(windowListeners, type),
    dispatchDocument(type, visibilityState) {
      if (visibilityState !== undefined) documentObject.visibilityState = visibilityState;
      dispatch(documentListeners, type);
    },
    advanceClock(ms) {
      clockOffset += ms;
    },
    dispose() {
      disposed = true;
      for (const timer of timers) clearTimeout(timer);
      timers.clear();
      for (const controller of controllers) controller.abort();
      for (const port of ports) port.close();
    },
  };
}
