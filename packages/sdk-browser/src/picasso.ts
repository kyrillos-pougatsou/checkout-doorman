import { pause } from './env.ts';
import type { Host } from './env.ts';
import { readPixelsAsync } from './readback.ts';
import { digestHex } from './sha256.ts';

/**
 * Render challenges.
 *
 * The collector hands out a challenge (`variant`, `seed`, `params`) and
 * compares the SHA-256 of the rendered pixels with the answers it trusts for
 * the visitor's `gpu_class x challenge`. The picture is therefore a pure
 * function of `seed` and `params`: the per-session `nonce` is deliberately
 * left out of it, because a value that changes on every page view would make
 * every answer unique and the reference table could never converge.
 */

export interface PicassoChallenge {
  id: string;
  variant: string;
  seed: number;
  params: Record<string, unknown>;
  nonce: string;
}

/** Full-screen triangle generated from the vertex index: no buffers needed. */
const VERTEX_SHADER =
  '#version 300 es\n' +
  'void main(){vec2 p=vec2(float((gl_VertexID<<1)&2),float(gl_VertexID&2));gl_Position=vec4(p*2.-1.,0.,1.);}';

/**
 * Distance field of a parametric curve sampled 96 times per pixel.
 * p = (a, b, phase, curve kind), s = four seed-derived scalars.
 */
const CURVE_SHADER =
  'uniform vec2 r;uniform vec4 p,s;out vec4 o;' +
  'vec2 c(float t){float a=p.x,b=p.y,h=p.z*6.2831853;' +
  'if(p.w<.5)return vec2(sin(a*t+h),sin(b*t));' +
  'if(p.w<1.5){float k=cos(a/b*t+h);return k*vec2(cos(t),sin(t));}' +
  'float d=a-b,q=d/b*t+h;return(d*vec2(cos(t),sin(t))+b*(.4+.5*s.x)*vec2(cos(q),-sin(q)))/a;}' +
  'void main(){vec2 u=gl_FragCoord.xy/r*2.-1.;float m=9.;' +
  'for(int i=0;i<96;i++){float t=(float(i)+s.y)*.0654498*(1.+3.*s.z);m=min(m,distance(u,c(t)*.92));}' +
  'o=vec4(exp(-m*m*(20.+60.*s.w)),fract(m*13.+s.x),.5+.5*sin(m*40.+p.z*6.2831853),1.);}';

/** Weighted sum of trigonometric octaves. f = frequencies, n = octave count. */
const TRIG_SHADER =
  'uniform vec2 r;uniform vec4 s;uniform float f[8];uniform int n;out vec4 o;' +
  'void main(){vec2 u=gl_FragCoord.xy/r;vec3 a=vec3(0.);float w=1.;' +
  'for(int i=0;i<8;i++){if(i>=n)break;float q=f[i];' +
  'a+=w*vec3(sin(u.x*q+s.x)*cos(u.y*q*(1.+s.y)),' +
  'sin(dot(u,vec2(q,q*.7))+s.z)*cos(pow(u.x+.1,1.3)*q),' +
  'atan(u.y*q+s.w,u.x*q+1.)*.3183099);w*=.61;}' +
  'o=vec4(fract(a*.5+.5),1.);}';

const CURVE_KINDS = ['lissajous', 'rose', 'hypotrochoid'];

/** Deterministic generator (mulberry32) behind every seed-derived value. */
export function picassoRng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function bounded(value: unknown, min: number, max: number, fallback: number): number {
  return typeof value === 'number' && isFinite(value) ? Math.min(max, Math.max(min, value)) : fallback;
}

async function renderWebgl(
  gl: Host,
  challenge: PicassoChallenge,
  width: number,
  height: number,
): Promise<Uint8Array | null> {
  const params = challenge.params;
  const rnd = picassoRng(challenge.seed);
  const trig = challenge.variant === 'webgl2_trig_mix';
  const precision = params.precision === 'mediump' ? 'mediump' : 'highp';
  const fragment = '#version 300 es\nprecision ' + precision + ' float;' + (trig ? TRIG_SHADER : CURVE_SHADER);

  const program = gl.createProgram();
  const shaders: Host[] = [];
  let texture: Host = null;
  let framebuffer: Host = null;
  try {
    const sources = [gl.VERTEX_SHADER, VERTEX_SHADER, gl.FRAGMENT_SHADER, fragment];
    for (let i = 0; i < 4; i += 2) {
      const shader = gl.createShader(sources[i]);
      gl.shaderSource(shader, sources[i + 1]);
      gl.compileShader(shader);
      gl.attachShader(program, shader);
      shaders.push(shader);
    }
    gl.linkProgram(program);
    // Where the driver compiles in the background, wait for it off the main
    // thread instead of blocking on the link status.
    const parallel = gl.getExtension('KHR_parallel_shader_compile');
    if (parallel) {
      for (let i = 0; i < 250 && !gl.getProgramParameter(program, parallel.COMPLETION_STATUS_KHR); i++) {
        await pause(4);
      }
    }
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return null;

    // Render into an off-screen RGBA8 target: its content does not depend on
    // how (or whether) the canvas itself is composited.
    texture = gl.createTexture();
    gl.bindTexture(gl.TEXTURE_2D, texture);
    gl.texStorage2D(gl.TEXTURE_2D, 1, gl.RGBA8, width, height);
    framebuffer = gl.createFramebuffer();
    gl.bindFramebuffer(gl.FRAMEBUFFER, framebuffer);
    gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, texture, 0);
    if (gl.checkFramebufferStatus(gl.FRAMEBUFFER) !== gl.FRAMEBUFFER_COMPLETE) return null;

    gl.viewport(0, 0, width, height);
    gl.disable(gl.DITHER);
    gl.disable(gl.BLEND);
    gl.disable(gl.SCISSOR_TEST);
    gl.useProgram(program);
    gl.uniform2f(gl.getUniformLocation(program, 'r'), width, height);
    gl.uniform4f(gl.getUniformLocation(program, 's'), rnd(), rnd(), rnd(), rnd());
    if (trig) {
      const listed = Array.isArray(params.freq) ? params.freq : [];
      const octaves = Math.round(bounded(params.octaves, 1, 8, Math.min(8, listed.length) || 4));
      const frequencies = new Float32Array(8);
      for (let i = 0; i < 8; i++) frequencies[i] = bounded(listed[i], 0.1, 64, 3 + 4 * i);
      gl.uniform1fv(gl.getUniformLocation(program, 'f'), frequencies);
      gl.uniform1i(gl.getUniformLocation(program, 'n'), octaves);
    } else {
      gl.uniform4f(
        gl.getUniformLocation(program, 'p'),
        bounded(params.a, 1, 32, 3),
        bounded(params.b, 1, 32, 4),
        bounded(params.phase, 0, 1, 0.5),
        Math.max(0, CURVE_KINDS.indexOf(String(params.curve))),
      );
    }
    gl.getError();
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    return await readPixelsAsync(gl, width, height);
  } finally {
    try {
      gl.bindFramebuffer(gl.FRAMEBUFFER, null);
      gl.bindTexture(gl.TEXTURE_2D, null);
      gl.useProgram(null);
      if (framebuffer) gl.deleteFramebuffer(framebuffer);
      if (texture) gl.deleteTexture(texture);
      for (let i = 0; i < shaders.length; i++) gl.deleteShader(shaders[i]);
      gl.deleteProgram(program);
    } catch (e) {
      // A lost context has nothing left to release.
    }
  }
}

function seededColor(rnd: () => number): string {
  const channel = (): number => Math.floor(rnd() * 256);
  return 'rgba(' + channel() + ',' + channel() + ',' + channel() + ',' + (0.55 + 0.4 * rnd()).toFixed(2) + ')';
}

function renderCanvas2d(doc: Host, challenge: PicassoChallenge, width: number, height: number): Uint8Array | null {
  const params = challenge.params;
  const rnd = picassoRng(challenge.seed);
  const canvas = doc.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) return null;

  const gradient = ctx.createLinearGradient(0, 0, width, height);
  gradient.addColorStop(0, seededColor(rnd));
  gradient.addColorStop(1, seededColor(rnd));
  ctx.fillStyle = '#fff';
  ctx.fillRect(0, 0, width, height);
  ctx.fillStyle = gradient;
  ctx.fillRect(0, 0, width, height);

  const composite = String(params.composite);
  if (/^[a-z-]{2,24}$/.test(composite)) ctx.globalCompositeOperation = composite;
  ctx.lineCap = 'round';
  const curves = Math.round(bounded(params.curves, 1, 16, 6));
  const lineWidth = bounded(params.line_width, 0.25, 8, 1.25);
  for (let i = 0; i < curves; i++) {
    ctx.beginPath();
    ctx.moveTo(rnd() * width, rnd() * height);
    ctx.bezierCurveTo(
      rnd() * width,
      rnd() * height,
      rnd() * width,
      rnd() * height,
      rnd() * width,
      rnd() * height,
    );
    ctx.lineWidth = lineWidth * (1 + 3 * rnd());
    ctx.strokeStyle = seededColor(rnd);
    ctx.stroke();
  }
  ctx.beginPath();
  ctx.arc(rnd() * width, rnd() * height, height * (0.15 + 0.2 * rnd()), 0, 6.2831853);
  ctx.fillStyle = seededColor(rnd);
  ctx.fill();

  const data = ctx.getImageData(0, 0, width, height).data;
  return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
}

/**
 * Renders the challenge and returns the hex SHA-256 of its RGBA bytes, or
 * null when this browser cannot produce the picture. Never rejects.
 *
 * `gl` is a WebGL2 context (or null); the 2D variant creates its own canvas.
 */
export async function answerChallenge(win: Host, gl: Host | null, challenge: PicassoChallenge): Promise<string | null> {
  try {
    const params = challenge.params !== null && typeof challenge.params === 'object' ? challenge.params : {};
    const task: PicassoChallenge = {
      id: String(challenge.id),
      variant: String(challenge.variant),
      seed: bounded(challenge.seed, 0, 4294967295, 0),
      params,
      nonce: String(challenge.nonce),
    };
    const width = Math.round(bounded(params.width, 16, 512, 256));
    const height = Math.round(bounded(params.height, 16, 512, 128));
    let pixels: Uint8Array | null = null;
    if (task.variant === 'canvas2d_bezier_aa') {
      pixels = renderCanvas2d(win.document, task, width, height);
    } else if ((task.variant === 'webgl2_fpu_curve' || task.variant === 'webgl2_trig_mix') && gl) {
      pixels = await renderWebgl(gl, task, width, height);
    }
    if (!pixels) return null;
    await pause(0);
    return await digestHex(win, pixels);
  } catch (e) {
    return null;
  }
}
