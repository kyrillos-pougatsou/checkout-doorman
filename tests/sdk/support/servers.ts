import { randomBytes } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo, Socket } from 'node:net';
import { deriveSiteAeadKey, mintSealedToken } from '../../../packages/core/src/engine/index.ts';
import type { Json } from './browser-vm.ts';

/** Local HTTP servers the SDK and the adapters are tested against. */

export interface RecordedRequest {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

export interface TestServer {
  readonly origin: string;
  readonly requests: RecordedRequest[];
  close(): Promise<void>;
}

type Handler = (request: RecordedRequest, res: http.ServerResponse) => void | Promise<void>;

/** Starts a server on a free loopback port. `close()` also drops open connections. */
export async function startServer(handler: Handler): Promise<TestServer> {
  const requests: RecordedRequest[] = [];
  const sockets = new Set<Socket>();
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const recorded: RecordedRequest = {
        method: req.method ?? '',
        url: req.url ?? '',
        headers: req.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      };
      requests.push(recorded);
      Promise.resolve(handler(recorded, res)).catch((err: unknown) => {
        if (!res.headersSent) res.writeHead(500);
        res.end(String(err));
      });
    });
  });
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    requests,
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  };
}

// ---------------------------------------------------------------------------
// Collector stand-in
// ---------------------------------------------------------------------------

/** Field types and length limits of `telemetry`, copied from the collector's request schema. */
const TELEMETRY_FIELDS: Record<string, { type: 'string' | 'number' | 'boolean' | 'languages' | 'arch'; max?: number }> = {
  userAgent: { type: 'string', max: 1024 },
  platform: { type: 'string', max: 128 },
  gpuVendor: { type: 'string', max: 256 },
  gpuRenderer: { type: 'string', max: 512 },
  deviceMemoryGb: { type: 'number' },
  hardwareConcurrency: { type: 'number' },
  screenWidth: { type: 'number' },
  screenHeight: { type: 'number' },
  devicePixelRatio: { type: 'number' },
  colorDepth: { type: 'number' },
  intlTimezone: { type: 'string', max: 64 },
  intlLocale: { type: 'string', max: 35 },
  languages: { type: 'languages' },
  maxTouchPoints: { type: 'number' },
  braveDetected: { type: 'boolean' },
  safariAfpDetected: { type: 'boolean' },
  firefoxRfpDetected: { type: 'boolean' },
  webdriver: { type: 'boolean' },
  cdpDetected: { type: 'boolean' },
  automationGlobals: { type: 'boolean' },
  workerMismatch: { type: 'boolean' },
  oopifViewportMismatch: { type: 'boolean' },
  canvasWebglMismatch: { type: 'boolean' },
  audioHash: { type: 'string', max: 128 },
  fontVectorHash: { type: 'string', max: 128 },
  fpuHash: { type: 'string', max: 128 },
  wasmCpuArch: { type: 'arch' },
};

/** Problems with a `/_dm/v1/session` body, judged as the collector's schema would. */
export function sessionBodyProblems(body: Json): string[] {
  const problems: string[] = [];
  if (typeof body.site_key !== 'string' || body.site_key.length < 8 || body.site_key.length > 128) {
    problems.push('site_key must be a string of 8..128 characters');
  }
  for (const key of Object.keys(body)) {
    if (key !== 'site_key' && key !== 'existing_cookie_hint') problems.push(`unknown session field ${key}`);
  }
  return problems;
}

/**
 * Problems with a `/_dm/v1/telemetry` body. Stricter than the collector in
 * one respect: unknown keys inside `telemetry` are reported, so the SDK
 * cannot drift from `HardwareTelemetryInput` unnoticed. The top-level `aux`
 * object is the one documented extension.
 */
export function telemetryBodyProblems(body: Json): string[] {
  const problems: string[] = [];
  if (typeof body.site_key !== 'string' || body.site_key.length < 8) problems.push('site_key missing');
  if (typeof body.session_token !== 'string' || !/^ev_[0-9a-f]{32}$/.test(body.session_token)) {
    problems.push('session_token must look like ev_<32 hex>');
  }
  const hash = body.challenge_response_hash;
  if (hash !== null && hash !== undefined && (typeof hash !== 'string' || !/^[A-Za-z0-9_-]{8,128}$/.test(hash))) {
    problems.push('challenge_response_hash is not an acceptable hash');
  }
  if (body.completeness !== undefined && body.completeness !== 'complete' && body.completeness !== 'partial_downgrade') {
    problems.push('completeness must be complete or partial_downgrade');
  }
  for (const key of Object.keys(body)) {
    if (!['site_key', 'session_token', 'challenge_response_hash', 'completeness', 'telemetry', 'aux'].includes(key)) {
      problems.push(`unknown telemetry request field ${key}`);
    }
  }
  const telemetry = body.telemetry;
  if (telemetry === null || typeof telemetry !== 'object') return [...problems, 'telemetry must be an object'];
  if (typeof telemetry.userAgent !== 'string') problems.push('telemetry.userAgent is required');
  for (const [key, value] of Object.entries(telemetry)) {
    const field = TELEMETRY_FIELDS[key];
    if (!field) {
      problems.push(`telemetry.${key} is not part of HardwareTelemetryInput`);
    } else if (field.type === 'languages') {
      const ok = Array.isArray(value) && value.length <= 16 && value.every((item) => typeof item === 'string' && item.length <= 35);
      if (!ok) problems.push('telemetry.languages must be at most 16 short strings');
    } else if (field.type === 'arch') {
      if (value !== 'x86_64' && value !== 'arm64' && value !== 'unknown') problems.push('telemetry.wasmCpuArch is not in the enum');
    } else if (typeof value !== field.type || (field.type === 'number' && !Number.isFinite(value))) {
      problems.push(`telemetry.${key} must be a ${field.type}`);
    } else if (field.max !== undefined && (value as string).length > field.max) {
      problems.push(`telemetry.${key} is longer than ${field.max}`);
    }
  }
  return problems;
}

export interface Challenge {
  id: string;
  variant: string;
  seed: number;
  params: Json;
}

/** The first three challenges of the collector's starter pool. */
export const CHALLENGES: Record<string, Challenge> = {
  webgl2_fpu_curve: {
    id: 'pc_v1_01',
    variant: 'webgl2_fpu_curve',
    seed: 1103515245,
    params: { width: 256, height: 128, curve: 'lissajous', a: 3, b: 4, phase: 0.5, precision: 'highp' },
  },
  canvas2d_bezier_aa: {
    id: 'pc_v1_02',
    variant: 'canvas2d_bezier_aa',
    seed: 1664525001,
    params: { width: 240, height: 120, curves: 6, line_width: 1.35, composite: 'multiply' },
  },
  webgl2_trig_mix: {
    id: 'pc_v1_03',
    variant: 'webgl2_trig_mix',
    seed: 2246822519,
    params: { width: 256, height: 128, octaves: 4, freq: [3.1, 7.7, 13.3, 19.9], precision: 'highp' },
  },
};

export interface CollectorOptions {
  challenge?: Challenge | null;
  /** How each endpoint behaves. `hang` accepts the request and never answers. */
  session?: 'ok' | 'error500' | 'reject400' | 'hang';
  telemetry?: 'ok' | 'error500' | 'reject400' | 'hang';
  /** Delay before answering, in milliseconds. */
  sessionDelayMs?: number;
  telemetryDelayMs?: number;
}

export interface CollectorStandIn extends TestServer {
  readonly options: CollectorOptions;
  /** Schema problems found in any request so far. */
  readonly problems: string[];
  readonly aeadKey: Buffer;
  requestsTo(path: string): RecordedRequest[];
  bodiesTo(path: string): Json[];
  /** Resolves once `count` requests to `path` have arrived. */
  waitFor(path: string, count?: number): Promise<void>;
}

/**
 * Speaks the collector's wire contract for `/_dm/v1/session` and
 * `/_dm/v1/telemetry`: same field names, same validation, a real sealed
 * token. `options` may be changed between requests.
 */
export async function startCollector(options: CollectorOptions = {}): Promise<CollectorStandIn> {
  const problems: string[] = [];
  const aeadKey = deriveSiteAeadKey(`sealed_${randomBytes(16).toString('hex')}`);
  const sessions = new Map<string, string>();
  const delay = (ms: number | undefined): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms ?? 0));
  const json = (res: http.ServerResponse, status: number, body: Json, headers: http.OutgoingHttpHeaders = {}): void => {
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers });
    res.end(JSON.stringify(body));
  };

  const server = await startServer(async (request, res) => {
    const path = request.url.replace(/^.*(\/v1\/(?:session|telemetry))$/, '$1');
    if (request.method !== 'POST' || (path !== '/v1/session' && path !== '/v1/telemetry')) {
      json(res, 404, { error: { code: 'not_found' } });
      return;
    }
    if (!String(request.headers['content-type']).startsWith('application/json')) {
      problems.push(`${path}: content-type is ${request.headers['content-type']}`);
      json(res, 415, { error: { code: 'unsupported_media_type' } });
      return;
    }
    const mode = path === '/v1/session' ? (options.session ?? 'ok') : (options.telemetry ?? 'ok');
    if (mode === 'hang') return;
    await delay(path === '/v1/session' ? options.sessionDelayMs : options.telemetryDelayMs);
    if (mode === 'error500' || mode === 'reject400') {
      json(res, mode === 'error500' ? 500 : 400, { error: { code: mode === 'error500' ? 'internal' : 'invalid_request' } });
      return;
    }
    const body = JSON.parse(request.body) as Json;
    const found = path === '/v1/session' ? sessionBodyProblems(body) : telemetryBodyProblems(body);
    if (found.length > 0) {
      problems.push(...found.map((problem) => `${path}: ${problem}`));
      json(res, 400, { error: { code: 'invalid_request', message: found.join('; ') } });
      return;
    }

    if (path === '/v1/session') {
      const sessionToken = `ev_${randomBytes(16).toString('hex')}`;
      const cookie = /__Host-dm_id=(dm_ck_[0-9a-f]{32})/.exec(String(request.headers.cookie ?? ''))?.[1];
      const cookieId = cookie ?? `dm_ck_${randomBytes(16).toString('hex')}`;
      sessions.set(sessionToken, cookieId);
      const challenge = options.challenge === undefined ? CHALLENGES.webgl2_fpu_curve! : options.challenge;
      json(
        res,
        200,
        {
          session_token: sessionToken,
          challenge: challenge === null ? null : { ...challenge, nonce: randomBytes(16).toString('hex') },
        },
        cookie ? {} : { 'set-cookie': `__Host-dm_id=${cookieId}; Secure; HttpOnly; Path=/; SameSite=Lax; Max-Age=34560000` },
      );
      return;
    }

    const cookieId = sessions.get(body.session_token);
    if (cookieId === undefined) {
      json(res, 404, { error: { code: 'unknown_session' } });
      return;
    }
    const nowMs = Date.now();
    json(res, 200, {
      ok: true,
      session_token: body.session_token,
      sealed_token: mintSealedToken(
        {
          v: 1,
          siteId: '00000000-0000-4000-8000-000000000001',
          sessionToken: body.session_token,
          cookieId,
          fastAllow: true,
          envClean: true,
          graphClean: true,
          collisionTier: 'TIER_DEDICATED_DESKTOP',
          issuedAtMs: nowMs,
          expMs: nowMs + 120_000,
        },
        aeadKey,
      ),
    });
  });

  const requestsTo = (path: string): RecordedRequest[] => server.requests.filter((request) => request.url === path);
  return {
    origin: server.origin,
    requests: server.requests,
    close: server.close,
    options,
    problems,
    aeadKey,
    requestsTo,
    bodiesTo: (path) => requestsTo(path).map((request) => JSON.parse(request.body) as Json),
    async waitFor(path, count = 1) {
      const deadline = Date.now() + 5000;
      while (requestsTo(path).length < count) {
        if (Date.now() > deadline) throw new Error(`timed out waiting for ${count} request(s) to ${path}`);
        await delay(5);
      }
    },
  };
}

/** An "edge" that answers every request by echoing what it received. */
export async function startEchoUpstream(): Promise<TestServer> {
  return startServer((request, res) => {
    res.writeHead(200, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'set-cookie': [
        `__Host-dm_id=dm_ck_${'ab'.repeat(16)}; Secure; HttpOnly; Path=/; SameSite=Lax; Max-Age=34560000`,
        'dm_probe=1; Path=/_dm',
      ],
      'x-internal-debug': 'must-not-reach-the-browser',
    });
    res.end(request.method === 'HEAD' ? undefined : JSON.stringify({ method: request.method, url: request.url, body: request.body }));
  });
}
