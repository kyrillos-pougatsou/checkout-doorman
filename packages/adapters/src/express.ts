import {
  MAX_REQUEST_BODY_BYTES,
  assertProxyConfig,
  forwardToDoorman,
  gzipIfAccepted,
  jsonResponse,
  resolveClientIp,
  splitDoormanTarget,
} from './shared.ts';
import type { ClientIpOptions, DoormanProxyConfig, ProxyResponse } from './shared.ts';
import { proxyCoreSource, snippetValues } from './snippet-core.ts';
import type { SnippetOptions } from './snippet-core.ts';

/**
 * Express / Connect adapter.
 *
 *   import { createExpressMiddleware } from '@checkout-doorman/adapters/express';
 *
 *   app.set('trust proxy', 1); // when a load balancer sits in front of the app
 *   app.use(createExpressMiddleware({
 *     sitePublicKey: process.env.DOORMAN_SITE_KEY,
 *     workerSigningSecret: process.env.DOORMAN_WORKER_SIGNING_SECRET,
 *   }));
 *
 * The visitor address is `req.ip`, which Express derives from the connection
 * and its `trust proxy` setting; under plain Connect it is the socket peer.
 * Requests outside `/_dm/*` are handed to `next()` untouched. The middleware
 * works whether it is mounted before or after a body parser.
 */

export interface ExpressLikeRequest {
  method?: string;
  url?: string;
  originalUrl?: string;
  headers: Record<string, string | string[] | undefined>;
  ip?: string;
  socket?: { remoteAddress?: string };
  body?: unknown;
  readableEnded?: boolean;
  on(event: string, listener: (...args: any[]) => void): unknown;
  resume?(): unknown;
}

export interface ExpressLikeResponse {
  statusCode: number;
  headersSent?: boolean;
  setHeader(name: string, value: string | string[]): unknown;
  end(chunk?: Uint8Array | string): unknown;
}

export interface ExpressAdapterConfig extends DoormanProxyConfig, ClientIpOptions<ExpressLikeRequest> {}

export type ExpressMiddleware = (
  req: ExpressLikeRequest,
  res: ExpressLikeResponse,
  next: (err?: unknown) => void,
) => void;

const encoder = new TextEncoder();

/** The request body: from a body parser that already ran, or from the stream. */
function readNodeBody(req: ExpressLikeRequest): Promise<Uint8Array | 'too_large'> {
  if (req.readableEnded === true || (req.body !== undefined && req.body !== null && !isEmptyObject(req.body))) {
    const parsed = req.body;
    let bytes: Uint8Array;
    if (parsed instanceof Uint8Array) bytes = parsed;
    else if (typeof parsed === 'string') bytes = encoder.encode(parsed);
    else bytes = encoder.encode(parsed === undefined || parsed === null ? '' : JSON.stringify(parsed));
    return Promise.resolve(bytes.byteLength > MAX_REQUEST_BODY_BYTES ? 'too_large' : bytes);
  }
  return new Promise((resolve, reject) => {
    const chunks: Uint8Array[] = [];
    let size = 0;
    let over = false;
    req.on('data', (chunk: Uint8Array) => {
      size += chunk.byteLength;
      // Keep draining so the connection stays usable, but stop buffering.
      if (size > MAX_REQUEST_BODY_BYTES) over = true;
      else chunks.push(chunk);
    });
    req.on('end', () => {
      if (over) return resolve('too_large');
      const all = new Uint8Array(size);
      let offset = 0;
      for (const chunk of chunks) {
        all.set(chunk, offset);
        offset += chunk.byteLength;
      }
      resolve(all);
    });
    req.on('error', reject);
  });
}

function isEmptyObject(value: unknown): boolean {
  return typeof value === 'object' && value !== null && !(value instanceof Uint8Array) && Object.keys(value).length === 0;
}

function write(res: ExpressLikeResponse, result: ProxyResponse): void {
  if (res.headersSent) return;
  res.statusCode = result.status;
  const cookies: string[] = [];
  for (const [name, value] of result.headers) {
    if (name === 'set-cookie') cookies.push(value);
    else res.setHeader(name, value);
  }
  if (cookies.length > 0) res.setHeader('set-cookie', cookies);
  if (result.body === null) res.end();
  else res.end(result.body);
}

export function createExpressMiddleware(config: ExpressAdapterConfig): ExpressMiddleware {
  assertProxyConfig(config);
  return (req, res, next) => {
    // `req.url` when mounted with app.use(mw) or under a base path,
    // `req.originalUrl` when mounted with app.use('/_dm', mw).
    const raw = [req.url, req.originalUrl].find((url) => typeof url === 'string' && url.startsWith('/_dm/'));
    const target = splitDoormanTarget(raw);
    if (target === null) {
      next();
      return;
    }
    const header = (name: string): string | null => {
      const value = req.headers[name];
      return Array.isArray(value) ? value.join(', ') : (value ?? null);
    };
    const method = req.method ?? 'GET';
    (async () => {
      const isPost = method.toUpperCase() === 'POST';
      // A body this route does not want is still drained, so the connection stays usable.
      if (!isPost) req.resume?.();
      const body = isPost ? await readNodeBody(req) : null;
      if (body === 'too_large') return jsonResponse(413, 'payload_too_large');
      const result = await forwardToDoorman(config, {
        method,
        path: target.path,
        search: target.search,
        header,
        body,
        clientIp: resolveClientIp(config, req, header, () => req.ip ?? req.socket?.remoteAddress),
      });
      return gzipIfAccepted(result, header('accept-encoding'));
    })()
      .catch(() => jsonResponse(502, 'doorman_upstream_unavailable'))
      .then((result) => write(res, result))
      // The host application never sees an error from this middleware.
      .catch(() => undefined);
  };
}

export interface NodeSnippetOptions extends SnippetOptions {
  /** Module format of the generated file. Default `esm`. */
  moduleFormat?: 'esm' | 'commonjs';
}

/** A complete, dependency-free Express middleware file (`doorman-proxy.js`). */
export function renderExpressSnippet(options: NodeSnippetOptions): string {
  const values = snippetValues(options);
  const esm = options.moduleFormat !== 'commonjs';
  return [
    '// doorman-proxy.js: Checkout Doorman first-party proxy for Express.',
    '//',
    esm
      ? '//   import { doormanProxy } from "./doorman-proxy.js";'
      : '//   const { doormanProxy } = require("./doorman-proxy.js");',
    '//   app.set("trust proxy", 1);   // only if a load balancer sits in front of the app',
    '//   app.use(doormanProxy);',
    '//',
    `// Set ${values.secretEnvVar} in the environment of your server.`,
    '',
    esm ? 'import { createHmac } from "node:crypto";' : 'const { createHmac } = require("node:crypto");',
    '',
    proxyCoreSource(values, { typed: false, hmac: 'node' }),
    '',
    `${esm ? 'export ' : ''}function doormanProxy(req, res, next) {`,
    '  const target = req.originalUrl || req.url;',
    '  if (!target.startsWith("/_dm/")) return next();',
    '  if (!["GET", "HEAD", "POST"].includes(req.method)) {',
    '    res.statusCode = 405;',
    '    return res.end();',
    '  }',
    '  const respond = async (body) => {',
    '    const result = await forwardToDoorman({',
    '      method: req.method,',
    '      target,',
    '      header: (name) => [].concat(req.headers[name] || []).join(", ") || null,',
    '      body,',
    '      // req.ip follows the "trust proxy" setting; a visitor cannot forge it.',
    '      clientIp: req.ip || req.socket.remoteAddress,',
    `      secret: process.env.${values.secretEnvVar},`,
    '    });',
    '    res.statusCode = result.status;',
    '    const cookies = result.headers.filter(([name]) => name === "set-cookie").map(([, value]) => value);',
    '    for (const [name, value] of result.headers) if (name !== "set-cookie") res.setHeader(name, value);',
    '    if (cookies.length > 0) res.setHeader("set-cookie", cookies);',
    '    res.end(result.body === null ? undefined : result.body);',
    '  };',
    '  if (req.readableEnded) {',
    '    // A body parser ran first: send what it parsed.',
    '    const parsed = req.body === undefined ? "" : req.body;',
    '    const text = typeof parsed === "string" || Buffer.isBuffer(parsed) ? parsed : JSON.stringify(parsed);',
    '    return void respond(Buffer.from(text));',
    '  }',
    '  const chunks = [];',
    '  req.on("data", (chunk) => chunks.push(chunk));',
    '  req.on("end", () => void respond(Buffer.concat(chunks)));',
    '}',
    ...(esm ? [] : ['', 'module.exports = { doormanProxy };']),
    '',
  ].join('\n');
}
