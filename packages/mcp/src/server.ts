import { chmodSync, existsSync, lstatSync, unlinkSync } from 'node:fs';
import http from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { KeyAuthenticator, TokenBucketRateLimiter, bearerToken } from './auth.ts';
import type { KeyAuthenticatorOptions, McpPrincipal, RateLimiterOptions } from './auth.ts';
import { createMcpPool } from './db.ts';
import {
  JSONRPC_ERRORS,
  SERVER_NAME,
  SUPPORTED_PROTOCOL_VERSIONS,
  handleMessage,
  isToolCall,
  rpcError,
} from './protocol.ts';
import type { JsonRpcResponse, ProtocolDeps, ToolLogEntry } from './protocol.ts';

/**
 * The MCP server: authentication, rate limiting and the Streamable HTTP
 * transport (`POST /mcp`, one JSON response per request, no sessions and no
 * server-initiated stream). The stdio transport in `stdio.ts` reuses the same
 * authenticator, limiter and message handler.
 */

export type LogLevel = 'debug' | 'info' | 'warn' | 'error' | 'silent';

export interface McpLogger {
  (level: Exclude<LogLevel, 'silent'>, message: string, fields?: Record<string, unknown>): void;
}

const LEVEL_ORDER: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40, silent: 100 };

/** One JSON object per line on stderr; stdout stays free for the stdio transport. */
export function createStderrLogger(level: LogLevel = 'info'): McpLogger {
  const threshold = LEVEL_ORDER[level] ?? LEVEL_ORDER.info;
  return (lvl, message, fields) => {
    if (LEVEL_ORDER[lvl] < threshold) return;
    process.stderr.write(`${JSON.stringify({ time: new Date().toISOString(), level: lvl, service: 'doorman-mcp', msg: message, ...fields })}\n`);
  };
}

export interface McpServerOptions {
  /** Use this pool (the caller keeps ownership). Otherwise the server creates and owns its own. */
  pool?: Pool;
  databaseUrl?: string;
  rateLimit?: RateLimiterOptions;
  auth?: KeyAuthenticatorOptions;
  /**
   * Browser origins allowed to call the endpoint. A request that carries an
   * `Origin` header not listed here is refused, which blocks DNS-rebinding
   * and drive-by requests from web pages. Non-browser clients send no Origin.
   */
  allowedOrigins?: readonly string[];
  logger?: McpLogger;
}

export interface ListenOptions {
  /** TCP listener; must be a loopback address. */
  host?: string;
  port?: number;
  /** Unix domain socket path (mode 0660) for the local edge. */
  unixSocket?: string;
}

export interface McpServer {
  readonly pool: Pool;
  readonly authenticator: KeyAuthenticator;
  readonly limiter: TokenBucketRateLimiter;
  readonly protocol: ProtocolDeps;
  readonly logger: McpLogger;
  /** The request handler, for mounting on a custom listener. */
  handleRequest(req: IncomingMessage, res: ServerResponse): void;
  /** Starts the listeners and returns their addresses. */
  listen(options: ListenOptions): Promise<string[]>;
  /** Stops the listeners and closes an owned pool. */
  close(): Promise<void>;
}

/** Requests are small JSON-RPC envelopes. */
const MAX_BODY_BYTES = 256 * 1024;
const MAX_BATCH = 20;
/** Calls beyond this are answered 503 at once instead of queueing for three connections. */
const MAX_IN_FLIGHT = 32;

const BASE_HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
} as const;

function send(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  if (res.headersSent) return;
  const text = body === undefined ? '' : JSON.stringify(body);
  res.writeHead(status, { ...BASE_HEADERS, ...headers, 'Content-Length': Buffer.byteLength(text) });
  res.end(text);
}

/** Refuses a request whose body has not been read: the connection is not reused. */
function reject(req: IncomingMessage, res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  send(res, status, body, { ...headers, Connection: 'close' });
  req.resume();
}

class BodyTooLargeError extends Error {}

function readBody(req: IncomingMessage, limit: number): Promise<Buffer> {
  return new Promise((resolve, reject_) => {
    const declared = Number(req.headers['content-length']);
    if (Number.isFinite(declared) && declared > limit) {
      reject_(new BodyTooLargeError());
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > limit) {
        req.removeAllListeners('data');
        reject_(new BodyTooLargeError());
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject_);
    req.on('aborted', () => reject_(new Error('request aborted')));
  });
}

function isLoopbackHost(host: string): boolean {
  return host === 'localhost' || host === '::1' || /^127(\.\d{1,3}){3}$/.test(host);
}

export function createMcpServer(options: McpServerOptions = {}): McpServer {
  const logger = options.logger ?? createStderrLogger('info');
  const ownsPool = options.pool === undefined;
  const pool =
    options.pool ??
    createMcpPool({
      ...(options.databaseUrl ? { connectionString: options.databaseUrl } : {}),
      onError: (context, err) => logger('error', context, { error: err.message }),
    });
  const authenticator = new KeyAuthenticator(pool, options.auth);
  const limiter = new TokenBucketRateLimiter(options.rateLimit);
  const allowedOrigins = new Set((options.allowedOrigins ?? []).map((origin) => origin.toLowerCase()));
  const protocol: ProtocolDeps = {
    pool,
    onToolCall: (entry: ToolLogEntry) => logger('info', 'tool_call', { ...entry }),
    logError: (context, err) => logger('error', context, { error: err instanceof Error ? err.message : String(err) }),
  };

  let inFlight = 0;
  const servers: Server[] = [];
  const socketPaths: string[] = [];

  async function serveMcp(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (req.method !== 'POST') {
      // GET would open a server-to-client stream and DELETE would end a
      // session; this server is stateless and offers neither.
      reject(req, res, 405, rpcError(null, JSONRPC_ERRORS.INVALID_REQUEST, 'use POST'), { Allow: 'POST' });
      return;
    }
    const origin = req.headers.origin;
    if (typeof origin === 'string' && !allowedOrigins.has(origin.toLowerCase())) {
      reject(req, res, 403, rpcError(null, JSONRPC_ERRORS.FORBIDDEN, 'this origin is not allowed'));
      return;
    }

    // -- authentication: before a single body byte is read ------------------------
    const token = bearerToken(req.headers.authorization);
    let principal: McpPrincipal;
    try {
      const auth = token === null ? ({ ok: false, reason: 'missing' } as const) : await authenticator.authenticate(token);
      if (!auth.ok) {
        if (auth.reason === 'insufficient_scope') {
          reject(
            req,
            res,
            403,
            rpcError(null, JSONRPC_ERRORS.FORBIDDEN, 'this API key lacks the "mcp:read" scope; create a dedicated MCP key'),
            { 'WWW-Authenticate': 'Bearer error="insufficient_scope", scope="mcp:read"' },
          );
        } else {
          reject(
            req,
            res,
            401,
            rpcError(
              null,
              JSONRPC_ERRORS.UNAUTHORIZED,
              auth.reason === 'missing' ? 'Authorization: Bearer <MCP API key> is required' : 'unknown or revoked API key',
            ),
            { 'WWW-Authenticate': 'Bearer' },
          );
        }
        return;
      }
      principal = auth.principal;
    } catch (err) {
      protocol.logError?.('authentication lookup failed', err);
      reject(req, res, 503, rpcError(null, JSONRPC_ERRORS.INTERNAL_ERROR, 'authentication is temporarily unavailable'), {
        'Retry-After': '2',
      });
      return;
    }

    const contentType = String(req.headers['content-type'] ?? '').split(';')[0]!.trim().toLowerCase();
    if (contentType !== 'application/json') {
      reject(req, res, 415, rpcError(null, JSONRPC_ERRORS.INVALID_REQUEST, 'Content-Type must be application/json'));
      return;
    }
    const versionHeader = req.headers['mcp-protocol-version'];
    if (typeof versionHeader === 'string' && !(SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(versionHeader)) {
      reject(
        req,
        res,
        400,
        rpcError(null, JSONRPC_ERRORS.INVALID_REQUEST, `unsupported MCP-Protocol-Version; supported: ${SUPPORTED_PROTOCOL_VERSIONS.join(', ')}`),
      );
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse((await readBody(req, MAX_BODY_BYTES)).toString('utf8'));
    } catch (err) {
      if (err instanceof BodyTooLargeError) {
        reject(req, res, 413, rpcError(null, JSONRPC_ERRORS.INVALID_REQUEST, 'request body too large'));
      } else {
        send(res, 400, rpcError(null, JSONRPC_ERRORS.PARSE_ERROR, 'the request body is not valid JSON'));
      }
      return;
    }
    const isBatch = Array.isArray(parsed);
    const messages: unknown[] = isBatch ? (parsed as unknown[]) : [parsed];
    if (messages.length === 0 || messages.length > MAX_BATCH) {
      send(res, 400, rpcError(null, JSONRPC_ERRORS.INVALID_REQUEST, `a batch must hold 1 to ${MAX_BATCH} messages`));
      return;
    }

    // -- rate limit: one token per tool call, all or nothing for a batch -------------
    const cost = messages.filter(isToolCall).length;
    if (cost > 0) {
      const decision = limiter.take(principal.keyId, cost);
      if (!decision.allowed) {
        send(
          res,
          429,
          rpcError(null, JSONRPC_ERRORS.RATE_LIMITED, `rate limit of ${limiter.capacity} tool calls per minute exceeded`, {
            retry_after_seconds: decision.retryAfterSeconds,
          }),
          { 'Retry-After': String(decision.retryAfterSeconds) },
        );
        return;
      }
    }

    const responses: JsonRpcResponse[] = [];
    for (const message of messages) {
      const response = await handleMessage(protocol, principal, message);
      if (response !== null) responses.push(response);
    }
    if (responses.length === 0) {
      // Only notifications or client responses: accepted, nothing to return.
      res.writeHead(202, { 'Cache-Control': 'no-store', 'Content-Length': 0 });
      res.end();
      return;
    }
    send(res, 200, isBatch ? responses : responses[0]);
  }

  function handleRequest(req: IncomingMessage, res: ServerResponse): void {
    const path = (req.url ?? '/').split('?', 1)[0];
    if (path === '/healthz' && (req.method === 'GET' || req.method === 'HEAD')) {
      // No database round trip: an unauthenticated probe must not be able to
      // occupy one of the three connections.
      send(res, 200, {
        ok: true,
        service: SERVER_NAME,
        pool: { total: pool.totalCount, idle: pool.idleCount, waiting: pool.waitingCount },
      });
      return;
    }
    if (path !== '/mcp') {
      reject(req, res, 404, { error: 'not_found' });
      return;
    }
    if (inFlight >= MAX_IN_FLIGHT) {
      reject(req, res, 503, rpcError(null, JSONRPC_ERRORS.INTERNAL_ERROR, 'server busy, retry shortly'), { 'Retry-After': '1' });
      return;
    }
    inFlight += 1;
    serveMcp(req, res)
      .catch((err: unknown) => {
        protocol.logError?.('request failed', err);
        send(res, 500, rpcError(null, JSONRPC_ERRORS.INTERNAL_ERROR, 'internal error'));
        if (!res.writableEnded) res.end();
      })
      .finally(() => {
        inFlight -= 1;
      });
  }

  function newHttpServer(): Server {
    const server = http.createServer(handleRequest);
    // Above the 4 s idle timeout of the edge's upstream connections, so the
    // edge never writes a request to a connection this side is closing.
    server.keepAliveTimeout = 10_000;
    server.headersTimeout = 10_000;
    server.requestTimeout = 20_000;
    server.maxHeadersCount = 64;
    servers.push(server);
    return server;
  }

  function listenOn(server: Server, target: { host: string; port: number } | { path: string }): Promise<void> {
    return new Promise((resolve, reject_) => {
      server.once('error', reject_);
      server.listen(target, () => {
        server.off('error', reject_);
        resolve();
      });
    });
  }

  return {
    pool,
    authenticator,
    limiter,
    protocol,
    logger,
    handleRequest,

    async listen(listenOptions: ListenOptions): Promise<string[]> {
      const bound: string[] = [];
      if (listenOptions.unixSocket) {
        const path = listenOptions.unixSocket;
        // A socket left behind by a previous run; anything else is not ours to remove.
        if (existsSync(path) && lstatSync(path).isSocket()) unlinkSync(path);
        await listenOn(newHttpServer(), { path });
        chmodSync(path, 0o660);
        socketPaths.push(path);
        bound.push(`unix:${path}`);
      }
      if (listenOptions.port !== undefined) {
        const host = listenOptions.host ?? '127.0.0.1';
        if (!isLoopbackHost(host)) {
          throw new Error(`refusing to listen on ${host}: the MCP server speaks plain HTTP and must stay on loopback behind the edge`);
        }
        const server = newHttpServer();
        await listenOn(server, { host, port: listenOptions.port });
        const address = server.address() as AddressInfo;
        bound.push(`http://${host.includes(':') ? `[${host}]` : host}:${address.port}`);
      }
      return bound;
    },

    async close(): Promise<void> {
      await Promise.all(
        servers.splice(0).map(
          (server) =>
            new Promise<void>((resolve) => {
              server.close(() => resolve());
              server.closeIdleConnections();
            }),
        ),
      );
      for (const path of socketPaths.splice(0)) {
        try {
          if (lstatSync(path).isSocket()) unlinkSync(path);
        } catch {
          // already gone
        }
      }
      if (ownsPool) await pool.end();
    },
  };
}
