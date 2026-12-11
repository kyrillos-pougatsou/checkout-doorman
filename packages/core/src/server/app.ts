import { chmodSync, existsSync, lstatSync, unlinkSync } from 'node:fs';
import http from 'node:http';
import type { RequestListener, Server } from 'node:http';
import { performance } from 'node:perf_hooks';
import Fastify from 'fastify';
import type { FastifyInstance, FastifyServerOptions } from 'fastify';
import type { Pool, PoolClient } from 'pg';
import { IpIntelReader } from '../../../ip-intel/src/reader.ts';
import { createPool } from '../db/pool.ts';
import { AuthSiteCache, DecisionContextCache, PicassoCache, SessionCache } from './caches.ts';
import type { AuthSiteCacheOptions, DecisionContextCacheOptions, SessionCacheOptions } from './caches.ts';
import { registerCe3Routes } from './ce3.ts';
import { registerCollectorRoutes } from './collector.ts';
import { registerConsoleRoutes } from './console.ts';
import type { ConsoleHandle, ConsoleOptions } from './console.ts';
import { requireApiKey } from './context.ts';
import type { IpIntelLike, ServerDeps } from './context.ts';
import { registerDecideRoutes } from './decide.ts';
import { registerFeedbackRoutes } from './feedback.ts';
import { registerImportRoutes } from './import.ts';
import { OutboxDispatcher, registerEventRoutes } from './outbox.ts';
import type { OutboxDispatcherOptions } from './outbox.ts';
import { registerOutcomeRoutes } from './outcomes.ts';
import { registerPaymentRoutes } from './payments.ts';
import { TelemetryBuffer } from './telemetry-buffer.ts';
import type { TelemetryBufferOptions } from './telemetry-buffer.ts';
import { HttpError, elapsedUs, errorMessage } from './util.ts';
import { registerVerifyIntegrationRoutes } from './verify-integration.ts';

/** Master key used when none is configured; acceptable for local development only. */
export const DEVELOPMENT_MASTER_KEY = '0'.repeat(64);

export interface DoormanServerOptions {
  /** Use this pool instead of creating one; it is then left open on close. */
  pool?: Pool;
  /** Connection string for the pool the server creates (default `DATABASE_URL`). */
  databaseUrl?: string;
  /**
   * IP index reader. Omit to open `ipIndexPath` (or `DOORMAN_IP_INDEX_PATH`)
   * with mmap; pass null to run without IP intelligence.
   */
  ipReader?: IpIntelLike | null;
  ipIndexPath?: string;
  /** Secret from which per-site sealed-token secrets are derived (`DOORMAN_MASTER_KEY`). */
  masterKey?: string;
  /** Shared secret of the local edge (`X-Doorman-Edge-Internal`). */
  edgeInternalSecret?: string | null;
  /** Treat Unix-socket connections as the local edge (default true). */
  trustUnixSocket?: boolean;
  logger?: FastifyServerOptions['logger'];
  /** Connections opened and primed at start (default 4). */
  poolWarmConnections?: number;
  /**
   * Apply {@link HOT_PATH_SESSION_SQL} to every pooled connection (default true).
   */
  tunePlannerForHotPath?: boolean;
  /** Lifetime of an `ev_...` session handle (default 60 min). */
  sessionTtlMs?: number;
  /** Lifetime of a sealed token (default 120 s). */
  sealedTokenTtlMs?: number;
  bodyLimitBytes?: number;
  sessionCache?: SessionCacheOptions;
  decisionContextCache?: DecisionContextCacheOptions;
  authCache?: Omit<AuthSiteCacheOptions, 'masterKey' | 'onError'>;
  telemetry?: Omit<TelemetryBufferOptions, 'onError'>;
  outbox?: Omit<OutboxDispatcherOptions, 'onError'> & { enabled?: boolean };
  /** Operator console, landing page and the edge's CNAME hook; served from a pool of their own. */
  console?: Omit<ConsoleOptions, 'masterKey'>;
}

export interface ListenOptions {
  /** Unix domain socket path; created with mode 0660. */
  unixSocket?: string;
  host?: string;
  port?: number;
}

export interface DoormanServer {
  app: FastifyInstance;
  pool: Pool;
  auth: AuthSiteCache;
  sessions: SessionCache;
  decisionContexts: ServerDeps['decisionContexts'];
  picasso: PicassoCache;
  telemetry: TelemetryBuffer;
  outbox: OutboxDispatcher;
  /** Operator console: its secondary pool and login throttle. */
  console: ConsoleHandle;
  ipReader: IpIntelLike | null;
  /** Listens on a Unix socket and / or a TCP address; returns the bound addresses. */
  listen(options: ListenOptions): Promise<string[]>;
  /** Stops the listeners and background work, flushes buffers, closes an owned pool. */
  close(): Promise<void>;
}

/**
 * Session settings of the server's pooled connections. Every statement on the
 * request path is a handful of index probes whose plan must not depend on
 * parameter values or on the statistics of the moment:
 *   - `plan_cache_mode = force_generic_plan`: the large hot statements are
 *     planned once per connection instead of on every one of the first
 *     executions (planning them costs more than running them);
 *   - `enable_seqscan = off`: a plan cached while a table was still small
 *     keeps probing indexes after the table has grown, instead of scanning it
 *     until the next ANALYZE; the planner still falls back to a scan where no
 *     index applies;
 *   - `jit = off`: nothing here runs long enough to repay compilation, and the
 *     cost penalty of a disabled scan would otherwise trigger it.
 */
export const HOT_PATH_SESSION_SQL =
  'SET plan_cache_mode = force_generic_plan; SET enable_seqscan = off; SET jit = off';

/** Opens `count` distinct connections at once and primes each of them. */
async function prewarmPool(pool: Pool, count: number, tunePlanner: boolean): Promise<void> {
  const clients: PoolClient[] = [];
  try {
    await Promise.all(
      Array.from({ length: count }, async () => {
        const client = await pool.connect();
        clients.push(client);
        if (tunePlanner) await client.query(HOT_PATH_SESSION_SQL);
        await client.query('SELECT 1');
      }),
    );
  } finally {
    for (const client of clients) client.release();
  }
}

/**
 * Builds the Core API: L1 caches loaded, pool warmed, IP index mapped,
 * telemetry writer and webhook dispatcher running. The returned server is
 * ready for `listen()` or `app.inject()`.
 */
export async function createDoormanServer(options: DoormanServerOptions = {}): Promise<DoormanServer> {
  const ownsPool = options.pool === undefined;
  const pool = options.pool ?? createPool({ connectionString: options.databaseUrl });
  const tunePlanner = options.tunePlannerForHotPath !== false;

  let requestHandler: RequestListener | null = null;
  const extraServers: Server[] = [];
  const socketPaths: string[] = [];

  // Per-request log lines are off: at this request rate they cost more than the
  // work they describe. Newer Fastify 5 releases take this through a log
  // controller, older ones through the top-level flag.
  const LogController = (Fastify as unknown as { LogController?: new (options: { disableRequestLogging: boolean }) => unknown })
    .LogController;
  const requestLogging: Record<string, unknown> = LogController
    ? { logController: new LogController({ disableRequestLogging: true }) }
    : { disableRequestLogging: true };

  const app = Fastify({
    ...requestLogging,
    logger: options.logger ?? false,
    bodyLimit: options.bodyLimitBytes ?? 256 * 1024,
    // Client addresses come from the socket or from verified edge headers only.
    trustProxy: false,
    return503OnClosing: true,
    ajv: { customOptions: { allowUnionTypes: true } },
    serverFactory: (handler) => {
      requestHandler = handler;
      const server = http.createServer(handler);
      server.keepAliveTimeout = 75_000;
      return server;
    },
  });
  const logError = (context: string, err: unknown): void => {
    app.log.error({ err: errorMessage(err) }, context);
  };

  if (tunePlanner) {
    pool.on('connect', (client) => {
      client.query(HOT_PATH_SESSION_SQL).catch((err: unknown) => logError('pool session setup', err));
    });
  }

  let ipReader: IpIntelLike | null;
  if (options.ipReader !== undefined) {
    ipReader = options.ipReader;
  } else {
    try {
      ipReader = new IpIntelReader(options.ipIndexPath ? { path: options.ipIndexPath } : {});
    } catch (err) {
      ipReader = null;
      app.log.warn({ err: errorMessage(err) }, 'IP index not loaded; running without IP intelligence');
    }
  }

  const masterKey = options.masterKey ?? process.env.DOORMAN_MASTER_KEY ?? DEVELOPMENT_MASTER_KEY;
  const auth = new AuthSiteCache(pool, {
    ...options.authCache,
    masterKey,
    onError: logError,
  });
  const sessions = new SessionCache(options.sessionCache);
  const picasso = new PicassoCache(pool);
  const telemetry = new TelemetryBuffer(pool, {
    ...options.telemetry,
    onError: (err, dropped) => logError(`telemetry flush dropped ${dropped} rows`, err),
  });
  const outbox = new OutboxDispatcher(pool, auth, { ...options.outbox, onError: logError });

  const deps: ServerDeps = {
    pool,
    auth,
    sessions,
    decisionContexts: new DecisionContextCache(options.decisionContextCache),
    picasso,
    telemetry,
    ipReader,
    edgeTrust: {
      edgeInternalSecret: options.edgeInternalSecret ?? process.env.DOORMAN_EDGE_SECRET ?? null,
      trustUnixSocket: options.trustUnixSocket,
    },
    sessionTtlMs: options.sessionTtlMs ?? 60 * 60_000,
    sealedTokenTtlMs: options.sealedTokenTtlMs ?? 120_000,
    logError,
  };

  app.setErrorHandler((err: Error & { statusCode?: number; validation?: unknown; code?: string }, _request, reply) => {
    if (err instanceof HttpError) {
      return reply.code(err.statusCode).send({ error: { code: err.code, message: err.message } });
    }
    if (err.validation) {
      return reply.code(400).send({ error: { code: 'invalid_request', message: err.message } });
    }
    const status = err.statusCode;
    if (typeof status === 'number' && status >= 400 && status < 500) {
      return reply.code(status).send({ error: { code: err.code ?? 'bad_request', message: err.message } });
    }
    logError('unhandled request error', err);
    return reply.code(500).send({ error: { code: 'internal_error', message: 'internal error' } });
  });
  app.setNotFoundHandler((_request, reply) =>
    reply.code(404).send({ error: { code: 'not_found', message: 'no such route' } }),
  );

  // -- health ---------------------------------------------------------------------
  let dbCheckedAtMs = 0;
  let dbOk = false;
  app.get(
    '/healthz',
    {
      schema: {
        response: {
          200: {
            type: 'object',
            properties: {
              ok: { type: 'boolean' },
              ipIndexLoaded: { type: 'boolean' },
              usingMmap: { type: 'boolean' },
              dbOk: { type: 'boolean' },
            },
          },
        },
      },
    },
    async () => {
      const now = performance.now();
      if (now - dbCheckedAtMs > 1_000 || !dbOk) {
        dbCheckedAtMs = now;
        try {
          await pool.query('SELECT 1');
          dbOk = true;
        } catch {
          dbOk = false;
        }
      }
      return { ok: true, ipIndexLoaded: ipReader !== null, usingMmap: ipReader?.usingMmap === true, dbOk };
    },
  );

  // -- what the merchant SDK needs to verify sealed tokens locally -------------------
  app.get('/v1/sdk-config', async (request, reply) => {
    const startMs = performance.now();
    const found = requireApiKey(deps, request, 'decide');
    const key = found instanceof Promise ? await found : found;
    reply.header('cache-control', 'no-store');
    reply.header('x-doorman-latency-us', elapsedUs(startMs));
    return {
      site_id: key.site.id,
      public_site_key: key.site.publicSiteKey,
      sealed_token_secret: key.site.sealedTokenSecret,
      sealed_token_ttl_ms: deps.sealedTokenTtlMs,
      default_mode: key.site.defaultMode,
    };
  });

  registerCollectorRoutes(app, deps);
  registerDecideRoutes(app, deps);
  registerPaymentRoutes(app, deps);
  registerFeedbackRoutes(app, deps);
  registerOutcomeRoutes(app, deps);
  registerEventRoutes(app, deps);
  registerImportRoutes(app, deps);
  registerCe3Routes(app, deps);
  registerVerifyIntegrationRoutes(app, deps);
  const consoleHandle = registerConsoleRoutes(app, deps, {
    ...options.console,
    masterKey,
    allowPrivateWebhookTargets: options.console?.allowPrivateWebhookTargets ?? options.outbox?.allowPrivateTargets,
  });

  app.addHook('onClose', async () => {
    await Promise.all(
      extraServers.map(
        (server) =>
          new Promise<void>((resolve) => {
            server.close(() => resolve());
            server.closeAllConnections();
          }),
      ),
    );
    await outbox.stop();
    await telemetry.close();
    await auth.stop();
    await consoleHandle.close();
    for (const path of socketPaths) {
      try {
        unlinkSync(path);
      } catch {
        // already gone
      }
    }
    if (ownsPool) await pool.end();
  });

  try {
    await prewarmPool(pool, Math.max(1, Math.min(options.poolWarmConnections ?? 4, pool.options.max ?? 10)), tunePlanner);
    await auth.start();
    await picasso.refreshChallenges();
    if (options.outbox?.enabled !== false) outbox.start();
    await app.ready();
  } catch (err) {
    await app.close().catch(() => undefined);
    throw err;
  }

  const listenExtra = (listenOptions: { host: string; port: number } | { path: string }): Promise<Server> =>
    new Promise((resolve, reject) => {
      const server = http.createServer(requestHandler!);
      server.keepAliveTimeout = 75_000;
      server.once('error', reject);
      server.listen(listenOptions, () => {
        server.removeListener('error', reject);
        extraServers.push(server);
        resolve(server);
      });
    });

  return {
    app,
    pool,
    auth,
    sessions,
    decisionContexts: deps.decisionContexts,
    picasso,
    telemetry,
    outbox,
    console: consoleHandle,
    ipReader,
    async listen(listenOptions: ListenOptions): Promise<string[]> {
      const bound: string[] = [];
      let primaryUsed = false;
      if (listenOptions.unixSocket) {
        const path = listenOptions.unixSocket;
        // A socket file left by a previous run would make bind fail.
        if (existsSync(path) && lstatSync(path).isSocket()) unlinkSync(path);
        await app.listen({ path });
        primaryUsed = true;
        chmodSync(path, 0o660);
        socketPaths.push(path);
        bound.push(`unix:${path}`);
      }
      if (listenOptions.port !== undefined) {
        const host = listenOptions.host ?? '127.0.0.1';
        if (primaryUsed) {
          const server = await listenExtra({ host, port: listenOptions.port });
          const address = server.address();
          bound.push(`http://${host}:${typeof address === 'object' && address ? address.port : listenOptions.port}`);
        } else {
          bound.push(await app.listen({ host, port: listenOptions.port }));
        }
      }
      return bound;
    },
    close: () => app.close(),
  };
}
