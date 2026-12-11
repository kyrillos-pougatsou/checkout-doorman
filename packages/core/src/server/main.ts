import { DEVELOPMENT_MASTER_KEY, createDoormanServer } from './app.ts';

/**
 * Process entry point of the Core API.
 *
 * Environment:
 *   DATABASE_URL            PostgreSQL connection string
 *   DOORMAN_UNIX_SOCKET     listen on this Unix domain socket (mode 0660) for the local edge
 *   HOST / PORT             TCP listener, default 127.0.0.1:3100; set PORT=0 to disable when a socket is used
 *   DOORMAN_MASTER_KEY      32 random bytes, hex; per-site sealed-token secrets derive from it
 *   DOORMAN_EDGE_SECRET     shared secret the edge sends in X-Doorman-Edge-Internal
 *   DOORMAN_IP_INDEX_PATH   offline IP index (mmap)
 *   LOG_LEVEL               pino level, default info
 */

const SHUTDOWN_GRACE_MS = 10_000;

function requireMasterKey(): string {
  const key = process.env.DOORMAN_MASTER_KEY ?? '';
  const usable = /^[0-9a-fA-F]{64,}$/.test(key) && key !== DEVELOPMENT_MASTER_KEY;
  if (usable) return key;
  if (process.env.NODE_ENV === 'production') {
    throw new Error('DOORMAN_MASTER_KEY must be set to 32 random bytes (hex) in production');
  }
  console.warn('[doorman-core] DOORMAN_MASTER_KEY is not set: using the development key');
  return DEVELOPMENT_MASTER_KEY;
}

async function main(): Promise<void> {
  const unixSocket = process.env.DOORMAN_UNIX_SOCKET || undefined;
  const portRaw = process.env.PORT;
  const port = portRaw === undefined || portRaw === '' ? 3100 : Number(portRaw);
  if (!Number.isInteger(port) || port < 0 || port > 65_535) {
    throw new Error(`PORT must be an integer between 0 and 65535, got "${portRaw}"`);
  }
  const tcpEnabled = port !== 0 || unixSocket === undefined;

  const server = await createDoormanServer({
    databaseUrl: process.env.DATABASE_URL,
    masterKey: requireMasterKey(),
    logger: { level: process.env.LOG_LEVEL ?? 'info' },
  });

  let closing = false;
  const shutdown = (signal: string): void => {
    if (closing) return;
    closing = true;
    server.app.log.info({ signal }, 'shutting down');
    const timer = setTimeout(() => {
      server.app.log.error('shutdown grace period exceeded, exiting');
      process.exit(1);
    }, SHUTDOWN_GRACE_MS);
    timer.unref();
    server.close().then(
      () => process.exit(0),
      (err: unknown) => {
        server.app.log.error({ err }, 'shutdown failed');
        process.exit(1);
      },
    );
  };
  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));

  try {
    const bound = await server.listen({
      unixSocket,
      ...(tcpEnabled ? { host: process.env.HOST || '127.0.0.1', port } : {}),
    });
    server.app.log.info({ listening: bound, ipIndexLoaded: server.ipReader !== null }, 'doorman-core ready');
  } catch (err) {
    await server.close().catch(() => undefined);
    throw err;
  }
}

main().catch((err: unknown) => {
  console.error(`[doorman-core] ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
