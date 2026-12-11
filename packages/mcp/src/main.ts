import { createMcpServer, createStderrLogger } from './server.ts';
import type { LogLevel } from './server.ts';
import { runStdio } from './stdio.ts';

/**
 * Process entry point of the read-only MCP server. It is a process of its
 * own with its own three-connection pool; it shares nothing with the Core
 * API but the database, which it can only read.
 *
 * HTTP mode (default), reached from outside through the edge:
 *
 *     node --experimental-strip-types packages/mcp/src/main.ts
 *
 * stdio mode, for a local MCP client that starts the server itself:
 *
 *     DOORMAN_MCP_API_KEY=dm_sk_mcp_... DATABASE_URL=postgres://... \
 *       node --experimental-strip-types packages/mcp/src/main.ts --stdio
 *
 * Environment:
 *   DOORMAN_MCP_DATABASE_URL    connection string of a read-only role; falls back to DATABASE_URL
 *   DOORMAN_MCP_HOST / _PORT    TCP listener, default 127.0.0.1:3200 (loopback only);
 *                               set the port to 0 to disable TCP when a socket is used
 *   DOORMAN_MCP_UNIX_SOCKET     also listen on this Unix domain socket (mode 0660)
 *   DOORMAN_MCP_ALLOWED_ORIGINS comma-separated browser origins allowed to call the endpoint (default none)
 *   DOORMAN_MCP_API_KEY         stdio mode only: the key (scope mcp:read) every call runs as
 *   LOG_LEVEL                   debug | info | warn | error | silent, default info
 */

const SHUTDOWN_GRACE_MS = 5_000;
const LOG_LEVELS: readonly LogLevel[] = ['debug', 'info', 'warn', 'error', 'silent'];

function logLevel(): LogLevel {
  const raw = (process.env.LOG_LEVEL ?? 'info').toLowerCase() as LogLevel;
  return LOG_LEVELS.includes(raw) ? raw : 'info';
}

function listenPort(): number {
  const raw = process.env.DOORMAN_MCP_PORT;
  const port = raw === undefined || raw === '' ? 3200 : Number(raw);
  if (!Number.isInteger(port) || port < 0 || port > 65_535) {
    throw new Error(`DOORMAN_MCP_PORT must be an integer between 0 and 65535, got "${raw}"`);
  }
  return port;
}

async function main(): Promise<void> {
  const stdio = process.argv.slice(2).includes('--stdio');
  const logger = createStderrLogger(logLevel());
  const server = createMcpServer({
    logger,
    allowedOrigins: (process.env.DOORMAN_MCP_ALLOWED_ORIGINS ?? '')
      .split(',')
      .map((origin) => origin.trim())
      .filter((origin) => origin.length > 0),
  });

  let closing = false;
  const shutdown = (reason: string, exitCode: number): void => {
    if (closing) return;
    closing = true;
    logger('info', 'shutting down', { reason });
    const timer = setTimeout(() => process.exit(1), SHUTDOWN_GRACE_MS);
    timer.unref();
    server.close().then(
      () => process.exit(exitCode),
      () => process.exit(1),
    );
  };
  process.once('SIGINT', () => shutdown('SIGINT', 0));
  process.once('SIGTERM', () => shutdown('SIGTERM', 0));

  if (stdio) {
    try {
      await runStdio(server, { apiKey: process.env.DOORMAN_MCP_API_KEY ?? '' });
    } catch (err) {
      await server.close().catch(() => undefined);
      throw err;
    }
    shutdown('stdin closed', 0);
    return;
  }

  const unixSocket = process.env.DOORMAN_MCP_UNIX_SOCKET || undefined;
  const port = listenPort();
  const tcpEnabled = port !== 0 || unixSocket === undefined;
  try {
    const bound = await server.listen({
      unixSocket,
      ...(tcpEnabled ? { host: process.env.DOORMAN_MCP_HOST || '127.0.0.1', port } : {}),
    });
    logger('info', 'doorman-mcp ready', { listening: bound });
  } catch (err) {
    await server.close().catch(() => undefined);
    throw err;
  }
}

main().catch((err: unknown) => {
  console.error(`[doorman-mcp] ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
