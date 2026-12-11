import pg from 'pg';
import type { Pool, PoolClient, PoolConfig, QueryResult, QueryResultRow } from 'pg';

/**
 * Database access of the MCP server.
 *
 * The server owns a deliberately tiny pool, separate from the Core API's, and
 * runs every query through {@link withReadOnlyQuery}: a `READ ONLY`
 * transaction with a 2 s statement timeout. PostgreSQL itself therefore
 * refuses any write and aborts any statement that runs long, whatever the
 * tool code does.
 */

/** Hard cap on connections this process may hold. */
export const MCP_POOL_MAX = 3;

/** Per-statement budget inside {@link withReadOnlyQuery}. */
export const READ_ONLY_STATEMENT_TIMEOUT_MS = 2000;

export const MCP_POOL_DEFAULTS = {
  max: MCP_POOL_MAX,
  idleTimeoutMillis: 30_000,
  // How long a call may wait for one of the three connections before it is
  // answered with "busy" instead of queueing without bound.
  connectionTimeoutMillis: 2_000,
} as const;

/** SQLSTATE codes the MCP layer reacts to. */
export const SQLSTATE = {
  READ_ONLY_SQL_TRANSACTION: '25006',
  QUERY_CANCELED: '57014',
  LOCK_NOT_AVAILABLE: '55P03',
} as const;

/** SQLSTATE of a thrown `pg` error, if it carries one. */
export function pgErrorCode(err: unknown): string | undefined {
  if (typeof err !== 'object' || err === null) return undefined;
  const code = (err as Record<string, unknown>).code;
  return typeof code === 'string' ? code : undefined;
}

/**
 * Session defaults applied to every new connection, as a second layer under
 * the per-transaction settings: a statement that is ever issued outside
 * {@link withReadOnlyQuery} by mistake is still read-only and still bounded.
 * These are settings, not queries; they read and write no data.
 */
const SESSION_DEFAULTS =
  `SET default_transaction_read_only = on; ` +
  `SET statement_timeout = '${READ_ONLY_STATEMENT_TIMEOUT_MS}ms'; ` +
  `SET lock_timeout = '500ms'; ` +
  `SET idle_in_transaction_session_timeout = '10s'`;

export interface CreateMcpPoolOptions extends PoolConfig {
  /** Sink for connection-level problems (idle client errors, failed session setup). */
  onError?: (context: string, err: Error) => void;
}

/**
 * Creates the MCP server's own pool (at most {@link MCP_POOL_MAX}
 * connections). The connection comes from `options`, else from
 * `DOORMAN_MCP_DATABASE_URL` (meant for a SELECT-only database role), else
 * from `DATABASE_URL`; with none of them `pg` uses the `PG*` variables.
 */
export function createMcpPool(options: CreateMcpPoolOptions = {}): Pool {
  const { onError, ...config } = options;
  const report = onError ?? ((context: string, err: Error) => console.error(`[doorman-mcp] ${context}: ${err.message}`));
  const connectionString =
    config.connectionString ?? (process.env.DOORMAN_MCP_DATABASE_URL || process.env.DATABASE_URL || undefined);
  const pool = new pg.Pool({
    ...MCP_POOL_DEFAULTS,
    application_name: 'doorman-mcp',
    ...config,
    // Never more than three connections, even when a caller asks for more.
    max: Math.min(config.max ?? MCP_POOL_MAX, MCP_POOL_MAX),
    ...(connectionString ? { connectionString } : {}),
  });
  pool.on('error', (err: Error) => report('idle database connection failed', err));
  // The pool emits `connect` before it hands the new client to its first
  // user, and a client runs its queries in order, so these settings are in
  // force before any query of that connection.
  pool.on('connect', (client) => {
    client.query(SESSION_DEFAULTS).catch((err: unknown) => {
      report('could not apply read-only session defaults', err instanceof Error ? err : new Error(String(err)));
    });
  });
  return pool;
}

/** The only handle tool code ever gets: a client inside a read-only transaction. */
export interface ReadOnlyClient {
  query<R extends QueryResultRow = QueryResultRow>(text: string, values?: unknown[]): Promise<QueryResult<R>>;
}

// One simple-protocol message, i.e. one round trip. SET takes no bind
// parameters; the interpolated value is a module constant.
const BEGIN_READ_ONLY = `BEGIN TRANSACTION READ ONLY; SET LOCAL statement_timeout = '${READ_ONLY_STATEMENT_TIMEOUT_MS}ms'`;

/**
 * Runs `fn` inside
 *
 *     BEGIN TRANSACTION READ ONLY;
 *     SET LOCAL statement_timeout = '2000ms';
 *     ...
 *     COMMIT;
 *
 * on a dedicated connection. Any INSERT / UPDATE / DELETE / DDL inside fails
 * with SQLSTATE 25006 and any statement longer than two seconds is cancelled
 * with 57014; in both cases the transaction is rolled back and the error is
 * rethrown. The isolation level stays READ COMMITTED: each statement reads
 * its own snapshot of committed data and takes no locks that could make a
 * writer of the Core API wait.
 */
export async function withReadOnlyQuery<T>(pool: Pool, fn: (client: ReadOnlyClient) => Promise<T>): Promise<T> {
  const client: PoolClient = await pool.connect();
  let discard = false;
  try {
    await client.query(BEGIN_READ_ONLY);
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // The connection is in an unknown state: do not return it to the pool.
      discard = true;
    }
    throw err;
  } finally {
    client.release(discard);
  }
}
