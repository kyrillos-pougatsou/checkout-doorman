import pg from 'pg';
import type { Pool, PoolClient, PoolConfig } from 'pg';

/** Pool sizing for short OLTP transactions on the decision hot path. */
export const OLTP_POOL_DEFAULTS = {
  max: 20,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 2_000,
} as const;

export interface CreatePoolOptions extends PoolConfig {
  /**
   * Called when an idle pooled connection fails (server restart, network
   * drop). The pool discards that connection by itself; without a listener
   * Node would treat the event as an uncaught exception.
   */
  onIdleClientError?: (err: Error) => void;
}

/**
 * Creates the shared `pg.Pool`. The connection comes from `options` or else
 * from `DATABASE_URL`; when neither is present `pg` falls back to the
 * standard `PG*` environment variables.
 */
export function createPool(options: CreatePoolOptions = {}): Pool {
  const { onIdleClientError, ...config } = options;
  const connectionString = config.connectionString ?? process.env.DATABASE_URL;
  const pool = new pg.Pool({
    ...OLTP_POOL_DEFAULTS,
    application_name: 'doorman-core',
    ...config,
    ...(connectionString ? { connectionString } : {}),
  });
  pool.on(
    'error',
    onIdleClientError ??
      ((err: Error) => {
        console.error(`[db] idle client error: ${err.message}`);
      }),
  );
  return pool;
}

/** SQLSTATE codes this layer reacts to. */
export const SQLSTATE = {
  SERIALIZATION_FAILURE: '40001',
  DEADLOCK_DETECTED: '40P01',
  LOCK_NOT_AVAILABLE: '55P03',
  UNIQUE_VIOLATION: '23505',
  FOREIGN_KEY_VIOLATION: '23503',
  CHECK_VIOLATION: '23514',
} as const;

/** Reads a string property (`code`, `constraint`, ...) off a thrown `pg` error. */
function pgErrorField(err: unknown, field: 'code' | 'constraint'): string | undefined {
  if (typeof err !== 'object' || err === null) return undefined;
  const value = (err as Record<string, unknown>)[field];
  return typeof value === 'string' ? value : undefined;
}

/** SQLSTATE of a thrown `pg` error, if it carries one. */
export function pgErrorCode(err: unknown): string | undefined {
  return pgErrorField(err, 'code');
}

/** Name of the constraint or unique index a thrown `pg` error refers to. */
export function pgErrorConstraint(err: unknown): string | undefined {
  return pgErrorField(err, 'constraint');
}

/** True for `serialization_failure` and `deadlock_detected`. */
export function isSerializationFailure(err: unknown): boolean {
  const code = pgErrorCode(err);
  return code === SQLSTATE.SERIALIZATION_FAILURE || code === SQLSTATE.DEADLOCK_DETECTED;
}

/** Two-part advisory lock key: a namespace and an object id, both int32. */
export type AdvisoryLockKey = readonly [classId: number, objectId: number];

export interface SerializableRetryOptions {
  /** Retries after the first attempt (default 3, i.e. up to 4 attempts). */
  maxRetries?: number;
  /** `lock_timeout` applied to the transaction, in milliseconds (default 80). */
  lockTimeoutMs?: number;
  /**
   * Extra errors to retry besides serialization failures and deadlocks, e.g.
   * a unique violation that a re-run turns into a clean business answer.
   */
  isRetryable?: (err: unknown) => boolean;
  /**
   * Queues transactions that share this key so they run one at a time.
   *
   * Serializable isolation tracks reads per index page, so short transactions
   * that read and insert neighbouring keys abort each other even when they
   * are logically unrelated. Waiting in line first removes those aborts; the
   * isolation level remains the guarantee for everything outside the queue.
   *
   * The lock is a session-level advisory lock taken *before* the transaction
   * starts (taking it inside would fix the snapshot before the wait and make
   * it stale) and released after it ends. Waiting is bounded by
   * `lockTimeoutMs`; a timeout surfaces as `lock_not_available` (55P03) and
   * is not retried. Needs a direct connection or session-mode pooling.
   */
  queueKey?: AdvisoryLockKey;
}

const RETRY_BACKOFF_MIN_MS = 5;
const RETRY_BACKOFF_MAX_MS = 20;

function jitteredBackoff(): Promise<void> {
  const ms = RETRY_BACKOFF_MIN_MS + Math.random() * (RETRY_BACKOFF_MAX_MS - RETRY_BACKOFF_MIN_MS);
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

function nonNegativeInt(value: number, name: string): number {
  if (!Number.isInteger(value) || value < 0) {
    throw new RangeError(`${name} must be a non-negative integer, got ${value}`);
  }
  return value;
}

/** Renders a validated key as the argument list of `pg_advisory_lock(int, int)`. */
function advisoryLockArgs(key: AdvisoryLockKey): string {
  for (const part of key) {
    if (!Number.isInteger(part) || part < -(2 ** 31) || part > 2 ** 31 - 1) {
      throw new RangeError(`advisory lock key parts must be 32-bit integers, got ${part}`);
    }
  }
  return `${key[0]}, ${key[1]}`;
}

/**
 * Runs `fn` inside a `SERIALIZABLE` transaction with a short `lock_timeout`
 * and commits. On `serialization_failure` (40001) or `deadlock_detected`
 * (40P01) — raised by any statement or by the commit itself — the transaction
 * is rolled back and `fn` is run again after a jittered 5–20 ms pause, up to
 * `maxRetries` times. Any other error, and the last retryable one, is rethrown
 * after rollback.
 *
 * `fn` may run several times, so it must not have side effects outside the
 * transaction. It receives the zero-based attempt number as second argument.
 */
export async function withSerializableRetry<T>(
  pool: Pool,
  fn: (client: PoolClient, attempt: number) => Promise<T>,
  options: SerializableRetryOptions = {},
): Promise<T> {
  const maxRetries = nonNegativeInt(options.maxRetries ?? 3, 'maxRetries');
  const lockTimeoutMs = nonNegativeInt(options.lockTimeoutMs ?? 80, 'lockTimeoutMs');
  const queueArgs = options.queueKey === undefined ? null : advisoryLockArgs(options.queueKey);
  // SET takes no bind parameters; every interpolated value is a validated integer.
  // Each string is sent as one simple-protocol message, i.e. one round trip.
  const setLockTimeout = `SET LOCAL lock_timeout = '${lockTimeoutMs}ms'`;
  const begin = `BEGIN ISOLATION LEVEL SERIALIZABLE; ${setLockTimeout}`;
  const enter =
    queueArgs === null
      ? begin
      : `BEGIN; ${setLockTimeout}; SELECT pg_advisory_lock(${queueArgs}); COMMIT; ${begin}`;

  // Session locks survive rollback, and a wait that times out in the very
  // moment the lock is granted reports the timeout yet keeps the lock. The
  // session is therefore always swept of advisory locks before the client goes
  // back to the pool: a single leaked queue lock would starve its whole queue.
  const leave = queueArgs === null ? null : 'SELECT pg_advisory_unlock_all()';

  for (let attempt = 0; ; attempt += 1) {
    const client = await pool.connect();
    let discardConnection = false;
    try {
      await client.query(enter);
      const result = await fn(client, attempt);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        discardConnection = true;
      }
      const retryable = isSerializationFailure(err) || options.isRetryable?.(err) === true;
      if (!retryable || attempt >= maxRetries) throw err;
    } finally {
      if (leave !== null && !discardConnection) {
        try {
          await client.query(leave);
        } catch {
          discardConnection = true;
        }
      }
      client.release(discardConnection);
    }
    await jitteredBackoff();
  }
}
