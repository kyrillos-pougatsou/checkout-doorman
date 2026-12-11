import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import type { Pool, PoolClient } from 'pg';

/** Error carrying an HTTP status and a stable machine-readable code. */
export class HttpError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.name = 'HttpError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

export function badRequest(code: string, message: string): HttpError {
  return new HttpError(400, code, message);
}

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

export function hmacSha256Hex(secret: string | Buffer, message: string): string {
  return createHmac('sha256', secret).update(message).digest('hex');
}

/** Constant-time string comparison; false for different lengths. */
export function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

export function randomHex(bytes: number): string {
  return randomBytes(bytes).toString('hex');
}

/** Microseconds elapsed since a `performance.now()` reading. */
export function elapsedUs(startMs: number): number {
  return Math.round((performance.now() - startMs) * 1000);
}

export const COOKIE_NAME = '__Host-dm_id';
const COOKIE_ID_PATTERN = /^dm_ck_[0-9a-f]{32}$/;
const SESSION_TOKEN_PATTERN = /^ev_[0-9a-f]{32}$/;

export function isValidCookieId(value: unknown): value is string {
  return typeof value === 'string' && COOKIE_ID_PATTERN.test(value);
}

export function isValidSessionToken(value: unknown): value is string {
  return typeof value === 'string' && SESSION_TOKEN_PATTERN.test(value);
}

export function newCookieId(): string {
  return `dm_ck_${randomHex(16)}`;
}

export function newSessionToken(): string {
  return `ev_${randomHex(16)}`;
}

/** Reads the raw `__Host-dm_id` value out of a `Cookie` header, if present. */
export function readDoormanCookie(header: string | undefined): string | null {
  if (!header) return null;
  const needle = `${COOKIE_NAME}=`;
  let from = 0;
  for (;;) {
    const at = header.indexOf(needle, from);
    if (at === -1) return null;
    // Must start a cookie pair, not be the tail of another cookie's name.
    if (at === 0 || header.charCodeAt(at - 1) === 0x20 || header.charCodeAt(at - 1) === 0x3b) {
      const start = at + needle.length;
      const end = header.indexOf(';', start);
      return (end === -1 ? header.slice(start) : header.slice(start, end)).trim();
    }
    from = at + needle.length;
  }
}

/** 400 days, the longest lifetime browsers honour. No `Domain`: host-only by construction. */
export function buildSetCookie(cookieId: string): string {
  return `${COOKIE_NAME}=${cookieId}; Secure; HttpOnly; Path=/; SameSite=Lax; Max-Age=34560000`;
}

/** First header value as a trimmed string, or null. */
export function headerValue(value: string | string[] | undefined): string | null {
  const first = Array.isArray(value) ? value[0] : value;
  if (typeof first !== 'string') return null;
  const trimmed = first.trim();
  return trimmed.length === 0 ? null : trimmed;
}

/** Shortened, non-reversible display form of an entity key for API responses. */
export function previewKey(key: string): string {
  return key.length <= 14 ? key : `${key.slice(0, 10)}…${key.slice(-4)}`;
}

/** Start of the fixed counter window that contains `nowMs`, as an ISO timestamp. */
export function windowStartIso(nowMs: number, windowMs: number): string {
  return new Date(Math.floor(nowMs / windowMs) * windowMs).toISOString();
}

/**
 * Runs `fn` in one `READ COMMITTED` transaction on a dedicated client and
 * commits; rolls back and rethrows on any error.
 */
export async function withTransaction<T>(pool: Pool, fn: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  let broken = false;
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      broken = true;
    }
    throw err;
  } finally {
    client.release(broken);
  }
}

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** Parses an ISO timestamp or epoch (seconds or milliseconds) into epoch milliseconds. */
export function parseTimestampMs(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value < 1e11 ? Math.round(value * 1000) : Math.round(value);
  }
  if (typeof value === 'string' && value.length > 0) {
    if (/^\d+(\.\d+)?$/.test(value)) return parseTimestampMs(Number(value));
    const parsed = Date.parse(value);
    return Number.isNaN(parsed) ? null : parsed;
  }
  return null;
}

export function upperCountry(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim().toUpperCase();
  return /^[A-Z]{2}$/.test(trimmed) ? trimmed : null;
}
