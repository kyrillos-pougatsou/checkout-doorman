import { createHash } from 'node:crypto';
import type { Pool } from 'pg';
import { withReadOnlyQuery } from './db.ts';

/** The one scope that grants MCP access. Write scopes never imply it. */
export const MCP_READ_SCOPE = 'mcp:read';

/** Who is calling: an API key and the single site it is pinned to. */
export interface McpPrincipal {
  keyId: string;
  siteId: string;
}

export type AuthFailure = 'missing' | 'invalid' | 'insufficient_scope';

export type AuthResult = { ok: true; principal: McpPrincipal } | { ok: false; reason: AuthFailure };

/** Shape of a key secret: `dm_sk_` followed by printable ASCII. Checked before any lookup. */
const KEY_SHAPE = /^dm_sk_[\x21-\x7e]{8,250}$/;

/** Extracts the token of an `Authorization: Bearer <token>` header value. */
export function bearerToken(header: string | undefined): string | null {
  if (typeof header !== 'string' || header.length < 8 || header.slice(0, 7).toLowerCase() !== 'bearer ') return null;
  const token = header.slice(7).trim();
  return token.length === 0 ? null : token;
}

interface KeyRow {
  id: string;
  site_id: string;
  has_mcp_read: boolean;
}

interface CacheEntry {
  result: AuthResult;
  expiresAtMs: number;
}

export interface KeyAuthenticatorOptions {
  /** How long a lookup result is reused; also the longest a revoked key keeps working. Default 10 s. */
  cacheTtlMs?: number;
  /** Upper bound of cached lookups (oldest dropped first). Default 2048. */
  cacheMaxEntries?: number;
  now?: () => number;
}

/**
 * Resolves a bearer secret to its site.
 *
 * The secret is hashed with SHA-256 and looked up in `api_keys`; only the
 * hash ever reaches the database or the cache. A key is accepted when it is
 * not revoked and its scopes explicitly contain `mcp:read`: a full write key
 * without that scope is refused, so a leaked decision key cannot be used to
 * read the graph through an assistant. The lookup itself runs in a read-only
 * transaction and never touches `last_used_at`.
 */
export class KeyAuthenticator {
  readonly #pool: Pool;
  readonly #ttlMs: number;
  readonly #maxEntries: number;
  readonly #now: () => number;
  readonly #cache = new Map<string, CacheEntry>();

  constructor(pool: Pool, options: KeyAuthenticatorOptions = {}) {
    this.#pool = pool;
    this.#ttlMs = options.cacheTtlMs ?? 10_000;
    this.#maxEntries = options.cacheMaxEntries ?? 2048;
    this.#now = options.now ?? Date.now;
  }

  async authenticate(secret: string | null | undefined): Promise<AuthResult> {
    if (typeof secret !== 'string' || secret.length === 0) return { ok: false, reason: 'missing' };
    if (!KEY_SHAPE.test(secret)) return { ok: false, reason: 'invalid' };
    const digest = createHash('sha256').update(secret).digest();
    const cacheKey = digest.toString('hex');
    const nowMs = this.#now();
    const hit = this.#cache.get(cacheKey);
    if (hit !== undefined && hit.expiresAtMs > nowMs) return hit.result;

    const row = await withReadOnlyQuery(this.#pool, async (client) => {
      const { rows } = await client.query<KeyRow>(
        `SELECT k.id, k.site_id, ($2 = ANY (k.scopes)) AS has_mcp_read
         FROM api_keys k
         WHERE k.key_sha256 = $1 AND k.revoked_at IS NULL`,
        [digest, MCP_READ_SCOPE],
      );
      return rows[0];
    });
    const result: AuthResult =
      row === undefined
        ? { ok: false, reason: 'invalid' }
        : row.has_mcp_read
          ? { ok: true, principal: { keyId: row.id, siteId: row.site_id } }
          : { ok: false, reason: 'insufficient_scope' };

    this.#cache.delete(cacheKey);
    this.#cache.set(cacheKey, { result, expiresAtMs: nowMs + this.#ttlMs });
    while (this.#cache.size > this.#maxEntries) {
      const oldest = this.#cache.keys().next();
      if (oldest.done) break;
      this.#cache.delete(oldest.value);
    }
    return result;
  }
}

export interface RateLimiterOptions {
  /** Tokens a key holds at most, and the number of calls per `windowMs`. Default 60. */
  capacity?: number;
  /** Time in which `capacity` tokens are refilled. Default 60 000 ms. */
  windowMs?: number;
  /** Upper bound of tracked keys. Default 10 000. */
  maxKeys?: number;
  now?: () => number;
}

export type RateDecision = { allowed: true; remaining: number } | { allowed: false; retryAfterSeconds: number };

interface Bucket {
  tokens: number;
  updatedAtMs: number;
}

/**
 * In-memory token bucket per API key: 60 tool calls per minute by default,
 * refilled continuously (one token per second), with a burst of 60.
 */
export class TokenBucketRateLimiter {
  readonly capacity: number;
  readonly #refillPerMs: number;
  readonly #maxKeys: number;
  readonly #now: () => number;
  readonly #buckets = new Map<string, Bucket>();

  constructor(options: RateLimiterOptions = {}) {
    this.capacity = options.capacity ?? 60;
    const windowMs = options.windowMs ?? 60_000;
    if (!(this.capacity >= 1) || !(windowMs > 0)) throw new RangeError('rate limit capacity and window must be positive');
    this.#refillPerMs = this.capacity / windowMs;
    this.#maxKeys = options.maxKeys ?? 10_000;
    this.#now = options.now ?? Date.now;
  }

  /** Takes `cost` tokens from the key's bucket, or none at all when it holds fewer. */
  take(key: string, cost = 1): RateDecision {
    const nowMs = this.#now();
    let bucket = this.#buckets.get(key);
    if (bucket === undefined) {
      this.#prune(nowMs);
      bucket = { tokens: this.capacity, updatedAtMs: nowMs };
      this.#buckets.set(key, bucket);
    } else {
      const elapsedMs = Math.max(0, nowMs - bucket.updatedAtMs);
      bucket.tokens = Math.min(this.capacity, bucket.tokens + elapsedMs * this.#refillPerMs);
      bucket.updatedAtMs = nowMs;
    }
    if (bucket.tokens >= cost) {
      bucket.tokens -= cost;
      return { allowed: true, remaining: Math.floor(bucket.tokens) };
    }
    // A request larger than the bucket can never succeed; report a full refill.
    const missing = Math.min(cost, this.capacity) - bucket.tokens;
    return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil(missing / this.#refillPerMs / 1000)) };
  }

  /** Drops buckets that have refilled completely; they carry no information. */
  #prune(nowMs: number): void {
    if (this.#buckets.size < this.#maxKeys) return;
    for (const [key, bucket] of this.#buckets) {
      if (bucket.tokens + (nowMs - bucket.updatedAtMs) * this.#refillPerMs >= this.capacity) this.#buckets.delete(key);
    }
    // Still full of active keys: make room by dropping the oldest entries.
    while (this.#buckets.size >= this.#maxKeys) {
      const oldest = this.#buckets.keys().next();
      if (oldest.done) break;
      this.#buckets.delete(oldest.value);
    }
  }
}
