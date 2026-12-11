import { createHash, createHmac, randomBytes, randomUUID, scrypt, timingSafeEqual } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { isIP } from 'node:net';
import { dirname, join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { Pool, PoolClient, QueryResult, QueryResultRow } from 'pg';
import { integrationSnippets } from '../../../adapters/src/index.ts';
import { revokeEntityLink, upsertEntity } from '../db/graph-sql.ts';
import type { Queryable } from '../db/graph-sql.ts';
import { SQLSTATE, createPool, pgErrorCode } from '../db/pool.ts';
import { analyzeEmail } from '../engine/index.ts';
import { CONFIG_CHANGED_CHANNEL } from './caches.ts';
import type { CachedSite } from './caches.ts';
import { CE3_MAX_AGE_DAYS, CE3_MIN_AGE_DAYS, CE3_REQUIRED_PRIOR_TRANSACTIONS } from './ce3.ts';
import { clientNetworkOf } from './context.ts';
import type { ServerDeps } from './context.ts';
import { deriveStaticProxyToken } from './edge-headers.ts';
import { processFeedback } from './feedback.ts';
import { enqueueOutboxEvent, isWebhookTargetAllowed, lockOutboxForSite } from './outbox.ts';
import { HttpError, elapsedUs, errorMessage, headerValue, previewKey } from './util.ts';

/**
 * Operator console backend: operator authentication, the `/api/console/*`
 * API behind the web console, the static console and landing pages, and the
 * edge's certificate hook `GET /internal/verify-cname`.
 *
 * Isolation from the decision path:
 *   - every console statement runs on its own small pool (`max: 4`) whose
 *     sessions are capped at 2.5 s per statement, and every console
 *     transaction carries a 2.5 s budget of its own; operator searches and
 *     simulations therefore never hold a connection of the `/v1/decide` pool;
 *   - password hashing runs on the libuv thread pool, never on the event loop;
 *   - a write that changes what a decision would read (sites, API keys,
 *     entities, links, poison) announces itself with
 *     `NOTIFY doorman_config_changed` and drops the in-process caches before
 *     the response is sent.
 */

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** Session cookie of an operator. `__Host-` pins it to this host, HTTPS and `Path=/`. */
export const OPERATOR_COOKIE = '__Host-dm_op';
/** Name used when cookies are issued without `Secure` (plain-HTTP development and tests). */
export const OPERATOR_COOKIE_INSECURE = 'dm_op';
export const CSRF_HEADER = 'x-doorman-csrf';
export const CONSOLE_STATEMENT_TIMEOUT_MS = 2_500;
export const CONSOLE_POOL_MAX = 4;
export const SIMULATOR_ROW_LIMIT = 50_000;
/** Decisions read per action even when the event sample holds fewer of that action. */
const SIMULATOR_ACTION_FLOOR = 200;

const SESSION_TTL_SECONDS = 86_400;
/** How long a signed-in operator's row is trusted before it is read again. */
export const OPERATOR_CACHE_TTL_MS = 2_000;
const LATENCY_HEADER = 'x-doorman-latency-us';
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ENTITY_ID_PATTERN = /^[1-9]\d{0,17}$/;

const DECISION_ACTIONS = [
  'signup',
  'login',
  'sensitive_action',
  'sms_otp_send',
  'paywall_meter',
  'pricing_tier_check',
  'session_heartbeat',
  'trial_claim',
  'credit_grant',
  'promo_apply',
  'bonus_claim',
  'card_save',
  'atu_enable',
  'checkout',
  'atu_charge',
  'refund_request',
] as const;
const DECISION_ACTION_SET: ReadonlySet<string> = new Set(DECISION_ACTIONS);
/** Holdout exists for soft incentive rules only; the engine ignores it elsewhere and always on poison. */
const INCENTIVE_ACTIONS: ReadonlySet<string> = new Set(['trial_claim', 'credit_grant', 'promo_apply', 'bonus_claim']);
const PAYMENT_ACTIONS: ReadonlySet<string> = new Set(['checkout', 'card_save', 'atu_enable', 'atu_charge']);
const MAX_HOLDOUT_PCT = 0.5;
const ENTITY_TYPES = [
  'account',
  'cookie',
  'canonical_email',
  'psp_card_fp',
  'fp_stable_hw',
  'weak_card_tuple',
  'ip_subnet',
  'phone_hash',
] as const;
const PAYMENT_RAILS = ['stripe', 'paddle', 'paypal', 'crypto', 'bank_transfer', 'other'] as const;
/** Entity kinds that can be a shared staff device or network. */
const HUB_ENTITY_TYPES: ReadonlySet<string> = new Set(['cookie', 'fp_stable_hw', 'ip_subnet']);
const SERVER_KEY_SCOPES = ['decide', 'payments', 'feedback', 'events', 'import', 'ce3'] as const;
const MCP_KEY_SCOPES = ['mcp:read'] as const;

// ---------------------------------------------------------------------------
// HTML escaping
// ---------------------------------------------------------------------------

const HTML_ESCAPES: Readonly<Record<string, string>> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
  '`': '&#96;',
};

/** Escapes a value for HTML text and quoted attribute values. */
export function escapeHtml(value: unknown): string {
  if (value === null || value === undefined) return '';
  return String(value).replace(/[&<>"'`]/g, (char) => HTML_ESCAPES[char]!);
}

// ---------------------------------------------------------------------------
// Password hashing: scrypt$N$r$p$salt$hash
// ---------------------------------------------------------------------------

export interface ScryptParams {
  N: number;
  r: number;
  p: number;
}

/** 2^15 * 8 * 128 bytes = 32 MiB per hash, about 60–100 ms on one core. */
export const SCRYPT_DEFAULT_PARAMS: Readonly<ScryptParams> = { N: 32_768, r: 8, p: 1 };
const SCRYPT_KEY_BYTES = 32;
const SCRYPT_SALT_BYTES = 16;
export const PASSWORD_MAX_LENGTH = 1_024;

function scryptAsync(password: string, salt: Buffer, keyLength: number, params: ScryptParams): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(
      password.normalize('NFKC'),
      salt,
      keyLength,
      { N: params.N, r: params.r, p: params.p, maxmem: 256 * params.N * params.r + 1_048_576 },
      (err, derived) => (err ? reject(err) : resolve(derived)),
    );
  });
}

export async function hashPassword(password: string, params: ScryptParams = SCRYPT_DEFAULT_PARAMS): Promise<string> {
  if (typeof password !== 'string' || password.length === 0 || password.length > PASSWORD_MAX_LENGTH) {
    throw new RangeError(`password must be 1..${PASSWORD_MAX_LENGTH} characters`);
  }
  const salt = randomBytes(SCRYPT_SALT_BYTES);
  const derived = await scryptAsync(password, salt, SCRYPT_KEY_BYTES, params);
  return `scrypt$${params.N}$${params.r}$${params.p}$${salt.toString('base64')}$${derived.toString('base64')}`;
}

interface ParsedPasswordHash {
  params: ScryptParams;
  salt: Buffer;
  hash: Buffer;
}

/** Null for anything that is not a well-formed hash with sane cost parameters. */
function parsePasswordHash(stored: string): ParsedPasswordHash | null {
  const parts = typeof stored === 'string' ? stored.split('$') : [];
  if (parts.length !== 6 || parts[0] !== 'scrypt') return null;
  const [N, r, p] = [Number(parts[1]), Number(parts[2]), Number(parts[3])];
  // The cost parameters come from the database: bound them so a tampered row cannot exhaust memory.
  if (!Number.isInteger(N) || N < 1_024 || N > 1_048_576 || (N & (N - 1)) !== 0) return null;
  if (!Number.isInteger(r) || r < 1 || r > 32 || !Number.isInteger(p) || p < 1 || p > 16) return null;
  const salt = Buffer.from(parts[4]!, 'base64');
  const hash = Buffer.from(parts[5]!, 'base64');
  if (salt.length < 8 || hash.length < 16 || hash.length > 128) return null;
  return { params: { N, r, p }, salt, hash };
}

/** Constant-time verification; false for malformed hashes and wrong passwords alike. */
export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parsed = parsePasswordHash(stored);
  if (parsed === null || typeof password !== 'string' || password.length === 0 || password.length > PASSWORD_MAX_LENGTH) {
    return false;
  }
  const derived = await scryptAsync(password, parsed.salt, parsed.hash.length, parsed.params);
  return derived.length === parsed.hash.length && timingSafeEqual(derived, parsed.hash);
}

// ---------------------------------------------------------------------------
// Secrets issued by the console and the bootstrap CLI
// ---------------------------------------------------------------------------

export type ApiKeyKind = 'server' | 'mcp';

export interface GeneratedApiKey {
  secret: string;
  prefix: string;
  sha256: Buffer;
  scopes: string[];
}

/** `dm_sk_live_...` (full server key) or `dm_sk_mcp_...` (read-only, scope `mcp:read`). */
export function generateApiKey(kind: ApiKeyKind): GeneratedApiKey {
  const head = kind === 'mcp' ? 'dm_sk_mcp_' : 'dm_sk_live_';
  const secret = `${head}${randomBytes(24).toString('hex')}`;
  return {
    secret,
    prefix: secret.slice(0, head.length + 8),
    sha256: createHash('sha256').update(secret).digest(),
    scopes: kind === 'mcp' ? [...MCP_KEY_SCOPES] : [...SERVER_KEY_SCOPES],
  };
}

export function generatePublicSiteKey(): string {
  return `dm_pk_${randomBytes(12).toString('hex')}`;
}

export function generateWorkerSigningSecret(): string {
  return `dm_ws_${randomBytes(24).toString('hex')}`;
}

export function generateWebhookSecret(): string {
  return `whsec_${randomBytes(24).toString('hex')}`;
}

/**
 * Lower-case form of a fully qualified DNS name (letters, digits, hyphens; no
 * addresses), or null. Nothing but an optional trailing dot is tolerated.
 */
export function normalizeHostName(input: unknown): string | null {
  if (typeof input !== 'string') return null;
  const host = input.toLowerCase().replace(/\.$/, '');
  if (host.length < 4 || host.length > 253 || !host.includes('.') || isIP(host) !== 0) return null;
  for (const label of host.split('.')) {
    if (label.length === 0 || label.length > 63 || !/^[a-z0-9-]+$/.test(label)) return null;
    if (label.startsWith('-') || label.endsWith('-')) return null;
  }
  return host;
}

/**
 * Host name of a site or collector domain as an operator typed it: accepts a
 * pasted URL and keeps only its host. Null when that is not a DNS name.
 */
export function normalizeDomain(input: unknown): string | null {
  if (typeof input !== 'string') return null;
  let host = input.trim();
  const scheme = host.indexOf('://');
  if (scheme !== -1) host = host.slice(scheme + 3);
  return normalizeHostName(host.split(/[/?#]/, 1)[0]!.replace(/:\d+$/, ''));
}

// ---------------------------------------------------------------------------
// Login throttling
// ---------------------------------------------------------------------------

/** Sliding window of failed attempts per key; a key with `max` recent failures is blocked. */
export class LoginRateLimiter {
  readonly max: number;
  readonly windowMs: number;
  private readonly failures = new Map<string, number[]>();

  constructor(max = 5, windowMs = 10 * 60_000) {
    this.max = max;
    this.windowMs = windowMs;
  }

  /** Milliseconds until the key may try again; 0 when it is not blocked. */
  retryAfterMs(key: string, nowMs: number = Date.now()): number {
    const recent = this.recent(key, nowMs);
    return recent.length >= this.max ? Math.max(1, recent[0]! + this.windowMs - nowMs) : 0;
  }

  fail(key: string, nowMs: number = Date.now()): void {
    const recent = this.recent(key, nowMs);
    recent.push(nowMs);
    if (recent.length > this.max) recent.shift();
    if (this.failures.size >= 50_000 && !this.failures.has(key)) this.prune(nowMs);
    this.failures.set(key, recent);
  }

  clear(key: string): void {
    this.failures.delete(key);
  }

  reset(): void {
    this.failures.clear();
  }

  private recent(key: string, nowMs: number): number[] {
    const list = this.failures.get(key);
    if (list === undefined) return [];
    const recent = list.filter((at) => nowMs - at < this.windowMs);
    if (recent.length === 0) this.failures.delete(key);
    return recent;
  }

  private prune(nowMs: number): void {
    for (const [key, list] of this.failures) {
      if (list.every((at) => nowMs - at >= this.windowMs)) this.failures.delete(key);
    }
    // Under a flood of distinct keys forgetting everything is the bounded-memory answer.
    if (this.failures.size >= 50_000) this.failures.clear();
  }
}

// ---------------------------------------------------------------------------
// Options and handle
// ---------------------------------------------------------------------------

export interface ConsoleOptions {
  /** Register the console at all (default true). */
  enabled?: boolean;
  /** Secret from which the session signing key is derived; `createDoormanServer` passes the master key. */
  masterKey?: string;
  /** Use this pool for console queries instead of creating one; it is then left open on close. */
  pool?: Pool;
  /**
   * Issue the session cookie as `__Host-dm_op` with `Secure` (default). Set
   * to false only for plain-HTTP development and tests: the cookie is then
   * named `dm_op`, because browsers refuse a `__Host-` cookie without `Secure`.
   */
  secureCookies?: boolean;
  /** Hosts that serve the console at `/` (default `app.checkoutdoorman.com`, or `DOORMAN_APP_HOSTS`). */
  appHosts?: string[];
  /** Hosts that serve the landing page at `/` (default the apex and `www`, or `DOORMAN_LANDING_HOSTS`). */
  landingHosts?: string[];
  /** Directory with `app.html`, `app.css`, `app.js`, `landing.html`. */
  publicDir?: string;
  /** `sdk.sri.json` written by the SDK build; adds `integrity` to the script tag. */
  sdkSriPath?: string;
  /** Edge origin written into the proxy snippets (default: the adapters' own default). */
  edgeOrigin?: string;
  /** Server API origin shown in the Node SDK snippet. */
  apiBaseUrl?: string;
  /** Host a custom collector domain has to be a CNAME of. */
  cnameTarget?: string;
  /** Accept plain-HTTP and private webhook targets (development and tests only). */
  allowPrivateWebhookTargets?: boolean;
  loginMaxFailures?: number;
  loginWindowMs?: number;
  /**
   * Password verifications allowed per 10 s across all callers (default 30).
   * Each one costs tens of milliseconds of CPU; the cap keeps a sign-in flood
   * from taking a core away from the decision path.
   */
  loginGlobalMaxPer10s?: number;
  /** DNS lookup used by the live verifier; returns CNAME targets or addresses. */
  resolveDns?: (domain: string) => Promise<string[]>;
}

export interface ConsoleHandle {
  /** The secondary pool that serves every console query. */
  pool: Pool;
  loginLimiter: LoginRateLimiter;
  /** Global budget of password verifications; one entry per attempt under the key `*`. */
  loginBudget: LoginRateLimiter;
  /** Reloads the collector-domain table behind `/internal/verify-cname`. */
  refreshCnames(): Promise<void>;
  close(): Promise<void>;
}

type OperatorRole = 'owner' | 'admin' | 'analyst' | 'viewer';
const ROLE_RANK: Readonly<Record<OperatorRole, number>> = { viewer: 0, analyst: 1, admin: 2, owner: 3 };

interface Operator {
  id: string;
  workspaceId: string;
  workspaceName: string;
  email: string;
  role: OperatorRole;
  sessionId: string;
  expiresAt: number;
}

// ---------------------------------------------------------------------------
// Console database access
// ---------------------------------------------------------------------------

function timeoutError(): HttpError {
  return new HttpError(504, 'query_timeout', `the console query exceeded its ${CONSOLE_STATEMENT_TIMEOUT_MS} ms budget`);
}

function mapDbError(err: unknown): unknown {
  if (err instanceof HttpError) return err;
  const code = pgErrorCode(err);
  if (code === '57014') return timeoutError();
  if (code === SQLSTATE.LOCK_NOT_AVAILABLE) {
    return new HttpError(503, 'console_busy', 'another change to the same rows is in progress; retry shortly');
  }
  if (code === '22P02') return new HttpError(400, 'invalid_request', 'a parameter has an invalid format');
  return err;
}

/**
 * One console transaction with a wall-clock budget. The session default and
 * the `SET LOCAL` issued at `BEGIN` cap each statement at 2.5 s; before a
 * later statement the cap is lowered to what is left of the budget, so the
 * whole transaction — not just each statement — ends inside it.
 */
class ConsoleTx implements Queryable {
  readonly client: PoolClient;
  private readonly deadlineMs: number;
  private armedMs: number;

  constructor(client: PoolClient, budgetMs: number) {
    this.client = client;
    this.deadlineMs = performance.now() + budgetMs;
    this.armedMs = budgetMs;
  }

  remainingMs(): number {
    return this.deadlineMs - performance.now();
  }

  /** Lowers the statement timeout to the remaining budget; call before a statement sent on `client` directly. */
  async arm(): Promise<void> {
    const remaining = this.remainingMs();
    if (remaining <= 1) throw timeoutError();
    if (remaining < this.armedMs - 25) {
      this.armedMs = remaining;
      // SET takes no bind parameters; the value is an integer computed here.
      await this.client.query(`SET LOCAL statement_timeout = ${Math.max(1, Math.ceil(remaining))}`);
    }
  }

  async query<R extends QueryResultRow = QueryResultRow>(text: string, values?: unknown[]): Promise<QueryResult<R>> {
    await this.arm();
    return this.client.query<R>(text, values);
  }
}

class ConsoleDb {
  readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  read<T>(fn: (tx: ConsoleTx) => Promise<T>): Promise<T> {
    return this.run(`BEGIN READ ONLY; SET LOCAL statement_timeout = '${CONSOLE_STATEMENT_TIMEOUT_MS}ms'`, fn, null);
  }

  /** `notify` is sent on `doorman_config_changed` when the transaction commits. */
  write<T>(fn: (tx: ConsoleTx) => Promise<T>, notify: string | null = null): Promise<T> {
    return this.run(
      `BEGIN; SET LOCAL statement_timeout = '${CONSOLE_STATEMENT_TIMEOUT_MS}ms'; SET LOCAL lock_timeout = '1500ms'`,
      fn,
      notify,
    );
  }

  private async run<T>(begin: string, fn: (tx: ConsoleTx) => Promise<T>, notify: string | null): Promise<T> {
    let client: PoolClient;
    try {
      client = await this.pool.connect();
    } catch (err) {
      throw new HttpError(503, 'console_busy', `no console database connection available: ${errorMessage(err)}`);
    }
    let broken = false;
    try {
      await client.query(begin);
      const tx = new ConsoleTx(client, CONSOLE_STATEMENT_TIMEOUT_MS);
      const result = await fn(tx);
      if (notify !== null) await client.query('SELECT pg_notify($1, $2)', [CONFIG_CHANGED_CHANNEL, notify]);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        broken = true;
      }
      throw mapDbError(err);
    } finally {
      client.release(broken);
    }
  }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function iso(value: Date | null | undefined): string | null {
  return value instanceof Date ? value.toISOString() : null;
}

function num(value: string | number | null | undefined): number {
  return value === null || value === undefined ? 0 : Number(value);
}

function escapeLike(value: string): string {
  return value.replace(/[\\%_]/g, (char) => `\\${char}`);
}

function requireUuid(value: unknown, field: string): string {
  if (typeof value !== 'string' || !UUID_PATTERN.test(value)) {
    throw new HttpError(400, 'invalid_request', `${field} must be a UUID`);
  }
  return value.toLowerCase();
}

function readCookie(header: string | undefined, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(';')) {
    const at = part.indexOf('=');
    if (at !== -1 && part.slice(0, at).trim() === name) return part.slice(at + 1).trim();
  }
  return null;
}

function requestHostName(request: FastifyRequest): string {
  return (headerValue(request.headers.host) ?? '').toLowerCase().replace(/:\d+$/, '');
}

/** Deterministic hash of a string into [0, 1); the same function the engine uses for holdout assignment. */
function unitIntervalHash(key: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < key.length; i++) {
    h ^= key.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b);
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35);
  h ^= h >>> 16;
  return (h >>> 0) / 4294967296;
}

function hostList(explicit: string[] | undefined, envName: string, fallback: string[]): Set<string> {
  const fromEnv = process.env[envName];
  const list = explicit ?? (fromEnv ? fromEnv.split(',') : fallback);
  return new Set(list.map((host) => host.trim().toLowerCase()).filter((host) => host.length > 0));
}

// ---------------------------------------------------------------------------
// Static assets
// ---------------------------------------------------------------------------

function defaultPublicDir(): string {
  let dir = dirname(fileURLToPath(import.meta.url));
  for (;;) {
    const candidate = join(dir, 'packages', 'console', 'public');
    if (existsSync(candidate)) return candidate;
    const parent = dirname(dir);
    if (parent === dir) return join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'console', 'public');
    dir = parent;
  }
}

function defaultSdkSriPath(): string | null {
  let dir = dirname(fileURLToPath(import.meta.url));
  for (;;) {
    const candidate = join(dir, 'dist', 'sdk', 'sdk.sri.json');
    if (existsSync(candidate)) return candidate;
    const parent = dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
}

/** A file kept in memory and re-read when it changes on disk (checked at most once a second). */
class StaticFile {
  private readonly path: string;
  private body: Buffer | null = null;
  private etag = '';
  private mtimeMs = -1;
  private checkedAtMs = 0;

  constructor(path: string) {
    this.path = path;
  }

  load(): { body: Buffer; etag: string } | null {
    const now = Date.now();
    if (now - this.checkedAtMs > 1_000) {
      this.checkedAtMs = now;
      try {
        const stat = statSync(this.path);
        if (stat.mtimeMs !== this.mtimeMs) {
          this.body = readFileSync(this.path);
          this.etag = `"${createHash('sha256').update(this.body).digest('base64url').slice(0, 27)}"`;
          this.mtimeMs = stat.mtimeMs;
        }
      } catch {
        this.body = null;
        this.mtimeMs = -1;
      }
    }
    return this.body === null ? null : { body: this.body, etag: this.etag };
  }
}

const APP_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
  "base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
const LANDING_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; " +
  "frame-ancestors 'none'";
/** Report pages render no script at all, so nothing in them can execute even if escaping were bypassed. */
const REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

function sendHtml(reply: FastifyReply, request: FastifyRequest, file: StaticFile, csp: string, cache: string): FastifyReply {
  const loaded = file.load();
  if (loaded === null) {
    return reply.code(503).send({ error: { code: 'console_assets_missing', message: 'console assets are not installed' } });
  }
  reply
    .header('content-security-policy', csp)
    .header('x-content-type-options', 'nosniff')
    .header('x-frame-options', 'DENY')
    .header('referrer-policy', 'no-referrer')
    .header('cache-control', cache)
    .header('etag', loaded.etag);
  if (request.headers['if-none-match'] === loaded.etag) return reply.code(304).send();
  return reply.type('text/html; charset=utf-8').send(loaded.body);
}

// ---------------------------------------------------------------------------
// Site views
// ---------------------------------------------------------------------------

interface SiteRow {
  id: string;
  workspace_id: string;
  name: string;
  domain: string;
  public_site_key: string;
  collector_mode: 'first_party_proxy' | 'cname';
  worker_signing_secret: string | null;
  webhook_url: string | null;
  webhook_secret: string | null;
  default_mode: 'shadow' | 'enforce';
  rate_limit_collect_rps: number;
  rate_limit_decide_rps: number;
  dispute_fee_cents: number;
  ratio_penalty_cents: number;
  default_p_dispute: string;
  auto_refund_max_cents: number;
  rules_config: Record<string, unknown> | null;
  created_at: Date;
  updated_at: Date;
}

const SITE_COLUMNS = `id, workspace_id, name, domain, public_site_key, collector_mode, worker_signing_secret,
  webhook_url, webhook_secret, default_mode, rate_limit_collect_rps, rate_limit_decide_rps, dispute_fee_cents,
  ratio_penalty_cents, default_p_dispute, auto_refund_max_cents, rules_config, created_at, updated_at`;

interface ActionRule {
  mode?: 'shadow' | 'enforce';
  holdout_pct?: number;
}

interface EffectiveRules {
  default_mode: 'shadow' | 'enforce';
  holdout_pct: number;
  actions: Record<string, ActionRule>;
}

function clampHoldout(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? Math.min(value, 1) : 0;
}

function effectiveRules(defaultMode: 'shadow' | 'enforce', rulesConfig: Record<string, unknown> | null): EffectiveRules {
  const config = rulesConfig ?? {};
  const actions: Record<string, ActionRule> = {};
  const raw = config.actions;
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    for (const [action, value] of Object.entries(raw as Record<string, unknown>)) {
      if (!DECISION_ACTION_SET.has(action) || !value || typeof value !== 'object') continue;
      const entry = value as Record<string, unknown>;
      const rule: ActionRule = {};
      if (entry.mode === 'shadow' || entry.mode === 'enforce') rule.mode = entry.mode;
      if (typeof entry.holdout_pct === 'number') rule.holdout_pct = clampHoldout(entry.holdout_pct);
      if (rule.mode !== undefined || rule.holdout_pct !== undefined) actions[action] = rule;
    }
  }
  return { default_mode: defaultMode, holdout_pct: clampHoldout(config.holdout_pct), actions };
}

function modeOf(rules: EffectiveRules, action: string): 'shadow' | 'enforce' {
  return rules.actions[action]?.mode ?? rules.default_mode;
}

function holdoutOf(rules: EffectiveRules, action: string): number {
  if (!INCENTIVE_ACTIONS.has(action)) return 0;
  return clampHoldout(rules.actions[action]?.holdout_pct ?? rules.holdout_pct);
}

function customCnameOf(rulesConfig: Record<string, unknown> | null): string | null {
  const value = rulesConfig?.custom_cname_domain;
  return typeof value === 'string' && value.length > 0 ? value : null;
}

/** What the console shows of a site. Secrets are reported as present or absent, never by value. */
function siteView(row: SiteRow): Record<string, unknown> {
  const rules = effectiveRules(row.default_mode, row.rules_config);
  const config = row.rules_config ?? {};
  return {
    id: row.id,
    name: row.name,
    domain: row.domain,
    public_site_key: row.public_site_key,
    collector_mode: row.collector_mode,
    custom_cname_domain: customCnameOf(row.rules_config),
    default_mode: row.default_mode,
    rules: {
      default_mode: rules.default_mode,
      holdout_pct: rules.holdout_pct,
      // Poison is never held out: a confirmed fraud ring is always enforced.
      poison_holdout_pct: 0,
      actions: Object.fromEntries(
        DECISION_ACTIONS.map((action) => [
          action,
          {
            mode: modeOf(rules, action),
            mode_overridden: rules.actions[action]?.mode !== undefined,
            holdout_pct: holdoutOf(rules, action),
            holdout_overridden: INCENTIVE_ACTIONS.has(action) && rules.actions[action]?.holdout_pct !== undefined,
            holdout_allowed: INCENTIVE_ACTIONS.has(action),
          },
        ]),
      ),
      bucket_incentive_budget: typeof config.bucket_incentive_budget === 'number' ? config.bucket_incentive_budget : null,
      paywall_meter_limit: typeof config.paywall_meter_limit === 'number' ? config.paywall_meter_limit : null,
      team_seat_limit: typeof config.team_seat_limit === 'number' ? config.team_seat_limit : null,
    },
    dispute_fee_cents: row.dispute_fee_cents,
    ratio_penalty_cents: row.ratio_penalty_cents,
    default_p_dispute: Number(row.default_p_dispute),
    auto_refund_max_cents: row.auto_refund_max_cents,
    rate_limit_collect_rps: row.rate_limit_collect_rps,
    rate_limit_decide_rps: row.rate_limit_decide_rps,
    webhook_url: row.webhook_url,
    webhook_secret_set: row.webhook_secret !== null,
    worker_signing_secret_set: row.worker_signing_secret !== null,
    created_at: iso(row.created_at),
    updated_at: iso(row.updated_at),
  };
}

// ---------------------------------------------------------------------------
// Entities
// ---------------------------------------------------------------------------

interface EntityRow {
  id: string;
  entity_type: string;
  entity_key: string;
  collision_tier: string | null;
  verified_good_at: Date | null;
  verified_good_reason: string | null;
  manual_vip: boolean;
  auto_top_up_frozen: boolean;
  saved_cards_frozen: boolean;
  quarantine_hub: boolean;
  quarantine_reason: string | null;
  quarantined_at: Date | null;
  staff_allowlisted_at: Date | null;
  staff_allowlisted_until: Date | null;
  staff_allowlisted_by: string | null;
  clean_authenticated_ltv_cents: string;
  clean_irreversible_ltv_cents: string;
  clean_payment_cycles: number;
  first_paid_at: Date | null;
  first_seen_at: Date;
  last_seen_at: Date;
  metadata: Record<string, unknown> | null;
  poisoned: boolean;
  staff_allowlisted: boolean;
}

const ENTITY_COLUMNS = `e.id, e.entity_type, e.entity_key, e.collision_tier, e.verified_good_at, e.verified_good_reason,
  e.manual_vip, e.auto_top_up_frozen, e.saved_cards_frozen, e.quarantine_hub, e.quarantine_reason, e.quarantined_at,
  e.staff_allowlisted_at, e.staff_allowlisted_until, e.staff_allowlisted_by, e.clean_authenticated_ltv_cents,
  e.clean_irreversible_ltv_cents, e.clean_payment_cycles, e.first_paid_at, e.first_seen_at, e.last_seen_at, e.metadata,
  EXISTS (SELECT 1 FROM poison_records p
          WHERE p.site_id = e.site_id AND p.entity_id = e.id AND p.active
            AND (p.expires_at IS NULL OR p.expires_at > now())) AS poisoned,
  (e.staff_allowlisted_at IS NOT NULL
   AND (e.staff_allowlisted_until IS NULL OR e.staff_allowlisted_until > now())) AS staff_allowlisted`;

function entityView(row: EntityRow): Record<string, unknown> {
  return {
    entity_id: String(row.id),
    entity_type: row.entity_type,
    entity_key: row.entity_key,
    entity_key_preview: previewKey(row.entity_key),
    collision_tier: row.collision_tier,
    verified_good: row.verified_good_at !== null,
    verified_good_at: iso(row.verified_good_at),
    verified_good_reason: row.verified_good_reason,
    manual_vip: row.manual_vip,
    auto_top_up_frozen: row.auto_top_up_frozen,
    saved_cards_frozen: row.saved_cards_frozen,
    quarantine_hub: row.quarantine_hub,
    quarantine_reason: row.quarantine_reason,
    quarantined_at: iso(row.quarantined_at),
    staff_allowlisted: row.staff_allowlisted,
    staff_allowlisted_at: iso(row.staff_allowlisted_at),
    staff_allowlisted_until: iso(row.staff_allowlisted_until),
    staff_allowlisted_by: row.staff_allowlisted_by,
    clean_ltv_cents: num(row.clean_authenticated_ltv_cents) + num(row.clean_irreversible_ltv_cents),
    clean_payment_cycles: row.clean_payment_cycles,
    first_paid_at: iso(row.first_paid_at),
    first_seen_at: iso(row.first_seen_at),
    last_seen_at: iso(row.last_seen_at),
    poisoned: row.poisoned,
    metadata: row.metadata ?? {},
  };
}

// ---------------------------------------------------------------------------
// Omnibox search
// ---------------------------------------------------------------------------

const SEARCH_FILTERS = ['all', 'poisoned', 'preemptive_refunds', 'quarantined_hubs', 'verified_whales'] as const;
type SearchFilter = (typeof SEARCH_FILTERS)[number];
const SEARCH_RESULT_LIMIT = 50;
/** Rows of the recent telemetry log an address or network search looks through. */
const SEARCH_TELEMETRY_SCAN_ROWS = 20_000;

interface SearchResult extends Record<string, unknown> {
  kind: 'entity' | 'decision' | 'payment' | 'refund_candidate';
  matched_on: string;
}

interface ParsedNetworkQuery {
  inet: string;
  maskLength: number;
}

/** `203.0.113.7`, `203.0.113.0/24`, `2001:db8::1`: the network an address search covers. */
function parseNetworkQuery(q: string): ParsedNetworkQuery | null {
  const slash = q.indexOf('/');
  const address = slash === -1 ? q : q.slice(0, slash);
  const version = isIP(address);
  if (version === 0) return null;
  const defaultLength = version === 4 ? 24 : 48;
  if (slash === -1) return { inet: address, maskLength: defaultLength };
  const length = Number(q.slice(slash + 1));
  const [min, max] = version === 4 ? [8, 32] : [16, 128];
  if (!Number.isInteger(length) || length < min || length > max) return null;
  return { inet: address, maskLength: length };
}

function parseAsnQuery(q: string): number | null {
  const match = /^(?:asn?[:\s]?)?(\d{1,10})$/i.exec(q);
  if (!match) return null;
  const asn = Number(match[1]);
  return asn > 0 && asn <= 4_294_967_295 ? asn : null;
}

async function searchEntities(tx: ConsoleTx, siteId: string, q: string, filter: SearchFilter): Promise<SearchResult[]> {
  const results: SearchResult[] = [];
  const seen = new Set<string>();
  const add = (row: EntityRow, matchedOn: string, extra: Record<string, unknown> = {}): void => {
    const id = String(row.id);
    if (seen.has(id) || results.length >= SEARCH_RESULT_LIMIT) return;
    seen.add(id);
    results.push({ kind: 'entity', matched_on: matchedOn, ...entityView(row), ...extra });
  };

  const hasQuery = q.length > 0;
  const email = hasQuery && q.includes('@') ? analyzeEmail(q) : null;
  const exactKeys = hasQuery ? [q] : [];
  if (email !== null && email.rawDomain !== '') exactKeys.push(email.canonicalHash);
  const prefix = q.length >= 3 ? `${escapeLike(q)}%` : null;
  // Narrows a filter view by the query: exact key, canonical e-mail hash or key prefix.
  const narrow = `($2::text[] = '{}' OR e.entity_key = ANY ($2::text[]) OR ($3::text IS NOT NULL AND e.entity_key LIKE $3))`;

  if (filter === 'poisoned') {
    const { rows } = await tx.query<EntityRow & { records: number; strongest: string; latest: Date }>(
      `SELECT ${ENTITY_COLUMNS}, p.records, p.strongest, p.latest
       FROM (SELECT r.entity_id, count(*)::integer AS records, min(r.anchor_strength) AS strongest,
                    max(r.created_at) AS latest
             FROM poison_records r
             WHERE r.site_id = $1 AND r.active AND (r.expires_at IS NULL OR r.expires_at > now())
             GROUP BY r.entity_id
             ORDER BY max(r.created_at) DESC
             LIMIT 2000) p
       JOIN entities e ON e.site_id = $1 AND e.id = p.entity_id
       WHERE ${narrow}
       ORDER BY p.latest DESC
       LIMIT ${SEARCH_RESULT_LIMIT}`,
      [siteId, exactKeys, prefix],
    );
    for (const row of rows) {
      add(row, 'poisoned', { poison_records: row.records, poison_strength: row.strongest, poisoned_at: iso(row.latest) });
    }
    return results;
  }

  if (filter === 'quarantined_hubs') {
    const { rows } = await tx.query<EntityRow & { live_links: number }>(
      `SELECT ${ENTITY_COLUMNS},
              ((SELECT count(*) FROM entity_links l
                WHERE l.site_id = e.site_id AND l.entity_a_id = e.id AND l.revoked_at IS NULL)
               + (SELECT count(*) FROM entity_links l
                  WHERE l.site_id = e.site_id AND l.entity_b_id = e.id AND l.revoked_at IS NULL))::integer AS live_links
       FROM entities e
       WHERE e.site_id = $1 AND e.quarantine_hub AND ${narrow}
       ORDER BY e.last_seen_at DESC
       LIMIT ${SEARCH_RESULT_LIMIT}`,
      [siteId, exactKeys, prefix],
    );
    for (const row of rows) add(row, 'quarantined_hub', { live_links: row.live_links });
    return results;
  }

  if (filter === 'verified_whales') {
    const { rows } = await tx.query<EntityRow>(
      `SELECT ${ENTITY_COLUMNS}
       FROM entities e
       WHERE e.site_id = $1 AND e.entity_type = 'account' AND (e.manual_vip OR e.verified_good_at IS NOT NULL)
         AND ${narrow}
       ORDER BY (e.clean_authenticated_ltv_cents + e.clean_irreversible_ltv_cents) DESC, e.last_seen_at DESC
       LIMIT ${SEARCH_RESULT_LIMIT}`,
      [siteId, exactKeys, prefix],
    );
    for (const row of rows) add(row, 'verified_whale');
    return results;
  }

  if (filter === 'preemptive_refunds') {
    const { rows } = await tx.query<RefundCandidateRow & { entity_id: string | null }>(
      `SELECT ${REFUND_COLUMNS}, e.id AS entity_id
       FROM preemptive_refund_candidates c
       LEFT JOIN entities e
         ON e.site_id = c.site_id AND e.entity_type = 'account' AND e.entity_key = c.sibling_account_id
       WHERE c.site_id = $1 AND c.status = 'open'
         AND ($2::text[] = '{}' OR c.sibling_account_id = ANY ($2::text[]) OR c.external_payment_id = ANY ($2::text[])
              OR ($3::text IS NOT NULL AND (c.sibling_account_id LIKE $3 OR c.external_payment_id LIKE $3)))
       ORDER BY c.created_at DESC
       LIMIT ${SEARCH_RESULT_LIMIT}`,
      [siteId, exactKeys, prefix],
    );
    return rows.map((row) => ({
      kind: 'refund_candidate' as const,
      matched_on: 'preemptive_refund',
      entity_id: row.entity_id === null ? null : String(row.entity_id),
      ...refundView(row),
    }));
  }

  // -- filter = all ---------------------------------------------------------------
  if (!hasQuery) {
    // Nothing typed yet: the accounts seen most recently in the telemetry log.
    const { rows } = await tx.query<EntityRow>(
      `SELECT ${ENTITY_COLUMNS}
       FROM (SELECT t.account_id, max(t.created_at) AS seen
             FROM (SELECT account_id, created_at FROM telemetry_events
                   WHERE site_id = $1 AND created_at >= now() - interval '7 days'
                   ORDER BY created_at DESC LIMIT 2000) t
             WHERE t.account_id IS NOT NULL
             GROUP BY t.account_id) r
       JOIN entities e ON e.site_id = $1 AND e.entity_type = 'account' AND e.entity_key = r.account_id
       ORDER BY r.seen DESC
       LIMIT ${SEARCH_RESULT_LIMIT}`,
      [siteId],
    );
    for (const row of rows) add(row, 'recent_activity');
    return results;
  }

  // Exact key under any entity type: account id, cookie id, hardware fingerprint,
  // card fingerprint, or the canonical hash of a typed e-mail address.
  const exact = await tx.query<EntityRow>(
    `SELECT ${ENTITY_COLUMNS}
     FROM entities e
     WHERE e.site_id = $1 AND e.entity_type = ANY ($2::text[]) AND e.entity_key = ANY ($3::text[])
     LIMIT ${SEARCH_RESULT_LIMIT}`,
    [siteId, ENTITY_TYPES, exactKeys],
  );
  const matchLabel = (row: EntityRow): string => {
    if (row.entity_type === 'account') return 'account_id';
    if (row.entity_type === 'cookie') return 'cookie_id';
    if (row.entity_type === 'canonical_email') return 'canonical_email';
    return row.entity_type;
  };
  for (const row of exact.rows) add(row, matchLabel(row));

  // A corroborated fingerprint node is keyed `<fp_stable_hw>@<second anchor>`.
  if (prefix !== null && /^[A-Za-z0-9:_-]{6,}$/.test(q)) {
    const fp = await tx.query<EntityRow>(
      `SELECT ${ENTITY_COLUMNS}
       FROM entities e
       WHERE e.site_id = $1 AND e.entity_type = 'fp_stable_hw' AND e.entity_key LIKE $2
       LIMIT 20`,
      [siteId, `${escapeLike(q)}@%`],
    );
    for (const row of fp.rows) add(row, 'fp_stable_hw');
  }

  // decision_id
  if (UUID_PATTERN.test(q)) {
    const decision = await tx.query<DecisionRow>(
      `SELECT ${DECISION_COLUMNS} FROM decisions d WHERE d.site_id = $1 AND d.id = $2::uuid`,
      [siteId, q],
    );
    for (const row of decision.rows) results.push({ kind: 'decision', matched_on: 'decision_id', ...decisionView(row) });
  }

  // external_payment_id: the evidence ledger first, then attempts on every rail.
  const payments = await tx.query<{
    external_payment_id: string;
    account_id: string;
    rail: string;
    amount_cents: string;
    currency: string;
    status: string;
    at: Date;
  }>(
    `(SELECT pe.external_payment_id, pe.account_id, pe.rail, pe.amount_cents, pe.currency,
             CASE WHEN pe.disputed THEN 'disputed' WHEN pe.refunded THEN 'refunded' ELSE 'succeeded' END AS status,
             pe.succeeded_at AS at
      FROM payment_evidence pe WHERE pe.site_id = $1 AND pe.external_payment_id = $2)
     UNION ALL
     (SELECT pa.external_payment_id, pa.account_id, pa.rail, pa.amount_cents, pa.currency, pa.status, pa.created_at AS at
      FROM payment_attempts pa
      WHERE pa.site_id = $1 AND pa.rail = ANY ($3::text[]) AND pa.external_payment_id = $2
        AND NOT EXISTS (SELECT 1 FROM payment_evidence x
                        WHERE x.site_id = pa.site_id AND x.external_payment_id = pa.external_payment_id))
     LIMIT 10`,
    [siteId, q, PAYMENT_RAILS],
  );
  for (const row of payments.rows) {
    results.push({
      kind: 'payment',
      matched_on: 'external_payment_id',
      external_payment_id: row.external_payment_id,
      account_id: row.account_id,
      rail: row.rail,
      amount_cents: num(row.amount_cents),
      currency: row.currency,
      status: row.status,
      at: iso(row.at),
    });
  }
  const paymentAccounts = [...new Set(payments.rows.map((row) => row.account_id))];

  // IP address, network or ASN: who was seen there in the recent telemetry log.
  const network = parseNetworkQuery(q);
  const asn = network === null ? parseAsnQuery(q) : null;
  const sightings = new Map<string, Record<string, unknown>>();
  if (network !== null || asn !== null) {
    const { rows } = await tx.query<{
      account_id: string;
      ips: string[];
      asns: number[];
      events: number;
      last_seen: Date;
      exact: boolean;
    }>(
      `SELECT t.account_id,
              (array_agg(DISTINCT host(t.client_ip)))[1:5] AS ips,
              (array_agg(DISTINCT t.ip_asn) FILTER (WHERE t.ip_asn IS NOT NULL))[1:5] AS asns,
              count(*)::integer AS events, max(t.created_at) AS last_seen,
              COALESCE(bool_or($4::inet IS NOT NULL AND t.client_ip = $4::inet), false) AS exact
       FROM (SELECT account_id, client_ip, ip_asn, created_at FROM telemetry_events
             WHERE site_id = $1 AND created_at >= now() - interval '60 days'
             ORDER BY created_at DESC LIMIT ${SEARCH_TELEMETRY_SCAN_ROWS}) t
       WHERE t.account_id IS NOT NULL
         AND (($2::inet IS NOT NULL AND t.client_ip <<= network(set_masklen($2::inet, $3::integer)))
              OR ($5::bigint IS NOT NULL AND t.ip_asn = $5::bigint))
       GROUP BY t.account_id
       ORDER BY bool_or($4::inet IS NOT NULL AND t.client_ip = $4::inet) DESC NULLS LAST, max(t.created_at) DESC
       LIMIT ${SEARCH_RESULT_LIMIT}`,
      [siteId, network?.inet ?? null, network?.maskLength ?? null, network?.inet ?? null, asn],
    );
    for (const row of rows) {
      sightings.set(row.account_id, {
        seen_ips: row.ips,
        seen_asns: row.asns ?? [],
        seen_events: row.events,
        seen_at: iso(row.last_seen),
        exact_ip: row.exact,
      });
    }
  }

  const relatedAccounts = [...new Set([...paymentAccounts, ...sightings.keys()])];
  if (relatedAccounts.length > 0) {
    const { rows } = await tx.query<EntityRow>(
      `SELECT ${ENTITY_COLUMNS}
       FROM entities e
       WHERE e.site_id = $1 AND e.entity_type = 'account' AND e.entity_key = ANY ($2::text[])`,
      [siteId, relatedAccounts],
    );
    const byKey = new Map(rows.map((row) => [row.entity_key, row]));
    for (const accountId of relatedAccounts) {
      const row = byKey.get(accountId);
      if (row === undefined) continue;
      const sighting = sightings.get(accountId);
      add(row, sighting ? (network !== null ? 'ip' : 'asn') : 'external_payment_id', sighting ?? {});
    }
  }

  // Account id prefix, last: the broadest match.
  if (prefix !== null && results.length < SEARCH_RESULT_LIMIT) {
    const { rows } = await tx.query<EntityRow>(
      `SELECT ${ENTITY_COLUMNS}
       FROM entities e
       WHERE e.site_id = $1 AND e.entity_type = 'account' AND e.entity_key LIKE $2
       LIMIT 20`,
      [siteId, prefix],
    );
    for (const row of rows) add(row, 'account_id_prefix');
  }
  return results;
}

// ---------------------------------------------------------------------------
// Decisions, payments, refund candidates
// ---------------------------------------------------------------------------

interface DecisionRow {
  id: string;
  action: string;
  account_id: string | null;
  rail: string | null;
  amount_cents: string | null;
  currency: string | null;
  computed_verdict: string;
  returned_verdict: string;
  is_shadow: boolean;
  is_holdout: boolean;
  signal_families: string[];
  reason_codes: string[];
  risk_score: number;
  created_at: Date;
  diagnostics: unknown;
}

const DECISION_COLUMNS = `d.id, d.action, d.account_id, d.rail, d.amount_cents, d.currency, d.computed_verdict,
  d.returned_verdict, d.is_shadow, d.is_holdout, d.signal_families, d.reason_codes, d.risk_score, d.created_at,
  d.context_snapshot -> 'out' -> 'diagnostics' AS diagnostics`;

function decisionView(row: DecisionRow): Record<string, unknown> {
  return {
    decision_id: row.id,
    action: row.action,
    account_id: row.account_id,
    rail: row.rail,
    amount_cents: row.amount_cents === null ? null : Number(row.amount_cents),
    currency: row.currency,
    computed_verdict: row.computed_verdict,
    returned_verdict: row.returned_verdict,
    is_shadow: row.is_shadow,
    is_holdout: row.is_holdout,
    enforced: row.computed_verdict === row.returned_verdict,
    signal_families: row.signal_families,
    reason_codes: row.reason_codes,
    risk_score: row.risk_score,
    created_at: iso(row.created_at),
    // What each probe expected of an honest browser and what the session actually reported.
    expected_vs_received: Array.isArray(row.diagnostics) ? row.diagnostics : [],
  };
}

interface RefundCandidateRow {
  id: string;
  site_id: string;
  sibling_account_id: string;
  external_payment_id: string;
  rail: string;
  amount_cents: string;
  fee_loss_cents: string;
  p_dispute: string;
  dispute_fee_cents: number;
  ratio_penalty_cents: number;
  keep_expected_loss_cents: string;
  refund_cost_cents: string;
  link_strength: string;
  cardholder_mismatch: boolean;
  recommendation: string;
  status: string;
  created_at: Date;
  resolved_at: Date | null;
  trigger_feedback_id: string | null;
}

const REFUND_COLUMNS = `c.id, c.site_id, c.sibling_account_id, c.external_payment_id, c.rail, c.amount_cents,
  c.fee_loss_cents, c.p_dispute, c.dispute_fee_cents, c.ratio_penalty_cents, c.keep_expected_loss_cents,
  c.refund_cost_cents, c.link_strength, c.cardholder_mismatch, c.recommendation, c.status, c.created_at,
  c.resolved_at, c.trigger_feedback_id`;

function refundView(row: RefundCandidateRow): Record<string, unknown> {
  return {
    id: row.id,
    site_id: row.site_id,
    account_id: row.sibling_account_id,
    external_payment_id: row.external_payment_id,
    rail: row.rail,
    amount_cents: num(row.amount_cents),
    fee_loss_cents: num(row.fee_loss_cents),
    p_dispute: Number(row.p_dispute),
    dispute_fee_cents: row.dispute_fee_cents,
    ratio_penalty_cents: row.ratio_penalty_cents,
    keep_expected_loss_cents: num(row.keep_expected_loss_cents),
    refund_cost_cents: num(row.refund_cost_cents),
    link_strength: row.link_strength,
    cardholder_mismatch: row.cardholder_mismatch,
    recommendation: row.recommendation,
    status: row.status,
    created_at: iso(row.created_at),
    resolved_at: iso(row.resolved_at),
    trigger_feedback_id: row.trigger_feedback_id,
  };
}

// ---------------------------------------------------------------------------
// Neighbourhood
// ---------------------------------------------------------------------------

interface LinkRow {
  id: string;
  entity_a_id: string;
  entity_b_id: string;
  link_class: string;
  link_type: string;
  confidence: string;
  corroborated_by: string | null;
  binding_source: string;
  provenance: Record<string, unknown> | null;
  first_seen_at: Date;
  last_seen_at: Date;
  obs_count: number;
  revoked_at: Date | null;
  revoked_by: string | null;
  revoked_reason: string | null;
}

const LINK_COLUMNS = `l.id, l.entity_a_id, l.entity_b_id, l.link_class, l.link_type, l.confidence, l.corroborated_by,
  l.binding_source, l.provenance, l.first_seen_at, l.last_seen_at, l.obs_count, l.revoked_at, l.revoked_by,
  l.revoked_reason`;

function linkView(row: LinkRow, hop: 1 | 2): Record<string, unknown> {
  return {
    link_id: String(row.id),
    hop,
    entity_a_id: String(row.entity_a_id),
    entity_b_id: String(row.entity_b_id),
    link_class: row.link_class,
    link_type: row.link_type,
    confidence: Number(row.confidence),
    binding_source: row.binding_source,
    corroborated_by: row.corroborated_by,
    provenance: row.provenance ?? {},
    obs_count: row.obs_count,
    first_seen_at: iso(row.first_seen_at),
    last_seen_at: iso(row.last_seen_at),
    revoked_at: iso(row.revoked_at),
    revoked_by: row.revoked_by,
    revoked_reason: row.revoked_reason,
  };
}

const NEIGHBORHOOD_NODE_LIMIT = 300;
const NEIGHBORHOOD_ACCOUNT_LIMIT = 50;

async function loadNeighborhood(tx: ConsoleTx, siteId: string, entityId: string): Promise<Record<string, unknown>> {
  const seedRows = await tx.query<EntityRow>(
    `SELECT ${ENTITY_COLUMNS} FROM entities e WHERE e.site_id = $1 AND e.id = $2::bigint`,
    [siteId, entityId],
  );
  const seed = seedRows.rows[0];
  if (!seed) throw new HttpError(404, 'entity_not_found', 'no such entity in this site');

  const { rows: nodeRows } = await tx.query<
    EntityRow & { min_hops: number; path_strength: string; via_link_types: string[] }
  >(
    `SELECT n.min_hops, n.path_strength, n.via_link_types, ${ENTITY_COLUMNS}
     FROM traverse_entity_neighborhood($1, ARRAY[$2::bigint]) n
     JOIN entities e ON e.site_id = $1 AND e.id = n.entity_id
     ORDER BY n.min_hops, e.entity_type, e.id
     LIMIT ${NEIGHBORHOOD_NODE_LIMIT + 1}`,
    [siteId, entityId],
  );
  const truncated = nodeRows.length > NEIGHBORHOOD_NODE_LIMIT;
  const nodes = nodeRows.slice(0, NEIGHBORHOOD_NODE_LIMIT);
  const nodeIds = new Set(nodes.map((row) => String(row.id)));
  const innerIds = nodes.filter((row) => row.min_hops <= 1).map((row) => String(row.id));

  // Live edges that leave the seed or one of its direct neighbours, probed
  // through the two covering traversal indexes.
  const { rows: liveLinks } = await tx.query<LinkRow>(
    `SELECT ${LINK_COLUMNS}
     FROM unnest($2::bigint[]) AS s(id)
     CROSS JOIN LATERAL (
         (SELECT x.* FROM entity_links x
          WHERE x.site_id = $1 AND x.entity_a_id = s.id AND x.revoked_at IS NULL LIMIT 256)
         UNION ALL
         (SELECT x.* FROM entity_links x
          WHERE x.site_id = $1 AND x.entity_b_id = s.id AND x.revoked_at IS NULL LIMIT 256)
     ) l
     LIMIT 4000`,
    [siteId, innerIds],
  );
  const seedId = String(seed.id);
  const links = new Map<string, Record<string, unknown>>();
  for (const row of liveLinks) {
    const a = String(row.entity_a_id);
    const b = String(row.entity_b_id);
    if (!nodeIds.has(a) || !nodeIds.has(b)) continue;
    links.set(String(row.id), linkView(row, a === seedId || b === seedId ? 1 : 2));
  }

  // Un-merged edges of the seed are history, not part of the live graph. No
  // index covers revoked rows, so the lookup gets a short budget of its own
  // and is reported as unavailable instead of failing the whole view.
  let revokedHistory: 'complete' | 'unavailable' = 'complete';
  const revokedNeighbourIds: string[] = [];
  await tx.arm();
  await tx.client.query('SAVEPOINT revoked_history; SET LOCAL statement_timeout = 400');
  try {
    const { rows } = await tx.client.query<LinkRow>(
      `SELECT ${LINK_COLUMNS}
       FROM entity_links l
       WHERE l.site_id = $1 AND (l.entity_a_id = $2::bigint OR l.entity_b_id = $2::bigint) AND l.revoked_at IS NOT NULL
       ORDER BY l.revoked_at DESC
       LIMIT 50`,
      [siteId, entityId],
    );
    await tx.client.query(
      `RELEASE SAVEPOINT revoked_history; SET LOCAL statement_timeout = ${Math.max(1, Math.ceil(tx.remainingMs()))}`,
    );
    for (const row of rows) {
      links.set(String(row.id), linkView(row, 1));
      const other = String(row.entity_a_id) === seedId ? String(row.entity_b_id) : String(row.entity_a_id);
      if (!nodeIds.has(other)) revokedNeighbourIds.push(other);
    }
  } catch (err) {
    if (pgErrorCode(err) !== '57014') throw err;
    revokedHistory = 'unavailable';
    await tx.client.query(
      `ROLLBACK TO SAVEPOINT revoked_history; SET LOCAL statement_timeout = ${Math.max(1, Math.ceil(tx.remainingMs()))}`,
    );
  }

  const nodeViews = nodes.map((row) => ({
    ...entityView(row),
    min_hops: row.min_hops,
    path_strength: row.path_strength,
    via_link_types: row.via_link_types,
    reachable: true,
  }));
  if (revokedNeighbourIds.length > 0) {
    const { rows } = await tx.query<EntityRow>(
      `SELECT ${ENTITY_COLUMNS} FROM entities e WHERE e.site_id = $1 AND e.id = ANY ($2::bigint[])`,
      [siteId, [...new Set(revokedNeighbourIds)]],
    );
    for (const row of rows) {
      nodeViews.push({ ...entityView(row), min_hops: 1, path_strength: 'revoked', via_link_types: [], reachable: false });
    }
  }

  const allIds = nodes.map((row) => String(row.id));
  const { rows: poison } = await tx.query<{
    id: string;
    entity_id: string;
    anchor_strength: string;
    reason_category: string;
    psp_reason_code: string | null;
    source_feedback_id: string | null;
    source_payment_id: string | null;
    expires_at: Date | null;
    created_at: Date;
  }>(
    `SELECT p.id, p.entity_id, p.anchor_strength, p.reason_category, p.psp_reason_code, p.source_feedback_id,
            p.source_payment_id, p.expires_at, p.created_at
     FROM poison_records p
     WHERE p.site_id = $1 AND p.entity_id = ANY ($2::bigint[]) AND p.active
       AND (p.expires_at IS NULL OR p.expires_at > now())
     ORDER BY p.created_at DESC
     LIMIT 500`,
    [siteId, allIds],
  );

  const accounts = nodes
    .filter((row) => row.entity_type === 'account')
    .slice(0, NEIGHBORHOOD_ACCOUNT_LIMIT)
    .map((row) => row.entity_key);
  const cookies = nodes.filter((row) => row.entity_type === 'cookie').slice(0, 20).map((row) => row.entity_key);

  const decisions =
    accounts.length === 0
      ? { rows: [] as DecisionRow[] }
      : await tx.query<DecisionRow>(
          `SELECT d.*
           FROM unnest($2::text[]) AS a(account_id)
           CROSS JOIN LATERAL (
               SELECT ${DECISION_COLUMNS} FROM decisions d
               WHERE d.site_id = $1 AND d.account_id = a.account_id
               ORDER BY d.created_at DESC LIMIT 25) d
           ORDER BY d.created_at DESC
           LIMIT 60`,
          [siteId, accounts],
        );

  const payments =
    accounts.length === 0
      ? { rows: [] as Record<string, unknown>[] }
      : await tx.query<Record<string, unknown>>(
          `SELECT p.*
           FROM unnest($2::text[]) AS a(account_id)
           CROSS JOIN LATERAL (
               SELECT pa.id, pa.external_payment_id, pa.external_order_id, pa.account_id, pa.decision_id, pa.rail,
                      pa.amount_cents, pa.currency, pa.status, pa.decline_code, pa.three_ds_status, pa.liability_shift,
                      pa.card_country, host(pa.client_ip) AS client_ip, pa.cookie_id, pa.is_atu, pa.created_at,
                      i.card_brand, i.card_last4, i.funding_type, i.wallet_type, i.anchor_class
               FROM payment_attempts pa
               LEFT JOIN payment_instruments i ON i.id = pa.instrument_id
               WHERE pa.site_id = $1 AND pa.account_id = a.account_id
               ORDER BY pa.created_at DESC LIMIT 25) p
           ORDER BY p.created_at DESC
           LIMIT 60`,
          [siteId, accounts],
        );

  const sessions =
    cookies.length === 0
      ? { rows: [] as Record<string, unknown>[] }
      : await tx.query<Record<string, unknown>>(
          `SELECT s.*
           FROM unnest($2::text[]) AS c(cookie_id)
           CROSS JOIN LATERAL (
               SELECT b.cookie_id, b.bound_account_id, b.user_agent, b.ua_os, b.gpu_renderer, b.collision_tier,
                      b.privacy_browser_family, host(b.client_ip) AS client_ip, b.ip_country, b.ip_asn, b.ja4,
                      b.tcp_syn_os, b.completeness, b.challenge_passed, b.intl_timezone, b.intl_locale, b.page_opened_at
               FROM browser_sessions b
               WHERE b.site_id = $1 AND b.cookie_id = c.cookie_id
               ORDER BY b.page_opened_at DESC LIMIT 5) s
           ORDER BY s.page_opened_at DESC
           LIMIT 40`,
          [siteId, cookies],
        );

  return {
    entity: entityView(seed),
    nodes: nodeViews,
    nodes_truncated: truncated,
    links: [...links.values()],
    revoked_link_history: revokedHistory,
    poison_records: poison.map((row) => ({
      id: row.id,
      entity_id: String(row.entity_id),
      anchor_strength: row.anchor_strength,
      reason_category: row.reason_category,
      psp_reason_code: row.psp_reason_code,
      source_feedback_id: row.source_feedback_id,
      source_payment_id: row.source_payment_id,
      expires_at: iso(row.expires_at),
      created_at: iso(row.created_at),
    })),
    decisions: decisions.rows.map(decisionView),
    payment_attempts: payments.rows.map((row) => ({
      ...row,
      amount_cents: num(row.amount_cents as string),
      created_at: iso(row.created_at as Date),
    })),
    browser_sessions: sessions.rows.map((row) => ({ ...row, page_opened_at: iso(row.page_opened_at as Date) })),
  };
}

// ---------------------------------------------------------------------------
// Visa Compelling Evidence 3.0 export
// ---------------------------------------------------------------------------

interface EvidenceRow {
  external_payment_id: string;
  rail: string;
  account_id: string;
  amount_cents: string;
  currency: string;
  succeeded_at: Date;
  client_ip: string | null;
  cookie_id: string | null;
  fp_stable_hw: string | null;
  psp_card_fingerprint: string | null;
  three_ds_status: string | null;
  disputed: boolean;
  refunded: boolean;
}

const EVIDENCE_COLUMNS = `external_payment_id, rail, account_id, amount_cents, currency, succeeded_at,
  host(client_ip) AS client_ip, cookie_id, fp_stable_hw, psp_card_fingerprint, three_ds_status, disputed, refunded`;

interface Ce3Transaction {
  payment_id: string;
  rail: string;
  account_id: string;
  amount_cents: number;
  currency: string;
  succeeded_at: string;
  client_ip: string | null;
  cookie_id: string | null;
  fp_stable_hw: string | null;
  three_ds_status: string | null;
}

interface Ce3PriorTransaction extends Ce3Transaction {
  days_before_disputed: number;
  matched_elements: string[];
  same_card: boolean | null;
  qualifies: boolean;
}

export interface Ce3Bundle {
  payment_id: string;
  ce3_qualified: boolean;
  qualifying_transactions: number;
  requirements: {
    prior_transactions: number;
    age_window_days: [number, number];
    undisputed_and_unrefunded: true;
    core_elements: string;
  };
  disputed_payment: Ce3Transaction & { disputed: boolean; refunded: boolean };
  prior_transactions: Ce3PriorTransaction[];
  generated_at: string;
}

function describeEvidence(row: EvidenceRow): Ce3Transaction {
  return {
    payment_id: row.external_payment_id,
    rail: row.rail,
    account_id: row.account_id,
    amount_cents: Number(row.amount_cents),
    currency: row.currency,
    succeeded_at: row.succeeded_at.toISOString(),
    client_ip: row.client_ip,
    cookie_id: row.cookie_id,
    fp_stable_hw: row.fp_stable_hw,
    three_ds_status: row.three_ds_status,
  };
}

/** The evidence bundle of `GET /v1/ce3-bundle`, built on the console pool. Null when the payment is unknown. */
async function buildCe3Bundle(db: Queryable, siteId: string, paymentId: string): Promise<Ce3Bundle | null> {
  const disputedRows = await db.query<EvidenceRow>(
    `SELECT ${EVIDENCE_COLUMNS} FROM payment_evidence WHERE site_id = $1 AND external_payment_id = $2`,
    [siteId, paymentId],
  );
  const disputed = disputedRows.rows[0];
  if (!disputed) return null;

  // Prior undisputed, unrefunded payments made 120..365 days before the
  // disputed one from the same device id or the same IP address.
  const priorRows =
    disputed.cookie_id === null && disputed.client_ip === null
      ? { rows: [] as EvidenceRow[] }
      : await db.query<EvidenceRow>(
          `SELECT ${EVIDENCE_COLUMNS}
           FROM payment_evidence
           WHERE site_id = $1 AND external_payment_id <> $2
             AND NOT disputed AND NOT refunded
             AND succeeded_at >= $3::timestamptz - make_interval(days => $6)
             AND succeeded_at <= $3::timestamptz - make_interval(days => $7)
             AND (($4::text IS NOT NULL AND cookie_id = $4) OR ($5::inet IS NOT NULL AND client_ip = $5::inet))
           ORDER BY succeeded_at DESC
           LIMIT 50`,
          [
            siteId,
            paymentId,
            disputed.succeeded_at.toISOString(),
            disputed.cookie_id,
            disputed.client_ip,
            CE3_MAX_AGE_DAYS,
            CE3_MIN_AGE_DAYS,
          ],
        );

  const prior = priorRows.rows.map((row): Ce3PriorTransaction => {
    const matched: string[] = [];
    if (disputed.cookie_id !== null && row.cookie_id === disputed.cookie_id) matched.push('device_id');
    if (disputed.client_ip !== null && row.client_ip === disputed.client_ip) matched.push('ip_address');
    if (row.account_id === disputed.account_id) matched.push('account_id');
    if (disputed.fp_stable_hw !== null && row.fp_stable_hw === disputed.fp_stable_hw) matched.push('device_fingerprint');
    // Cookie and hardware fingerprint both describe the device: one core element.
    const deviceMatch = matched.includes('device_id') || matched.includes('device_fingerprint');
    const ipMatch = matched.includes('ip_address');
    const coreElements = (deviceMatch ? 1 : 0) + (ipMatch ? 1 : 0) + (matched.includes('account_id') ? 1 : 0);
    const sameCard =
      row.psp_card_fingerprint !== null && disputed.psp_card_fingerprint !== null
        ? row.psp_card_fingerprint === disputed.psp_card_fingerprint
        : null;
    return {
      ...describeEvidence(row),
      days_before_disputed: Math.floor((disputed.succeeded_at.getTime() - row.succeeded_at.getTime()) / 86_400_000),
      matched_elements: matched,
      same_card: sameCard,
      // Two core elements, one of them the device or the IP, on the same card.
      qualifies: coreElements >= 2 && (deviceMatch || ipMatch) && sameCard !== false,
    };
  });
  const qualifying = prior.filter((row) => row.qualifies);

  return {
    payment_id: paymentId,
    ce3_qualified: qualifying.length >= CE3_REQUIRED_PRIOR_TRANSACTIONS,
    qualifying_transactions: qualifying.length,
    requirements: {
      prior_transactions: CE3_REQUIRED_PRIOR_TRANSACTIONS,
      age_window_days: [CE3_MIN_AGE_DAYS, CE3_MAX_AGE_DAYS],
      undisputed_and_unrefunded: true,
      core_elements: 'two of account id, IP address, device id; at least one of them IP address or device id',
    },
    disputed_payment: { ...describeEvidence(disputed), disputed: disputed.disputed, refunded: disputed.refunded },
    prior_transactions: prior,
    generated_at: new Date().toISOString(),
  };
}

function money(cents: number, currency: string): string {
  return `${(cents / 100).toFixed(2)} ${currency}`;
}

/** A self-contained, script-free report that prints cleanly to PDF. Every dynamic value is escaped. */
export function renderCe3Html(bundle: Ce3Bundle, site: { name: string; domain: string }): string {
  const e = escapeHtml;
  const disputed = bundle.disputed_payment;
  const element = (label: string, value: string | null): string =>
    `<tr><th scope="row">${e(label)}</th><td>${value === null ? '<span class="muted">not recorded</span>' : e(value)}</td></tr>`;
  const priorRows = bundle.prior_transactions
    .map(
      (row) => `<tr class="${row.qualifies ? 'qualifies' : 'excluded'}">
        <td>${e(row.payment_id)}</td>
        <td>${e(row.succeeded_at.slice(0, 10))}<br><span class="muted">${e(row.days_before_disputed)} days before</span></td>
        <td class="amount">${e(money(row.amount_cents, row.currency))}</td>
        <td>${e(row.account_id)}</td>
        <td>${e(row.client_ip ?? '—')}</td>
        <td>${e(row.cookie_id ?? '—')}</td>
        <td>${e(row.matched_elements.join(', ') || '—')}</td>
        <td>${row.same_card === null ? 'unknown' : row.same_card ? 'yes' : 'no'}</td>
        <td>${row.qualifies ? 'Qualifies' : 'Excluded'}</td>
      </tr>`,
    )
    .join('\n');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Compelling Evidence 3.0 — ${e(bundle.payment_id)}</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { font: 13px/1.5 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: #14181f; margin: 0; background: #f3f4f6; }
  main { max-width: 1040px; margin: 24px auto; background: #fff; padding: 32px 36px; border: 1px solid #d9dde3; }
  h1 { font-size: 20px; margin: 0 0 4px; }
  h2 { font-size: 14px; margin: 28px 0 8px; text-transform: uppercase; letter-spacing: .04em; color: #3b4453; }
  p { margin: 4px 0; }
  .muted { color: #6b7483; }
  .verdict { display: inline-block; margin-top: 12px; padding: 6px 12px; border: 1px solid; font-weight: 600; }
  .verdict.yes { color: #0b6b3a; border-color: #0b6b3a; }
  .verdict.no { color: #9a3412; border-color: #9a3412; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #e3e6eb; vertical-align: top; word-break: break-word; }
  thead th { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: #3b4453; border-bottom: 2px solid #14181f; }
  table.kv th { width: 220px; font-weight: 600; }
  td.amount { white-space: nowrap; text-align: right; }
  tr.excluded td { color: #6b7483; }
  footer { margin-top: 28px; font-size: 11px; color: #6b7483; }
  .print-hint { margin: 16px auto 0; max-width: 1040px; font-size: 12px; color: #3b4453; padding: 0 4px; }
  @page { size: A4 landscape; margin: 12mm; }
  @media print {
    body { background: #fff; font-size: 10.5px; }
    main { margin: 0; padding: 0; border: 0; max-width: none; }
    .print-hint { display: none; }
    h2 { break-after: avoid; }
    tr { break-inside: avoid; }
    thead { display: table-header-group; }
  }
</style>
</head>
<body>
<p class="print-hint">Print this page (Ctrl/Cmd + P) and choose “Save as PDF” to attach it to the dispute response.</p>
<main>
  <h1>Visa Compelling Evidence 3.0 — prior transaction history</h1>
  <p class="muted">Merchant: ${e(site.name)} (${e(site.domain)}) · Generated ${e(bundle.generated_at)}</p>
  <p class="verdict ${bundle.ce3_qualified ? 'yes' : 'no'}">${
    bundle.ce3_qualified
      ? `Qualified: ${e(bundle.qualifying_transactions)} qualifying prior transactions`
      : `Not qualified: ${e(bundle.qualifying_transactions)} of ${e(bundle.requirements.prior_transactions)} required prior transactions`
  }</p>

  <h2>Disputed transaction</h2>
  <table class="kv">
    ${element('Payment id', disputed.payment_id)}
    ${element('Date (UTC)', disputed.succeeded_at)}
    ${element('Amount', money(disputed.amount_cents, disputed.currency))}
    ${element('Payment rail', disputed.rail)}
    ${element('Customer account id', disputed.account_id)}
    ${element('IP address', disputed.client_ip)}
    ${element('Device id', disputed.cookie_id)}
    ${element('Device fingerprint', disputed.fp_stable_hw)}
    ${element('3-D Secure', disputed.three_ds_status)}
  </table>

  <h2>Prior undisputed transactions (${e(bundle.requirements.age_window_days[0])}–${e(bundle.requirements.age_window_days[1])} days before)</h2>
  ${
    bundle.prior_transactions.length === 0
      ? '<p class="muted">No prior transaction in the qualifying window shares a device id or IP address with the disputed one.</p>'
      : `<table>
    <thead><tr><th>Payment id</th><th>Date</th><th>Amount</th><th>Account id</th><th>IP address</th><th>Device id</th><th>Matched elements</th><th>Same card</th><th>Status</th></tr></thead>
    <tbody>
${priorRows}
    </tbody>
  </table>`
  }

  <h2>Qualification rule applied</h2>
  <p>At least ${e(bundle.requirements.prior_transactions)} prior transactions on the same payment credential, each neither disputed nor refunded, settled ${e(bundle.requirements.age_window_days[0])} to ${e(bundle.requirements.age_window_days[1])} days before the disputed transaction, and each matching it on ${e(bundle.requirements.core_elements)}.</p>
  <footer>Produced by Checkout Doorman from the merchant's payment evidence ledger.</footer>
</main>
</body>
</html>
`;
}

// ---------------------------------------------------------------------------
// Shadow retro-simulator
// ---------------------------------------------------------------------------

interface CandidateRules {
  default_mode?: 'shadow' | 'enforce';
  holdout_pct?: number;
  actions?: Record<string, { mode?: 'shadow' | 'enforce' | null; holdout_pct?: number | null }>;
}

function validateActionRules(actions: unknown): Record<string, { mode?: 'shadow' | 'enforce' | null; holdout_pct?: number | null }> {
  if (actions === undefined || actions === null) return {};
  if (typeof actions !== 'object' || Array.isArray(actions)) {
    throw new HttpError(400, 'invalid_rules', 'actions must be an object keyed by action name');
  }
  const out: Record<string, { mode?: 'shadow' | 'enforce' | null; holdout_pct?: number | null }> = {};
  for (const [action, value] of Object.entries(actions as Record<string, unknown>)) {
    if (!DECISION_ACTION_SET.has(action)) throw new HttpError(400, 'invalid_rules', `unknown action "${action.slice(0, 40)}"`);
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      throw new HttpError(400, 'invalid_rules', `actions.${action} must be an object`);
    }
    const entry = value as Record<string, unknown>;
    const rule: { mode?: 'shadow' | 'enforce' | null; holdout_pct?: number | null } = {};
    if (entry.mode !== undefined) {
      if (entry.mode !== null && entry.mode !== 'shadow' && entry.mode !== 'enforce') {
        throw new HttpError(400, 'invalid_rules', `actions.${action}.mode must be "shadow", "enforce" or null`);
      }
      rule.mode = entry.mode;
    }
    if (entry.holdout_pct !== undefined) {
      if (entry.holdout_pct !== null) {
        rule.holdout_pct = validateHoldout(entry.holdout_pct, `actions.${action}.holdout_pct`);
        if (rule.holdout_pct > 0 && !INCENTIVE_ACTIONS.has(action)) {
          throw new HttpError(
            400,
            'invalid_rules',
            `holdout applies to incentive actions only (${[...INCENTIVE_ACTIONS].join(', ')}); ${action} is always enforced`,
          );
        }
      } else {
        rule.holdout_pct = null;
      }
    }
    out[action] = rule;
  }
  return out;
}

function validateHoldout(value: unknown, field: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > MAX_HOLDOUT_PCT) {
    throw new HttpError(400, 'invalid_rules', `${field} must be a share between 0 and ${MAX_HOLDOUT_PCT}`);
  }
  return value;
}

function validateMode(value: unknown, field: string): 'shadow' | 'enforce' {
  if (value !== 'shadow' && value !== 'enforce') {
    throw new HttpError(400, 'invalid_rules', `${field} must be "shadow" or "enforce"`);
  }
  return value;
}

/** The site's rules with a candidate laid over them; `mode: null` / `holdout_pct: null` drop an override. */
function applyCandidate(current: EffectiveRules, candidate: CandidateRules): EffectiveRules {
  const next: EffectiveRules = {
    default_mode: candidate.default_mode ?? current.default_mode,
    holdout_pct: candidate.holdout_pct ?? current.holdout_pct,
    actions: Object.fromEntries(Object.entries(current.actions).map(([action, rule]) => [action, { ...rule }])),
  };
  for (const [action, rule] of Object.entries(candidate.actions ?? {})) {
    const merged: ActionRule = { ...(next.actions[action] ?? {}) };
    if (rule.mode === null) delete merged.mode;
    else if (rule.mode !== undefined) merged.mode = rule.mode;
    if (rule.holdout_pct === null) delete merged.holdout_pct;
    else if (rule.holdout_pct !== undefined) merged.holdout_pct = rule.holdout_pct;
    if (merged.mode === undefined && merged.holdout_pct === undefined) delete next.actions[action];
    else next.actions[action] = merged;
  }
  return next;
}

interface VolumeShift {
  evaluated_cents: number;
  to_3ds_cents: number;
  to_non_card_cents: number;
  blocked_cents: number;
  released_cents: number;
}

function emptyVolume(): VolumeShift {
  return { evaluated_cents: 0, to_3ds_cents: 0, to_non_card_cents: 0, blocked_cents: 0, released_cents: 0 };
}

function bump(counts: Record<string, number>, key: string): void {
  counts[key] = (counts[key] ?? 0) + 1;
}

async function runSimulation(
  tx: ConsoleTx,
  site: SiteRow,
  windowDays: number,
  candidate: CandidateRules,
): Promise<Record<string, unknown>> {
  const current = effectiveRules(site.default_mode, site.rules_config);
  const simulated = applyCandidate(current, candidate);

  // -- 1. signals: the latest decision events of the window, scalar columns only --
  // The log also holds one row per page view (no verdict); those are skipped by
  // a filter on the time-ordered index scan, which stays ordered and stops at
  // the limit instead of sorting the window.
  await tx.arm();
  const telemetry = await tx.client.query<unknown[]>({
    rowMode: 'array',
    text: `SELECT action, verdict, is_shadow, env_triggered, id_triggered, pay_triggered, graph_triggered,
                  behavior_triggered, created_at::text
           FROM telemetry_events
           WHERE site_id = $1 AND created_at >= now() - make_interval(days => $2) AND verdict IS NOT NULL
           ORDER BY created_at DESC
           LIMIT ${SIMULATOR_ROW_LIMIT}`,
    values: [site.id, windowDays],
  });
  interface SignalCounts {
    events: number;
    shadow: number;
    env: number;
    id: number;
    pay: number;
    graph: number;
    behavior: number;
  }
  const signals: Record<string, SignalCounts> = {};
  for (const row of telemetry.rows) {
    const action = row[0] as string;
    const counts = (signals[action] ??= { events: 0, shadow: 0, env: 0, id: 0, pay: 0, graph: 0, behavior: 0 });
    counts.events += 1;
    if (row[2] === true) counts.shadow += 1;
    if (row[3] === true) counts.env += 1;
    if (row[4] === true) counts.id += 1;
    if (row[5] === true) counts.pay += 1;
    if (row[6] === true) counts.graph += 1;
    if (row[7] === true) counts.behavior += 1;
  }
  const telemetryTruncated = telemetry.rows.length >= SIMULATOR_ROW_LIMIT;
  const oldestEvent = telemetry.rows.length > 0 ? (telemetry.rows[telemetry.rows.length - 1]![8] as string) : null;

  // -- 2. decisions of the same span, sized per action from the event sample ------
  // Each action is one probe of the (site, action, created_at) index for as
  // many of its newest decisions as the event sample holds, so every action
  // covers the same span and the cost is bounded by the limits, not by the
  // size of the table. (Merging the actions by time instead makes the planner
  // sort the whole window.)
  const actions = [...DECISION_ACTIONS];
  const limits = actions.map((action) => Math.max(SIMULATOR_ACTION_FLOOR, signals[action]?.events ?? 0));
  await tx.arm();
  const decisions = await tx.client.query<unknown[]>({
    rowMode: 'array',
    text: `SELECT d.action, d.account_id, d.amount_cents, d.currency, d.computed_verdict, d.returned_verdict,
                  d.is_shadow, d.is_holdout, d.poison
           FROM unnest($3::text[], $4::integer[]) AS a(action, lim)
           CROSS JOIN LATERAL (
               SELECT x.action, x.account_id, x.amount_cents, x.currency, x.computed_verdict, x.returned_verdict,
                      x.is_shadow, x.is_holdout, ('POISON' = ANY (x.signal_families)) AS poison
               FROM decisions x
               WHERE x.site_id = $1 AND x.action = a.action
                 AND x.created_at >= now() - make_interval(days => $2)
               ORDER BY x.created_at DESC
               LIMIT a.lim) d
           LIMIT ${SIMULATOR_ROW_LIMIT + SIMULATOR_ACTION_FLOOR * DECISION_ACTIONS.length}`,
    values: [site.id, windowDays, actions, limits],
  });

  // -- 3. the candidate rules, evaluated in memory -----------------------------------
  const verdictsCurrent: Record<string, number> = {};
  const verdictsSimulated: Record<string, number> = {};
  const byAction = new Map<
    string,
    { decisions: number; changed: number; current: Record<string, number>; simulated: Record<string, number> }
  >();
  const volume = new Map<string, VolumeShift>();
  const restrictedAccounts = new Set<string>();
  let changed = 0;

  for (const row of decisions.rows) {
    const action = row[0] as string;
    const accountId = row[1] as string | null;
    const amount = row[2] === null ? 0 : Number(row[2]);
    const currency = (row[3] as string | null) ?? 'USD';
    const computed = row[4] as string;
    const returned = row[5] as string;
    const wasHoldout = row[7] === true;
    const poison = row[8] === true;

    let next: string;
    if (modeOf(simulated, action) === 'shadow') {
      next = 'ALLOW';
    } else if (computed === 'ALLOW' || poison || !INCENTIVE_ACTIONS.has(action)) {
      next = computed;
    } else {
      const pct = holdoutOf(simulated, action);
      // With an unchanged holdout share the recorded assignment is exact; a
      // changed share is re-drawn with the engine's hash on the account.
      const heldOut =
        pct === holdoutOf(current, action) && modeOf(current, action) === 'enforce' && row[6] !== true
          ? wasHoldout
          : pct > 0 && unitIntervalHash(`${site.id}:${action}::${accountId ?? ''}`) < pct;
      next = heldOut ? 'ALLOW' : computed;
    }

    bump(verdictsCurrent, returned);
    bump(verdictsSimulated, next);
    const group =
      byAction.get(action) ?? { decisions: 0, changed: 0, current: {} as Record<string, number>, simulated: {} as Record<string, number> };
    group.decisions += 1;
    bump(group.current, returned);
    bump(group.simulated, next);
    if (next !== returned) {
      group.changed += 1;
      changed += 1;
      if (next !== 'ALLOW' && accountId !== null && restrictedAccounts.size < 20_000) restrictedAccounts.add(accountId);
    }
    byAction.set(action, group);

    if (PAYMENT_ACTIONS.has(action) && amount > 0) {
      const shift = volume.get(currency) ?? emptyVolume();
      shift.evaluated_cents += amount;
      if (next !== returned) {
        if (next === 'STEP_UP_3DS') shift.to_3ds_cents += amount;
        else if (next === 'NON_CARD_RAIL_ONLY') shift.to_non_card_cents += amount;
        else if (next === 'BLOCK' || next === 'HOLD_MANUAL_REVIEW') shift.blocked_cents += amount;
        else if (next === 'ALLOW') shift.released_cents += amount;
      }
      volume.set(currency, shift);
    }
  }

  // -- 4. established customers that would start seeing friction --------------------
  let verifiedGoodAffected: string[] = [];
  if (restrictedAccounts.size > 0) {
    const { rows } = await tx.query<{ entity_key: string }>(
      `SELECT e.entity_key
       FROM entities e
       WHERE e.site_id = $1 AND e.entity_type = 'account' AND e.entity_key = ANY ($2::text[])
         AND (e.verified_good_at IS NOT NULL OR e.manual_vip)`,
      [site.id, [...restrictedAccounts]],
    );
    verifiedGoodAffected = rows.map((row) => row.entity_key);
  }

  const volumeByCurrency = Object.fromEntries(volume);
  const primaryCurrency =
    volume.has('USD') || volume.size === 0
      ? 'USD'
      : [...volume.entries()].sort((a, b) => b[1].evaluated_cents - a[1].evaluated_cents)[0]![0];

  return {
    site_id: site.id,
    window_days: windowDays,
    budget_ms: CONSOLE_STATEMENT_TIMEOUT_MS,
    current_rules: current,
    candidate_rules: simulated,
    total_events: telemetry.rows.length,
    sample: {
      telemetry_events: telemetry.rows.length,
      decisions: decisions.rows.length,
      row_limit: SIMULATOR_ROW_LIMIT,
      truncated: telemetryTruncated,
      oldest_event_at: oldestEvent,
    },
    signals_by_action: signals,
    verdicts: { current: verdictsCurrent, simulated: verdictsSimulated },
    by_action: [...byAction.entries()]
      .sort((a, b) => b[1].decisions - a[1].decisions)
      .map(([action, group]) => ({
        action,
        current_mode: modeOf(current, action),
        simulated_mode: modeOf(simulated, action),
        current_holdout_pct: holdoutOf(current, action),
        simulated_holdout_pct: holdoutOf(simulated, action),
        ...group,
      })),
    changed_decisions: changed,
    volume_shift: { currency: primaryCurrency, ...(volume.get(primaryCurrency) ?? emptyVolume()) },
    volume_shift_by_currency: volumeByCurrency,
    accounts_newly_restricted: restrictedAccounts.size,
    verified_good_accounts_affected: verifiedGoodAffected.length,
    verified_good_accounts_sample: verifiedGoodAffected.slice(0, 20),
  };
}

// ---------------------------------------------------------------------------
// Collector domains for the edge
// ---------------------------------------------------------------------------

/**
 * In-memory table of the host names the edge may obtain a certificate for: a
 * site's `rules_config.custom_cname_domain`, and the `domain` of a site whose
 * collector runs in CNAME mode. A lookup is a `Map` probe; the table reloads
 * in the background every few seconds, at once after a console change, and —
 * at most once a second — when an unknown name is asked for.
 */
class CnameIndex {
  private readonly pool: Pool;
  private readonly onError: (context: string, err: unknown) => void;
  private domains = new Map<string, string>();
  private loadedAtMs = 0;
  private inFlight: Promise<void> | null = null;

  constructor(pool: Pool, onError: (context: string, err: unknown) => void) {
    this.pool = pool;
    this.onError = onError;
  }

  refresh(): Promise<void> {
    if (this.inFlight) return this.inFlight;
    const run = (async () => {
      const { rows } = await this.pool.query<{ id: string; domain: string; collector_mode: string; cname: string | null }>(
        `SELECT id, lower(domain) AS domain, collector_mode, lower(rules_config ->> 'custom_cname_domain') AS cname
         FROM sites`,
      );
      const domains = new Map<string, string>();
      for (const row of rows) {
        if (row.cname) domains.set(row.cname, row.id);
        if (row.collector_mode === 'cname' && !domains.has(row.domain)) domains.set(row.domain, row.id);
      }
      this.domains = domains;
      this.loadedAtMs = Date.now();
    })();
    this.inFlight = run.finally(() => {
      this.inFlight = null;
    });
    return this.inFlight;
  }

  /** Reload that is guaranteed to have started after the caller's change was committed. */
  async refreshAfterChange(): Promise<void> {
    if (this.inFlight) await this.inFlight.catch(() => undefined);
    await this.refresh();
  }

  allowed(domain: string): boolean | Promise<boolean> {
    const age = Date.now() - this.loadedAtMs;
    if (this.domains.has(domain)) {
      if (age > 5_000) this.refresh().catch((err: unknown) => this.onError('cname index refresh', err));
      return true;
    }
    if (age <= 1_000) return false;
    return this.refresh().then(
      () => this.domains.has(domain),
      (err: unknown) => {
        this.onError('cname index refresh', err);
        return false;
      },
    );
  }
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

/** A hash to burn the same time on when the e-mail is unknown, so a login does not reveal which addresses exist. */
let dummyHash: Promise<string> | null = null;

const NODE_SDK_SNIPPET_FILE = 'doorman.js';

function renderNodeSdkSnippet(apiBaseUrl: string): string {
  return [
    "import { DoormanClient } from '@checkout-doorman/sdk-node';",
    '',
    'export const doorman = new DoormanClient({',
    '  apiKey: process.env.DOORMAN_SECRET_KEY, // dm_sk_live_... from the Keys screen',
    `  baseUrl: ${JSON.stringify(apiBaseUrl)},`,
    '});',
    'await doorman.init(); // once at boot: fetches the sealed-token key',
    'doorman.startOutboxSync(); // keeps the local poison / freeze set current',
    '',
    '// In the checkout handler, before creating the payment:',
    'const { verdict } = await doorman.checkOrDecide({',
    "  action: 'checkout',",
    '  accountId: user.id,',
    '  eventToken: req.body.dm_event_token,',
    '  sealedToken: req.body.dm_sealed_token,',
    '});',
    "if (verdict === 'BLOCK') return res.status(403).end();",
    "if (verdict === 'NON_CARD_RAIL_ONLY') return offerNonCardPayment(res);",
    "const requireThreeDs = verdict === 'STEP_UP_3DS';",
    '',
  ].join('\n');
}

/**
 * Registers the console. Must be called before `app.ready()`. Returns the
 * handle whose `close()` releases the console pool.
 */
export function registerConsoleRoutes(app: FastifyInstance, deps: ServerDeps, options: ConsoleOptions = {}): ConsoleHandle {
  const ownsPool = options.pool === undefined;
  const pool =
    options.pool ??
    createPool({
      ...deps.pool.options,
      max: CONSOLE_POOL_MAX,
      application_name: 'doorman-console',
      // Session default; every console transaction also sets it with SET LOCAL.
      statement_timeout: CONSOLE_STATEMENT_TIMEOUT_MS,
    });
  const db = new ConsoleDb(pool);
  const cnames = new CnameIndex(pool, deps.logError);
  const loginLimiter = new LoginRateLimiter(options.loginMaxFailures ?? 5, options.loginWindowMs ?? 10 * 60_000);
  const loginBudget = new LoginRateLimiter(options.loginGlobalMaxPer10s ?? 30, 10_000);

  const secureCookies =
    options.secureCookies ??
    (process.env.NODE_ENV === 'production' ? true : process.env.DOORMAN_CONSOLE_INSECURE_COOKIES !== '1');
  const cookieName = secureCookies ? OPERATOR_COOKIE : OPERATOR_COOKIE_INSECURE;
  const sessionKey = createHmac('sha256', options.masterKey ?? process.env.DOORMAN_MASTER_KEY ?? '0'.repeat(64))
    .update('dm-console-session-v1')
    .digest();
  const appHosts = hostList(options.appHosts, 'DOORMAN_APP_HOSTS', ['app.checkoutdoorman.com']);
  const landingHosts = hostList(options.landingHosts, 'DOORMAN_LANDING_HOSTS', ['checkoutdoorman.com', 'www.checkoutdoorman.com']);
  const publicDir = options.publicDir ?? defaultPublicDir();
  const files = {
    app: new StaticFile(join(publicDir, 'app.html')),
    css: new StaticFile(join(publicDir, 'app.css')),
    js: new StaticFile(join(publicDir, 'app.js')),
    landing: new StaticFile(join(publicDir, 'landing.html')),
  };
  const apiBaseUrl = options.apiBaseUrl ?? 'https://api.checkoutdoorman.com';
  const cnameTarget = options.cnameTarget ?? 'edge.checkoutdoorman.com';
  const allowPrivateWebhookTargets = options.allowPrivateWebhookTargets === true;
  const resolveDns =
    options.resolveDns ??
    (async (domain: string): Promise<string[]> => {
      const resolver = new Resolver({ timeout: 1_500, tries: 1 });
      try {
        return await resolver.resolveCname(domain);
      } catch {
        return resolver.resolve4(domain);
      }
    });

  const handle: ConsoleHandle = {
    pool,
    loginLimiter,
    loginBudget,
    refreshCnames: () => cnames.refreshAfterChange(),
    close: async () => {
      if (ownsPool) await pool.end();
    },
  };
  if (options.enabled === false) return handle;

  // The console pool serves analytical reads: it does not get the hot-path planner settings.
  app.addHook('onReady', async () => {
    await cnames.refresh().catch((err: unknown) => deps.logError('cname index load', err));
  });

  // -- sessions ------------------------------------------------------------------------
  const revokedSessions = new Map<string, number>();
  const operatorCache = new Map<string, { row: OperatorRow | null; atMs: number }>();
  let activeLogins = 0;

  interface OperatorRow {
    id: string;
    workspace_id: string;
    workspace_name: string;
    email: string;
    role: OperatorRole;
    password_hash: string;
  }

  interface SessionClaims {
    sid: string;
    uid: string;
    pw: string;
    exp: number;
  }

  const passwordTag = (passwordHash: string): string =>
    createHmac('sha256', sessionKey).update(`pw:${passwordHash}`).digest('base64url').slice(0, 16);

  function signSession(claims: SessionClaims): string {
    const body = Buffer.from(JSON.stringify(claims)).toString('base64url');
    return `${body}.${createHmac('sha256', sessionKey).update(`session:${body}`).digest('base64url')}`;
  }

  function readSession(token: string | null): SessionClaims | null {
    if (token === null || token.length > 1_024) return null;
    const dot = token.indexOf('.');
    if (dot <= 0) return null;
    const body = token.slice(0, dot);
    const expected = createHmac('sha256', sessionKey).update(`session:${body}`).digest();
    const presented = Buffer.from(token.slice(dot + 1), 'base64url');
    if (presented.length !== expected.length || !timingSafeEqual(presented, expected)) return null;
    try {
      const claims = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as SessionClaims;
      if (typeof claims.sid !== 'string' || typeof claims.uid !== 'string' || typeof claims.exp !== 'number') return null;
      if (claims.exp * 1000 <= Date.now() || revokedSessions.has(claims.sid)) return null;
      return claims;
    } catch {
      return null;
    }
  }

  function sessionCookie(value: string, maxAge: number): string {
    return `${cookieName}=${value}; HttpOnly; ${secureCookies ? 'Secure; ' : ''}SameSite=Strict; Path=/; Max-Age=${maxAge}`;
  }

  async function loadOperator(id: string): Promise<OperatorRow | null> {
    const cached = operatorCache.get(id);
    if (cached && Date.now() - cached.atMs < OPERATOR_CACHE_TTL_MS) return cached.row;
    let rows: OperatorRow[];
    try {
      ({ rows } = await pool.query<OperatorRow>(
        `SELECT u.id, u.workspace_id, w.name AS workspace_name, u.email, u.role, u.password_hash
         FROM operator_users u JOIN workspaces w ON w.id = u.workspace_id
         WHERE u.id = $1::uuid`,
        [id],
      ));
    } catch (err) {
      throw mapDbError(err);
    }
    const row = rows[0] ?? null;
    if (operatorCache.size >= 5_000) operatorCache.clear();
    operatorCache.set(id, { row, atMs: Date.now() });
    return row;
  }

  /** The signed-in operator, or 401. A session dies with its user and with the password it was opened under. */
  async function requireOperator(request: FastifyRequest, minRole: OperatorRole = 'viewer'): Promise<Operator> {
    const claims = readSession(readCookie(request.headers.cookie, cookieName));
    if (claims === null || !UUID_PATTERN.test(claims.uid)) {
      throw new HttpError(401, 'not_authenticated', 'sign in to the console');
    }
    const row = await loadOperator(claims.uid);
    if (row === null || passwordTag(row.password_hash) !== claims.pw) {
      throw new HttpError(401, 'not_authenticated', 'sign in to the console');
    }
    if (ROLE_RANK[row.role] < ROLE_RANK[minRole]) {
      throw new HttpError(403, 'insufficient_role', `this action needs the ${minRole} role or higher`);
    }
    return {
      id: row.id,
      workspaceId: row.workspace_id,
      workspaceName: row.workspace_name,
      email: row.email,
      role: row.role,
      sessionId: claims.sid,
      expiresAt: claims.exp,
    };
  }

  const operatorView = (op: Operator): Record<string, unknown> => ({
    id: op.id,
    email: op.email,
    role: op.role,
    workspace: { id: op.workspaceId, name: op.workspaceName },
    session_expires_at: new Date(op.expiresAt * 1000).toISOString(),
  });

  // -- tenancy -------------------------------------------------------------------------
  /**
   * The site, if it belongs to the operator's workspace. Anything else is a
   * 404, so the console cannot be used to probe for other tenants' site ids.
   */
  async function requireSite(op: Operator, siteIdRaw: unknown): Promise<CachedSite> {
    const siteId = requireUuid(siteIdRaw, 'site_id');
    let site = deps.auth.siteById(siteId);
    if (site === null) {
      const { rows } = await pool
        .query<{ workspace_id: string }>('SELECT workspace_id FROM sites WHERE id = $1::uuid', [siteId])
        .catch((err: unknown) => {
          throw mapDbError(err);
        });
      if (rows[0]?.workspace_id === op.workspaceId) {
        // Created a moment ago, possibly by another process: load it into the shared cache.
        await deps.auth.refresh();
        site = deps.auth.siteById(siteId);
      }
    }
    if (site === null || site.workspaceId !== op.workspaceId) {
      throw new HttpError(404, 'site_not_found', 'no such site in this workspace');
    }
    return site;
  }

  async function loadSiteRow(tx: Queryable, op: Operator, siteId: string, forUpdate = false): Promise<SiteRow> {
    const { rows } = await tx.query<SiteRow>(
      `SELECT ${SITE_COLUMNS} FROM sites WHERE id = $1::uuid AND workspace_id = $2::uuid${forUpdate ? ' FOR UPDATE' : ''}`,
      [siteId, op.workspaceId],
    );
    if (!rows[0]) throw new HttpError(404, 'site_not_found', 'no such site in this workspace');
    return rows[0];
  }

  /**
   * After a committed change: drop what this process has cached. The NOTIFY
   * sent by the transaction does the same for every other process.
   */
  async function invalidate(kind: 'config' | 'graph'): Promise<void> {
    deps.decisionContexts.clear();
    if (kind !== 'config') return;
    try {
      // A reload already in flight may predate the commit: wait for it, then reload again.
      await deps.auth.refresh().catch(() => undefined);
      await deps.auth.refresh();
    } catch (err) {
      deps.logError('config refresh after console change', err);
    }
    await cnames.refreshAfterChange().catch((err: unknown) => deps.logError('cname index refresh', err));
  }

  const actorOf = (op: Operator): string => `operator:${op.id}`;

  // ==========================================================================
  // Edge hook: may a certificate be issued for this host name?
  // ==========================================================================
  app.get<{ Querystring: { domain?: string } }>(
    '/internal/verify-cname',
    { schema: { querystring: { type: 'object', properties: { domain: { type: 'string', maxLength: 300 } } } } },
    (request, reply) => {
      const startMs = performance.now();
      // Only the local edge may ask: it presents the shared secret or arrives on the Unix socket.
      if (!clientNetworkOf(deps, request, null, Date.now()).edgeTrusted) {
        throw new HttpError(403, 'edge_only', 'this route is reserved for the edge');
      }
      reply.header('cache-control', 'no-store');
      // The edge sends the bare SNI name; anything else is not a host name it could serve.
      const domain = normalizeHostName(request.query.domain ?? '');
      const found = domain === null ? false : cnames.allowed(domain);
      if (typeof found === 'boolean') {
        reply.header(LATENCY_HEADER, elapsedUs(startMs));
        return { allowed: found };
      }
      return found.then((allowed) => {
        reply.header(LATENCY_HEADER, elapsedUs(startMs));
        return { allowed };
      });
    },
  );

  // ==========================================================================
  // Pages
  // ==========================================================================
  const HTML_CACHE = 'no-cache';
  app.get('/', (request, reply) => {
    const host = requestHostName(request);
    if (appHosts.has(host)) return sendHtml(reply, request, files.app, APP_CSP, HTML_CACHE);
    if (landingHosts.has(host)) return sendHtml(reply, request, files.landing, LANDING_CSP, 'public, max-age=300');
    return reply.code(404).send({ error: { code: 'not_found', message: 'no such route' } });
  });
  // Host-independent paths for development, tests and deployments without the edge.
  app.get('/console', (request, reply) => sendHtml(reply, request, files.app, APP_CSP, HTML_CACHE));
  app.get('/console/', (request, reply) => sendHtml(reply, request, files.app, APP_CSP, HTML_CACHE));
  app.get('/landing', (request, reply) => sendHtml(reply, request, files.landing, LANDING_CSP, 'public, max-age=300'));

  const sendAsset = (file: StaticFile, type: string) => (request: FastifyRequest, reply: FastifyReply) => {
    const loaded = file.load();
    if (loaded === null) {
      return reply.code(503).send({ error: { code: 'console_assets_missing', message: 'console assets are not installed' } });
    }
    reply
      .header('x-content-type-options', 'nosniff')
      .header('cache-control', 'no-cache')
      .header('etag', loaded.etag);
    if (request.headers['if-none-match'] === loaded.etag) return reply.code(304).send();
    return reply.type(type).send(loaded.body);
  };
  app.get('/console/assets/app.css', sendAsset(files.css, 'text/css; charset=utf-8'));
  app.get('/console/assets/app.js', sendAsset(files.js, 'text/javascript; charset=utf-8'));

  // ==========================================================================
  // /api/console/*
  // ==========================================================================
  void app.register(
    async (api) => {
      api.addHook('onRequest', async (request, reply) => {
        reply.header('cache-control', 'no-store');
        reply.header('x-content-type-options', 'nosniff');
        const method = request.method;
        if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return;
        // A cross-site form or fetch cannot set a custom header without a CORS
        // preflight, which this API never answers.
        if (headerValue(request.headers[CSRF_HEADER]) !== '1') {
          throw new HttpError(403, 'csrf_required', 'state-changing console requests must send X-Doorman-CSRF: 1');
        }
        const origin = headerValue(request.headers.origin);
        if (origin !== null) {
          let originHost: string | null = null;
          try {
            originHost = new URL(origin).host.toLowerCase();
          } catch {
            originHost = null;
          }
          if (originHost === null || originHost !== (headerValue(request.headers.host) ?? '').toLowerCase()) {
            throw new HttpError(403, 'cross_origin', 'console requests must come from the console itself');
          }
        }
      });

      // -- auth ---------------------------------------------------------------------
      api.post<{ Body: { email: string; password: string } }>(
        '/auth/login',
        {
          schema: {
            body: {
              type: 'object',
              required: ['email', 'password'],
              properties: {
                email: { type: 'string', minLength: 3, maxLength: 320 },
                password: { type: 'string', minLength: 1, maxLength: PASSWORD_MAX_LENGTH },
              },
            },
          },
        },
        async (request, reply) => {
          const email = request.body.email.trim().toLowerCase();
          const ip = clientNetworkOf(deps, request, null, Date.now()).ip;
          const keys = [`ip:${ip}`, `email:${email}`];
          const blockedMs = Math.max(...keys.map((key) => loginLimiter.retryAfterMs(key)));
          if (blockedMs > 0) {
            reply.header('retry-after', Math.ceil(blockedMs / 1000));
            throw new HttpError(429, 'too_many_attempts', 'too many failed sign-in attempts; try again later');
          }
          // Each hash holds 32 MiB and a core for tens of milliseconds: bound how
          // many run at once and how many run per 10 s, whoever is asking.
          const budgetMs = loginBudget.retryAfterMs('*');
          if (activeLogins >= 2 || budgetMs > 0) {
            reply.header('retry-after', Math.max(1, Math.ceil(budgetMs / 1000)));
            throw new HttpError(503, 'login_busy', 'sign-in is busy; retry in a moment');
          }
          loginBudget.fail('*');
          activeLogins += 1;
          let row: OperatorRow | null = null;
          let ok = false;
          try {
            const { rows } = await pool
              .query<OperatorRow>(
                `SELECT u.id, u.workspace_id, w.name AS workspace_name, u.email, u.role, u.password_hash
                 FROM operator_users u JOIN workspaces w ON w.id = u.workspace_id
                 WHERE lower(u.email) = $1
                 LIMIT 1`,
                [email],
              )
              .catch((err: unknown) => {
                throw mapDbError(err);
              });
            row = rows[0] ?? null;
            dummyHash ??= hashPassword(randomBytes(18).toString('base64')).catch((err: unknown) => {
              dummyHash = null;
              throw err;
            });
            ok = await verifyPassword(request.body.password, row?.password_hash ?? (await dummyHash));
          } finally {
            activeLogins -= 1;
          }
          if (row === null || !ok) {
            for (const key of keys) loginLimiter.fail(key);
            throw new HttpError(401, 'invalid_credentials', 'wrong e-mail or password');
          }
          loginLimiter.clear(`email:${email}`);
          operatorCache.set(row.id, { row, atMs: Date.now() });
          const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS;
          const sid = randomUUID();
          const token = signSession({ sid, uid: row.id, pw: passwordTag(row.password_hash), exp });
          reply.header('set-cookie', sessionCookie(token, SESSION_TTL_SECONDS));
          return {
            ok: true,
            operator: operatorView({
              id: row.id,
              workspaceId: row.workspace_id,
              workspaceName: row.workspace_name,
              email: row.email,
              role: row.role,
              sessionId: sid,
              expiresAt: exp,
            }),
          };
        },
      );

      api.post('/auth/logout', async (request, reply) => {
        const claims = readSession(readCookie(request.headers.cookie, cookieName));
        if (claims !== null) {
          const nowMs = Date.now();
          for (const [sid, exp] of revokedSessions) if (exp <= nowMs) revokedSessions.delete(sid);
          revokedSessions.set(claims.sid, claims.exp * 1000);
        }
        reply.header('set-cookie', sessionCookie('', 0));
        return { ok: true };
      });

      api.get('/auth/me', async (request) => ({ operator: operatorView(await requireOperator(request)) }));

      // -- search and investigation ---------------------------------------------------
      api.get<{ Querystring: { site_id: string; q?: string; filter?: SearchFilter } }>(
        '/search',
        {
          schema: {
            querystring: {
              type: 'object',
              required: ['site_id'],
              properties: {
                site_id: { type: 'string' },
                q: { type: 'string', maxLength: 320 },
                filter: { type: 'string', enum: SEARCH_FILTERS },
              },
            },
          },
        },
        async (request) => {
          const startMs = performance.now();
          const op = await requireOperator(request);
          const site = await requireSite(op, request.query.site_id);
          const q = (request.query.q ?? '').trim();
          const filter = request.query.filter ?? 'all';
          const results = await db.read((tx) => searchEntities(tx, site.id, q, filter));
          return { site_id: site.id, q, filter, results, took_ms: Math.round(performance.now() - startMs) };
        },
      );

      api.get<{ Params: { id: string }; Querystring: { site_id: string } }>(
        '/entities/:id/neighborhood',
        { schema: { querystring: { type: 'object', required: ['site_id'], properties: { site_id: { type: 'string' } } } } },
        async (request) => {
          const startMs = performance.now();
          const op = await requireOperator(request);
          const site = await requireSite(op, request.query.site_id);
          if (!ENTITY_ID_PATTERN.test(request.params.id)) {
            throw new HttpError(400, 'invalid_request', 'entity id must be a positive integer');
          }
          const view = await db.read((tx) => loadNeighborhood(tx, site.id, request.params.id));
          return { site_id: site.id, ...view, took_ms: Math.round(performance.now() - startMs) };
        },
      );

      // -- one-click actions -------------------------------------------------------------
      api.post<{ Body: { site_id: string; account_id: string; note?: string } }>(
        '/actions/verify-whale',
        {
          schema: {
            body: {
              type: 'object',
              required: ['site_id', 'account_id'],
              properties: {
                site_id: { type: 'string' },
                account_id: { type: 'string', minLength: 1, maxLength: 200 },
                note: { type: 'string', maxLength: 2000 },
              },
            },
          },
        },
        async (request) => {
          const op = await requireOperator(request, 'analyst');
          const site = await requireSite(op, request.body.site_id);
          const accountId = request.body.account_id;
          const entity = await db.write(async (tx) => {
            const account = await upsertEntity(tx, { siteId: site.id, entityType: 'account', entityKey: accountId });
            const { rows } = await tx.query<EntityRow>(
              `WITH updated AS (
                   UPDATE entities
                   SET manual_vip = true, verified_good_at = now(), verified_good_reason = 'manual_vip',
                       metadata = metadata || jsonb_build_object('verified_by', $3::text)
                   WHERE site_id = $1 AND id = $2::bigint
                   RETURNING *)
               SELECT ${ENTITY_COLUMNS} FROM updated e`,
              [site.id, account.id, actorOf(op)],
            );
            // The audit trail of operator decisions lives next to the PSP feedback.
            await tx.query(
              `INSERT INTO feedback_events (site_id, idempotency_key, feedback_type, alert_source, account_id, payload)
               VALUES ($1, $2, 'manual_verify_whale', 'operator', $3, $4::jsonb)`,
              [
                site.id,
                `manual_verify_whale:${randomUUID()}`,
                accountId,
                JSON.stringify({ operator: actorOf(op), via: 'console', ...(request.body.note ? { note: request.body.note } : {}) }),
              ],
            );
            return rows[0]!;
          }, 'entities');
          await invalidate('graph');
          return { ok: true, entity: entityView(entity) };
        },
      );

      api.post<{ Body: { site_id: string; link_id: string | number; reason: string } }>(
        '/actions/unmerge-link',
        {
          schema: {
            body: {
              type: 'object',
              required: ['site_id', 'link_id', 'reason'],
              properties: {
                site_id: { type: 'string' },
                link_id: { type: ['string', 'integer'] },
                reason: { type: 'string', minLength: 1, maxLength: 500 },
              },
            },
          },
        },
        async (request) => {
          const op = await requireOperator(request, 'analyst');
          const site = await requireSite(op, request.body.site_id);
          const linkId = String(request.body.link_id);
          const reason = request.body.reason.trim();
          if (!ENTITY_ID_PATTERN.test(linkId)) throw new HttpError(400, 'invalid_request', 'link_id must be a positive integer');
          if (reason.length === 0) throw new HttpError(400, 'invalid_request', 'reason is required');
          const revoked = await db.write(async (tx) => {
            await lockOutboxForSite(tx, site.id);
            const result = await revokeEntityLink(tx, { siteId: site.id, linkId, revokedBy: actorOf(op), reason });
            if (result !== null && !site.webhookUrl) {
              // Nothing to push: the event stays available through the pull cursor.
              await tx.query(`UPDATE events_outbox SET webhook_status = 'skipped_no_url' WHERE cursor_id = $1::bigint`, [
                result.outboxCursorId,
              ]);
            }
            return result;
          }, 'entity_links');
          if (revoked === null) {
            throw new HttpError(404, 'link_not_found', 'no live link with this id in the site (it may already be revoked)');
          }
          await invalidate('graph');
          return {
            ok: true,
            link_id: revoked.linkId,
            link_type: revoked.linkType,
            link_class: revoked.linkClass,
            entity_a_id: revoked.entityAId,
            entity_b_id: revoked.entityBId,
            revoked_at: revoked.revokedAt,
            outbox_event: { type: 'link.revoked', cursor: Number(revoked.outboxCursorId), event_id: revoked.outboxEventId },
          };
        },
      );

      api.post<{
        Body: { site_id: string; account_id_or_entity_id?: string | number; account_id?: string; entity_id?: string | number; reason: string };
      }>(
        '/actions/unpoison',
        {
          schema: {
            body: {
              type: 'object',
              required: ['site_id', 'reason'],
              properties: {
                site_id: { type: 'string' },
                account_id_or_entity_id: { type: ['string', 'integer'] },
                account_id: { type: 'string', minLength: 1, maxLength: 200 },
                entity_id: { type: ['string', 'integer'] },
                reason: { type: 'string', minLength: 1, maxLength: 500 },
              },
            },
          },
        },
        async (request) => {
          const op = await requireOperator(request, 'analyst');
          const site = await requireSite(op, request.body.site_id);
          const body = request.body;
          const reason = body.reason.trim();
          if (reason.length === 0) throw new HttpError(400, 'invalid_request', 'reason is required');

          // -- which entity is meant ---------------------------------------------------
          const combined = body.account_id_or_entity_id === undefined ? null : String(body.account_id_or_entity_id);
          const explicitEntity = body.entity_id === undefined ? null : String(body.entity_id);
          if ([combined, explicitEntity, body.account_id ?? null].filter((value) => value !== null).length !== 1) {
            throw new HttpError(400, 'invalid_request', 'pass exactly one of account_id_or_entity_id, account_id, entity_id');
          }
          const target = await db.read(async (tx) => {
            const accountKey = body.account_id ?? combined;
            const entityId = explicitEntity ?? (combined !== null && ENTITY_ID_PATTERN.test(combined) ? combined : null);
            if (explicitEntity !== null && !ENTITY_ID_PATTERN.test(explicitEntity)) {
              throw new HttpError(400, 'invalid_request', 'entity_id must be a positive integer');
            }
            const { rows } = await tx.query<{ id: string; entity_type: string; entity_key: string; by: string }>(
              `(SELECT e.id, e.entity_type, e.entity_key, 'account' AS by FROM entities e
                WHERE $2::text IS NOT NULL AND e.site_id = $1 AND e.entity_type = 'account' AND e.entity_key = $2)
               UNION ALL
               (SELECT e.id, e.entity_type, e.entity_key, 'entity' AS by FROM entities e
                WHERE $3::bigint IS NOT NULL AND e.site_id = $1 AND e.id = $3::bigint)`,
              [site.id, accountKey, entityId],
            );
            const distinct = new Map(rows.map((row) => [String(row.id), row]));
            if (distinct.size === 0) throw new HttpError(404, 'entity_not_found', 'no such account or entity in this site');
            if (distinct.size > 1) {
              // "12345" names an account and, separately, is the id of another entity.
              throw new HttpError(
                409,
                'ambiguous_target',
                'this value is both an account id and the id of a different entity; pass account_id or entity_id explicitly',
              );
            }
            return [...distinct.values()][0]!;
          });

          let lifted = 0;
          let unfrozen: string[] = [];
          let outboxEvents = 0;
          if (target.entity_type === 'account') {
            // The account path is the engine's own manual_unpoison: it lifts every
            // record of the incident, re-checks each frozen account of the ring and
            // writes poison.lifted and link.revoked in the same transaction.
            const result = await processFeedback({ ...deps, pool }, site, {
              type: 'manual_unpoison',
              alert_source: 'operator',
              account_id: target.entity_key,
              operator: op.id,
              note: reason,
              payload: { via: 'console' },
            }).catch((err: unknown) => {
              throw mapDbError(err);
            });
            lifted = result.lifted_poison_records;
            unfrozen = result.unfrozen_accounts;
            outboxEvents = result.outbox_events;
            await pool.query('SELECT pg_notify($1, $2)', [CONFIG_CHANGED_CHANNEL, 'poison_records']).catch((err: unknown) => {
              deps.logError('config change notify', err);
            });
          } else {
            // A single device, card or address: lift what is recorded on that anchor only.
            const outcome = await db.write(async (tx) => {
              await lockOutboxForSite(tx, site.id);
              const { rows: records } = await tx.query<{ id: string; source_feedback_id: string | null; source_payment_id: string | null }>(
                `UPDATE poison_records
                 SET active = false, lifted_at = now(), lifted_reason = 'manual_unpoison', lifted_by = $3
                 WHERE site_id = $1 AND entity_id = $2::bigint AND active
                 RETURNING id, source_feedback_id, source_payment_id`,
                [site.id, target.id, actorOf(op)],
              );
              if (records.length === 0) return { lifted: 0, unfrozen: [] as string[], events: 0 };
              const feedback = await tx.query<{ id: string }>(
                `INSERT INTO feedback_events (site_id, idempotency_key, feedback_type, alert_source, payload)
                 VALUES ($1, $2, 'manual_unpoison', 'operator', $3::jsonb)
                 RETURNING id`,
                [
                  site.id,
                  `manual_unpoison:${randomUUID()}`,
                  JSON.stringify({ operator: actorOf(op), via: 'console', note: reason, entity_id: String(target.id), entity_type: target.entity_type }),
                ],
              );
              // Accounts frozen because of this anchor get their card rails back
              // once no hard poison is left within their hard neighbourhood.
              const { rows: candidates } = await tx.query<{ id: string }>(
                `SELECT DISTINCT e.id
                 FROM traverse_entity_neighborhood($1, ARRAY[$2::bigint]) n
                 JOIN entities e ON e.id = n.entity_id
                 WHERE e.entity_type = 'account' AND n.path_strength IN ('seed', 'hard')
                   AND (e.auto_top_up_frozen OR e.saved_cards_frozen)
                 LIMIT 200`,
                [site.id, target.id],
              );
              const clear: string[] = [];
              for (const candidate of candidates) {
                const { rows } = await tx.query<{ still_poisoned: boolean }>(
                  `SELECT EXISTS (
                       SELECT 1
                       FROM traverse_entity_neighborhood($1, ARRAY[$2::bigint]) n
                       JOIN poison_records p
                         ON p.site_id = $1 AND p.entity_id = n.entity_id AND p.active AND p.anchor_strength = 'hard'
                        AND (p.expires_at IS NULL OR p.expires_at > now())
                       WHERE n.path_strength IN ('seed', 'hard')
                   ) AS still_poisoned`,
                  [site.id, candidate.id],
                );
                if (rows[0]?.still_poisoned !== true) clear.push(String(candidate.id));
              }
              const { rows: unfrozenRows } = await tx.query<{ entity_key: string }>(
                `UPDATE entities SET auto_top_up_frozen = false, saved_cards_frozen = false
                 WHERE site_id = $1 AND id = ANY ($2::bigint[])
                 RETURNING entity_key`,
                [site.id, clear],
              );
              const feedbackId = feedback.rows[0]!.id;
              await enqueueOutboxEvent(tx, site, 'poison.lifted', `poison.lifted:${feedbackId}`, {
                feedback_id: feedbackId,
                reason: 'manual_unpoison',
                lifted_by: actorOf(op),
                note: reason,
                account_id: null,
                source_payment_id: null,
                lifted_entities: [{ entity_type: target.entity_type, entity_key_preview: previewKey(target.entity_key) }],
                cleared_accounts: [],
                unfrozen_accounts: unfrozenRows.map((row) => row.entity_key),
                dismissed_refund_recommendations: [],
              });
              return { lifted: records.length, unfrozen: unfrozenRows.map((row) => row.entity_key), events: 1 };
            }, 'poison_records');
            lifted = outcome.lifted;
            unfrozen = outcome.unfrozen;
            outboxEvents = outcome.events;
          }
          await invalidate('graph');

          const { rows: after } = await pool
            .query<EntityRow>(`SELECT ${ENTITY_COLUMNS} FROM entities e WHERE e.site_id = $1 AND e.id = $2::bigint`, [
              site.id,
              target.id,
            ])
            .catch((err: unknown) => {
              throw mapDbError(err);
            });
          const entity = after[0]!;
          return {
            ok: true,
            lifted_poison_records: lifted,
            unfrozen_accounts: unfrozen,
            outbox_events: outboxEvents,
            // Cards stay frozen while another hard-poisoned anchor is still within reach.
            still_frozen: entity.auto_top_up_frozen || entity.saved_cards_frozen,
            entity: entityView(entity),
          };
        },
      );

      api.post<{ Body: { site_id: string; entity_id: string | number; ttl_days?: number } }>(
        '/actions/allowlist-staff-hub',
        {
          schema: {
            body: {
              type: 'object',
              required: ['site_id', 'entity_id'],
              properties: {
                site_id: { type: 'string' },
                entity_id: { type: ['string', 'integer'] },
                ttl_days: { type: 'integer', minimum: 1, maximum: 365, default: 30 },
              },
            },
          },
        },
        async (request) => {
          const op = await requireOperator(request, 'analyst');
          const site = await requireSite(op, request.body.site_id);
          const entityId = String(request.body.entity_id);
          const ttlDays = request.body.ttl_days ?? 30;
          if (!ENTITY_ID_PATTERN.test(entityId)) throw new HttpError(400, 'invalid_request', 'entity_id must be a positive integer');
          const entity = await db.write(async (tx) => {
            const { rows: found } = await tx.query<{ entity_type: string }>(
              'SELECT entity_type FROM entities WHERE site_id = $1 AND id = $2::bigint FOR UPDATE',
              [site.id, entityId],
            );
            if (!found[0]) throw new HttpError(404, 'entity_not_found', 'no such entity in this site');
            if (!HUB_ENTITY_TYPES.has(found[0].entity_type)) {
              throw new HttpError(
                409,
                'not_a_hub_entity',
                `only a device or network (${[...HUB_ENTITY_TYPES].join(', ')}) can be allowlisted as a staff hub`,
              );
            }
            // The transit cut stays (and is switched on if the automatic detector
            // has not flagged the device yet): accounts the desk has touched never
            // become each other's neighbours. Only the friction on the desk itself goes.
            const { rows } = await tx.query<EntityRow>(
              `WITH updated AS (
                   UPDATE entities
                   SET staff_allowlisted_at = now(),
                       staff_allowlisted_until = now() + make_interval(days => $3),
                       staff_allowlisted_by = $4,
                       quarantine_hub = true,
                       quarantine_reason = COALESCE(quarantine_reason, 'operator_staff_hub'),
                       quarantined_at = COALESCE(quarantined_at, now())
                   WHERE site_id = $1 AND id = $2::bigint
                   RETURNING *)
               SELECT ${ENTITY_COLUMNS} FROM updated e`,
              [site.id, entityId, ttlDays, actorOf(op)],
            );
            return rows[0]!;
          }, 'entities');
          await invalidate('graph');
          return { ok: true, ttl_days: ttlDays, transit_cut: true, entity: entityView(entity) };
        },
      );

      // -- preemptive refunds --------------------------------------------------------------
      api.get<{ Querystring: { site_id: string; status?: string } }>(
        '/preemptive-refunds',
        {
          schema: {
            querystring: {
              type: 'object',
              required: ['site_id'],
              properties: {
                site_id: { type: 'string' },
                status: { type: 'string', enum: ['open', 'executed', 'dismissed', 'all'], default: 'open' },
              },
            },
          },
        },
        async (request) => {
          const op = await requireOperator(request);
          const site = await requireSite(op, request.query.site_id);
          const status = request.query.status ?? 'open';
          const rows = await db.read(async (tx) => {
            const result = await tx.query<RefundCandidateRow & { entity_id: string | null }>(
              `SELECT ${REFUND_COLUMNS}, e.id AS entity_id
               FROM preemptive_refund_candidates c
               LEFT JOIN entities e
                 ON e.site_id = c.site_id AND e.entity_type = 'account' AND e.entity_key = c.sibling_account_id
               WHERE c.site_id = $1 AND ($2 = 'all' OR c.status = $2)
               ORDER BY c.created_at DESC
               LIMIT 200`,
              [site.id, status],
            );
            return result.rows;
          });
          const candidates = rows.map((row) => ({ ...refundView(row), entity_id: row.entity_id === null ? null : String(row.entity_id) }));
          return {
            site_id: site.id,
            status,
            candidates,
            open_amount_cents: rows.filter((row) => row.status === 'open').reduce((sum, row) => sum + num(row.amount_cents), 0),
          };
        },
      );

      api.post<{ Params: { id: string }; Body: { status?: string; resolution?: string } }>(
        '/preemptive-refunds/:id/resolve',
        {
          schema: {
            body: {
              type: 'object',
              properties: {
                status: { type: 'string', enum: ['executed', 'dismissed'] },
                resolution: { type: 'string', enum: ['executed', 'dismissed'] },
              },
            },
          },
        },
        async (request) => {
          const op = await requireOperator(request, 'analyst');
          const id = requireUuid(request.params.id, 'id');
          const resolution = request.body?.resolution ?? request.body?.status;
          if (resolution !== 'executed' && resolution !== 'dismissed') {
            throw new HttpError(400, 'invalid_request', 'resolution must be "executed" or "dismissed"');
          }
          const row = await db.write(async (tx) => {
            const { rows } = await tx.query<RefundCandidateRow>(
              `UPDATE preemptive_refund_candidates c
               SET status = $3, resolved_at = now()
               FROM sites s
               WHERE c.id = $1::uuid AND s.id = c.site_id AND s.workspace_id = $2::uuid AND c.status = 'open'
               RETURNING ${REFUND_COLUMNS}`,
              [id, op.workspaceId, resolution],
            );
            const resolved = rows[0];
            if (!resolved) {
              const { rows: existing } = await tx.query<{ status: string }>(
                `SELECT c.status FROM preemptive_refund_candidates c JOIN sites s ON s.id = c.site_id
                 WHERE c.id = $1::uuid AND s.workspace_id = $2::uuid`,
                [id, op.workspaceId],
              );
              if (!existing[0]) throw new HttpError(404, 'candidate_not_found', 'no such refund candidate in this workspace');
              throw new HttpError(409, 'already_resolved', `this candidate is already ${existing[0].status}`);
            }
            if (resolution === 'executed') {
              // A refunded payment is no longer clean history: it must not count
              // as a prior transaction in a later evidence bundle.
              await tx.query(
                'UPDATE payment_evidence SET refunded = true WHERE site_id = $1 AND external_payment_id = $2',
                [resolved.site_id, resolved.external_payment_id],
              );
              await tx.query(
                `UPDATE payment_attempts SET status = 'refunded'
                 WHERE site_id = $1 AND external_payment_id = $2 AND status = 'succeeded'`,
                [resolved.site_id, resolved.external_payment_id],
              );
            }
            return resolved;
          });
          deps.decisionContexts.invalidateAccount(row.site_id, row.sibling_account_id);
          return { ok: true, candidate: refundView(row), ledger_marked_refunded: resolution === 'executed' };
        },
      );

      // -- evidence export ---------------------------------------------------------------------
      api.get<{ Querystring: { site_id: string; payment_id: string; format?: 'json' | 'html' } }>(
        '/ce3-export',
        {
          schema: {
            querystring: {
              type: 'object',
              required: ['site_id', 'payment_id'],
              properties: {
                site_id: { type: 'string' },
                payment_id: { type: 'string', minLength: 1, maxLength: 200 },
                format: { type: 'string', enum: ['json', 'html'], default: 'json' },
              },
            },
          },
        },
        async (request, reply) => {
          const op = await requireOperator(request);
          const site = await requireSite(op, request.query.site_id);
          const bundle = await db.read((tx) => buildCe3Bundle(tx, site.id, request.query.payment_id));
          if (bundle === null) throw new HttpError(404, 'payment_not_found', 'no evidence is on record for this payment_id');
          if (request.query.format !== 'html') return bundle;
          return reply
            .header('content-security-policy', REPORT_CSP)
            .header('x-frame-options', 'DENY')
            .header('referrer-policy', 'no-referrer')
            .type('text/html; charset=utf-8')
            .send(renderCe3Html(bundle, { name: site.name, domain: site.domain }));
        },
      );

      // -- sites and rules ------------------------------------------------------------------------
      api.get('/sites', async (request) => {
        const op = await requireOperator(request);
        const rows = await db.read(async (tx) => {
          const result = await tx.query<SiteRow & { active_keys: number }>(
            `SELECT ${SITE_COLUMNS},
                    (SELECT count(*)::integer FROM api_keys k WHERE k.site_id = sites.id AND k.revoked_at IS NULL) AS active_keys
             FROM sites
             WHERE workspace_id = $1::uuid
             ORDER BY created_at`,
            [op.workspaceId],
          );
          return result.rows;
        });
        return { sites: rows.map((row) => ({ ...siteView(row), active_keys: row.active_keys })) };
      });

      api.post<{ Body: { name: string; domain: string; default_mode?: 'shadow' | 'enforce' } }>(
        '/sites',
        {
          schema: {
            body: {
              type: 'object',
              required: ['name', 'domain'],
              properties: {
                name: { type: 'string', minLength: 1, maxLength: 120 },
                domain: { type: 'string', minLength: 3, maxLength: 300 },
                default_mode: { type: 'string', enum: ['shadow', 'enforce'] },
              },
            },
          },
        },
        async (request, reply) => {
          const op = await requireOperator(request, 'admin');
          const name = request.body.name.trim();
          const domain = normalizeDomain(request.body.domain);
          if (name.length === 0) throw new HttpError(400, 'invalid_request', 'name is required');
          if (domain === null) throw new HttpError(400, 'invalid_domain', 'domain must be a host name such as shop.example');
          const signingSecret = generateWorkerSigningSecret();
          const row = await db.write(async (tx) => {
            const { rows: taken } = await tx.query(
              'SELECT 1 FROM sites WHERE workspace_id = $1::uuid AND lower(domain) = $2 LIMIT 1',
              [op.workspaceId, domain],
            );
            if (taken.length > 0) throw new HttpError(409, 'domain_taken', 'this workspace already has a site for that domain');
            const { rows } = await tx.query<SiteRow>(
              `INSERT INTO sites (workspace_id, name, domain, public_site_key, worker_signing_secret, default_mode)
               VALUES ($1::uuid, $2, $3, $4, $5, $6)
               RETURNING ${SITE_COLUMNS}`,
              [op.workspaceId, name, domain, generatePublicSiteKey(), signingSecret, request.body.default_mode ?? 'shadow'],
            );
            return rows[0]!;
          }, 'sites');
          await invalidate('config');
          reply.code(201);
          // The signing secret is shown here and on the onboarding screen of an admin.
          return { site: { ...siteView(row), active_keys: 0 }, worker_signing_secret: signingSecret };
        },
      );

      interface RulesPatch {
        default_mode?: string;
        holdout_pct?: number;
        poison_holdout_pct?: number;
        actions?: Record<string, unknown>;
        dispute_fee_cents?: number;
        ratio_penalty_cents?: number;
        auto_refund_max_cents?: number;
        custom_cname_domain?: string | null;
        webhook_url?: string | null;
        webhook_secret?: string | null;
        rotate_webhook_secret?: boolean;
      }

      api.patch<{ Params: { id: string }; Body: RulesPatch }>(
        '/sites/:id/rules',
        {
          schema: {
            body: {
              type: 'object',
              properties: {
                default_mode: { type: 'string' },
                holdout_pct: { type: 'number' },
                poison_holdout_pct: { type: 'number' },
                actions: { type: 'object', additionalProperties: true },
                dispute_fee_cents: { type: 'integer', minimum: 0, maximum: 10_000_000 },
                ratio_penalty_cents: { type: 'integer', minimum: 0, maximum: 10_000_000 },
                auto_refund_max_cents: { type: 'integer', minimum: 0, maximum: 100_000_000 },
                custom_cname_domain: { type: 'string', nullable: true, maxLength: 300 },
                webhook_url: { type: 'string', nullable: true, maxLength: 2000 },
                webhook_secret: { type: 'string', nullable: true, minLength: 16, maxLength: 200 },
                rotate_webhook_secret: { type: 'boolean' },
              },
            },
          },
        },
        async (request) => {
          const op = await requireOperator(request, 'admin');
          const site = await requireSite(op, request.params.id);
          const body = request.body ?? {};

          const defaultMode = body.default_mode === undefined ? undefined : validateMode(body.default_mode, 'default_mode');
          const holdout = body.holdout_pct === undefined ? undefined : validateHoldout(body.holdout_pct, 'holdout_pct');
          const actionPatch = validateActionRules(body.actions);
          let cname: string | null | undefined;
          if (body.custom_cname_domain !== undefined) {
            cname = body.custom_cname_domain === null || body.custom_cname_domain.trim() === '' ? null : normalizeDomain(body.custom_cname_domain);
            if (body.custom_cname_domain !== null && body.custom_cname_domain.trim() !== '' && cname === null) {
              throw new HttpError(400, 'invalid_domain', 'custom_cname_domain must be a host name such as id.shop.example');
            }
            if (cname !== null && (cname === 'checkoutdoorman.com' || cname.endsWith('.checkoutdoorman.com'))) {
              throw new HttpError(400, 'invalid_domain', 'custom_cname_domain must be a host name of your own site');
            }
          }
          let webhookUrl: string | null | undefined;
          if (body.webhook_url !== undefined) {
            webhookUrl = body.webhook_url === null || body.webhook_url.trim() === '' ? null : body.webhook_url.trim();
            if (webhookUrl !== null) {
              let parsed: URL | null = null;
              try {
                parsed = new URL(webhookUrl);
              } catch {
                parsed = null;
              }
              if (parsed === null || parsed.username !== '' || parsed.password !== '' || !isWebhookTargetAllowed(webhookUrl, allowPrivateWebhookTargets)) {
                throw new HttpError(400, 'invalid_webhook_url', 'webhook_url must be a public https:// URL without credentials');
              }
            }
          }
          let newWebhookSecret: string | null | undefined;
          if (body.rotate_webhook_secret === true) newWebhookSecret = generateWebhookSecret();
          else if (body.webhook_secret !== undefined) newWebhookSecret = body.webhook_secret;

          const row = await db.write(async (tx) => {
            const currentRow = await loadSiteRow(tx, op, site.id, true);
            const config: Record<string, unknown> = { ...(currentRow.rules_config ?? {}) };

            if (holdout !== undefined) config.holdout_pct = holdout;
            if (Object.keys(actionPatch).length > 0) {
              const existing = config.actions && typeof config.actions === 'object' && !Array.isArray(config.actions)
                ? { ...(config.actions as Record<string, Record<string, unknown>>) }
                : {};
              for (const [action, rule] of Object.entries(actionPatch)) {
                const merged: Record<string, unknown> = { ...(existing[action] ?? {}) };
                if (rule.mode === null) delete merged.mode;
                else if (rule.mode !== undefined) merged.mode = rule.mode;
                if (rule.holdout_pct === null) delete merged.holdout_pct;
                else if (rule.holdout_pct !== undefined) merged.holdout_pct = rule.holdout_pct;
                if (Object.keys(merged).length === 0) delete existing[action];
                else existing[action] = merged;
              }
              config.actions = existing;
            }
            let collectorMode = currentRow.collector_mode;
            if (cname !== undefined) {
              if (cname === null) {
                delete config.custom_cname_domain;
                collectorMode = 'first_party_proxy';
              } else {
                // A collector host name belongs to one site only, across all workspaces.
                const { rows: taken } = await tx.query(
                  `SELECT 1 FROM sites
                   WHERE id <> $1::uuid
                     AND (lower(rules_config ->> 'custom_cname_domain') = $2 OR lower(domain) = $2)
                   LIMIT 1`,
                  [site.id, cname],
                );
                if (taken.length > 0) throw new HttpError(409, 'domain_taken', 'this host name is already registered');
                config.custom_cname_domain = cname;
                collectorMode = 'cname';
              }
            }
            const { rows } = await tx.query<SiteRow>(
              `UPDATE sites
               SET default_mode = COALESCE($3, default_mode),
                   dispute_fee_cents = COALESCE($4, dispute_fee_cents),
                   ratio_penalty_cents = COALESCE($5, ratio_penalty_cents),
                   auto_refund_max_cents = COALESCE($6, auto_refund_max_cents),
                   rules_config = $7::jsonb,
                   collector_mode = $8,
                   webhook_url = CASE WHEN $9::boolean THEN $10 ELSE webhook_url END,
                   webhook_secret = CASE WHEN $11::boolean THEN $12 ELSE webhook_secret END
               WHERE id = $1::uuid AND workspace_id = $2::uuid
               RETURNING ${SITE_COLUMNS}`,
              [
                site.id,
                op.workspaceId,
                defaultMode ?? null,
                body.dispute_fee_cents ?? null,
                body.ratio_penalty_cents ?? null,
                body.auto_refund_max_cents ?? null,
                JSON.stringify(config),
                collectorMode,
                webhookUrl !== undefined,
                webhookUrl ?? null,
                newWebhookSecret !== undefined,
                newWebhookSecret ?? null,
              ],
            );
            return rows[0]!;
          }, 'sites');
          await invalidate('config');
          return {
            ok: true,
            site: siteView(row),
            // Returned once, when the console generated it.
            ...(body.rotate_webhook_secret === true ? { webhook_secret: newWebhookSecret } : {}),
          };
        },
      );

      // -- simulator ------------------------------------------------------------------------------
      api.post<{ Body: { site_id: string; window_days: number; candidate_rules?: Record<string, unknown> } }>(
        '/simulate',
        {
          schema: {
            body: {
              type: 'object',
              required: ['site_id', 'window_days'],
              properties: {
                site_id: { type: 'string' },
                window_days: { type: 'integer', enum: [7, 30, 60] },
                candidate_rules: { type: 'object', additionalProperties: true },
              },
            },
          },
        },
        async (request) => {
          const startMs = performance.now();
          const op = await requireOperator(request, 'analyst');
          const site = await requireSite(op, request.body.site_id);
          const raw = request.body.candidate_rules ?? {};
          const candidate: CandidateRules = { actions: validateActionRules(raw.actions) };
          if (raw.default_mode !== undefined) candidate.default_mode = validateMode(raw.default_mode, 'candidate_rules.default_mode');
          if (raw.holdout_pct !== undefined) candidate.holdout_pct = validateHoldout(raw.holdout_pct, 'candidate_rules.holdout_pct');
          const result = await db.read(async (tx) => runSimulation(tx, await loadSiteRow(tx, op, site.id), request.body.window_days, candidate));
          return { ...result, took_ms: Math.round(performance.now() - startMs) };
        },
      );

      // -- API keys -----------------------------------------------------------------------------------
      interface KeyRow {
        id: string;
        name: string;
        key_prefix: string;
        scopes: string[];
        last_used_at: Date | null;
        revoked_at: Date | null;
        created_at: Date;
      }
      const KEY_COLUMNS = 'id, name, key_prefix, scopes, last_used_at, revoked_at, created_at';
      const keyView = (row: KeyRow): Record<string, unknown> => ({
        id: row.id,
        name: row.name,
        key_prefix: row.key_prefix,
        kind: row.scopes.length === 1 && row.scopes[0] === 'mcp:read' ? 'mcp' : 'server',
        scopes: row.scopes,
        last_used_at: iso(row.last_used_at),
        revoked_at: iso(row.revoked_at),
        created_at: iso(row.created_at),
      });

      api.get<{ Params: { id: string } }>('/sites/:id/keys', async (request) => {
        const op = await requireOperator(request);
        const site = await requireSite(op, request.params.id);
        const rows = await db.read(async (tx) => {
          const result = await tx.query<KeyRow>(
            `SELECT ${KEY_COLUMNS} FROM api_keys WHERE site_id = $1 ORDER BY revoked_at IS NOT NULL, created_at DESC LIMIT 200`,
            [site.id],
          );
          return result.rows;
        });
        return { site_id: site.id, keys: rows.map(keyView) };
      });

      api.post<{ Params: { id: string }; Body: { name: string; kind?: ApiKeyKind; type?: ApiKeyKind; scopes?: string[] } }>(
        '/sites/:id/keys',
        {
          schema: {
            body: {
              type: 'object',
              required: ['name'],
              properties: {
                name: { type: 'string', minLength: 1, maxLength: 120 },
                kind: { type: 'string', enum: ['server', 'mcp'] },
                type: { type: 'string', enum: ['server', 'mcp'] },
                scopes: { type: 'array', maxItems: 8, items: { type: 'string', maxLength: 40 } },
              },
            },
          },
        },
        async (request, reply) => {
          const op = await requireOperator(request, 'admin');
          const site = await requireSite(op, request.params.id);
          const scopes = request.body.scopes;
          const wantsMcp = scopes !== undefined && scopes.length === 1 && scopes[0] === 'mcp:read';
          const kind: ApiKeyKind = request.body.kind ?? request.body.type ?? (wantsMcp ? 'mcp' : 'server');
          const key = generateApiKey(kind);
          if (scopes !== undefined) {
            // A narrower server key is fine; a key can never mix read-only MCP access with write scopes.
            const allowed: ReadonlySet<string> = new Set(kind === 'mcp' ? MCP_KEY_SCOPES : SERVER_KEY_SCOPES);
            if (scopes.length === 0 || scopes.some((scope) => !allowed.has(scope))) {
              throw new HttpError(400, 'invalid_scopes', `a ${kind} key accepts these scopes: ${[...allowed].join(', ')}`);
            }
            key.scopes = [...new Set(scopes)];
          }
          const row = await db.write(async (tx) => {
            const { rows } = await tx.query<KeyRow>(
              `INSERT INTO api_keys (site_id, name, key_prefix, key_sha256, scopes)
               VALUES ($1, $2, $3, $4, $5::text[])
               RETURNING ${KEY_COLUMNS}`,
              [site.id, request.body.name.trim(), key.prefix, key.sha256, key.scopes],
            );
            return rows[0]!;
          }, 'api_keys');
          await invalidate('config');
          reply.code(201);
          // Only the SHA-256 is stored: this response is the one time the secret exists in clear.
          return { key: keyView(row), secret: key.secret };
        },
      );

      api.delete<{ Params: { id: string; keyId: string } }>('/sites/:id/keys/:keyId', async (request) => {
        const op = await requireOperator(request, 'admin');
        const site = await requireSite(op, request.params.id);
        const keyId = requireUuid(request.params.keyId, 'keyId');
        const row = await db.write(async (tx) => {
          const { rows } = await tx.query<KeyRow>(
            `UPDATE api_keys SET revoked_at = now()
             WHERE id = $1::uuid AND site_id = $2 AND revoked_at IS NULL
             RETURNING ${KEY_COLUMNS}`,
            [keyId, site.id],
          );
          return rows[0] ?? null;
        }, 'api_keys');
        if (row === null) throw new HttpError(404, 'key_not_found', 'no active key with this id in the site');
        await invalidate('config');
        return { ok: true, key: keyView(row) };
      });

      // -- onboarding ------------------------------------------------------------------------------------
      api.get<{ Params: { id: string } }>('/sites/:id/onboarding', async (request) => {
        const op = await requireOperator(request);
        const site = await requireSite(op, request.params.id);
        const mayReadSecrets = ROLE_RANK[op.role] >= ROLE_RANK.admin;
        let sdkIntegrity: string | undefined;
        const sriPath = options.sdkSriPath ?? defaultSdkSriPath();
        if (sriPath !== null) {
          try {
            const manifest = JSON.parse(readFileSync(sriPath, 'utf8')) as { integrity?: unknown };
            if (typeof manifest.integrity === 'string') sdkIntegrity = manifest.integrity;
          } catch {
            sdkIntegrity = undefined;
          }
        }
        const proxyToken =
          mayReadSecrets && site.workerSigningSecret
            ? deriveStaticProxyToken(site.workerSigningSecret, site.publicSiteKey)
            : undefined;
        const snippets = integrationSnippets({
          sitePublicKey: site.publicSiteKey,
          ...(options.edgeOrigin ? { upstream: options.edgeOrigin } : {}),
          ...(sdkIntegrity ? { sdkIntegrity } : {}),
          ...(proxyToken ? { proxyToken } : {}),
        }).map((snippet) => ({
          id: snippet.id,
          title: snippet.title,
          filename: snippet.filename,
          language: snippet.language,
          code: snippet.code,
          secret_hint: snippet.secretHint,
        }));
        const scriptTag = snippets.find((snippet) => snippet.id === 'script-tag');
        const customCname = customCnameOf(site.rulesConfig as Record<string, unknown>);
        return {
          site_id: site.id,
          public_site_key: site.publicSiteKey,
          collector_mode: site.collectorMode,
          script_tag: scriptTag?.code ?? null,
          sdk_integrity: sdkIntegrity ?? null,
          snippets: [
            ...snippets,
            {
              id: 'node-sdk',
              title: 'Node.js server SDK',
              filename: NODE_SDK_SNIPPET_FILE,
              language: 'javascript',
              code: renderNodeSdkSnippet(apiBaseUrl),
              secret_hint: 'Store the server key in the DOORMAN_SECRET_KEY environment variable; create one on the Keys screen.',
            },
          ],
          // Without the admin role the Nginx entry is absent: its config embeds a token derived from the secret.
          secrets_visible: mayReadSecrets,
          worker_signing_secret: mayReadSecrets ? site.workerSigningSecret : null,
          proxy_token: proxyToken ?? null,
          cname:
            customCname === null
              ? null
              : { domain: customCname, target: cnameTarget, dns_record: `${customCname}. CNAME ${cnameTarget}.` },
        };
      });

      // -- live verification ---------------------------------------------------------------------------
      api.post<{ Params: { id: string } }>('/sites/:id/verify-live', async (request) => {
        const startMs = performance.now();
        const op = await requireOperator(request);
        const site = await requireSite(op, request.params.id);
        const stats = await db.read(async (tx) => {
          const sessions = await tx.query<Record<string, string | Date | null>>(
            `SELECT count(*) AS total,
                    count(*) FILTER (WHERE page_opened_at > now() - interval '15 minutes') AS last_15m,
                    count(*) FILTER (WHERE completeness = 'complete') AS complete,
                    count(*) FILTER (WHERE completeness = 'boot_only') AS boot_only,
                    count(*) FILTER (WHERE completeness = 'partial_downgrade') AS partial_downgrade,
                    count(*) FILTER (WHERE challenge_passed) AS challenge_passed,
                    count(*) FILTER (WHERE challenge_passed = false) AS challenge_failed,
                    count(*) FILTER (WHERE ja4 IS NOT NULL) AS with_ja4,
                    count(*) FILTER (WHERE env_signals -> 'collector' ->> 'proxySig' = 'valid') AS sig_valid,
                    count(*) FILTER (WHERE env_signals -> 'collector' ->> 'proxySig' IN ('invalid', 'stale', 'no_secret')) AS sig_bad,
                    count(*) FILTER (WHERE env_signals -> 'collector' ->> 'ipSource' = 'socket') AS ip_from_socket,
                    count(*) FILTER (WHERE env_signals -> 'collector' ->> 'cookieRoundTrip' = 'true'
                                        OR env_signals -> 'collector' ->> 'cookiePresentAtBoot' = 'true') AS cookie_ok,
                    count(*) FILTER (WHERE env_signals -> 'collector' ->> 'cookieRoundTrip' = 'false'
                                       AND env_signals -> 'collector' ->> 'cookiePresentAtBoot' = 'false') AS cookie_lost,
                    count(DISTINCT client_ip) AS distinct_ips,
                    max(page_opened_at) AS last_session_at
             FROM (SELECT * FROM browser_sessions
                   WHERE site_id = $1 AND page_opened_at > now() - interval '24 hours'
                   LIMIT 20000) s`,
            [site.id],
          );
          const topIp = await tx.query<{ ip: string; sessions: string; host: string | null }>(
            `SELECT host(client_ip) AS ip, count(*) AS sessions, max(env_signals -> 'collector' ->> 'requestHost') AS host
             FROM (SELECT client_ip, env_signals FROM browser_sessions
                   WHERE site_id = $1 AND page_opened_at > now() - interval '24 hours'
                   LIMIT 20000) s
             GROUP BY client_ip ORDER BY count(*) DESC LIMIT 1`,
            [site.id],
          );
          const decisions = await tx.query<{ total: string; last_at: Date | null }>(
            `SELECT count(*) AS total, max(created_at) AS last_at
             FROM telemetry_events
             WHERE site_id = $1 AND created_at > now() - interval '24 hours' AND verdict IS NOT NULL`,
            [site.id],
          );
          const keys = await tx.query<{ active: string; last_used_at: Date | null }>(
            `SELECT count(*) AS active, max(last_used_at) AS last_used_at
             FROM api_keys WHERE site_id = $1 AND revoked_at IS NULL AND NOT (scopes = ARRAY['mcp:read'])`,
            [site.id],
          );
          const outbox = await tx.query<{ status: string; n: string }>(
            `SELECT webhook_status AS status, count(*) AS n
             FROM events_outbox
             WHERE site_id = $1 AND created_at > now() - interval '7 days'
             GROUP BY webhook_status`,
            [site.id],
          );
          return { sessions: sessions.rows[0]!, topIp: topIp.rows[0] ?? null, decisions: decisions.rows[0]!, keys: keys.rows[0]!, outbox: outbox.rows };
        });

        type CheckStatus = 'pass' | 'warn' | 'fail' | 'skipped';
        const checks: { id: string; status: CheckStatus; code: string; detail: string }[] = [];
        const check = (id: string, status: CheckStatus, code: string, detail: string): void => {
          checks.push({ id, status, code, detail });
        };
        const s = stats.sessions;
        const total = num(s.total as string);
        const complete = num(s.complete as string);
        const partial = num(s.partial_downgrade as string);

        if (total === 0) {
          check('collector', 'fail', 'NO_BROWSER_SESSIONS', 'no browser session reached the collector in the last 24 hours: the script tag or the /_dm/* route is not live');
        } else if (num(s.last_15m as string) === 0) {
          check('collector', 'warn', 'COLLECTOR_QUIET', `${total} sessions in the last 24 hours but none in the last 15 minutes`);
        } else {
          check('collector', 'pass', 'COLLECTOR_LIVE', `${num(s.last_15m as string)} sessions in the last 15 minutes, ${total} in 24 hours`);
        }

        if (total === 0) {
          check('telemetry', 'skipped', 'NO_BROWSER_SESSIONS', 'no session to inspect');
        } else {
          const share = complete / total;
          const detail = `${complete} of ${total} sessions delivered complete hardware telemetry, ${partial} were downgraded, ${num(s.boot_only as string)} never sent it`;
          if (share >= 0.7) check('telemetry', 'pass', 'TELEMETRY_HEALTHY', detail);
          else if (share >= 0.3) check('telemetry', 'warn', 'TELEMETRY_PARTIAL', `${detail}: check that POST /_dm/v1/telemetry is proxied`);
          else check('telemetry', 'fail', 'TELEMETRY_MISSING', `${detail}: POST /_dm/v1/telemetry does not reach the collector`);
        }

        if (total === 0) {
          check('cookie', 'skipped', 'NO_BROWSER_SESSIONS', 'no session to inspect');
        } else if (num(s.cookie_lost as string) > num(s.cookie_ok as string)) {
          check('cookie', 'fail', 'COOKIE_NOT_PERSISTED', 'most browsers do not send __Host-dm_id back: the proxy must pass Set-Cookie through unchanged and the page must be served over HTTPS');
        } else {
          check('cookie', 'pass', 'COOKIE_OK', `${num(s.cookie_ok as string)} sessions returned the first-party cookie`);
        }

        const top = stats.topIp;
        if (total < 10 || top === null) {
          check('client_ip', 'skipped', 'NOT_ENOUGH_SESSIONS', 'at least 10 sessions are needed to judge the visitor addresses');
        } else if (num(top.sessions) / total > 0.8 && num(s.sig_valid as string) === 0) {
          check('client_ip', 'fail', 'PROXY_IP_SELF_LINK', `${num(top.sessions)} of ${total} sessions arrive from ${top.ip} without a valid proxy signature: the first-party proxy forwards its own address instead of the visitor's`);
        } else {
          check('client_ip', 'pass', 'CLIENT_IP_DIVERSE', `${num(s.distinct_ips as string)} distinct visitor addresses across ${total} sessions`);
        }

        if (total === 0) {
          check('proxy_signature', 'skipped', 'NO_BROWSER_SESSIONS', 'no session to inspect');
        } else if (num(s.sig_bad as string) > 0) {
          check('proxy_signature', 'fail', 'PROXY_SIGNATURE_INVALID', `${num(s.sig_bad as string)} sessions carried an invalid or stale X-Doorman-Proxy-Sig: check the signing secret and the proxy clock`);
        } else if (num(s.sig_valid as string) > 0) {
          check('proxy_signature', 'pass', 'PROXY_SIGNATURE_VALID', `${num(s.sig_valid as string)} sessions were signed by the first-party proxy`);
        } else if (site.collectorMode === 'first_party_proxy' && num(s.ip_from_socket as string) > 0) {
          check('proxy_signature', 'warn', 'PROXY_SIGNATURE_ABSENT', 'no session carried X-Doorman-Proxy-Sig: required behind a first-party proxy, fine for a direct or CNAME setup');
        } else {
          check('proxy_signature', 'pass', 'PROXY_SIGNATURE_NOT_NEEDED', 'sessions arrive through the edge directly');
        }

        const activeKeys = num(stats.keys.active);
        const decisionCount = num(stats.decisions.total);
        if (activeKeys === 0) {
          check('server_api', 'fail', 'NO_ACTIVE_SERVER_KEY', 'the site has no active server key: create one on the Keys screen');
        } else if (decisionCount === 0) {
          check('server_api', 'warn', 'NO_RECENT_DECISIONS', 'no /v1/decide call was recorded in the last 24 hours');
        } else {
          check('server_api', 'pass', 'DECISIONS_FLOWING', `${decisionCount} decisions in the last 24 hours`);
        }

        const outbox = Object.fromEntries(stats.outbox.map((row) => [row.status, num(row.n)]));
        if (!site.webhookUrl) {
          check('webhook', 'warn', 'WEBHOOK_NOT_CONFIGURED', 'no webhook URL: ring.poisoned and refund recommendations are available through GET /v1/events only');
        } else if ((outbox.failed_permanent ?? 0) > 0) {
          check('webhook', 'fail', 'WEBHOOK_FAILING', `${outbox.failed_permanent} events could not be delivered in the last 7 days`);
        } else {
          check('webhook', 'pass', 'WEBHOOK_OK', `${outbox.delivered ?? 0} events delivered in the last 7 days, ${outbox.pending ?? 0} pending`);
        }

        const customCname = customCnameOf(site.rulesConfig as Record<string, unknown>);
        if (customCname !== null) {
          try {
            const answers = (await resolveDns(customCname)).map((answer) => answer.toLowerCase().replace(/\.$/, ''));
            if (answers.includes(cnameTarget)) {
              check('cname', 'pass', 'CNAME_POINTS_TO_EDGE', `${customCname} is a CNAME of ${cnameTarget}`);
            } else if (answers.length > 0) {
              check('cname', 'warn', 'CNAME_OTHER_TARGET', `${customCname} resolves, but not as a CNAME of ${cnameTarget}`);
            } else {
              check('cname', 'fail', 'CNAME_NOT_RESOLVING', `${customCname} has no DNS record yet`);
            }
          } catch {
            check('cname', 'fail', 'CNAME_NOT_RESOLVING', `${customCname} does not resolve: add the record "${customCname}. CNAME ${cnameTarget}."`);
          }
        }

        return {
          ok: !checks.some((entry) => entry.status === 'fail'),
          site: {
            id: site.id,
            domain: site.domain,
            public_site_key: site.publicSiteKey,
            collector_mode: site.collectorMode,
            default_mode: site.defaultMode,
            webhook_configured: site.webhookUrl !== null,
            proxy_signing_secret_configured: site.workerSigningSecret !== null,
          },
          checks,
          telemetry_health: {
            window_hours: 24,
            sessions: total,
            sessions_last_15m: num(s.last_15m as string),
            complete,
            boot_only: num(s.boot_only as string),
            partial_downgrade: partial,
            challenge_passed: num(s.challenge_passed as string),
            challenge_failed: num(s.challenge_failed as string),
            with_ja4: num(s.with_ja4 as string),
            distinct_ips: num(s.distinct_ips as string),
            last_session_at: iso(s.last_session_at as Date | null),
            collector_host: top?.host ?? null,
          },
          decisions_24h: decisionCount,
          last_decision_at: iso(stats.decisions.last_at),
          last_key_use_at: iso(stats.keys.last_used_at),
          outbox_7d: outbox,
          took_ms: Math.round(performance.now() - startMs),
        };
      });

      // -- outbox inspector ------------------------------------------------------------------------------
      api.get<{ Params: { id: string }; Querystring: { status?: string; before_cursor?: number; limit?: number } }>(
        '/sites/:id/outbox',
        {
          schema: {
            querystring: {
              type: 'object',
              properties: {
                status: { type: 'string', enum: ['all', 'pending', 'delivered', 'failed_permanent', 'skipped_no_url'] },
                before_cursor: { type: 'integer', minimum: 1 },
                limit: { type: 'integer', minimum: 1, maximum: 200, default: 50 },
              },
            },
          },
        },
        async (request) => {
          const op = await requireOperator(request);
          const site = await requireSite(op, request.params.id);
          const status = request.query.status ?? 'all';
          const limit = request.query.limit ?? 50;
          const rows = await db.read(async (tx) => {
            const result = await tx.query<{
              cursor_id: string;
              event_id: string;
              event_type: string;
              payload: Record<string, unknown>;
              webhook_status: string;
              attempts: number;
              next_attempt_at: Date;
              delivered_at: Date | null;
              last_error: string | null;
              created_at: Date;
            }>(
              `SELECT cursor_id, event_id, event_type, payload, webhook_status, attempts, next_attempt_at, delivered_at,
                      last_error, created_at
               FROM events_outbox
               WHERE site_id = $1 AND ($2 = 'all' OR webhook_status = $2)
                 AND ($3::bigint IS NULL OR cursor_id < $3::bigint)
               ORDER BY cursor_id DESC
               LIMIT $4`,
              [site.id, status, request.query.before_cursor ?? null, limit],
            );
            return result.rows;
          });
          return {
            site_id: site.id,
            status,
            events: rows.map((row) => ({
              cursor: Number(row.cursor_id),
              event_id: row.event_id,
              type: row.event_type,
              payload: row.payload,
              webhook_status: row.webhook_status,
              attempts: row.attempts,
              next_attempt_at: iso(row.next_attempt_at),
              delivered_at: iso(row.delivered_at),
              last_error: row.last_error,
              created_at: iso(row.created_at),
            })),
            next_before_cursor: rows.length === limit ? Number(rows[rows.length - 1]!.cursor_id) : null,
          };
        },
      );

      api.post<{ Params: { id: string; cursor: string } }>('/sites/:id/outbox/:cursor/retry', async (request) => {
        const op = await requireOperator(request, 'admin');
        const site = await requireSite(op, request.params.id);
        if (!ENTITY_ID_PATTERN.test(request.params.cursor)) throw new HttpError(400, 'invalid_request', 'cursor must be a positive integer');
        if (!site.webhookUrl) throw new HttpError(409, 'webhook_not_configured', 'set a webhook URL before retrying a delivery');
        const retried = await db.write(async (tx) => {
          const { rowCount } = await tx.query(
            `UPDATE events_outbox
             SET webhook_status = 'pending', attempts = 0, next_attempt_at = now(), last_error = NULL
             WHERE site_id = $1 AND cursor_id = $2::bigint AND webhook_status IN ('failed_permanent', 'skipped_no_url')`,
            [site.id, request.params.cursor],
          );
          return rowCount ?? 0;
        });
        if (retried === 0) throw new HttpError(404, 'event_not_retryable', 'no undelivered event with this cursor in the site');
        return { ok: true, cursor: Number(request.params.cursor), webhook_status: 'pending' };
      });

      // -- site summary for the home screen ---------------------------------------------------------------
      api.get<{ Params: { id: string } }>('/sites/:id/summary', async (request) => {
        const op = await requireOperator(request);
        const site = await requireSite(op, request.params.id);
        return db.read(async (tx) => {
          const verdicts = await tx.query<{ verdict: string; is_shadow: boolean; n: string }>(
            `SELECT t.verdict, t.is_shadow, count(*) AS n
             FROM (SELECT verdict, is_shadow FROM telemetry_events
                   WHERE site_id = $1 AND created_at > now() - interval '24 hours' AND verdict IS NOT NULL
                   ORDER BY created_at DESC LIMIT ${SIMULATOR_ROW_LIMIT}) t
             GROUP BY t.verdict, t.is_shadow`,
            [site.id],
          );
          const counters = await tx.query<{ poisoned: string; hubs: string; refunds: string; refund_cents: string | null; failed_webhooks: string }>(
            `SELECT (SELECT count(DISTINCT entity_id) FROM poison_records
                     WHERE site_id = $1 AND active AND (expires_at IS NULL OR expires_at > now())) AS poisoned,
                    (SELECT count(*) FROM entities WHERE site_id = $1 AND quarantine_hub) AS hubs,
                    (SELECT count(*) FROM preemptive_refund_candidates WHERE site_id = $1 AND status = 'open') AS refunds,
                    (SELECT sum(amount_cents) FROM preemptive_refund_candidates WHERE site_id = $1 AND status = 'open') AS refund_cents,
                    (SELECT count(*) FROM events_outbox
                     WHERE site_id = $1 AND webhook_status = 'failed_permanent' AND created_at > now() - interval '7 days') AS failed_webhooks`,
            [site.id],
          );
          const c = counters.rows[0]!;
          return {
            site_id: site.id,
            default_mode: site.defaultMode,
            decisions_24h: verdicts.rows.map((row) => ({ verdict: row.verdict, is_shadow: row.is_shadow, count: num(row.n) })),
            poisoned_entities: num(c.poisoned),
            quarantined_hubs: num(c.hubs),
            open_refund_candidates: num(c.refunds),
            open_refund_cents: num(c.refund_cents),
            failed_webhooks_7d: num(c.failed_webhooks),
          };
        });
      });
    },
    { prefix: '/api/console' },
  );

  return handle;
}
