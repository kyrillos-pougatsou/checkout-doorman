import { createHmac } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import { deriveSiteAeadKey } from '../engine/index.ts';
import type { DoormanAction, HardwareTaxonomyResult, SessionCompleteness } from '../engine/index.ts';
import { errorMessage, sha256Hex } from './util.ts';

// ---------------------------------------------------------------------------
// Site configuration
// ---------------------------------------------------------------------------

/** Shape of `sites.rules_config`; every field is optional. */
export interface SiteRulesConfig {
  /** Per-action overrides of the site default mode and holdout share. */
  actions?: Record<string, { mode?: 'shadow' | 'enforce'; holdout_pct?: number }>;
  /** Holdout share (0..1) for soft incentive rules without a per-action value. */
  holdout_pct?: number;
  /** Incentive decisions per day allowed for one high-collision device bucket. */
  bucket_incentive_budget?: number;
  paywall_meter_limit?: number;
  team_seat_limit?: number;
  /** Overrides the secret from which the sealed-token key is derived. */
  sealed_token_secret?: string;
}

export interface CachedSite {
  id: string;
  workspaceId: string;
  name: string;
  domain: string;
  publicSiteKey: string;
  collectorMode: 'first_party_proxy' | 'cname';
  workerSigningSecret: string | null;
  webhookUrl: string | null;
  webhookSecret: string | null;
  defaultMode: 'shadow' | 'enforce';
  disputeFeeCents: number;
  ratioPenaltyCents: number;
  defaultPDispute: number;
  autoRefundMaxCents: number;
  failOpenPolicy: Record<string, unknown>;
  rulesConfig: SiteRulesConfig;
  /** Shared with the merchant SDK over the authenticated API. */
  sealedTokenSecret: string;
  /** AES-256-GCM key of the site's sealed tokens, derived once per load. */
  aeadKey: Buffer;
}

export interface CachedApiKeyAndSite {
  keyId: string;
  keySha256Hex: string;
  scopes: ReadonlySet<string>;
  site: CachedSite;
}

export function resolveMode(site: CachedSite, action: DoormanAction): 'shadow' | 'enforce' {
  const override = site.rulesConfig.actions?.[action]?.mode;
  return override === 'shadow' || override === 'enforce' ? override : site.defaultMode;
}

export function resolveHoldoutPct(site: CachedSite, action: DoormanAction): number {
  const value = site.rulesConfig.actions?.[action]?.holdout_pct ?? site.rulesConfig.holdout_pct ?? 0;
  return typeof value === 'number' && value > 0 ? Math.min(value, 1) : 0;
}

/** Per-site secret for sealed tokens: `rules_config` override, else derived from the master key. */
export function sealedTokenSecretFor(masterKey: string, siteId: string, rules: SiteRulesConfig): string {
  const override = rules.sealed_token_secret;
  if (typeof override === 'string' && override.length >= 16) return override;
  return createHmac('sha256', masterKey).update(`dm-sealed-token-v1:${siteId}`).digest('hex');
}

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
  dispute_fee_cents: number;
  ratio_penalty_cents: number;
  default_p_dispute: string;
  auto_refund_max_cents: number;
  fail_open_policy: Record<string, unknown> | null;
  rules_config: SiteRulesConfig | null;
}

interface KeyRow {
  id: string;
  site_id: string;
  key_sha256_hex: string;
  scopes: string[];
}

const SITE_COLUMNS = `id, workspace_id, name, domain, public_site_key, collector_mode, worker_signing_secret,
  webhook_url, webhook_secret, default_mode, dispute_fee_cents, ratio_penalty_cents, default_p_dispute,
  auto_refund_max_cents, fail_open_policy, rules_config`;

const KEY_COLUMNS = `id, site_id, encode(key_sha256, 'hex') AS key_sha256_hex, scopes`;

export const CONFIG_CHANGED_CHANNEL = 'doorman_config_changed';

export interface AuthSiteCacheOptions {
  /** Master secret from which per-site sealed-token secrets are derived. */
  masterKey: string;
  /** Background reload period (default 5 s). */
  refreshIntervalMs?: number;
  /** Period of the batched `api_keys.last_used_at` write (default 30 s). */
  lastUsedFlushIntervalMs?: number;
  /** Hold a `LISTEN doorman_config_changed` connection for instant invalidation (default true). */
  listen?: boolean;
  onError?: (context: string, err: unknown) => void;
}

const NEGATIVE_TTL_MS = 5_000;
const NEGATIVE_MAX = 10_000;

/**
 * L1 cache of API keys and site configuration. The request path only does a
 * SHA-256 and a `Map` lookup; the tables are reloaded in the background every
 * few seconds and immediately on `NOTIFY doorman_config_changed`. Key usage
 * is recorded in memory and written in one batched statement, never while a
 * request waits.
 */
export class AuthSiteCache {
  private readonly pool: Pool;
  private readonly masterKey: string;
  private readonly refreshIntervalMs: number;
  private readonly lastUsedFlushIntervalMs: number;
  private readonly listenEnabled: boolean;
  private readonly onError: (context: string, err: unknown) => void;

  private keysBySha = new Map<string, CachedApiKeyAndSite>();
  private sitesByPublicKey = new Map<string, CachedSite>();
  private sitesById = new Map<string, CachedSite>();
  /** Unknown key hashes / site keys, so repeated bad credentials cost no query. */
  private readonly negative = new Map<string, number>();
  private readonly usedKeyIds = new Set<string>();

  private refreshTimer: NodeJS.Timeout | null = null;
  private flushTimer: NodeJS.Timeout | null = null;
  private refreshInFlight: Promise<void> | null = null;
  private listenClient: PoolClient | null = null;
  private listenRetryTimer: NodeJS.Timeout | null = null;
  private stopped = false;
  /** Epoch ms of the last successful full reload. */
  lastRefreshAtMs = 0;

  constructor(pool: Pool, options: AuthSiteCacheOptions) {
    this.pool = pool;
    this.masterKey = options.masterKey;
    this.refreshIntervalMs = options.refreshIntervalMs ?? 5_000;
    this.lastUsedFlushIntervalMs = options.lastUsedFlushIntervalMs ?? 30_000;
    this.listenEnabled = options.listen !== false;
    this.onError = options.onError ?? (() => undefined);
  }

  /** Loads the cache once and starts the background refresh, flush and listener. */
  async start(): Promise<void> {
    this.stopped = false;
    await this.refresh();
    this.refreshTimer = setInterval(() => {
      this.refresh().catch((err: unknown) => this.onError('config refresh', err));
    }, this.refreshIntervalMs);
    this.refreshTimer.unref();
    this.flushTimer = setInterval(() => {
      this.flushLastUsed().catch((err: unknown) => this.onError('last_used flush', err));
    }, this.lastUsedFlushIntervalMs);
    this.flushTimer.unref();
    if (this.listenEnabled) void this.startListening();
  }

  async stop(): Promise<void> {
    this.stopped = true;
    if (this.refreshTimer) clearInterval(this.refreshTimer);
    if (this.flushTimer) clearInterval(this.flushTimer);
    if (this.listenRetryTimer) clearTimeout(this.listenRetryTimer);
    this.refreshTimer = this.flushTimer = this.listenRetryTimer = null;
    const client = this.listenClient;
    this.listenClient = null;
    if (client) {
      client.removeAllListeners('notification');
      client.removeAllListeners('error');
      // A listening session is not reused: drop the connection.
      client.release(true);
    }
    await this.flushLastUsed().catch((err: unknown) => this.onError('last_used flush', err));
  }

  private toSite(row: SiteRow): CachedSite {
    const rulesConfig = row.rules_config ?? {};
    const sealedTokenSecret = sealedTokenSecretFor(this.masterKey, row.id, rulesConfig);
    return {
      id: row.id,
      workspaceId: row.workspace_id,
      name: row.name,
      domain: row.domain,
      publicSiteKey: row.public_site_key,
      collectorMode: row.collector_mode,
      workerSigningSecret: row.worker_signing_secret,
      webhookUrl: row.webhook_url,
      webhookSecret: row.webhook_secret,
      defaultMode: row.default_mode,
      disputeFeeCents: row.dispute_fee_cents,
      ratioPenaltyCents: row.ratio_penalty_cents,
      defaultPDispute: Number(row.default_p_dispute),
      autoRefundMaxCents: row.auto_refund_max_cents,
      failOpenPolicy: row.fail_open_policy ?? {},
      rulesConfig,
      sealedTokenSecret,
      aeadKey: deriveSiteAeadKey(sealedTokenSecret),
    };
  }

  /** Reloads every site and live API key. Concurrent calls share one reload. */
  refresh(): Promise<void> {
    if (this.refreshInFlight) return this.refreshInFlight;
    const run = (async () => {
      const [sites, keys] = await Promise.all([
        this.pool.query<SiteRow>(`SELECT ${SITE_COLUMNS} FROM sites`),
        this.pool.query<KeyRow>(`SELECT ${KEY_COLUMNS} FROM api_keys WHERE revoked_at IS NULL`),
      ]);
      const sitesById = new Map<string, CachedSite>();
      const sitesByPublicKey = new Map<string, CachedSite>();
      for (const row of sites.rows) {
        const site = this.toSite(row);
        sitesById.set(site.id, site);
        sitesByPublicKey.set(site.publicSiteKey, site);
      }
      const keysBySha = new Map<string, CachedApiKeyAndSite>();
      for (const row of keys.rows) {
        const site = sitesById.get(row.site_id);
        if (!site) continue;
        keysBySha.set(row.key_sha256_hex, {
          keyId: row.id,
          keySha256Hex: row.key_sha256_hex,
          scopes: new Set(row.scopes),
          site,
        });
      }
      this.sitesById = sitesById;
      this.sitesByPublicKey = sitesByPublicKey;
      this.keysBySha = keysBySha;
      this.negative.clear();
      this.lastRefreshAtMs = Date.now();
    })();
    this.refreshInFlight = run.finally(() => {
      this.refreshInFlight = null;
    });
    return this.refreshInFlight;
  }

  private isNegative(cacheKey: string): boolean {
    const until = this.negative.get(cacheKey);
    if (until === undefined) return false;
    if (until > Date.now()) return true;
    this.negative.delete(cacheKey);
    return false;
  }

  private rememberNegative(cacheKey: string): void {
    if (this.negative.size >= NEGATIVE_MAX) this.negative.clear();
    this.negative.set(cacheKey, Date.now() + NEGATIVE_TTL_MS);
  }

  /**
   * Resolves a `dm_sk_...` secret. Synchronous on a cache hit; a miss falls
   * back to one database lookup (a key created seconds ago) and is cached
   * either way.
   */
  authenticate(secretKey: string): CachedApiKeyAndSite | null | Promise<CachedApiKeyAndSite | null> {
    const hash = sha256Hex(secretKey);
    const hit = this.keysBySha.get(hash);
    if (hit !== undefined) {
      this.usedKeyIds.add(hit.keyId);
      return hit;
    }
    if (this.isNegative(`k:${hash}`)) return null;
    return this.loadKey(hash);
  }

  private async loadKey(hash: string): Promise<CachedApiKeyAndSite | null> {
    const { rows } = await this.pool.query<KeyRow>(
      `SELECT ${KEY_COLUMNS} FROM api_keys WHERE key_sha256 = decode($1, 'hex') AND revoked_at IS NULL`,
      [hash],
    );
    const row = rows[0];
    const site = row ? (this.sitesById.get(row.site_id) ?? (await this.loadSite('id', row.site_id))) : null;
    if (!row || !site) {
      this.rememberNegative(`k:${hash}`);
      return null;
    }
    const entry: CachedApiKeyAndSite = {
      keyId: row.id,
      keySha256Hex: row.key_sha256_hex,
      scopes: new Set(row.scopes),
      site,
    };
    this.keysBySha.set(hash, entry);
    this.usedKeyIds.add(entry.keyId);
    return entry;
  }

  /** Resolves a browser-visible `dm_pk_...` key. Synchronous on a cache hit. */
  siteByPublicKey(publicSiteKey: string): CachedSite | null | Promise<CachedSite | null> {
    const hit = this.sitesByPublicKey.get(publicSiteKey);
    if (hit !== undefined) return hit;
    if (this.isNegative(`p:${publicSiteKey}`)) return null;
    return this.loadSite('public_site_key', publicSiteKey);
  }

  siteById(siteId: string): CachedSite | null {
    return this.sitesById.get(siteId) ?? null;
  }

  private async loadSite(column: 'id' | 'public_site_key', value: string): Promise<CachedSite | null> {
    const { rows } = await this.pool.query<SiteRow>(
      `SELECT ${SITE_COLUMNS} FROM sites WHERE ${column === 'id' ? 'id = $1::uuid' : 'public_site_key = $1'}`,
      [value],
    );
    const row = rows[0];
    if (!row) {
      if (column === 'public_site_key') this.rememberNegative(`p:${value}`);
      return null;
    }
    const site = this.toSite(row);
    this.sitesById.set(site.id, site);
    this.sitesByPublicKey.set(site.publicSiteKey, site);
    return site;
  }

  /** Number of keys whose `last_used_at` is waiting for the next batched write. */
  get pendingLastUsed(): number {
    return this.usedKeyIds.size;
  }

  /** Writes `last_used_at` for every key used since the previous flush, in one statement. */
  async flushLastUsed(): Promise<number> {
    if (this.usedKeyIds.size === 0) return 0;
    const ids = [...this.usedKeyIds];
    this.usedKeyIds.clear();
    try {
      await this.pool.query('UPDATE api_keys SET last_used_at = now() WHERE id = ANY($1::uuid[])', [ids]);
    } catch (err) {
      for (const id of ids) this.usedKeyIds.add(id);
      throw err;
    }
    return ids.length;
  }

  private async startListening(): Promise<void> {
    if (this.stopped || this.listenClient) return;
    try {
      const client = await this.pool.connect();
      if (this.stopped) {
        client.release();
        return;
      }
      this.listenClient = client;
      const drop = (err?: unknown) => {
        if (this.listenClient !== client) return;
        this.listenClient = null;
        client.removeAllListeners('notification');
        client.removeAllListeners('error');
        client.release(true);
        if (err) this.onError('config listener', err);
        this.scheduleListenRetry();
      };
      client.on('error', drop);
      client.on('notification', (message) => {
        if (message.channel !== CONFIG_CHANGED_CHANNEL) return;
        this.refresh().catch((err: unknown) => this.onError('config refresh', err));
      });
      await client.query(`LISTEN ${CONFIG_CHANGED_CHANNEL}`);
    } catch (err) {
      this.onError('config listener', errorMessage(err));
      this.scheduleListenRetry();
    }
  }

  private scheduleListenRetry(): void {
    if (this.stopped || this.listenRetryTimer) return;
    this.listenRetryTimer = setTimeout(() => {
      this.listenRetryTimer = null;
      void this.startListening();
    }, 2_000);
    this.listenRetryTimer.unref();
  }
}

// ---------------------------------------------------------------------------
// Hot browser sessions
// ---------------------------------------------------------------------------

/** Network context captured when the session was opened. */
export interface SessionIpInfo {
  ip: string;
  country: string;
  asn: number;
  flags: number;
  isHosting: boolean;
  isVpn: boolean;
  isProxy: boolean;
  isTor: boolean;
  isRelay: boolean;
  isMobileCgnat: boolean;
  isCorroborationEligibleSubnet: boolean;
  /** `v4:a.b.c.0/24` or `v6:x:x:x::/48`. */
  subnetKey: string;
}

/** How the collector request reached the service; used by the integration verifier. */
export interface CollectorDiagnostics {
  ipSource: 'signed_proxy' | 'edge' | 'socket';
  proxySig: 'valid' | 'invalid' | 'stale' | 'absent' | 'no_secret';
  edgeTrusted: boolean;
  /** Peer address of the TCP connection that delivered the Wave 0 request. */
  socketIp: string | null;
  originHost: string | null;
  requestHost: string | null;
  cookiePresentAtBoot: boolean;
  /** Whether Wave 1 carried the cookie issued or seen in Wave 0. */
  cookieRoundTrip: boolean | null;
}

/** Outcome of the Wave 1 evaluation, reused by every later decision in the session. */
export interface PrecomputedSessionEval {
  envClean: boolean;
  graphClean: boolean;
  fastAllow: boolean;
  poisonHits: number;
  evaluatedAtMs: number;
}

export interface CachedBrowserSession {
  sessionToken: string;
  siteId: string;
  cookieId: string | null;
  boundAccountId: string | null;
  actionsCount: number;
  maxActions: number;
  challengeId: string | null;
  challengeNonce: string;
  challengePassed: boolean | null;
  completeness: Exclude<SessionCompleteness, 'no_data'>;
  /**
   * Wave 1 classification. Stored exactly as the engine returned it, so any
   * extra fields it carries for the rules (integrity probes, device region)
   * survive caching and the round trip through `precomputed_eval`.
   */
  taxonomy: HardwareTaxonomyResult | null;
  /** Graph key of the device node, null when the device may not be linked by fingerprint. */
  fpEntityKey: string | null;
  fpCorroboratedBy: 'cookie' | 'eligible_ip_subnet' | null;
  clientIp: string;
  ipInfo: SessionIpInfo | null;
  ja4: string | null;
  h2Fp: string | null;
  tcpSynOs: string | null;
  userAgent: string | null;
  pageOpenedAtMs: number;
  telemetryAtMs: number | null;
  expiresAtMs: number;
  sealedTokenIssued: boolean;
  precomputed: PrecomputedSessionEval | null;
  collector: CollectorDiagnostics;
  /** Value of `actions_count` last written to the database. */
  persistedActionsCount?: number;
  /** Account and time of the last device observation written for this session. */
  observedAccountId?: string | null;
  observedAtMs?: number;
}

export interface SessionCacheOptions {
  /** Maximum entries before the least recently used one is evicted (default 20 000). */
  maxEntries?: number;
  /** Lifetime of an entry since it was last written (default 15 min). */
  ttlMs?: number;
}

/**
 * L1 cache of Wave 0 / Wave 1 browser sessions with their pre-computed
 * taxonomy and evaluation, so a decision never re-reads `browser_sessions`.
 * A `Map` in insertion order doubles as the LRU list.
 */
export class SessionCache {
  readonly maxEntries: number;
  readonly ttlMs: number;
  private readonly entries = new Map<string, { session: CachedBrowserSession; cachedAtMs: number }>();

  constructor(options: SessionCacheOptions = {}) {
    this.maxEntries = options.maxEntries ?? 20_000;
    this.ttlMs = options.ttlMs ?? 15 * 60_000;
  }

  get size(): number {
    return this.entries.size;
  }

  get(sessionToken: string, nowMs: number = Date.now()): CachedBrowserSession | undefined {
    const entry = this.entries.get(sessionToken);
    if (entry === undefined) return undefined;
    if (nowMs - entry.cachedAtMs > this.ttlMs || entry.session.expiresAtMs <= nowMs) {
      this.entries.delete(sessionToken);
      return undefined;
    }
    // Re-insert to mark as most recently used.
    this.entries.delete(sessionToken);
    this.entries.set(sessionToken, entry);
    return entry.session;
  }

  set(session: CachedBrowserSession, nowMs: number = Date.now()): void {
    this.entries.delete(session.sessionToken);
    this.entries.set(session.sessionToken, { session, cachedAtMs: nowMs });
    while (this.entries.size > this.maxEntries) {
      const oldest = this.entries.keys().next().value;
      if (oldest === undefined) break;
      this.entries.delete(oldest);
    }
  }

  delete(sessionToken: string): boolean {
    return this.entries.delete(sessionToken);
  }

  clear(): void {
    this.entries.clear();
  }
}

// ---------------------------------------------------------------------------
// Decision contexts
// ---------------------------------------------------------------------------

export interface DecisionContextCacheOptions {
  /** How long a context row is trusted (default 3 s; 0 disables the cache). */
  ttlMs?: number;
  /** Maximum entries (default 20 000). */
  maxEntries?: number;
}

/**
 * L1 cache of the database context of recent `/v1/decide` requests, keyed by
 * everything the context read depends on.
 *
 * A row is trusted for a few seconds only, and every write this process makes
 * that could change it — a payment attempt, feedback, an import, new graph
 * edges — invalidates it at once, per account or wholesale. What remains is
 * the same bounded staleness the API key and site caches have, and it never
 * applies to quota counters or incentive claims, which always go to the
 * database.
 */
export class DecisionContextCache<V> {
  readonly ttlMs: number;
  readonly maxEntries: number;
  private readonly entries = new Map<string, { value: V; atMs: number; tick: number; accountKey: string | null }>();
  /** Tick of the latest invalidation per account; pruned together with expired entries. */
  private readonly accountTicks = new Map<string, number>();
  private clearedTick = 0;
  private tick = 0;
  hits = 0;
  misses = 0;

  constructor(options: DecisionContextCacheOptions = {}) {
    this.ttlMs = options.ttlMs ?? 3_000;
    this.maxEntries = options.maxEntries ?? 20_000;
  }

  get size(): number {
    return this.entries.size;
  }

  /**
   * Marks the start of a database read whose result may be cached. Passing the
   * mark to `set` keeps a read that overlapped an invalidation out of the cache.
   */
  beginRead(): number {
    return this.tick;
  }

  get(signature: string, nowMs: number): V | undefined {
    const entry = this.entries.get(signature);
    if (entry !== undefined) {
      if (!this.invalidatedSince(entry.tick, entry.accountKey) && nowMs - entry.atMs <= this.ttlMs) {
        this.hits += 1;
        return entry.value;
      }
      this.entries.delete(signature);
    }
    this.misses += 1;
    return undefined;
  }

  private invalidatedSince(tick: number, accountKey: string | null): boolean {
    return this.clearedTick > tick || (accountKey !== null && (this.accountTicks.get(accountKey) ?? 0) > tick);
  }

  /** Caches a row read after `readMark`, unless something invalidated it in the meantime. */
  set(signature: string, accountKey: string | null, value: V, nowMs: number, readMark: number): void {
    if (this.ttlMs <= 0 || this.invalidatedSince(readMark, accountKey)) return;
    this.entries.delete(signature);
    this.entries.set(signature, { value, atMs: nowMs, tick: readMark, accountKey });
    if (this.entries.size > this.maxEntries) {
      const oldest = this.entries.keys().next().value;
      if (oldest !== undefined) this.entries.delete(oldest);
    }
  }

  /** Drops every cached context of one account, e.g. after a payment attempt. */
  invalidateAccount(siteId: string, accountId: string): void {
    if (this.accountTicks.size >= this.maxEntries) {
      // Forgetting invalidations is only safe together with the entries they guard.
      this.clear();
    }
    this.accountTicks.set(DecisionContextCache.accountKey(siteId, accountId), (this.tick += 1));
  }

  /** Drops everything, e.g. after feedback that may have poisoned a ring. */
  clear(): void {
    this.entries.clear();
    this.accountTicks.clear();
    this.clearedTick = this.tick += 1;
  }

  static accountKey(siteId: string, accountId: string): string {
    return `${siteId}\u0001${accountId}`;
  }
}

// ---------------------------------------------------------------------------
// Render challenges
// ---------------------------------------------------------------------------

export interface CachedPicassoChallenge {
  id: string;
  variant: string;
  seed: number;
  params: Record<string, unknown>;
}

interface TrustedHashes {
  hashes: Set<string>;
  loadedAtMs: number;
}

const CHALLENGE_REFRESH_MS = 60_000;
const TRUSTED_TTL_MS = 30_000;
const TRUSTED_MAX_PAIRS = 5_000;

/** Active render challenges and the trusted answers per `gpu_class x challenge`. */
export class PicassoCache {
  private readonly pool: Pool;
  private challenges: CachedPicassoChallenge[] = [];
  private challengesLoadedAtMs = 0;
  private challengesInFlight: Promise<void> | null = null;
  private readonly trusted = new Map<string, TrustedHashes>();

  constructor(pool: Pool) {
    this.pool = pool;
  }

  async refreshChallenges(): Promise<void> {
    const { rows } = await this.pool.query<{
      challenge_id: string;
      shader_variant: string;
      seed: string;
      params: Record<string, unknown>;
    }>('SELECT challenge_id, shader_variant, seed, params FROM picasso_challenges WHERE active ORDER BY challenge_id');
    this.challenges = rows.map((row) => ({
      id: row.challenge_id,
      variant: row.shader_variant,
      seed: Number(row.seed),
      params: row.params,
    }));
    this.challengesLoadedAtMs = Date.now();
  }

  /** A uniformly random active challenge, served from memory. */
  pickChallenge(): CachedPicassoChallenge | null {
    if (Date.now() - this.challengesLoadedAtMs > CHALLENGE_REFRESH_MS && !this.challengesInFlight) {
      this.challengesInFlight = this.refreshChallenges()
        .catch(() => undefined)
        .finally(() => {
          this.challengesInFlight = null;
        });
    }
    const pool = this.challenges;
    if (pool.length === 0) return null;
    return pool[Math.floor(Math.random() * pool.length)]!;
  }

  /** Trusted answers of one `gpu_class x challenge` pair, cached for 30 s. */
  async trustedHashes(gpuClass: string, challengeId: string): Promise<ReadonlySet<string>> {
    const cacheKey = `${gpuClass}\u0000${challengeId}`;
    const hit = this.trusted.get(cacheKey);
    if (hit && Date.now() - hit.loadedAtMs < TRUSTED_TTL_MS) return hit.hashes;
    const { rows } = await this.pool.query<{ response_hash: string }>(
      `SELECT response_hash FROM picasso_reference_hashes
       WHERE gpu_class = $1 AND challenge_id = $2 AND trusted`,
      [gpuClass, challengeId],
    );
    if (this.trusted.size >= TRUSTED_MAX_PAIRS) this.trusted.clear();
    const hashes = new Set(rows.map((row) => row.response_hash));
    this.trusted.set(cacheKey, { hashes, loadedAtMs: Date.now() });
    return hashes;
  }

  /** Adds a freshly promoted answer without waiting for the next reload. */
  noteTrusted(gpuClass: string, challengeId: string, responseHash: string): void {
    const hit = this.trusted.get(`${gpuClass}\u0000${challengeId}`);
    if (hit) hit.hashes.add(responseHash);
  }
}
