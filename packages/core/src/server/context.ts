import type { FastifyRequest } from 'fastify';
import type { Pool } from 'pg';
import type { IpLookupResult } from '../../../ip-intel/src/reader.ts';
import type { HardwareTaxonomyResult } from '../engine/index.ts';
import type {
  AuthSiteCache,
  CachedApiKeyAndSite,
  CachedBrowserSession,
  CollectorDiagnostics,
  DecisionContextCache,
  PicassoCache,
  PrecomputedSessionEval,
  SessionCache,
  SessionIpInfo,
} from './caches.ts';
import type { ContextRow } from './decide-sql.ts';
import { resolveClientNetwork } from './edge-headers.ts';
import type { ClientNetwork, EdgeTrustOptions } from './edge-headers.ts';
import type { TelemetryBuffer } from './telemetry-buffer.ts';
import { HttpError } from './util.ts';

/** The part of the IP index reader the server relies on. */
export interface IpIntelLike {
  lookup(ip: string): IpLookupResult | null;
  reloadIfChanged(): boolean;
  readonly usingMmap: boolean;
}

export type ApiScope = 'decide' | 'payments' | 'feedback' | 'events' | 'import' | 'ce3';

/** Everything the route handlers share. */
export interface ServerDeps {
  pool: Pool;
  auth: AuthSiteCache;
  sessions: SessionCache;
  /** Short-lived L1 cache of the database context of recent decisions. */
  decisionContexts: DecisionContextCache<ContextRow>;
  picasso: PicassoCache;
  telemetry: TelemetryBuffer;
  ipReader: IpIntelLike | null;
  edgeTrust: EdgeTrustOptions;
  /** Lifetime of a browser session handle in the database. */
  sessionTtlMs: number;
  /** Lifetime of a sealed token. */
  sealedTokenTtlMs: number;
  logError: (context: string, err: unknown) => void;
}

/**
 * Authenticates `Authorization: Bearer dm_sk_...` and checks the key's scope.
 * Resolves synchronously from the L1 cache; only a cache miss returns a promise.
 */
export function requireApiKey(
  deps: ServerDeps,
  request: FastifyRequest,
  scope: ApiScope | null,
): CachedApiKeyAndSite | Promise<CachedApiKeyAndSite> {
  const header = request.headers.authorization;
  if (typeof header !== 'string' || header.length < 8 || header.slice(0, 7).toLowerCase() !== 'bearer ') {
    throw new HttpError(401, 'missing_api_key', 'Authorization: Bearer dm_sk_... is required');
  }
  const check = (entry: CachedApiKeyAndSite | null): CachedApiKeyAndSite => {
    if (entry === null) throw new HttpError(401, 'invalid_api_key', 'unknown or revoked API key');
    if (scope !== null && !entry.scopes.has(scope)) {
      throw new HttpError(403, 'insufficient_scope', `this API key lacks the "${scope}" scope`);
    }
    return entry;
  };
  const found = deps.auth.authenticate(header.slice(7).trim());
  return found instanceof Promise ? found.then(check) : check(found);
}

/** True when the request was delivered over the Unix domain socket listener. */
export function arrivedOnUnixSocket(request: FastifyRequest): boolean {
  const socket = request.raw.socket;
  return socket.remoteAddress === undefined && socket.remotePort === undefined;
}

export function clientNetworkOf(
  deps: ServerDeps,
  request: FastifyRequest,
  site: { publicSiteKey: string; workerSigningSecret: string | null } | null,
  nowMs: number,
): ClientNetwork {
  return resolveClientNetwork(
    { headers: request.headers, ip: request.ip, viaUnixSocket: arrivedOnUnixSocket(request) },
    site,
    deps.edgeTrust,
    nowMs,
  );
}

export function toSessionIpInfo(result: IpLookupResult): SessionIpInfo {
  return {
    ip: result.ip,
    country: result.country,
    asn: result.asn,
    flags: result.flags,
    isHosting: result.isHosting,
    isVpn: result.isVpn,
    isProxy: result.isProxy,
    isTor: result.isTor,
    isRelay: result.isRelay,
    isMobileCgnat: result.isMobileCgnat,
    isCorroborationEligibleSubnet: result.isCorroborationEligibleSubnet,
    subnetKey: result.subnetKey,
  };
}

/** `v4:a.b.c.0/24` -> `a.b.c.0/24`, the text form of a `cidr` value. */
export function subnetKeyToCidr(subnetKey: string | null | undefined): string | null {
  if (!subnetKey) return null;
  const at = subnetKey.indexOf(':');
  return at === 2 ? subnetKey.slice(3) : subnetKey;
}

/** What Wave 1 stores in `browser_sessions.precomputed_eval`. */
export interface StoredSessionEval {
  taxonomy: HardwareTaxonomyResult | null;
  fp_entity_key: string | null;
  fp_corroborated_by: 'cookie' | 'eligible_ip_subnet' | null;
  eval: PrecomputedSessionEval | null;
}

interface SessionRow {
  session_token: string;
  site_id: string;
  cookie_id: string | null;
  bound_account_id: string | null;
  actions_count: number;
  max_actions: number;
  challenge_id: string | null;
  challenge_nonce: string;
  challenge_passed: boolean | null;
  completeness: 'boot_only' | 'complete' | 'partial_downgrade';
  ja4: string | null;
  h2_fp: string | null;
  tcp_syn_os: string | null;
  user_agent: string | null;
  client_ip: string;
  env_signals: { collector?: CollectorDiagnostics } | null;
  precomputed_eval: StoredSessionEval | null;
  sealed_token_issued: boolean;
  page_opened_at: Date;
  telemetry_at: Date | null;
  expires_at: Date;
}

const DEFAULT_COLLECTOR: CollectorDiagnostics = {
  ipSource: 'socket',
  proxySig: 'absent',
  edgeTrusted: false,
  socketIp: null,
  originHost: null,
  requestHost: null,
  cookiePresentAtBoot: false,
  cookieRoundTrip: null,
};

/**
 * Returns the session behind an `ev_...` handle: from the L1 cache, else from
 * `browser_sessions` (after a restart or an eviction), re-populating the
 * cache. Null when unknown or expired.
 */
export async function loadSession(
  deps: ServerDeps,
  sessionToken: string,
  nowMs: number,
): Promise<CachedBrowserSession | null> {
  const cached = deps.sessions.get(sessionToken, nowMs);
  if (cached !== undefined) return cached;
  const { rows } = await deps.pool.query<SessionRow>(
    {
      name: 'dm_session_load',
      text: `SELECT session_token, site_id, cookie_id, bound_account_id, actions_count, max_actions, challenge_id,
                    challenge_nonce, challenge_passed, completeness, ja4, h2_fp, tcp_syn_os, user_agent,
                    host(client_ip) AS client_ip, env_signals, precomputed_eval, sealed_token_issued,
                    page_opened_at, telemetry_at, expires_at
             FROM browser_sessions
             WHERE session_token = $1 AND expires_at > now()`,
      values: [sessionToken],
    },
  );
  const row = rows[0];
  if (!row) return null;
  const lookup = deps.ipReader?.lookup(row.client_ip) ?? null;
  const stored = row.precomputed_eval;
  const session: CachedBrowserSession = {
    sessionToken: row.session_token,
    siteId: row.site_id,
    cookieId: row.cookie_id,
    boundAccountId: row.bound_account_id,
    actionsCount: row.actions_count,
    maxActions: row.max_actions,
    challengeId: row.challenge_id,
    challengeNonce: row.challenge_nonce,
    challengePassed: row.challenge_passed,
    completeness: row.completeness,
    taxonomy: stored?.taxonomy ?? null,
    fpEntityKey: stored?.fp_entity_key ?? null,
    fpCorroboratedBy: stored?.fp_corroborated_by ?? null,
    clientIp: row.client_ip,
    ipInfo: lookup ? toSessionIpInfo(lookup) : null,
    ja4: row.ja4,
    h2Fp: row.h2_fp,
    tcpSynOs: row.tcp_syn_os,
    userAgent: row.user_agent,
    pageOpenedAtMs: row.page_opened_at.getTime(),
    telemetryAtMs: row.telemetry_at ? row.telemetry_at.getTime() : null,
    expiresAtMs: row.expires_at.getTime(),
    sealedTokenIssued: row.sealed_token_issued,
    precomputed: stored?.eval ?? null,
    collector: { ...DEFAULT_COLLECTOR, ...(row.env_signals?.collector ?? {}) },
    persistedActionsCount: row.actions_count,
  };
  deps.sessions.set(session, nowMs);
  return session;
}
