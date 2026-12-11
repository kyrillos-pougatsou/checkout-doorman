import { performance } from 'node:perf_hooks';
import type { FastifyInstance } from 'fastify';
import { classifyHardwareTelemetry, decideAction, evaluatePicassoAnswer, mintSealedToken } from '../engine/index.ts';
import type { HardwareTaxonomyResult, HardwareTelemetryInput } from '../engine/index.ts';
import type { CachedBrowserSession, CachedSite, CollectorDiagnostics, PrecomputedSessionEval } from './caches.ts';
import { clientNetworkOf, loadSession, subnetKeyToCidr, toSessionIpInfo } from './context.ts';
import type { ServerDeps, StoredSessionEval } from './context.ts';
import {
  HttpError,
  buildSetCookie,
  elapsedUs,
  headerValue,
  isValidCookieId,
  isValidSessionToken,
  newCookieId,
  newSessionToken,
  randomHex,
  readDoormanCookie,
} from './util.ts';

const LATENCY_HEADER = 'x-doorman-latency-us';

/** Observations of one answer needed before it is trusted while a pair has no reference yet. */
const PICASSO_LEARNING_PROMOTE_OBS = 3;
/**
 * Observations needed once a pair already has trusted answers. A driver or
 * browser update legitimately changes the rendered output; without late
 * promotion every such visitor would fail the challenge forever.
 */
const PICASSO_LATE_PROMOTE_OBS = 20;

const RESPONSE_HASH_PATTERN = /^[A-Za-z0-9_-]{8,128}$/;

const sessionBodySchema = {
  type: 'object',
  required: ['site_key'],
  properties: {
    site_key: { type: 'string', minLength: 8, maxLength: 128 },
    existing_cookie_hint: { type: 'string', maxLength: 128 },
  },
} as const;

const sessionResponseSchema = {
  200: {
    type: 'object',
    properties: {
      session_token: { type: 'string' },
      challenge: {
        type: 'object',
        nullable: true,
        properties: {
          id: { type: 'string' },
          variant: { type: 'string' },
          seed: { type: 'number' },
          params: { type: 'object', additionalProperties: true },
          nonce: { type: 'string' },
        },
      },
    },
  },
} as const;

const telemetryBodySchema = {
  type: 'object',
  required: ['site_key', 'session_token', 'telemetry'],
  properties: {
    site_key: { type: 'string', minLength: 8, maxLength: 128 },
    session_token: { type: 'string', minLength: 8, maxLength: 64 },
    challenge_response_hash: { type: 'string', nullable: true, maxLength: 256 },
    completeness: { type: 'string', enum: ['complete', 'partial_downgrade'] },
    telemetry: {
      type: 'object',
      required: ['userAgent'],
      properties: {
        userAgent: { type: 'string', maxLength: 1024 },
        platform: { type: 'string', maxLength: 128 },
        gpuVendor: { type: 'string', maxLength: 256 },
        gpuRenderer: { type: 'string', maxLength: 512 },
        deviceMemoryGb: { type: 'number' },
        hardwareConcurrency: { type: 'number' },
        screenWidth: { type: 'number' },
        screenHeight: { type: 'number' },
        devicePixelRatio: { type: 'number' },
        colorDepth: { type: 'number' },
        intlTimezone: { type: 'string', maxLength: 64 },
        intlLocale: { type: 'string', maxLength: 35 },
        languages: { type: 'array', maxItems: 16, items: { type: 'string', maxLength: 35 } },
        maxTouchPoints: { type: 'number' },
        braveDetected: { type: 'boolean' },
        safariAfpDetected: { type: 'boolean' },
        firefoxRfpDetected: { type: 'boolean' },
        webdriver: { type: 'boolean' },
        cdpDetected: { type: 'boolean' },
        automationGlobals: { type: 'boolean' },
        workerMismatch: { type: 'boolean' },
        oopifViewportMismatch: { type: 'boolean' },
        canvasWebglMismatch: { type: 'boolean' },
        audioHash: { type: 'string', maxLength: 128 },
        fontVectorHash: { type: 'string', maxLength: 128 },
        fpuHash: { type: 'string', maxLength: 128 },
        wasmCpuArch: { type: 'string', enum: ['x86_64', 'arm64', 'unknown'] },
      },
    },
  },
} as const;

const telemetryResponseSchema = {
  200: {
    type: 'object',
    properties: {
      ok: { type: 'boolean' },
      session_token: { type: 'string' },
      sealed_token: { type: 'string' },
    },
  },
} as const;

interface SessionBody {
  site_key: string;
  existing_cookie_hint?: string;
}

interface TelemetryBody {
  site_key: string;
  session_token: string;
  challenge_response_hash?: string | null;
  completeness?: 'complete' | 'partial_downgrade';
  telemetry: HardwareTelemetryInput;
}

function hostOf(value: string | null): string | null {
  if (value === null) return null;
  try {
    return new URL(value.includes('://') ? value : `https://${value}`).host.toLowerCase();
  } catch {
    return null;
  }
}

async function resolveSite(deps: ServerDeps, siteKey: string): Promise<CachedSite> {
  const found = deps.auth.siteByPublicKey(siteKey);
  const site = found instanceof Promise ? await found : found;
  if (site === null) throw new HttpError(404, 'unknown_site_key', 'unknown site_key');
  return site;
}

/**
 * The graph key under which a device may be linked by its fingerprint, or
 * null when it may not be.
 *
 * A dedicated desktop is identified by `fp_stable_hw` alone. A high-collision
 * (or unclassified) device shares that value with a large population, so its
 * node is the fingerprint *within one eligible subnet*: the second anchor is
 * part of the key and two such devices on different networks never meet.
 * On carrier NAT, hosting, VPN or proxy addresses there is no second anchor
 * and the cookie alone carries the identity.
 */
export function deviceGraphKey(
  taxonomy: HardwareTaxonomyResult,
  ipInfo: CachedBrowserSession['ipInfo'],
): { key: string; corroboratedBy: 'cookie' | 'eligible_ip_subnet' } | null {
  if (!taxonomy.fpStableHw) return null;
  if (taxonomy.collisionTier === 'TIER_DEDICATED_DESKTOP') {
    return { key: taxonomy.fpStableHw, corroboratedBy: 'cookie' };
  }
  if (ipInfo?.isCorroborationEligibleSubnet) {
    return { key: `${taxonomy.fpStableHw}@${ipInfo.subnetKey}`, corroboratedBy: 'eligible_ip_subnet' };
  }
  return null;
}

/**
 * Whether the environment family would fire for this session. The engine is
 * asked directly, so Wave 1 and `/v1/decide` can never disagree on what
 * counts as a clean environment.
 */
export function isEnvironmentClean(session: CachedBrowserSession, nowMs: number): boolean {
  const result = decideAction({
    siteId: session.siteId,
    action: 'login',
    mode: 'enforce',
    holdoutPct: 0,
    holdoutSeedKey: session.sessionToken,
    nowMs,
    sessionCompleteness: session.completeness,
    cookieId: session.cookieId,
    picassoPassed: session.challengePassed,
    taxonomy: session.taxonomy,
    tcpSynOs: session.tcpSynOs,
    ja4: session.ja4,
    ipInfo: session.ipInfo,
    pageOpenedAtMs: session.pageOpenedAtMs,
  });
  return !result.signalFamilies.includes('ENV');
}

const WAVE1_GRAPH_SQL = `
WITH want AS MATERIALIZED (
    SELECT t.entity_type, t.entity_key, t.tier
    FROM unnest($2::text[], $3::text[], $4::text[]) AS t(entity_type, entity_key, tier)
),
old AS MATERIALIZED (
    SELECT e.id, e.entity_type, e.quarantine_hub,
           (e.staff_allowlisted_at IS NOT NULL
            AND (e.staff_allowlisted_until IS NULL OR e.staff_allowlisted_until > now())) AS allowlisted
    FROM want w
    JOIN entities e ON e.site_id = $1 AND e.entity_type = w.entity_type AND e.entity_key = w.entity_key
),
ins_e AS (
    INSERT INTO entities (site_id, entity_type, entity_key, collision_tier)
    SELECT $1, w.entity_type, w.entity_key, w.tier FROM want w
    ON CONFLICT (site_id, entity_type, entity_key) DO NOTHING
    RETURNING id, entity_type
),
ents AS (
    SELECT id, entity_type FROM ins_e
    UNION ALL
    SELECT id, entity_type FROM old
),
ins_l AS (
    INSERT INTO entity_links
        (site_id, entity_a_id, entity_b_id, link_class, link_type, confidence, corroborated_by, provenance)
    SELECT $1, LEAST(c.id, f.id), GREATEST(c.id, f.id), 'soft', 'fp_stable_hw', $5::numeric, $6,
           jsonb_build_object('source', 'wave1', 'session_token', $7::text)
    FROM ents c, ents f
    WHERE c.entity_type = 'cookie' AND f.entity_type = 'fp_stable_hw'
    ON CONFLICT (site_id, entity_a_id, entity_b_id, link_type) WHERE revoked_at IS NULL
    DO UPDATE SET last_seen_at = now(), obs_count = entity_links.obs_count + 1
    RETURNING id
),
hood AS (
    SELECT o.id AS entity_id FROM old o
    UNION
    SELECT n.entity_id
    FROM old o
    CROSS JOIN LATERAL (
        (SELECT l.entity_b_id AS entity_id, l.link_class
         FROM entity_links l
         WHERE l.site_id = $1 AND l.entity_a_id = o.id AND l.revoked_at IS NULL
         LIMIT 256)
        UNION ALL
        (SELECT l.entity_a_id AS entity_id, l.link_class
         FROM entity_links l
         WHERE l.site_id = $1 AND l.entity_b_id = o.id AND l.revoked_at IS NULL
         LIMIT 256)
    ) n
    WHERE NOT o.quarantine_hub
      AND NOT (o.entity_type = 'fp_stable_hw' AND n.link_class = 'soft')
)
SELECT (SELECT count(*)
        FROM hood h
        WHERE EXISTS (SELECT 1 FROM poison_records p
                      WHERE p.site_id = $1 AND p.entity_id = h.entity_id AND p.active
                        AND (p.expires_at IS NULL OR p.expires_at > now()))
           OR EXISTS (SELECT 1 FROM entities e
                      WHERE e.id = h.entity_id AND (e.auto_top_up_frozen OR e.saved_cards_frozen)))::integer
           AS poison_hits,
       COALESCE((SELECT bool_or(o.quarantine_hub AND NOT o.allowlisted) FROM old o), false) AS hub,
       (SELECT count(*) FROM ins_l)::integer AS linked`;

const PICASSO_UPSERT_SQL = `
INSERT INTO picasso_reference_hashes (gpu_class, challenge_id, response_hash)
VALUES ($1, $2, $3)
ON CONFLICT (gpu_class, challenge_id, response_hash) DO UPDATE SET
    obs_count = picasso_reference_hashes.obs_count + 1,
    last_seen_at = now(),
    trusted = picasso_reference_hashes.trusted OR (picasso_reference_hashes.obs_count + 1 >= $4)
RETURNING trusted`;

function mintFor(
  deps: ServerDeps,
  site: CachedSite,
  session: CachedBrowserSession,
  evaluation: PrecomputedSessionEval,
  nowMs: number,
): string {
  return mintSealedToken(
    {
      v: 1,
      siteId: site.id,
      sessionToken: session.sessionToken,
      cookieId: session.cookieId,
      fastAllow: evaluation.fastAllow,
      envClean: evaluation.envClean,
      graphClean: evaluation.graphClean,
      collisionTier: session.taxonomy?.collisionTier ?? 'UNKNOWN',
      issuedAtMs: nowMs,
      expMs: nowMs + deps.sealedTokenTtlMs,
    },
    site.aeadKey,
  );
}

export function registerCollectorRoutes(app: FastifyInstance, deps: ServerDeps): void {
  // -------------------------------------------------------------------------
  // Wave 0: cookie, session handle, render challenge. Never a verdict.
  // -------------------------------------------------------------------------
  app.post<{ Body: SessionBody }>(
    '/_dm/v1/session',
    { schema: { body: sessionBodySchema, response: sessionResponseSchema } },
    async (request, reply) => {
      const startMs = performance.now();
      const nowMs = Date.now();
      const site = await resolveSite(deps, request.body.site_key);
      const network = clientNetworkOf(deps, request, site, nowMs);

      const presented = readDoormanCookie(request.headers.cookie);
      const cookiePresent = isValidCookieId(presented);
      const cookieId = cookiePresent ? presented : newCookieId();
      if (!cookiePresent) reply.header('set-cookie', buildSetCookie(cookieId));

      deps.ipReader?.reloadIfChanged();
      const lookup = deps.ipReader?.lookup(network.ip) ?? null;
      const ipInfo = lookup ? toSessionIpInfo(lookup) : null;
      const challenge = deps.picasso.pickChallenge();
      const sessionToken = newSessionToken();
      const nonce = randomHex(16);
      const hint = request.body.existing_cookie_hint;

      const collector: CollectorDiagnostics = {
        ipSource: network.ipSource,
        proxySig: network.proxySig,
        edgeTrusted: network.edgeTrusted,
        socketIp: network.socketIp,
        originHost: hostOf(headerValue(request.headers.origin) ?? headerValue(request.headers.referer)),
        requestHost: hostOf(headerValue(request.headers['x-forwarded-host']) ?? headerValue(request.headers.host)),
        cookiePresentAtBoot: cookiePresent,
        cookieRoundTrip: null,
      };
      const session: CachedBrowserSession = {
        sessionToken,
        siteId: site.id,
        cookieId,
        boundAccountId: null,
        actionsCount: 0,
        maxActions: 15,
        challengeId: challenge?.id ?? null,
        challengeNonce: nonce,
        challengePassed: null,
        completeness: 'boot_only',
        taxonomy: null,
        fpEntityKey: null,
        fpCorroboratedBy: null,
        clientIp: network.ip,
        ipInfo,
        ja4: network.ja4,
        h2Fp: network.h2,
        tcpSynOs: network.tcpOs,
        userAgent: headerValue(request.headers['user-agent'])?.slice(0, 1024) ?? null,
        pageOpenedAtMs: nowMs,
        telemetryAtMs: null,
        expiresAtMs: nowMs + deps.sessionTtlMs,
        sealedTokenIssued: false,
        precomputed: null,
        collector,
      };

      await deps.pool.query({
        name: 'dm_session_insert',
        text: `INSERT INTO browser_sessions
                   (session_token, site_id, cookie_id, max_actions, challenge_id, challenge_nonce, completeness,
                    ja4, h2_fp, tcp_syn_os, user_agent, client_ip, ip_subnet, ip_asn, ip_country, ip_flags,
                    ip_corroboration_eligible, env_signals, behavior_signals, page_opened_at, expires_at)
               VALUES ($1, $2, $3, $4, $5, $6, 'boot_only', $7, $8, $9, $10, $11::inet, $12::cidr, $13, $14, $15,
                       $16, $17::jsonb, $18::jsonb, $19, $20)`,
        values: [
          sessionToken,
          site.id,
          cookieId,
          session.maxActions,
          session.challengeId,
          nonce,
          session.ja4,
          session.h2Fp,
          session.tcpSynOs,
          session.userAgent,
          network.ip,
          subnetKeyToCidr(ipInfo?.subnetKey),
          ipInfo?.asn ?? null,
          ipInfo?.country ?? null,
          ipInfo?.flags ?? 0,
          ipInfo?.isCorroborationEligibleSubnet ?? false,
          JSON.stringify({ collector }),
          // The hint is client-controlled: recorded for diagnostics, never adopted as identity.
          JSON.stringify(
            hint === undefined ? {} : { cookie_hint_present: true, cookie_hint_matches: hint === cookieId },
          ),
          new Date(nowMs).toISOString(),
          new Date(session.expiresAtMs).toISOString(),
        ],
      });
      deps.sessions.set(session, nowMs);

      reply.header('cache-control', 'no-store');
      reply.header(LATENCY_HEADER, elapsedUs(startMs));
      return {
        session_token: sessionToken,
        challenge: challenge
          ? { id: challenge.id, variant: challenge.variant, seed: challenge.seed, params: challenge.params, nonce }
          : null,
      };
    },
  );

  // -------------------------------------------------------------------------
  // Wave 1: hardware probes + challenge answer -> pre-computed evaluation and
  // a sealed token of constant length.
  // -------------------------------------------------------------------------
  app.post<{ Body: TelemetryBody }>(
    '/_dm/v1/telemetry',
    { schema: { body: telemetryBodySchema, response: telemetryResponseSchema } },
    async (request, reply) => {
      const startMs = performance.now();
      const nowMs = Date.now();
      const body = request.body;
      const site = await resolveSite(deps, body.site_key);
      if (!isValidSessionToken(body.session_token)) {
        throw new HttpError(400, 'invalid_session_token', 'session_token is malformed');
      }
      const session = await loadSession(deps, body.session_token, nowMs);
      if (session === null || session.siteId !== site.id) {
        throw new HttpError(404, 'unknown_session', 'unknown or expired session_token');
      }
      reply.header('cache-control', 'no-store');

      // Telemetry is accepted once per session. A repeat (a retried request)
      // gets a fresh token for the evaluation already on record and cannot
      // upgrade it.
      if (session.completeness !== 'boot_only' && session.precomputed !== null) {
        reply.header(LATENCY_HEADER, elapsedUs(startMs));
        return {
          ok: true,
          session_token: session.sessionToken,
          sealed_token: mintFor(deps, site, session, session.precomputed, nowMs),
        };
      }

      const telemetry = body.telemetry;
      const taxonomy = classifyHardwareTelemetry(telemetry);
      const completeness = body.completeness === 'partial_downgrade' ? 'partial_downgrade' : 'complete';
      const presentedCookie = readDoormanCookie(request.headers.cookie);

      // -- render challenge ---------------------------------------------------
      const rawHash = body.challenge_response_hash;
      const responseHash = typeof rawHash === 'string' && RESPONSE_HASH_PATTERN.test(rawHash) ? rawHash : null;
      // Privacy browsers randomise canvas output per session; they keep their
      // own reference space so they are never compared with exact renderers.
      const gpuKey =
        taxonomy.privacyBrowserFamily === 'standard'
          ? taxonomy.gpuClass
          : `${taxonomy.gpuClass}#${taxonomy.privacyBrowserFamily}`;
      let challengePassed: boolean | null = null;
      if (session.challengeId !== null) {
        const trusted = await deps.picasso.trustedHashes(gpuKey, session.challengeId);
        const verdict = evaluatePicassoAnswer({
          responseHash,
          trustedHashesForGpuAndChallenge: trusted,
          totalTrustedCountForPair: trusted.size,
        });
        challengePassed = verdict.passed;
        const ip = session.ipInfo;
        // Only ordinary-looking visitors teach the reference table.
        const teaches =
          verdict.shouldRecordObservation &&
          responseHash !== null &&
          telemetry.webdriver !== true &&
          telemetry.automationGlobals !== true &&
          !(ip && (ip.isHosting || ip.isProxy || ip.isTor));
        if (teaches) {
          const promoteAt = trusted.size === 0 ? PICASSO_LEARNING_PROMOTE_OBS : PICASSO_LATE_PROMOTE_OBS;
          const { rows } = await deps.pool.query<{ trusted: boolean }>({
            name: 'dm_picasso_observe',
            text: PICASSO_UPSERT_SQL,
            values: [gpuKey, session.challengeId, responseHash, promoteAt],
          });
          if (rows[0]?.trusted === true && !trusted.has(responseHash)) {
            deps.picasso.noteTrusted(gpuKey, session.challengeId, responseHash);
          }
        }
      }

      // -- graph ----------------------------------------------------------------
      const device = deviceGraphKey(taxonomy, session.ipInfo);
      const types: string[] = [];
      const keys: string[] = [];
      const tiers: (string | null)[] = [];
      if (session.cookieId !== null) {
        types.push('cookie');
        keys.push(session.cookieId);
        tiers.push(null);
      }
      if (device !== null) {
        types.push('fp_stable_hw');
        keys.push(device.key);
        tiers.push(taxonomy.collisionTier);
      }
      let poisonHits = 0;
      let hubDevice = false;
      if (types.length > 0) {
        const { rows } = await deps.pool.query<{ poison_hits: number; hub: boolean }>({
          name: 'dm_wave1_graph',
          text: WAVE1_GRAPH_SQL,
          values: [
            site.id,
            types,
            keys,
            tiers,
            taxonomy.collisionTier === 'TIER_DEDICATED_DESKTOP' ? 0.9 : 0.6,
            device?.corroboratedBy ?? null,
            session.sessionToken,
          ],
        });
        poisonHits = rows[0]?.poison_hits ?? 0;
        hubDevice = rows[0]?.hub ?? false;
      }

      // -- evaluation -----------------------------------------------------------
      session.taxonomy = taxonomy;
      session.completeness = completeness;
      session.challengePassed = challengePassed;
      session.fpEntityKey = device?.key ?? null;
      session.fpCorroboratedBy = device?.corroboratedBy ?? null;
      session.telemetryAtMs = nowMs;
      session.sealedTokenIssued = true;
      session.collector = {
        ...session.collector,
        cookieRoundTrip: presentedCookie !== null && presentedCookie === session.cookieId,
      };
      const envClean = isEnvironmentClean(session, nowMs);
      const graphClean = poisonHits === 0 && !hubDevice;
      const evaluation: PrecomputedSessionEval = {
        envClean,
        graphClean,
        fastAllow: envClean && graphClean && challengePassed !== false && completeness === 'complete',
        poisonHits,
        evaluatedAtMs: nowMs,
      };
      session.precomputed = evaluation;

      const stored: StoredSessionEval = {
        taxonomy,
        fp_entity_key: session.fpEntityKey,
        fp_corroborated_by: session.fpCorroboratedBy,
        eval: evaluation,
      };
      await deps.pool.query({
        name: 'dm_session_wave1',
        text: `UPDATE browser_sessions SET
                   completeness = $2, challenge_passed = $3, collision_tier = $4, privacy_browser_family = $5,
                   fp_exact = $6, fp_stable_hw = $7, gpu_vendor = $8, gpu_renderer = $9, gpu_class = $10,
                   user_agent = $11, ua_os = $12, intl_timezone = $13, intl_locale = $14,
                   env_signals = $15::jsonb, precomputed_eval = $16::jsonb, sealed_token_issued = true,
                   telemetry_at = now()
               WHERE session_token = $1 AND completeness = 'boot_only'`,
        values: [
          session.sessionToken,
          completeness,
          challengePassed,
          taxonomy.collisionTier,
          taxonomy.privacyBrowserFamily,
          taxonomy.fpExact,
          taxonomy.fpStableHw,
          telemetry.gpuVendor ?? null,
          telemetry.gpuRenderer ?? null,
          gpuKey,
          telemetry.userAgent.slice(0, 1024),
          taxonomy.uaOs,
          telemetry.intlTimezone ?? null,
          telemetry.intlLocale ?? null,
          JSON.stringify({ collector: session.collector }),
          JSON.stringify(stored),
        ],
      });
      session.userAgent = telemetry.userAgent.slice(0, 1024);
      deps.sessions.set(session, nowMs);

      deps.telemetry.enqueueTelemetryEvent({
        siteId: site.id,
        action: 'collector_telemetry',
        sessionToken: session.sessionToken,
        collisionTier: taxonomy.collisionTier,
        fpStableHw: taxonomy.fpStableHw,
        cookieId: session.cookieId,
        clientIp: session.clientIp,
        ipAsn: session.ipInfo?.asn ?? null,
        ipCountry: session.ipInfo?.country ?? null,
        ipFlags: session.ipInfo?.flags ?? null,
        ja4: session.ja4,
        envTriggered: !envClean,
        graphTriggered: !graphClean,
        elapsedToActionMs: nowMs - session.pageOpenedAtMs,
        isShadow: true,
        payload: { completeness, challenge_passed: challengePassed, gpu_class: gpuKey, fast_allow: evaluation.fastAllow },
        createdAtMs: nowMs,
      });

      reply.header(LATENCY_HEADER, elapsedUs(startMs));
      return {
        ok: true,
        session_token: session.sessionToken,
        sealed_token: mintFor(deps, site, session, evaluation, nowMs),
      };
    },
  );
}
