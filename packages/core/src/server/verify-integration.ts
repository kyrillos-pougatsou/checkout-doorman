import { isIP } from 'node:net';
import { performance } from 'node:perf_hooks';
import type { FastifyInstance } from 'fastify';
import { clientNetworkOf, loadSession, requireApiKey } from './context.ts';
import type { ServerDeps } from './context.ts';
import { signalCoverage } from './edge-headers.ts';
import { elapsedUs, isValidCookieId, isValidSessionToken } from './util.ts';

const LATENCY_HEADER = 'x-doorman-latency-us';

type CheckStatus = 'pass' | 'warn' | 'fail' | 'skipped';

interface IntegrationCheck {
  id: string;
  status: CheckStatus;
  code: string;
  detail: string;
}

interface VerifyBody {
  event_token?: string | null;
  session_token?: string | null;
  /** Path the browser SDK posts to on the merchant's own origin, e.g. `/_dm/v1/session`. */
  first_party_path?: string | null;
  /** Hostname of the page that embeds the SDK. */
  page_host?: string | null;
  /** Public address of the merchant backend, when it differs from the caller's socket address. */
  server_ip?: string | null;
}

const verifyBodySchema = {
  type: 'object',
  properties: {
    event_token: { type: 'string', nullable: true, maxLength: 64 },
    session_token: { type: 'string', nullable: true, maxLength: 64 },
    first_party_path: { type: 'string', nullable: true, maxLength: 300 },
    page_host: { type: 'string', nullable: true, maxLength: 253 },
    server_ip: { type: 'string', nullable: true, maxLength: 64 },
  },
} as const;

function registrableSuffixMatch(a: string, b: string): boolean {
  const left = a.split(':')[0]!.toLowerCase();
  const right = b.split(':')[0]!.toLowerCase();
  return left === right || left.endsWith(`.${right}`) || right.endsWith(`.${left}`);
}

/**
 * Backend of the live integration verifier. Given the handle of a session
 * that a real browser just opened through the merchant's integration, it
 * reports whether the collector is first-party, the cookie works, the real
 * visitor address arrives (and not the merchant's own proxy), the signed
 * proxy headers validate, and which network signals are being collected.
 */
export function registerVerifyIntegrationRoutes(app: FastifyInstance, deps: ServerDeps): void {
  app.post<{ Body: VerifyBody }>(
    '/v1/verify-integration',
    { schema: { body: verifyBodySchema } },
    async (request, reply) => {
      const startMs = performance.now();
      const found = requireApiKey(deps, request, null);
      const auth = found instanceof Promise ? await found : found;
      const site = auth.site;
      const body = request.body ?? {};
      const nowMs = Date.now();
      const checks: IntegrationCheck[] = [
        { id: 'api_key', status: 'pass', code: 'API_KEY_VALID', detail: `key accepted for site ${site.domain}` },
      ];

      const token = body.event_token ?? body.session_token ?? null;
      const session =
        token !== null && isValidSessionToken(token) ? await loadSession(deps, token, nowMs) : null;
      const usable = session !== null && session.siteId === site.id ? session : null;

      // -- first-party path -------------------------------------------------------
      const path = body.first_party_path ?? null;
      if (path !== null && !path.startsWith('/_dm/')) {
        checks.push({
          id: 'first_party_path',
          status: 'fail',
          code: 'COLLECTOR_PATH_NOT_FIRST_PARTY',
          detail: 'the SDK must post to a /_dm/* route on the page origin (or a CNAME of the site)',
        });
      } else if (usable === null) {
        checks.push({
          id: 'first_party_path',
          status: 'skipped',
          code: 'NO_SESSION',
          detail: 'open a page with the SDK and pass its event_token to verify the collector route',
        });
      } else {
        const { originHost, requestHost } = usable.collector;
        const pageHost = body.page_host ?? originHost;
        const sameOrigin = pageHost !== null && requestHost !== null && registrableSuffixMatch(pageHost, requestHost);
        const onSiteDomain = requestHost !== null && registrableSuffixMatch(requestHost, site.domain);
        if (sameOrigin || onSiteDomain) {
          checks.push({
            id: 'first_party_path',
            status: 'pass',
            code: 'COLLECTOR_FIRST_PARTY',
            detail: `collector reached through ${requestHost}`,
          });
        } else {
          checks.push({
            id: 'first_party_path',
            status: requestHost === null || pageHost === null ? 'warn' : 'fail',
            code: 'COLLECTOR_THIRD_PARTY_HOST',
            detail: `page host ${pageHost ?? 'unknown'} and collector host ${requestHost ?? 'unknown'} differ: content blockers and cookie partitioning will drop the signal`,
          });
        }
      }

      // -- cookie -----------------------------------------------------------------
      if (usable === null) {
        checks.push({ id: 'cookie', status: 'skipped', code: 'NO_SESSION', detail: 'no session to inspect' });
      } else if (!isValidCookieId(usable.cookieId)) {
        checks.push({
          id: 'cookie',
          status: 'fail',
          code: 'COOKIE_FORMAT_INVALID',
          detail: '__Host-dm_id is missing or not of the form dm_ck_<32 hex>',
        });
      } else if (usable.collector.cookieRoundTrip === false && !usable.collector.cookiePresentAtBoot) {
        checks.push({
          id: 'cookie',
          status: 'fail',
          code: 'COOKIE_NOT_PERSISTED',
          detail:
            'the browser did not send __Host-dm_id back: the proxy must pass Set-Cookie through unchanged ' +
            '(Secure; HttpOnly; Path=/; SameSite=Lax; no Domain) and the page must be served over HTTPS',
        });
      } else {
        checks.push({
          id: 'cookie',
          status: usable.collector.cookieRoundTrip === null && !usable.collector.cookiePresentAtBoot ? 'warn' : 'pass',
          code: usable.collector.cookieRoundTrip === null && !usable.collector.cookiePresentAtBoot ? 'COOKIE_ROUND_TRIP_PENDING' : 'COOKIE_OK',
          detail:
            usable.collector.cookieRoundTrip === null && !usable.collector.cookiePresentAtBoot
              ? 'cookie issued; it is confirmed once the telemetry request returns it'
              : '__Host-dm_id is well-formed and returned by the browser',
        });
      }

      // -- real client IP vs the merchant's own proxy -------------------------------
      const caller = clientNetworkOf(deps, request, site, nowMs);
      const serverIps = new Set<string>();
      if (caller.socketIp) serverIps.add(caller.socketIp);
      if (caller.ip) serverIps.add(caller.ip);
      if (typeof body.server_ip === 'string' && isIP(body.server_ip) !== 0) serverIps.add(body.server_ip);
      if (usable === null) {
        checks.push({ id: 'client_ip', status: 'skipped', code: 'NO_SESSION', detail: 'no session to inspect' });
      } else {
        const ip = usable.ipInfo;
        const signed = usable.collector.proxySig === 'valid';
        const viaEdge = usable.collector.ipSource === 'edge';
        if (!signed && serverIps.has(usable.clientIp)) {
          checks.push({
            id: 'client_ip',
            status: 'fail',
            code: 'PROXY_IP_SELF_LINK',
            detail:
              `the session's client IP ${usable.clientIp} is this backend's own address: the first-party proxy forwards ` +
              'requests without the signed X-Doorman-Client-IP header, so every visitor would be linked to one IP',
          });
        } else if (!signed && !viaEdge && ip !== null && (ip.isHosting || ip.isProxy)) {
          checks.push({
            id: 'client_ip',
            status: 'fail',
            code: 'CLIENT_IP_IS_DATACENTER_PROXY',
            detail:
              `the session's client IP ${usable.clientIp} belongs to a hosting / proxy network and no valid ` +
              'X-Doorman-Proxy-Sig was presented: the proxy in front of the collector hides the visitor address',
          });
        } else {
          checks.push({
            id: 'client_ip',
            status: 'pass',
            code: signed ? 'CLIENT_IP_SIGNED_BY_PROXY' : 'CLIENT_IP_DIRECT',
            detail: `visitor address ${usable.clientIp} received via ${usable.collector.ipSource}`,
          });
        }
      }

      // -- signed proxy headers ----------------------------------------------------------
      if (usable === null) {
        checks.push({ id: 'proxy_signature', status: 'skipped', code: 'NO_SESSION', detail: 'no session to inspect' });
      } else {
        const state = usable.collector.proxySig;
        const messages: Record<typeof state, [CheckStatus, string, string]> = {
          valid: ['pass', 'PROXY_SIGNATURE_VALID', 'X-Doorman-Proxy-Sig verified against the site signing secret'],
          invalid: ['fail', 'PROXY_SIGNATURE_INVALID', 'X-Doorman-Proxy-Sig does not match HMAC-SHA256(secret, "<timestamp>.<client ip>.<site key>")'],
          stale: ['fail', 'PROXY_SIGNATURE_STALE', 'X-Doorman-Timestamp is more than 60 s away from server time: check the proxy clock'],
          no_secret: ['fail', 'PROXY_SIGNING_SECRET_MISSING', 'the proxy signs its headers but the site has no signing secret configured'],
          absent: [
            site.collectorMode === 'first_party_proxy' && usable.collector.ipSource === 'socket' ? 'warn' : 'pass',
            'PROXY_SIGNATURE_ABSENT',
            'no X-Doorman-Proxy-Sig header: fine for a direct or CNAME setup, required behind a first-party proxy',
          ],
        };
        const [status, code, detail] = messages[state];
        checks.push({ id: 'proxy_signature', status, code, detail });
      }

      const signals = {
        ja4: usable ? signalCoverage(usable.ja4) : null,
        h2: usable ? signalCoverage(usable.h2Fp) : null,
        tcp_os: usable ? signalCoverage(usable.tcpSynOs) : null,
        client_ip_source: usable?.collector.ipSource ?? null,
        ip_intel: deps.ipReader !== null ? (usable?.ipInfo ? 'collected' : 'no_match') : 'index_not_loaded',
        hardware_telemetry: usable ? (usable.completeness === 'boot_only' ? 'pending_wave_1' : usable.completeness) : null,
        render_challenge: usable ? (usable.challengePassed === null ? 'learning_or_pending' : usable.challengePassed ? 'passed' : 'failed') : null,
      };

      reply.header(LATENCY_HEADER, elapsedUs(startMs));
      return {
        ok: !checks.some((check) => check.status === 'fail'),
        site: {
          id: site.id,
          domain: site.domain,
          public_site_key: site.publicSiteKey,
          collector_mode: site.collectorMode,
          default_mode: site.defaultMode,
          webhook_configured: site.webhookUrl !== null,
          proxy_signing_secret_configured: site.workerSigningSecret !== null,
        },
        session_found: usable !== null,
        checks,
        signals,
      };
    },
  );
}
