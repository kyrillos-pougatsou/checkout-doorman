import { isIP } from 'node:net';
import type { IncomingHttpHeaders } from 'node:http';
import type { CachedSite } from './caches.ts';
import { headerValue, hmacSha256Hex, safeEqual } from './util.ts';

export const HEADER_CLIENT_IP = 'x-doorman-client-ip';
export const HEADER_SOCKET_IP = 'x-doorman-socket-ip';
export const HEADER_JA4 = 'x-doorman-ja4';
export const HEADER_H2 = 'x-doorman-h2';
export const HEADER_TCP_OS = 'x-doorman-tcp-os';
export const HEADER_TIMESTAMP = 'x-doorman-timestamp';
export const HEADER_PROXY_SIG = 'x-doorman-proxy-sig';
export const HEADER_PROXY_TOKEN = 'x-doorman-proxy-token';
export const HEADER_EDGE_INTERNAL = 'x-doorman-edge-internal';

/** Allowed clock difference between the signing proxy and this server. */
export const PROXY_SIG_MAX_SKEW_MS = 60_000;

export type SignalCoverage = 'collected' | 'not_collected_behind_tls_proxy';

export interface ClientNetwork {
  /** The address every later decision treats as the visitor's. */
  ip: string;
  ipSource: 'signed_proxy' | 'edge' | 'socket';
  ja4: string | null;
  h2: string | null;
  tcpOs: string | null;
  proxySig: 'valid' | 'invalid' | 'stale' | 'absent' | 'no_secret';
  edgeTrusted: boolean;
  /** Peer address of the TCP connection, null on a Unix domain socket. */
  socketIp: string | null;
}

export interface EdgeTrustOptions {
  /** Shared secret the local edge sends in `X-Doorman-Edge-Internal`. */
  edgeInternalSecret?: string | null;
  /** Treat connections on the Unix domain socket as the local edge (default true). */
  trustUnixSocket?: boolean;
}

export interface EdgeRequestLike {
  headers: IncomingHttpHeaders;
  /** Socket peer address as seen by the HTTP server (no proxy headers applied). */
  ip: string | undefined;
  /** True when the request arrived on a Unix domain socket. */
  viaUnixSocket: boolean;
}

/** The message a first-party proxy signs: `${timestamp}.${clientIp}.${sitePublicKey}`. */
export function proxySignatureMessage(timestamp: string, clientIp: string, sitePublicKey: string): string {
  return `${timestamp}.${clientIp}.${sitePublicKey}`;
}

/** Hex HMAC-SHA256 a first-party proxy puts into `X-Doorman-Proxy-Sig`. */
export function signProxyHeaders(
  workerSigningSecret: string,
  timestamp: string,
  clientIp: string,
  sitePublicKey: string,
): string {
  return hmacSha256Hex(workerSigningSecret, proxySignatureMessage(timestamp, clientIp, sitePublicKey));
}

/** Static derived token used by Nginx / Caddy first-party proxy blocks (`X-Doorman-Proxy-Token`). */
export function deriveStaticProxyToken(workerSigningSecret: string, sitePublicKey: string): string {
  return hmacSha256Hex(workerSigningSecret, `proxy-token.v1.${sitePublicKey}`);
}

function normalizeIp(value: string | null | undefined): string | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (isIP(trimmed) === 0) return null;
  // IPv4-mapped IPv6 peers are reported in their IPv4 form.
  return trimmed.toLowerCase().startsWith('::ffff:') && isIP(trimmed.slice(7)) === 4 ? trimmed.slice(7) : trimmed;
}

function timestampToMs(raw: string): number | null {
  if (!/^\d{9,16}$/.test(raw)) return null;
  const value = Number(raw);
  return value < 1e11 ? value * 1000 : value;
}

function trimSignal(value: string | null): string | null {
  return value === null ? null : value.slice(0, 256);
}

/**
 * Decides which network identity to believe for a request.
 *
 * `X-Doorman-*` headers are honoured only when
 *   (a) the request comes from the local edge — it presents the edge secret
 *       or arrives on the Unix domain socket — or
 *   (b) `X-Doorman-Proxy-Sig` is a valid HMAC-SHA256 over
 *       `${timestamp}.${clientIp}.${sitePublicKey}` keyed with the site's
 *       `worker_signing_secret` and no older than 60 s.
 * Everything else, including `X-Forwarded-For`, is ignored and the socket
 * peer address is used, so a caller cannot choose its own client IP.
 *
 * Behind a signing proxy the TLS / HTTP/2 / TCP fingerprints seen by the edge
 * describe the proxy, not the browser, and are therefore dropped.
 */
export function resolveClientNetwork(
  request: EdgeRequestLike,
  site: Pick<CachedSite, 'publicSiteKey' | 'workerSigningSecret'> | null,
  options: EdgeTrustOptions,
  nowMs: number = Date.now(),
): ClientNetwork {
  const headers = request.headers;
  const socketIp = normalizeIp(request.ip);

  const presentedSecret = headerValue(headers[HEADER_EDGE_INTERNAL]);
  const edgeTrusted =
    (request.viaUnixSocket && options.trustUnixSocket !== false) ||
    (typeof options.edgeInternalSecret === 'string' &&
      options.edgeInternalSecret.length > 0 &&
      presentedSecret !== null &&
      safeEqual(presentedSecret, options.edgeInternalSecret));

  const claimedIp = normalizeIp(headerValue(headers[HEADER_CLIENT_IP]));
  const edgeSocketIp = edgeTrusted ? normalizeIp(headerValue(headers[HEADER_SOCKET_IP])) : null;
  const effectiveSocketIp = edgeSocketIp ?? socketIp;
  const signature = headerValue(headers[HEADER_PROXY_SIG]);
  const proxyToken = headerValue(headers[HEADER_PROXY_TOKEN]);
  const timestamp = headerValue(headers[HEADER_TIMESTAMP]);

  let proxySig: ClientNetwork['proxySig'] = 'absent';
  if (signature !== null) {
    if (!site?.workerSigningSecret) {
      proxySig = 'no_secret';
    } else if (claimedIp === null || timestamp === null) {
      proxySig = 'invalid';
    } else {
      const signedAtMs = timestampToMs(timestamp);
      const expected = signProxyHeaders(site.workerSigningSecret, timestamp, claimedIp, site.publicSiteKey);
      if (signedAtMs === null || !safeEqual(signature.toLowerCase(), expected)) {
        proxySig = 'invalid';
      } else if (Math.abs(nowMs - signedAtMs) > PROXY_SIG_MAX_SKEW_MS) {
        proxySig = 'stale';
      } else {
        proxySig = 'valid';
      }
    }
  } else if (proxyToken !== null) {
    if (!site?.workerSigningSecret) {
      proxySig = 'no_secret';
    } else if (claimedIp === null) {
      proxySig = 'invalid';
    } else {
      const expectedToken = deriveStaticProxyToken(site.workerSigningSecret, site.publicSiteKey);
      proxySig = safeEqual(proxyToken.toLowerCase(), expectedToken) ? 'valid' : 'invalid';
    }
  }

  if (proxySig === 'valid' && claimedIp !== null) {
    return {
      ip: claimedIp,
      ipSource: 'signed_proxy',
      ja4: null,
      h2: null,
      tcpOs: null,
      proxySig,
      edgeTrusted,
      socketIp: effectiveSocketIp,
    };
  }
  if (edgeTrusted) {
    // Never honour an unverified `claimedIp` when a proxy signature/token was
    // presented and failed validation, or when Go Edge supplied the true TCP
    // peer in `X-Doorman-Socket-IP`.
    const edgeIp = proxySig === 'absent' ? (edgeSocketIp ?? claimedIp ?? socketIp) : effectiveSocketIp;
    return {
      ip: edgeIp ?? '0.0.0.0',
      ipSource: 'edge',
      ja4: trimSignal(headerValue(headers[HEADER_JA4])),
      h2: trimSignal(headerValue(headers[HEADER_H2])),
      tcpOs: trimSignal(headerValue(headers[HEADER_TCP_OS])),
      proxySig,
      edgeTrusted,
      socketIp: effectiveSocketIp,
    };
  }
  return {
    ip: effectiveSocketIp ?? '0.0.0.0',
    ipSource: 'socket',
    ja4: null,
    h2: null,
    tcpOs: null,
    proxySig,
    edgeTrusted,
    socketIp: effectiveSocketIp,
  };
}

export function signalCoverage(value: string | null): SignalCoverage {
  return value === null ? 'not_collected_behind_tls_proxy' : 'collected';
}
