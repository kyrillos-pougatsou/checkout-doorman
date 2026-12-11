/**
 * Core of every first-party proxy adapter.
 *
 * A merchant routes `/_dm/*` on their own origin to the Doorman edge. Seen
 * from the edge, every such request comes from the merchant's server, so the
 * proxy must say who the visitor really is, in a way a visitor cannot forge:
 *
 *   X-Doorman-Client-IP:  the visitor address
 *   X-Doorman-Timestamp:  unix seconds
 *   X-Doorman-Proxy-Sig:  hex HMAC-SHA256(workerSigningSecret,
 *                         `${timestamp}.${clientIp}.${sitePublicKey}`)
 *
 * The collector accepts the address only with a valid signature no older
 * than 60 s. Two failure modes are designed out here:
 *
 *  - spoofing: the visitor address is taken from a source the platform
 *    controls (never from a header a visitor can set), and inbound
 *    `X-Doorman-*` headers are never forwarded;
 *  - self-linking: an address that cannot be a visitor (loopback, private,
 *    link-local, carrier NAT) means the proxy is looking at its own load
 *    balancer. It is not signed, so the collector falls back to the
 *    connection address and the integration verifier reports the missing
 *    signature instead of silently filing every visitor under one IP.
 *
 * This module uses only web-standard APIs (fetch, WebCrypto), so it runs
 * unchanged on Cloudflare Workers, edge runtimes and Node.js 20+.
 */

export const DOORMAN_EDGE_ORIGIN = 'https://edge.checkoutdoorman.com';
export const DOORMAN_PATH_PREFIX = '/_dm/';

export const HEADER_CLIENT_IP = 'X-Doorman-Client-IP';
export const HEADER_TIMESTAMP = 'X-Doorman-Timestamp';
export const HEADER_PROXY_SIG = 'X-Doorman-Proxy-Sig';
/** Static-token scheme for proxies that cannot compute an HMAC per request (Nginx, Caddy). */
export const HEADER_PROXY_TOKEN = 'X-Doorman-Proxy-Token';
export const HEADER_SITE_KEY = 'X-Doorman-Site-Key';

/** Same limit as the collector's request body limit. */
export const MAX_REQUEST_BODY_BYTES = 256 * 1024;
export const DEFAULT_UPSTREAM_TIMEOUT_MS = 3000;

export const DOORMAN_COOKIE_NAME = '__Host-dm_id';

/** Request headers passed on to the edge. Everything else stays with the merchant. */
export const FORWARDED_REQUEST_HEADERS: readonly string[] = [
  'accept',
  'accept-language',
  'content-type',
  'user-agent',
  'origin',
  'referer',
  'if-none-match',
  'if-modified-since',
  'sec-ch-ua',
  'sec-ch-ua-mobile',
  'sec-ch-ua-platform',
  'sec-fetch-dest',
  'sec-fetch-mode',
  'sec-fetch-site',
];

/** Response headers passed back to the browser, next to every `Set-Cookie`. */
export const FORWARDED_RESPONSE_HEADERS: readonly string[] = [
  'content-type',
  'cache-control',
  'etag',
  'last-modified',
  'expires',
  'vary',
  'x-content-type-options',
  'x-doorman-latency-us',
];

export interface ProxyWarning {
  code: 'client_ip_not_signable' | 'upstream_unavailable' | 'misconfigured';
  detail: string;
}

export type FetchLike = (url: string, init: Record<string, unknown>) => Promise<Response>;

export interface DoormanProxyConfig {
  /** Public site key (`dm_pk_...`). */
  sitePublicKey: string;
  /** The site's proxy signing secret. Keep it in a secret store, never in the browser. */
  workerSigningSecret: string;
  /** Edge origin. Default `https://edge.checkoutdoorman.com`. */
  upstream?: string;
  /** Upstream time budget in milliseconds. Default 3000. */
  timeoutMs?: number;
  /** Called when a request is forwarded unsigned or the edge cannot be reached. */
  onWarning?: (warning: ProxyWarning) => void;
  /** Replacement for the global `fetch`. */
  fetch?: FetchLike;
  /** Clock in epoch milliseconds. */
  now?: () => number;
}

/** How an adapter finds the visitor address when the platform default is not right. */
export interface ClientIpOptions<Req> {
  /**
   * A single-value header set by the platform in front of the app, such as
   * `cf-connecting-ip`, `x-real-ip` or `fly-client-ip`. Only safe when that
   * platform overwrites the header on every request.
   */
  clientIpHeader?: string;
  /**
   * Number of trusted reverse proxies that append to `X-Forwarded-For`. The
   * address is read that many entries from the right; everything further
   * left is supplied by the visitor and ignored.
   */
  forwardedForTrustedHops?: number;
  /** Full control. Takes precedence over the other two. */
  getClientIp?: (request: Req) => string | null | undefined;
}

export interface ProxyRequest {
  method: string;
  /** Path starting with `/_dm/`. */
  path: string;
  /** Query string including the leading `?`, or an empty string. */
  search: string;
  /** Case-insensitive lookup of an inbound request header. */
  header: (name: string) => string | null;
  body: Uint8Array | null;
  /** Visitor address as resolved by the adapter. */
  clientIp: string | null | undefined;
}

export interface ProxyResponse {
  status: number;
  headers: Array<[string, string]>;
  body: Uint8Array | null;
}

// ---------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

export function isIpv4(value: string): boolean {
  return IPV4.test(value);
}

export function isIpv6(value: string): boolean {
  if (value.length < 2 || value.length > 45 || !/^[0-9a-fA-F:.]+$/.test(value)) return false;
  const gap = value.indexOf('::');
  if (gap !== value.lastIndexOf('::')) return false;
  const head = gap === -1 ? value : value.slice(0, gap);
  const tail = gap === -1 ? '' : value.slice(gap + 2);
  const groups = (head === '' ? [] : head.split(':')).concat(tail === '' ? [] : tail.split(':'));
  let count = 0;
  for (let i = 0; i < groups.length; i++) {
    const group = groups[i]!;
    if (group.includes('.')) {
      // An embedded IPv4 address is only valid as the last 32 bits.
      if (i !== groups.length - 1 || !isIpv4(group)) return false;
      count += 2;
    } else {
      if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return false;
      count += 1;
    }
  }
  return gap === -1 ? count === 8 : count <= 7;
}

/**
 * The exact string the collector will verify the signature against, or null
 * for anything that is not one IP address. Mirrors the collector: surrounding
 * whitespace is dropped and an IPv4-mapped IPv6 address becomes plain IPv4.
 */
export function normalizeClientIp(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') return null;
  const value = raw.trim();
  if (isIpv4(value)) return value;
  if (!isIpv6(value)) return null;
  if (value.toLowerCase().startsWith('::ffff:') && isIpv4(value.slice(7))) return value.slice(7);
  return value;
}

/** False for addresses no visitor on the public internet can have. */
export function isPublicAddress(ip: string): boolean {
  if (isIpv4(ip)) {
    const parts = ip.split('.');
    const a = Number(parts[0]);
    const b = Number(parts[1]);
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    return true;
  }
  if (!isIpv6(ip)) return false;
  // `::`, `::1` and the deprecated IPv4-compatible block.
  if (ip.startsWith('::')) return false;
  const first = parseInt(ip.slice(0, ip.indexOf(':')), 16);
  if ((first & 0xfe00) === 0xfc00) return false;
  if ((first & 0xffc0) === 0xfe80) return false;
  if ((first & 0xff00) === 0xff00) return false;
  return true;
}

/**
 * The entry `trustedHops` from the right of an `X-Forwarded-For` value: the
 * address seen by the outermost proxy the merchant operates.
 */
export function clientIpFromForwardedFor(value: string | null | undefined, trustedHops: number): string | null {
  if (typeof value !== 'string' || !Number.isInteger(trustedHops) || trustedHops < 1) return null;
  const entries = value
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry !== '');
  return entries.length >= trustedHops ? entries[entries.length - trustedHops]! : null;
}

/** Applies `ClientIpOptions`, falling back to the adapter's platform default. */
export function resolveClientIp<Req>(
  options: ClientIpOptions<Req>,
  request: Req,
  header: (name: string) => string | null,
  platformDefault: () => string | null | undefined,
): string | null {
  if (options.getClientIp) return options.getClientIp(request) ?? null;
  if (options.clientIpHeader) return header(options.clientIpHeader.toLowerCase());
  if (options.forwardedForTrustedHops !== undefined) {
    return clientIpFromForwardedFor(header('x-forwarded-for'), options.forwardedForTrustedHops);
  }
  return platformDefault() ?? null;
}

// ---------------------------------------------------------------------------
// Signature
// ---------------------------------------------------------------------------

type WebCryptoKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>;
type WebBody = ConstructorParameters<typeof Response>[0];

const encoder = new TextEncoder();
const keyCache = new Map<string, Promise<WebCryptoKey>>();

function toHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) hex += (bytes[i]! + 256).toString(16).slice(1);
  return hex;
}

/** Lower-case hex HMAC-SHA256 with a UTF-8 key and message. */
export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  let key = keyCache.get(secret);
  if (!key) {
    key = crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    if (keyCache.size >= 16) keyCache.clear();
    keyCache.set(secret, key);
    key.catch(() => keyCache.delete(secret));
  }
  return toHex(new Uint8Array(await crypto.subtle.sign('HMAC', await key, encoder.encode(message))));
}

/** The signed message: `${unixSeconds}.${clientIp}.${sitePublicKey}`. */
export function proxySignatureMessage(unixSeconds: string, clientIp: string, sitePublicKey: string): string {
  return `${unixSeconds}.${clientIp}.${sitePublicKey}`;
}

export interface SignedProxyHeaders {
  'X-Doorman-Client-IP': string;
  'X-Doorman-Timestamp': string;
  'X-Doorman-Proxy-Sig': string;
}

/**
 * The three headers that vouch for a visitor address, or null when the
 * address is not one a visitor can have (see the module comment).
 */
export async function signClientIp(
  config: Pick<DoormanProxyConfig, 'sitePublicKey' | 'workerSigningSecret'>,
  clientIp: string | null | undefined,
  nowMs: number = Date.now(),
): Promise<SignedProxyHeaders | null> {
  const ip = normalizeClientIp(clientIp);
  if (ip === null || !isPublicAddress(ip)) return null;
  const timestamp = String(Math.floor(nowMs / 1000));
  return {
    'X-Doorman-Client-IP': ip,
    'X-Doorman-Timestamp': timestamp,
    'X-Doorman-Proxy-Sig': await hmacSha256Hex(
      config.workerSigningSecret,
      proxySignatureMessage(timestamp, ip, config.sitePublicKey),
    ),
  };
}

/**
 * Static token for proxies that cannot sign each request (Nginx, Caddy):
 * hex HMAC-SHA256(workerSigningSecret, `proxy-token.v1.${sitePublicKey}`).
 * It is derived from the signing secret, so rotating the secret rotates the
 * token, and a leaked proxy config does not reveal the secret itself.
 */
export function deriveProxyToken(workerSigningSecret: string, sitePublicKey: string): Promise<string> {
  return hmacSha256Hex(workerSigningSecret, `proxy-token.v1.${sitePublicKey}`);
}

// ---------------------------------------------------------------------------
// Forwarding
// ---------------------------------------------------------------------------

const SITE_KEY_PATTERN = /^[A-Za-z0-9_-]{8,128}$/;

export function assertProxyConfig(config: DoormanProxyConfig): void {
  if (!config || typeof config.sitePublicKey !== 'string' || !SITE_KEY_PATTERN.test(config.sitePublicKey)) {
    throw new TypeError('Doorman proxy: sitePublicKey must be the public site key (dm_pk_...)');
  }
  if (typeof config.workerSigningSecret !== 'string' || config.workerSigningSecret.length < 16) {
    throw new TypeError('Doorman proxy: workerSigningSecret is missing or too short');
  }
  upstreamOrigin(config.upstream);
}

/** Validated origin of the edge: scheme and host only. */
export function upstreamOrigin(upstream: string | undefined): string {
  let url: URL;
  try {
    url = new URL(upstream ?? DOORMAN_EDGE_ORIGIN);
  } catch {
    throw new TypeError('Doorman proxy: upstream must be an absolute URL');
  }
  const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) {
    throw new TypeError('Doorman proxy: upstream must use https');
  }
  if (url.pathname !== '/' || url.search !== '' || url.hash !== '' || url.username !== '' || url.password !== '') {
    throw new TypeError('Doorman proxy: upstream must be an origin without path, query or credentials');
  }
  return url.origin;
}

export function jsonResponse(status: number, code: string): ProxyResponse {
  return {
    status,
    headers: [
      ['content-type', 'application/json; charset=utf-8'],
      ['cache-control', 'no-store'],
    ],
    body: encoder.encode(JSON.stringify({ error: { code } })),
  };
}

/** The `__Host-dm_id` pair of a `Cookie` header and nothing else. */
export function doormanCookieOnly(cookieHeader: string | null): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const pair = part.trim();
    if (pair.startsWith(`${DOORMAN_COOKIE_NAME}=`)) return pair;
  }
  return null;
}

/** Splits a request target into the `/_dm/...` path and its query string. */
export function splitDoormanTarget(target: string | null | undefined): { path: string; search: string } | null {
  if (typeof target !== 'string') return null;
  const queryAt = target.indexOf('?');
  const path = queryAt === -1 ? target : target.slice(0, queryAt);
  const at = path.indexOf(DOORMAN_PATH_PREFIX);
  if (at === -1) return null;
  return { path: path.slice(at), search: queryAt === -1 ? '' : target.slice(queryAt) };
}

function upstreamUrl(origin: string, path: string, search: string): string | null {
  if (!path.startsWith(DOORMAN_PATH_PREFIX) || /[\\\s]/.test(path + search)) return null;
  if (search !== '' && !search.startsWith('?')) return null;
  let url: URL;
  try {
    url = new URL(path + search, origin);
  } catch {
    return null;
  }
  // Dot segments and their encoded forms are resolved by the parser; whatever
  // is left must still be on the edge origin and under the collector prefix.
  if (url.origin !== origin || !url.pathname.startsWith(DOORMAN_PATH_PREFIX)) return null;
  return url.href;
}

function hasNoBody(status: number): boolean {
  return status === 204 || status === 205 || status === 304 || status < 200;
}

function warn(config: DoormanProxyConfig, code: ProxyWarning['code'], detail: string): void {
  try {
    config.onWarning?.({ code, detail });
  } catch {
    // A failing observer must not fail the request.
  }
}

/**
 * Forwards one `/_dm/*` request to the edge and returns its answer. Never
 * rejects: an unreachable edge becomes a 502 the browser SDK treats as
 * "degraded", so the host application is not affected.
 */
export async function forwardToDoorman(config: DoormanProxyConfig, request: ProxyRequest): Promise<ProxyResponse> {
  try {
    const method = request.method.toUpperCase();
    if (method !== 'GET' && method !== 'HEAD' && method !== 'POST') return jsonResponse(405, 'method_not_allowed');
    const origin = upstreamOrigin(config.upstream);
    const url = upstreamUrl(origin, request.path, request.search);
    if (url === null) return jsonResponse(404, 'not_found');
    const body = method === 'POST' ? request.body : null;
    if (body !== null && body.byteLength > MAX_REQUEST_BODY_BYTES) return jsonResponse(413, 'payload_too_large');

    const headers: Record<string, string> = {};
    for (const name of FORWARDED_REQUEST_HEADERS) {
      const value = request.header(name);
      if (value !== null && value !== '') headers[name] = value;
    }
    const cookie = doormanCookieOnly(request.header('cookie'));
    if (cookie !== null) headers.cookie = cookie;
    const host = request.header('x-forwarded-host') ?? request.header('host');
    if (host !== null && host !== '') headers['x-forwarded-host'] = host.split(',')[0]!.trim();

    const signed = await signClientIp(config, request.clientIp, config.now ? config.now() : Date.now());
    if (signed === null) {
      warn(
        config,
        'client_ip_not_signable',
        `no public visitor address (got ${JSON.stringify(request.clientIp ?? null)}); forwarding unsigned`,
      );
    } else {
      Object.assign(headers, signed);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), config.timeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS);
    try {
      const send = config.fetch ?? (fetch as unknown as FetchLike);
      const response = await send(url, {
        method,
        headers,
        body: body === null ? undefined : body,
        redirect: 'manual',
        signal: controller.signal,
      });
      const out: Array<[string, string]> = [];
      for (const name of FORWARDED_RESPONSE_HEADERS) {
        const value = response.headers.get(name);
        if (value !== null) out.push([name, value]);
      }
      for (const value of response.headers.getSetCookie()) out.push(['set-cookie', value]);
      const payload = method === 'HEAD' || hasNoBody(response.status) ? null : new Uint8Array(await response.arrayBuffer());
      return { status: response.status, headers: out, body: payload };
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    warn(config, 'upstream_unavailable', err instanceof Error ? err.message : String(err));
    return jsonResponse(502, 'doorman_upstream_unavailable');
  }
}

/** Converts a `ProxyResponse` into a web `Response`. */
export function toWebResponse(result: ProxyResponse): Response {
  const headers = new Headers();
  for (const [name, value] of result.headers) headers.append(name, value);
  return new Response(result.body as WebBody, { status: result.status, headers });
}

/** Reads the body of a POST `Request`; `'too_large'` when it exceeds the collector's limit. */
export async function readWebBody(request: Request): Promise<Uint8Array | null | 'too_large'> {
  if (request.method !== 'POST') return null;
  const declared = Number(request.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > MAX_REQUEST_BODY_BYTES) return 'too_large';
  const bytes = new Uint8Array(await request.arrayBuffer());
  return bytes.byteLength > MAX_REQUEST_BODY_BYTES ? 'too_large' : bytes;
}

/**
 * Gzips a response for the browser when it is worth it. Node.js servers get
 * the decoded body from `fetch`; without this the SDK would travel
 * uncompressed on the last hop.
 */
export async function gzipIfAccepted(result: ProxyResponse, acceptEncoding: string | null): Promise<ProxyResponse> {
  const body = result.body;
  if (body === null || body.byteLength < 1024 || !/\bgzip\b/i.test(acceptEncoding ?? '')) return result;
  const type = result.headers.find(([name]) => name === 'content-type')?.[1] ?? '';
  if (!/javascript|json|text\//i.test(type) || typeof CompressionStream !== 'function') return result;
  try {
    const stream = new Blob([body]).stream().pipeThrough(new CompressionStream('gzip'));
    const compressed = new Uint8Array(await new Response(stream as unknown as WebBody).arrayBuffer());
    const headers = result.headers.filter(([name]) => name !== 'vary');
    headers.push(['content-encoding', 'gzip'], ['vary', 'Accept-Encoding']);
    return { status: result.status, headers, body: compressed };
  } catch {
    return result;
  }
}
