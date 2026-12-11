import {
  DOORMAN_EDGE_ORIGIN,
  FORWARDED_REQUEST_HEADERS,
  FORWARDED_RESPONSE_HEADERS,
  upstreamOrigin,
} from './shared.ts';

/**
 * Building blocks of the copy-paste integration snippets.
 *
 * A snippet is one self-contained file: nothing to install, nothing imported
 * besides the platform itself, short enough to review. It implements the
 * same contract as the runtime adapters in this package (the test suite runs
 * both against the collector's signature check).
 *
 * Values interpolated into generated code are validated against strict
 * patterns first, so a snippet rendered from console input cannot carry
 * injected code. Secrets are never written into a snippet: generated code
 * reads the signing secret from the platform's secret store.
 */

export interface SnippetOptions {
  /** Public site key (`dm_pk_...`). */
  sitePublicKey: string;
  /** Edge origin. Default `https://edge.checkoutdoorman.com`. */
  upstream?: string;
  /** Name of the environment variable / secret holding the signing secret. */
  secretEnvVar?: string;
}

export interface SnippetValues {
  siteKey: string;
  upstream: string;
  secretEnvVar: string;
}

export const DEFAULT_SECRET_ENV_VAR = 'DOORMAN_WORKER_SIGNING_SECRET';

export function snippetValues(options: SnippetOptions): SnippetValues {
  if (!options || typeof options.sitePublicKey !== 'string' || !/^[A-Za-z0-9_-]{8,128}$/.test(options.sitePublicKey)) {
    throw new TypeError('snippet: sitePublicKey must be the public site key (dm_pk_...)');
  }
  const secretEnvVar = options.secretEnvVar ?? DEFAULT_SECRET_ENV_VAR;
  if (!/^[A-Z_][A-Z0-9_]{0,63}$/.test(secretEnvVar)) {
    throw new TypeError('snippet: secretEnvVar must be an upper-case environment variable name');
  }
  return {
    siteKey: options.sitePublicKey,
    upstream: upstreamOrigin(options.upstream ?? DOORMAN_EDGE_ORIGIN),
    secretEnvVar,
  };
}

/**
 * The platform-independent part of a JavaScript snippet: constants, the
 * visitor-address guard, the HMAC and the forwarder.
 *
 * `typed` adds the TypeScript annotations a strict `.ts` file needs.
 * `hmac` selects WebCrypto (Workers, edge runtimes) or `node:crypto`.
 */
export function proxyCoreSource(values: SnippetValues, options: { typed: boolean; hmac: 'webcrypto' | 'node' }): string {
  const t = (annotation: string): string => (options.typed ? annotation : '');
  const lines = [
    `const DOORMAN_EDGE = ${JSON.stringify(values.upstream)};`,
    `const DOORMAN_SITE_KEY = ${JSON.stringify(values.siteKey)};`,
    `const REQUEST_HEADERS = ${JSON.stringify(FORWARDED_REQUEST_HEADERS)};`,
    `const RESPONSE_HEADERS = ${JSON.stringify(FORWARDED_RESPONSE_HEADERS)};`,
    '',
    '// The visitor address in the form Doorman verifies, or null when it cannot belong to a',
    '// visitor (loopback, private, link-local, carrier NAT). Such an address is the proxy\'s own',
    '// load balancer; signing it would file every visitor under one IP.',
    `function visitorIp(raw${t(': string | null | undefined')})${t(': string | null')} {`,
    '  let ip = String(raw || "").trim();',
    '  if (/^::ffff:\\d+\\.\\d+\\.\\d+\\.\\d+$/i.test(ip)) ip = ip.slice(7);',
    '  if (/^\\d{1,3}(\\.\\d{1,3}){3}$/.test(ip)) {',
    '    const [a, b] = ip.split(".").map(Number);',
    '    const internal =',
    '      a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) ||',
    '      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);',
    '    return internal ? null : ip;',
    '  }',
    '  if (!ip.includes(":") || !/^[0-9a-f:.]+$/i.test(ip)) return null;',
    '  return /^(::|f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:|ff[0-9a-f]{2}:)/i.test(ip) ? null : ip;',
    '}',
    '',
  ];
  if (options.hmac === 'webcrypto') {
    lines.push(
      `async function hmacHex(secret${t(': string')}, message${t(': string')})${t(': Promise<string>')} {`,
      '  const encoder = new TextEncoder();',
      '  const key = await crypto.subtle.importKey(',
      '    "raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],',
      '  );',
      '  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(message)));',
      '  return Array.from(mac, (byte) => byte.toString(16).padStart(2, "0")).join("");',
      '}',
    );
  } else {
    lines.push(
      `function hmacHex(secret${t(': string')}, message${t(': string')})${t(': string')} {`,
      '  return createHmac("sha256", secret).update(message).digest("hex");',
      '}',
    );
  }
  if (options.typed) {
    lines.push(
      '',
      'interface DoormanForward {',
      '  method: string;',
      '  target: string;',
      '  header: (name: string) => string | null;',
      '  body: ArrayBuffer | null;',
      '  clientIp: string | null | undefined;',
      '  secret: string | undefined;',
      '}',
    );
  }
  lines.push(
    '',
    '// Forwards one /_dm/* request to the Doorman edge. Only allow-listed headers and the',
    '// __Host-dm_id cookie leave your origin; X-Doorman-* headers sent by a visitor never do.',
    `async function forwardToDoorman({ method, target, header, body, clientIp, secret }${t(': DoormanForward')}) {`,
    '  const url = new URL(target, DOORMAN_EDGE);',
    '  if (url.origin !== DOORMAN_EDGE || !url.pathname.startsWith("/_dm/")) {',
    `    return { status: 404, headers: []${t(' as [string, string][]')}, body: null };`,
    '  }',
    `  const headers${t(': Record<string, string>')} = {};`,
    '  for (const name of REQUEST_HEADERS) {',
    '    const value = header(name);',
    '    if (value) headers[name] = value;',
    '  }',
    '  const cookie = /(?:^|;\\s*)(__Host-dm_id=[^;]+)/.exec(header("cookie") || "");',
    '  if (cookie) headers.cookie = cookie[1];',
    '  const host = header("x-forwarded-host") || header("host");',
    '  if (host) headers["x-forwarded-host"] = host;',
    '',
    '  const ip = visitorIp(clientIp);',
    '  if (ip && secret) {',
    '    const timestamp = String(Math.floor(Date.now() / 1000));',
    '    headers["X-Doorman-Client-IP"] = ip;',
    '    headers["X-Doorman-Timestamp"] = timestamp;',
    '    headers["X-Doorman-Proxy-Sig"] = await hmacHex(secret, timestamp + "." + ip + "." + DOORMAN_SITE_KEY);',
    '  }',
    '',
    '  try {',
    '    const response = await fetch(url, {',
    '      method,',
    '      headers,',
    '      body: method === "POST" && body ? body : undefined,',
    '      redirect: "manual",',
    '      signal: AbortSignal.timeout(3000),',
    '    });',
    `    const out${t(': [string, string][]')} = [];`,
    '    for (const name of RESPONSE_HEADERS) {',
    '      const value = response.headers.get(name);',
    '      if (value !== null) out.push([name, value]);',
    '    }',
    '    for (const value of response.headers.getSetCookie()) out.push(["set-cookie", value]);',
    '    const empty = method === "HEAD" || [204, 205, 304].includes(response.status);',
    '    return {',
    '      status: response.status,',
    '      headers: out,',
    '      body: empty ? null : new Uint8Array(await response.arrayBuffer()),',
    '    };',
    '  } catch {',
    '    // Doorman unreachable: the browser SDK reports "degraded" and your page carries on.',
    '    return {',
    '      status: 502,',
    `      headers: [["content-type", "application/json"], ["cache-control", "no-store"]]${t(' as [string, string][]')},`,
    '      body: new TextEncoder().encode(\'{"error":{"code":"doorman_upstream_unavailable"}}\'),',
    '    };',
    '  }',
    '}',
  );
  return lines.join('\n');
}

/** Turns the forwarder's result into a web `Response` (Workers, Next.js). */
export const WEB_RESPONSE_SOURCE = [
  '  const headers = new Headers();',
  '  for (const [name, value] of result.headers) headers.append(name, value);',
  '  return new Response(result.body, { status: result.status, headers });',
].join('\n');
