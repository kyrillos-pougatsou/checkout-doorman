import { DOORMAN_EDGE_ORIGIN, HEADER_CLIENT_IP, HEADER_PROXY_TOKEN, HEADER_SITE_KEY, upstreamOrigin } from './shared.ts';

/**
 * Nginx and Caddy config generators.
 *
 * Neither server can compute an HMAC per request without extra modules, so
 * these configs use the static-token scheme instead of `X-Doorman-Proxy-Sig`:
 *
 *   X-Doorman-Site-Key:     the public site key
 *   X-Doorman-Proxy-Token:  shared token (see `deriveProxyToken` in shared.ts)
 *   X-Doorman-Client-IP:    the visitor address as the server itself sees it
 *
 * The token travels only between the merchant's server and the Doorman edge,
 * over TLS; it is never sent to a browser. The edge is the party that checks
 * it: it compares the token with the one derived for that site key and, on a
 * match, vouches for the address towards the collector. An edge that does
 * not implement the scheme treats these requests as unsigned (the collector
 * then sees the proxy's address and the integration verifier reports it).
 *
 * Both configs
 *  - take the visitor address from the connection (`$remote_addr`,
 *    `{client_ip}`), which honours the server's own trusted-proxy settings
 *    and cannot be set by a visitor;
 *  - overwrite or delete every `X-Doorman-*` header a visitor may have sent;
 *  - forward only the `__Host-dm_id` cookie, never the site's own cookies;
 *  - pass `Set-Cookie` back unchanged, as the `__Host-` prefix requires.
 */

export interface ServerConfigOptions {
  /** Public site key (`dm_pk_...`). */
  sitePublicKey: string;
  /** Edge origin. Default `https://edge.checkoutdoorman.com`. */
  upstream?: string;
}

export interface NginxConfigOptions extends ServerConfigOptions {
  /** The shared proxy token. Nginx has no secret store, so it is written into the config. */
  proxyToken: string;
}

export interface CaddyConfigOptions extends ServerConfigOptions {
  /**
   * The shared proxy token. When omitted, the config reads it from the
   * `DOORMAN_PROXY_TOKEN` environment variable of the Caddy process.
   */
  proxyToken?: string;
}

/** Inbound headers a visitor could use to impersonate the edge or another proxy. */
const CLEARED_HEADERS = [
  'X-Doorman-Proxy-Sig',
  'X-Doorman-Timestamp',
  'X-Doorman-Edge-Internal',
  'X-Doorman-JA4',
  'X-Doorman-H2',
  'X-Doorman-TCP-OS',
];

function validated(options: ServerConfigOptions & { proxyToken?: string }): { siteKey: string; origin: URL } {
  if (!options || typeof options.sitePublicKey !== 'string' || !/^[A-Za-z0-9_-]{8,128}$/.test(options.sitePublicKey)) {
    throw new TypeError('config: sitePublicKey must be the public site key (dm_pk_...)');
  }
  if (options.proxyToken !== undefined && !/^[A-Za-z0-9_-]{16,256}$/.test(options.proxyToken)) {
    throw new TypeError('config: proxyToken must be 16-256 characters of [A-Za-z0-9_-]');
  }
  return { siteKey: options.sitePublicKey, origin: new URL(upstreamOrigin(options.upstream ?? DOORMAN_EDGE_ORIGIN)) };
}

/** An Nginx `location ^~ /_dm/` block for the `server { }` that serves the site. */
export function renderNginxConfig(options: NginxConfigOptions): string {
  if (!options || typeof options.proxyToken !== 'string') throw new TypeError('config: proxyToken is required');
  const { siteKey, origin } = validated(options);
  const tls = origin.protocol === 'https:';
  return [
    '# Checkout Doorman first-party proxy. Put this inside the server { } block of your site.',
    '# This file contains the proxy token: keep it readable by the nginx user only.',
    'location ^~ /_dm/ {',
    `    proxy_pass ${origin.origin};`,
    '    proxy_http_version 1.1;',
    ...(tls
      ? [
          '    proxy_ssl_server_name on;',
          `    proxy_ssl_name ${origin.hostname};`,
          '    proxy_ssl_protocols TLSv1.2 TLSv1.3;',
        ]
      : []),
    `    proxy_set_header Host ${origin.host};`,
    '    proxy_set_header Connection "";',
    '    proxy_set_header X-Forwarded-Host $host;',
    '',
    '    # The visitor address as nginx sees it. Behind a load balancer, configure',
    '    # set_real_ip_from / real_ip_header so that $remote_addr is the visitor.',
    `    proxy_set_header ${HEADER_CLIENT_IP} $remote_addr;`,
    `    proxy_set_header ${HEADER_SITE_KEY} "${siteKey}";`,
    `    proxy_set_header ${HEADER_PROXY_TOKEN} "${options.proxyToken}";`,
    '',
    '    # Never pass on what a visitor claims about themselves.',
    ...CLEARED_HEADERS.map((name) => `    proxy_set_header ${name} "";`),
    '    proxy_set_header X-Forwarded-For "";',
    '    proxy_set_header Forwarded "";',
    '',
    '    # Only the Doorman cookie leaves your origin; your own cookies stay here.',
    '    set $doorman_cookie "";',
    '    if ($http_cookie ~ "(?:^|;\\s*)(__Host-dm_id=[^;]+)") {',
    '        set $doorman_cookie $1;',
    '    }',
    '    proxy_set_header Cookie $doorman_cookie;',
    '    proxy_set_header Authorization "";',
    '',
    '    client_max_body_size 256k;',
    '    proxy_connect_timeout 2s;',
    '    proxy_send_timeout 3s;',
    '    proxy_read_timeout 3s;',
    '}',
    '',
  ].join('\n');
}

/** A Caddy `handle_path /_dm/*` block for the site block that serves the site. */
export function renderCaddyConfig(options: CaddyConfigOptions): string {
  const { siteKey, origin } = validated(options);
  const token = options.proxyToken ?? '{$DOORMAN_PROXY_TOKEN}';
  return [
    '# Checkout Doorman first-party proxy. Put this inside the site block of your site.',
    ...(options.proxyToken === undefined
      ? ['# The proxy token is read from the DOORMAN_PROXY_TOKEN environment variable of Caddy.']
      : ['# This file contains the proxy token: keep it readable by the caddy user only.']),
    'handle_path /_dm/* {',
    '\t# handle_path strips the matched prefix; the edge expects it.',
    '\trewrite * /_dm{uri}',
    `\treverse_proxy ${origin.origin} {`,
    '\t\theader_up Host {upstream_hostport}',
    '\t\theader_up X-Forwarded-Host {host}',
    '',
    '\t\t# The visitor address as Caddy sees it. Behind a load balancer, list it under',
    '\t\t# the global `servers { trusted_proxies ... }` option so {client_ip} is the visitor.',
    `\t\theader_up ${HEADER_CLIENT_IP} {client_ip}`,
    `\t\theader_up ${HEADER_SITE_KEY} "${siteKey}"`,
    `\t\theader_up ${HEADER_PROXY_TOKEN} "${token}"`,
    '',
    '\t\t# Never pass on what a visitor claims about themselves.',
    ...CLEARED_HEADERS.map((name) => `\t\theader_up -${name}`),
    '\t\theader_up -X-Forwarded-For',
    '\t\theader_up -Forwarded',
    '\t\theader_up -Authorization',
    '',
    '\t\t# Only the Doorman cookie leaves your origin; your own cookies stay here.',
    '\t\theader_up Cookie "^(?:.*?(?:^|;\\s*)(__Host-dm_id=[^;]+))?.*$" "$1"',
    '',
    '\t\ttransport http {',
    '\t\t\tdial_timeout 2s',
    '\t\t\tresponse_header_timeout 3s',
    '\t\t}',
    '\t}',
    '}',
    '',
  ].join('\n');
}
