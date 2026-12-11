/**
 * Checkout Doorman first-party proxy adapters.
 *
 * Runtime handlers for programmatic use and snippet generators for the
 * onboarding screen. `integrationSnippets()` returns everything that screen
 * needs: one entry per platform with a title, the file to create and the code.
 */

export {
  DOORMAN_EDGE_ORIGIN,
  DOORMAN_PATH_PREFIX,
  HEADER_CLIENT_IP,
  HEADER_PROXY_SIG,
  HEADER_PROXY_TOKEN,
  HEADER_SITE_KEY,
  HEADER_TIMESTAMP,
  clientIpFromForwardedFor,
  deriveProxyToken,
  forwardToDoorman,
  hmacSha256Hex,
  isPublicAddress,
  normalizeClientIp,
  proxySignatureMessage,
  signClientIp,
} from './shared.ts';
export type {
  ClientIpOptions,
  DoormanProxyConfig,
  ProxyRequest,
  ProxyResponse,
  ProxyWarning,
  SignedProxyHeaders,
} from './shared.ts';

export {
  createCloudflarePagesMiddleware,
  createCloudflareWorker,
  renderCloudflareWorkerSnippet,
} from './cloudflare-worker.ts';
export type { CloudflareAdapterConfig, PagesContext } from './cloudflare-worker.ts';

export { NEXT_ROUTE_FILE, createNextRouteHandlers, renderNextSnippet } from './nextjs.ts';
export type { NextAdapterConfig, NextRouteHandler, NextSnippetOptions } from './nextjs.ts';

export { createExpressMiddleware, renderExpressSnippet } from './express.ts';
export type { ExpressAdapterConfig, ExpressMiddleware, NodeSnippetOptions } from './express.ts';

export { createFastifyHandler, doormanFastifyPlugin, renderFastifySnippet } from './fastify.ts';
export type { FastifyAdapterConfig } from './fastify.ts';

export { renderCaddyConfig, renderNginxConfig } from './nginx-caddy.ts';
export type { CaddyConfigOptions, NginxConfigOptions } from './nginx-caddy.ts';

export type { SnippetOptions } from './snippet-core.ts';

import { renderCloudflareWorkerSnippet } from './cloudflare-worker.ts';
import { renderExpressSnippet } from './express.ts';
import { renderFastifySnippet } from './fastify.ts';
import { NEXT_ROUTE_FILE, renderNextSnippet } from './nextjs.ts';
import { renderCaddyConfig, renderNginxConfig } from './nginx-caddy.ts';
import { DEFAULT_SECRET_ENV_VAR } from './snippet-core.ts';
import type { SnippetOptions } from './snippet-core.ts';

export interface IntegrationSnippet {
  id: 'script-tag' | 'cloudflare-worker' | 'nextjs' | 'express' | 'fastify' | 'nginx' | 'caddy';
  title: string;
  /** File to create or edit. */
  filename: string;
  language: 'html' | 'javascript' | 'typescript' | 'nginx' | 'caddyfile';
  code: string;
  /** Where the signing secret or proxy token has to be stored, in one sentence. */
  secretHint: string;
}

export interface IntegrationSnippetOptions extends SnippetOptions {
  /** `sha384-...` value from `sdk.sri.json`; adds `integrity` to the script tag. */
  sdkIntegrity?: string;
  /**
   * Shared proxy token for the Nginx config (`deriveProxyToken`). Without it
   * the Nginx entry is left out, because Nginx has nowhere else to read it from.
   */
  proxyToken?: string;
}

/** The `<script>` tag that loads the browser SDK from the merchant's own origin. */
export function renderScriptTag(options: { sitePublicKey: string; sdkIntegrity?: string }): string {
  if (!/^[A-Za-z0-9_-]{8,128}$/.test(options.sitePublicKey)) {
    throw new TypeError('snippet: sitePublicKey must be the public site key (dm_pk_...)');
  }
  if (options.sdkIntegrity !== undefined && !/^sha(256|384|512)-[A-Za-z0-9+/]+={0,2}$/.test(options.sdkIntegrity)) {
    throw new TypeError('snippet: sdkIntegrity must be a Subresource Integrity value (sha384-...)');
  }
  const integrity = options.sdkIntegrity ? ` integrity="${options.sdkIntegrity}"` : '';
  return `<script src="/_dm/v1/sdk.js" data-site-key="${options.sitePublicKey}"${integrity} async></script>\n`;
}

/** Every copy-paste integration, ready to render. */
export function integrationSnippets(options: IntegrationSnippetOptions): IntegrationSnippet[] {
  const secretEnvVar = options.secretEnvVar ?? DEFAULT_SECRET_ENV_VAR;
  const envHint = `Store the signing secret in the ${secretEnvVar} environment variable of the server.`;
  const snippets: IntegrationSnippet[] = [
    {
      id: 'script-tag',
      title: 'Browser SDK',
      filename: 'index.html',
      language: 'html',
      code: renderScriptTag(options),
      secretHint: 'The site key is public; no secret is involved.',
    },
    {
      id: 'cloudflare-worker',
      title: 'Cloudflare Worker',
      filename: 'worker.js',
      language: 'javascript',
      code: renderCloudflareWorkerSnippet(options),
      secretHint: `Store the signing secret with: wrangler secret put ${secretEnvVar}`,
    },
    {
      id: 'nextjs',
      title: 'Next.js (App Router)',
      filename: NEXT_ROUTE_FILE,
      language: 'typescript',
      code: renderNextSnippet(options),
      secretHint: envHint,
    },
    {
      id: 'express',
      title: 'Express',
      filename: 'doorman-proxy.js',
      language: 'javascript',
      code: renderExpressSnippet(options),
      secretHint: envHint,
    },
    {
      id: 'fastify',
      title: 'Fastify',
      filename: 'doorman-proxy.js',
      language: 'javascript',
      code: renderFastifySnippet(options),
      secretHint: envHint,
    },
  ];
  if (options.proxyToken !== undefined) {
    snippets.push({
      id: 'nginx',
      title: 'Nginx',
      filename: 'doorman-proxy.conf',
      language: 'nginx',
      code: renderNginxConfig({ sitePublicKey: options.sitePublicKey, upstream: options.upstream, proxyToken: options.proxyToken }),
      secretHint: 'The proxy token is written into this file: restrict its permissions to the nginx user.',
    });
  }
  snippets.push({
    id: 'caddy',
    title: 'Caddy',
    filename: 'Caddyfile',
    language: 'caddyfile',
    code: renderCaddyConfig({ sitePublicKey: options.sitePublicKey, upstream: options.upstream }),
    secretHint: 'Store the proxy token in the DOORMAN_PROXY_TOKEN environment variable of the Caddy process.',
  });
  return snippets;
}
