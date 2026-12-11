import {
  assertProxyConfig,
  forwardToDoorman,
  jsonResponse,
  readWebBody,
  splitDoormanTarget,
  toWebResponse,
} from './shared.ts';
import type { DoormanProxyConfig, ProxyWarning } from './shared.ts';
import { WEB_RESPONSE_SOURCE, proxyCoreSource, snippetValues } from './snippet-core.ts';
import type { SnippetOptions } from './snippet-core.ts';

/**
 * Cloudflare Worker / Pages adapter.
 *
 * The visitor address is `CF-Connecting-IP`, which Cloudflare sets itself on
 * every request and a visitor cannot override.
 *
 *   // worker.ts, routed on example.com/_dm/*
 *   import { createCloudflareWorker } from '@checkout-doorman/adapters/cloudflare-worker';
 *   export default createCloudflareWorker();
 *
 *   // wrangler secrets / vars: DOORMAN_SITE_KEY, DOORMAN_WORKER_SIGNING_SECRET
 *
 *   // Pages: functions/_middleware.ts
 *   export const onRequest = createCloudflarePagesMiddleware();
 */

export interface CloudflareAdapterConfig {
  /** Default: `env.DOORMAN_SITE_KEY`. */
  sitePublicKey?: string;
  /** Default: `env.DOORMAN_WORKER_SIGNING_SECRET`. */
  workerSigningSecret?: string;
  /** Default: `env.DOORMAN_UPSTREAM`, then the public edge. */
  upstream?: string;
  timeoutMs?: number;
  onWarning?: (warning: ProxyWarning) => void;
  fetch?: DoormanProxyConfig['fetch'];
  now?: () => number;
  /** Handles requests outside `/_dm/*`. Default: pass through to the origin. */
  passThrough?: (request: Request) => Promise<Response> | Response;
}

type WorkerEnv = Record<string, unknown> | undefined;

function envString(env: WorkerEnv, name: string): string | undefined {
  const value = env?.[name];
  return typeof value === 'string' && value !== '' ? value : undefined;
}

async function handle(config: CloudflareAdapterConfig, request: Request, env: WorkerEnv): Promise<Response | null> {
  const url = new URL(request.url);
  const target = splitDoormanTarget(url.pathname.startsWith('/_dm/') ? url.pathname + url.search : null);
  if (target === null) return null;

  const resolved: DoormanProxyConfig = {
    sitePublicKey: config.sitePublicKey ?? envString(env, 'DOORMAN_SITE_KEY') ?? '',
    workerSigningSecret: config.workerSigningSecret ?? envString(env, 'DOORMAN_WORKER_SIGNING_SECRET') ?? '',
    upstream: config.upstream ?? envString(env, 'DOORMAN_UPSTREAM'),
    timeoutMs: config.timeoutMs,
    onWarning: config.onWarning,
    fetch: config.fetch,
    now: config.now,
  };
  try {
    assertProxyConfig(resolved);
  } catch (err) {
    // Loud during setup: a proxy that forwards without its secret would make
    // every visitor look like one Cloudflare address.
    config.onWarning?.({ code: 'misconfigured', detail: err instanceof Error ? err.message : String(err) });
    return toWebResponse(jsonResponse(500, 'doorman_proxy_misconfigured'));
  }

  const body = await readWebBody(request);
  if (body === 'too_large') return toWebResponse(jsonResponse(413, 'payload_too_large'));
  return toWebResponse(
    await forwardToDoorman(resolved, {
      method: request.method,
      path: target.path,
      search: target.search,
      header: (name) => request.headers.get(name),
      body,
      clientIp: request.headers.get('cf-connecting-ip'),
    }),
  );
}

/** A module Worker: `export default createCloudflareWorker()`. */
export function createCloudflareWorker(config: CloudflareAdapterConfig = {}): {
  fetch(request: Request, env?: Record<string, unknown>, ctx?: unknown): Promise<Response>;
} {
  return {
    async fetch(request, env) {
      const response = await handle(config, request, env);
      if (response !== null) return response;
      return config.passThrough ? config.passThrough(request) : fetch(request);
    },
  };
}

export interface PagesContext {
  request: Request;
  env?: Record<string, unknown>;
  next: () => Promise<Response>;
}

/** Cloudflare Pages middleware: `export const onRequest = createCloudflarePagesMiddleware()`. */
export function createCloudflarePagesMiddleware(
  config: CloudflareAdapterConfig = {},
): (context: PagesContext) => Promise<Response> {
  return async (context) => (await handle(config, context.request, context.env)) ?? context.next();
}

/** A complete, dependency-free module Worker to paste into the Cloudflare dashboard. */
export function renderCloudflareWorkerSnippet(options: SnippetOptions): string {
  const values = snippetValues(options);
  return [
    '// Checkout Doorman first-party proxy for Cloudflare Workers.',
    '//',
    '// 1. Create a Worker with this code and add the route  <your-domain>/_dm/*',
    `// 2. Add the signing secret:  wrangler secret put ${values.secretEnvVar}`,
    '//',
    '// Requests to /_dm/* are forwarded to Doorman together with a signed copy of the',
    '// visitor address (CF-Connecting-IP, which Cloudflare sets and a visitor cannot forge).',
    '',
    proxyCoreSource(values, { typed: false, hmac: 'webcrypto' }),
    '',
    'export default {',
    '  async fetch(request, env) {',
    '    const url = new URL(request.url);',
    '    if (!url.pathname.startsWith("/_dm/")) return fetch(request);',
    '    if (!["GET", "HEAD", "POST"].includes(request.method)) return new Response(null, { status: 405 });',
    '    const result = await forwardToDoorman({',
    '      method: request.method,',
    '      target: url.pathname + url.search,',
    '      header: (name) => request.headers.get(name),',
    '      body: request.method === "POST" ? await request.arrayBuffer() : null,',
    '      clientIp: request.headers.get("cf-connecting-ip"),',
    `      secret: env.${values.secretEnvVar},`,
    '    });',
    WEB_RESPONSE_SOURCE.replace(/^/gm, '  '),
    '  },',
    '};',
    '',
  ].join('\n');
}
