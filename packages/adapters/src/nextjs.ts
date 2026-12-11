import {
  assertProxyConfig,
  forwardToDoorman,
  jsonResponse,
  readWebBody,
  resolveClientIp,
  splitDoormanTarget,
  toWebResponse,
} from './shared.ts';
import type { ClientIpOptions, DoormanProxyConfig } from './shared.ts';
import { WEB_RESPONSE_SOURCE, proxyCoreSource, snippetValues } from './snippet-core.ts';
import type { SnippetOptions } from './snippet-core.ts';

/**
 * Next.js App Router adapter.
 *
 * File location: `app/%5Fdm/[...path]/route.ts`. The folder is spelled
 * `%5Fdm` on purpose: Next.js treats folders starting with an underscore as
 * private and does not route them; `%5F` is the URL-encoded underscore, so
 * this folder serves `/_dm/...`.
 *
 *   import { createNextRouteHandlers } from '@checkout-doorman/adapters/nextjs';
 *
 *   export const dynamic = 'force-dynamic';
 *   export const { GET, HEAD, POST } = createNextRouteHandlers({
 *     sitePublicKey: process.env.DOORMAN_SITE_KEY!,
 *     workerSigningSecret: process.env.DOORMAN_WORKER_SIGNING_SECRET!,
 *     clientIpHeader: 'x-real-ip', // Vercel
 *   });
 *
 * A route handler has no access to the TCP connection, so the visitor
 * address always comes from a header written by the hosting platform. There
 * is no safe default: name the source explicitly.
 *   - Vercel:                      clientIpHeader: 'x-real-ip'
 *   - behind Cloudflare:           clientIpHeader: 'cf-connecting-ip'
 *   - own reverse proxy (1 hop):   forwardedForTrustedHops: 1
 */

export interface NextAdapterConfig extends DoormanProxyConfig, ClientIpOptions<Request> {}

export type NextRouteHandler = (request: Request) => Promise<Response>;

export function createNextRouteHandlers(config: NextAdapterConfig): {
  GET: NextRouteHandler;
  HEAD: NextRouteHandler;
  POST: NextRouteHandler;
} {
  assertProxyConfig(config);
  if (!config.getClientIp && !config.clientIpHeader && config.forwardedForTrustedHops === undefined) {
    throw new TypeError(
      'Doorman proxy (Next.js): set clientIpHeader, forwardedForTrustedHops or getClientIp; ' +
        'a route handler cannot see the visitor address on its own',
    );
  }
  const handler: NextRouteHandler = async (request) => {
    const url = new URL(request.url);
    const target = splitDoormanTarget(url.pathname + url.search);
    if (target === null) return toWebResponse(jsonResponse(404, 'not_found'));
    const body = await readWebBody(request);
    if (body === 'too_large') return toWebResponse(jsonResponse(413, 'payload_too_large'));
    const header = (name: string): string | null => request.headers.get(name);
    return toWebResponse(
      await forwardToDoorman(config, {
        method: request.method,
        path: target.path,
        search: target.search,
        header,
        body,
        clientIp: resolveClientIp(config, request, header, () => null),
      }),
    );
  };
  return { GET: handler, HEAD: handler, POST: handler };
}

export interface NextSnippetOptions extends SnippetOptions {
  /**
   * Where the hosting platform puts the visitor address. Default
   * `{ header: 'x-real-ip' }` (Vercel).
   */
  clientIp?: { header: string } | { forwardedForTrustedHops: number };
}

/** Path of the route file inside a Next.js project. */
export const NEXT_ROUTE_FILE = 'app/%5Fdm/[...path]/route.ts';

/** A complete, dependency-free `app/%5Fdm/[...path]/route.ts`. */
export function renderNextSnippet(options: NextSnippetOptions): string {
  const values = snippetValues(options);
  const source = options.clientIp ?? { header: 'x-real-ip' };
  let clientIp: string;
  if ('header' in source) {
    if (!/^[a-z0-9-]{1,64}$/.test(source.header)) {
      throw new TypeError('snippet: clientIp.header must be a lower-case header name');
    }
    clientIp = `request.headers.get(${JSON.stringify(source.header)})`;
  } else {
    const hops = source.forwardedForTrustedHops;
    if (!Number.isInteger(hops) || hops < 1 || hops > 8) {
      throw new TypeError('snippet: clientIp.forwardedForTrustedHops must be an integer from 1 to 8');
    }
    // Entries left of the trusted hops are written by the visitor and ignored.
    clientIp = `(request.headers.get("x-forwarded-for") ?? "").split(",").map((entry) => entry.trim()).filter(Boolean).at(-${hops})`;
  }
  return [
    `// ${NEXT_ROUTE_FILE}`,
    '//',
    '// Checkout Doorman first-party proxy for the Next.js App Router.',
    '// The folder is named %5Fdm (URL-encoded underscore): Next.js does not route folders',
    '// that start with a plain underscore.',
    '//',
    `// Set ${values.secretEnvVar} in the environment of your deployment.`,
    '',
    'export const dynamic = "force-dynamic";',
    '',
    proxyCoreSource(values, { typed: true, hmac: 'webcrypto' }),
    '',
    'async function handle(request: Request): Promise<Response> {',
    '  const url = new URL(request.url);',
    '  const result = await forwardToDoorman({',
    '    method: request.method,',
    '    target: url.pathname.slice(url.pathname.indexOf("/_dm/")) + url.search,',
    '    header: (name) => request.headers.get(name),',
    '    body: request.method === "POST" ? await request.arrayBuffer() : null,',
    '    // The visitor address as written by your hosting platform. Use a header the platform',
    '    // overwrites on every request; never one a visitor can send themselves.',
    `    clientIp: ${clientIp},`,
    `    secret: process.env.${values.secretEnvVar},`,
    '  });',
    WEB_RESPONSE_SOURCE,
    '}',
    '',
    'export { handle as GET, handle as HEAD, handle as POST };',
    '',
  ].join('\n');
}
