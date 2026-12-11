import {
  MAX_REQUEST_BODY_BYTES,
  assertProxyConfig,
  forwardToDoorman,
  gzipIfAccepted,
  resolveClientIp,
  splitDoormanTarget,
  jsonResponse,
} from './shared.ts';
import type { ClientIpOptions, DoormanProxyConfig } from './shared.ts';
import { proxyCoreSource, snippetValues } from './snippet-core.ts';
import type { NodeSnippetOptions } from './express.ts';

/**
 * Fastify adapter.
 *
 *   import { doormanFastifyPlugin } from '@checkout-doorman/adapters/fastify';
 *
 *   const app = Fastify({ trustProxy: 1 }); // when a load balancer sits in front
 *   await app.register(doormanFastifyPlugin, {
 *     sitePublicKey: process.env.DOORMAN_SITE_KEY,
 *     workerSigningSecret: process.env.DOORMAN_WORKER_SIGNING_SECRET,
 *   });
 *
 * The plugin registers `GET|HEAD|POST /_dm/*` inside its own encapsulation
 * context, where request bodies are kept as raw bytes; body parsing of the
 * rest of the application is not affected. The visitor address is
 * `request.ip`, which Fastify derives from the connection and `trustProxy`.
 */

export interface FastifyLikeRequest {
  method: string;
  url: string;
  headers: Record<string, string | string[] | undefined>;
  ip: string;
  body?: unknown;
}

export interface FastifyLikeReply {
  code(status: number): unknown;
  header(name: string, value: string | string[]): unknown;
  send(payload?: unknown): unknown;
}

export interface FastifyLikeInstance {
  removeAllContentTypeParsers(): unknown;
  addContentTypeParser(
    contentType: string,
    options: { parseAs: 'buffer'; bodyLimit?: number },
    parser: (request: unknown, body: Uint8Array, done: (err: Error | null, body?: unknown) => void) => void,
  ): unknown;
  route(options: {
    method: string[];
    url: string;
    bodyLimit?: number;
    handler: (request: any, reply: any) => Promise<unknown>;
  }): unknown;
}

export interface FastifyAdapterConfig extends DoormanProxyConfig, ClientIpOptions<FastifyLikeRequest> {}

const encoder = new TextEncoder();

/** The route handler on its own, for applications that register routes themselves. */
export function createFastifyHandler(
  config: FastifyAdapterConfig,
): (request: FastifyLikeRequest, reply: FastifyLikeReply) => Promise<unknown> {
  assertProxyConfig(config);
  return async (request, reply) => {
    const header = (name: string): string | null => {
      const value = request.headers[name];
      return Array.isArray(value) ? value.join(', ') : (value ?? null);
    };
    const target = splitDoormanTarget(request.url);
    let result = jsonResponse(404, 'not_found');
    if (target !== null) {
      const raw = request.body;
      let body: Uint8Array | null = null;
      if (raw instanceof Uint8Array) body = raw;
      else if (typeof raw === 'string') body = encoder.encode(raw);
      else if (raw !== undefined && raw !== null) body = encoder.encode(JSON.stringify(raw));
      result = await gzipIfAccepted(
        await forwardToDoorman(config, {
          method: request.method,
          path: target.path,
          search: target.search,
          header,
          body,
          clientIp: resolveClientIp(config, request, header, () => request.ip),
        }),
        header('accept-encoding'),
      );
    }
    reply.code(result.status);
    const cookies: string[] = [];
    for (const [name, value] of result.headers) {
      if (name === 'set-cookie') cookies.push(value);
      else reply.header(name, value);
    }
    if (cookies.length > 0) reply.header('set-cookie', cookies);
    return reply.send(result.body === null ? undefined : Buffer.from(result.body));
  };
}

/** Fastify plugin: `app.register(doormanFastifyPlugin, config)`. */
export async function doormanFastifyPlugin(instance: FastifyLikeInstance, config: FastifyAdapterConfig): Promise<void> {
  const handler = createFastifyHandler(config);
  instance.removeAllContentTypeParsers();
  instance.addContentTypeParser('*', { parseAs: 'buffer', bodyLimit: MAX_REQUEST_BODY_BYTES }, (_request, body, done) =>
    done(null, body),
  );
  instance.route({ method: ['GET', 'HEAD', 'POST'], url: '/_dm/*', bodyLimit: MAX_REQUEST_BODY_BYTES, handler });
}

/** A complete, dependency-free Fastify plugin file (`doorman-proxy.js`). */
export function renderFastifySnippet(options: NodeSnippetOptions): string {
  const values = snippetValues(options);
  const esm = options.moduleFormat !== 'commonjs';
  return [
    '// doorman-proxy.js: Checkout Doorman first-party proxy for Fastify.',
    '//',
    esm
      ? '//   import { doormanProxy } from "./doorman-proxy.js";'
      : '//   const { doormanProxy } = require("./doorman-proxy.js");',
    '//   const app = Fastify({ trustProxy: 1 });   // trustProxy only if a load balancer sits in front',
    '//   await app.register(doormanProxy);',
    '//',
    `// Set ${values.secretEnvVar} in the environment of your server.`,
    '',
    esm ? 'import { createHmac } from "node:crypto";' : 'const { createHmac } = require("node:crypto");',
    '',
    proxyCoreSource(values, { typed: false, hmac: 'node' }),
    '',
    '// Registered without fastify-plugin on purpose: the raw-body parser below stays',
    '// inside this plugin and does not change body parsing in the rest of your app.',
    `${esm ? 'export ' : ''}async function doormanProxy(app) {`,
    '  app.removeAllContentTypeParsers();',
    '  app.addContentTypeParser("*", { parseAs: "buffer" }, (request, body, done) => done(null, body));',
    '  app.route({',
    '    method: ["GET", "HEAD", "POST"],',
    '    url: "/_dm/*",',
    '    bodyLimit: 262144,',
    '    handler: async (request, reply) => {',
    '      const result = await forwardToDoorman({',
    '        method: request.method,',
    '        target: request.url,',
    '        header: (name) => [].concat(request.headers[name] || []).join(", ") || null,',
    '        body: request.body || null,',
    '        // request.ip follows the trustProxy setting; a visitor cannot forge it.',
    '        clientIp: request.ip,',
    `        secret: process.env.${values.secretEnvVar},`,
    '      });',
    '      reply.code(result.status);',
    '      const cookies = result.headers.filter(([name]) => name === "set-cookie").map(([, value]) => value);',
    '      for (const [name, value] of result.headers) if (name !== "set-cookie") reply.header(name, value);',
    '      if (cookies.length > 0) reply.header("set-cookie", cookies);',
    '      return reply.send(result.body === null ? undefined : Buffer.from(result.body));',
    '    },',
    '  });',
    '}',
    ...(esm ? [] : ['', 'module.exports = { doormanProxy };']),
    '',
  ].join('\n');
}
