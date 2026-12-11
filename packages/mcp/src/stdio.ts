import { createInterface } from 'node:readline';
import type { Readable, Writable } from 'node:stream';
import type { McpPrincipal } from './auth.ts';
import { JSONRPC_ERRORS, handleMessage, isRpcMessage, isToolCall, rpcError } from './protocol.ts';
import type { JsonRpcId, JsonRpcResponse } from './protocol.ts';
import type { McpServer } from './server.ts';

/**
 * stdio transport for local MCP clients: newline-delimited JSON-RPC on
 * stdin / stdout, diagnostics on stderr.
 *
 * The process is bound to one API key (`DOORMAN_MCP_API_KEY`). The key goes
 * through the same lookup as an HTTP bearer token, so it needs the
 * `mcp:read` scope, pins every call to its own site, is re-checked while the
 * process runs (a revoked key stops working) and is subject to the same rate
 * limit.
 */

export interface StdioOptions {
  apiKey: string;
  input?: Readable;
  output?: Writable;
}

function idOf(message: unknown): JsonRpcId {
  if (!isRpcMessage(message)) return null;
  const id = message.id;
  return typeof id === 'string' || typeof id === 'number' ? id : null;
}

const AUTH_MESSAGES = {
  missing: 'DOORMAN_MCP_API_KEY is not set',
  invalid: 'DOORMAN_MCP_API_KEY is unknown or revoked',
  insufficient_scope: 'DOORMAN_MCP_API_KEY lacks the "mcp:read" scope; create a dedicated MCP key',
} as const;

/**
 * Serves MCP over stdio until the input stream ends. Rejects before reading
 * anything when the key is not accepted.
 */
export async function runStdio(server: McpServer, options: StdioOptions): Promise<void> {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;

  const first = await server.authenticator.authenticate(options.apiKey);
  if (!first.ok) throw new Error(AUTH_MESSAGES[first.reason]);
  server.logger('info', 'stdio transport ready', { site_id: first.principal.siteId, key_id: first.principal.keyId });

  const write = (response: JsonRpcResponse | JsonRpcResponse[]): void => {
    output.write(`${JSON.stringify(response)}\n`);
  };

  async function answer(message: unknown): Promise<JsonRpcResponse | null> {
    const id = idOf(message);
    const expectsReply = isRpcMessage(message) && 'id' in message && typeof message.method === 'string';
    let principal: McpPrincipal;
    try {
      const auth = await server.authenticator.authenticate(options.apiKey);
      if (!auth.ok) {
        const code = auth.reason === 'insufficient_scope' ? JSONRPC_ERRORS.FORBIDDEN : JSONRPC_ERRORS.UNAUTHORIZED;
        return expectsReply ? rpcError(id, code, AUTH_MESSAGES[auth.reason]) : null;
      }
      principal = auth.principal;
    } catch (err) {
      server.protocol.logError?.('authentication lookup failed', err);
      return expectsReply ? rpcError(id, JSONRPC_ERRORS.INTERNAL_ERROR, 'authentication is temporarily unavailable') : null;
    }
    if (isToolCall(message)) {
      const decision = server.limiter.take(principal.keyId);
      if (!decision.allowed) {
        return rpcError(id, JSONRPC_ERRORS.RATE_LIMITED, `rate limit of ${server.limiter.capacity} tool calls per minute exceeded`, {
          retry_after_seconds: decision.retryAfterSeconds,
        });
      }
    }
    return handleMessage(server.protocol, principal, message);
  }

  async function handleLine(line: string): Promise<void> {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      write(rpcError(null, JSONRPC_ERRORS.PARSE_ERROR, 'the message is not valid JSON'));
      return;
    }
    if (Array.isArray(parsed)) {
      if (parsed.length === 0) {
        write(rpcError(null, JSONRPC_ERRORS.INVALID_REQUEST, 'empty batch'));
        return;
      }
      const responses: JsonRpcResponse[] = [];
      for (const message of parsed) {
        const response = await answer(message);
        if (response !== null) responses.push(response);
      }
      if (responses.length > 0) write(responses);
      return;
    }
    const response = await answer(parsed);
    if (response !== null) write(response);
  }

  // Messages are answered strictly in order, one at a time.
  let queue: Promise<void> = Promise.resolve();
  const lines = createInterface({ input, crlfDelay: Infinity });
  lines.on('line', (line) => {
    if (line.trim().length === 0) return;
    queue = queue.then(() => handleLine(line)).catch((err: unknown) => {
      server.protocol.logError?.('stdio message failed', err);
    });
  });
  await new Promise<void>((resolve) => lines.once('close', resolve));
  await queue;
}
