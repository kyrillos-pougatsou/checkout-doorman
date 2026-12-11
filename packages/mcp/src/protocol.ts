import { performance } from 'node:perf_hooks';
import type { Pool } from 'pg';
import type { McpPrincipal } from './auth.ts';
import { READ_ONLY_STATEMENT_TIMEOUT_MS, SQLSTATE, pgErrorCode } from './db.ts';
import { SECURITY_CONTEXT, sanitizeDeep } from './sanitize.ts';
import { TOOLS, ToolInputError, findTool } from './tools.ts';

/**
 * Transport-independent part of the server: JSON-RPC 2.0 message handling
 * for the MCP methods `initialize`, `ping`, `tools/list` and `tools/call`.
 * The HTTP and stdio transports authenticate the caller and hand single
 * messages to {@link handleMessage}.
 */

export const SERVER_NAME = 'checkout-doorman-mcp';
export const SERVER_VERSION = '0.1.0';

/** Protocol revisions this server speaks, newest first. */
export const SUPPORTED_PROTOCOL_VERSIONS = ['2025-03-26', '2024-11-05'] as const;
export const LATEST_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0];

export const JSONRPC_ERRORS = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
  /** Implementation-defined server errors. */
  UNAUTHORIZED: -32001,
  FORBIDDEN: -32003,
  RATE_LIMITED: -32029,
} as const;

export type JsonRpcId = string | number | null;

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: JsonRpcId;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export function rpcError(id: JsonRpcId, code: number, message: string, data?: unknown): JsonRpcResponse {
  return { jsonrpc: '2.0', id, error: data === undefined ? { code, message } : { code, message, data } };
}

function rpcResult(id: JsonRpcId, result: unknown): JsonRpcResponse {
  return { jsonrpc: '2.0', id, result };
}

const SERVER_INSTRUCTIONS =
  'Read-only investigation tools for one Checkout Doorman site (the site of the API key in use). ' +
  'Nothing here can change data, verdicts or rules. ' +
  SECURITY_CONTEXT +
  ' Identifiers shown there may have been shortened or had characters replaced; ' +
  'untrusted_fields_altered names the fields this happened to.';

export type ToolLogEntry = {
  tool: string;
  keyId: string;
  siteId: string;
  outcome: 'ok' | 'invalid_arguments' | 'read_budget_exceeded' | 'busy' | 'internal_error';
  durationMs: number;
};

export interface ProtocolDeps {
  pool: Pool;
  /** Audit line per tool call; arguments are never logged. */
  onToolCall?: (entry: ToolLogEntry) => void;
  logError?: (context: string, err: unknown) => void;
}

/** True when the value is a JSON-RPC request or notification object (not a response, not a batch). */
export function isRpcMessage(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** True for a message that asks for a `tools/call`; such messages draw on the caller's rate limit. */
export function isToolCall(message: unknown): boolean {
  return isRpcMessage(message) && message.method === 'tools/call' && 'id' in message;
}

function validId(id: unknown): id is string | number {
  return typeof id === 'string' || (typeof id === 'number' && Number.isFinite(id));
}

function toolResult(payload: Record<string, unknown>, isError: boolean): Record<string, unknown> {
  return { content: [{ type: 'text', text: JSON.stringify(payload) }], isError };
}

function toolFailure(tool: string, code: string, message: string): Record<string, unknown> {
  return toolResult({ security_context: SECURITY_CONTEXT, tool, error: { code, message } }, true);
}

function isPoolBusy(err: unknown): boolean {
  return err instanceof Error && /timeout exceeded when trying to connect/i.test(err.message);
}

async function callTool(deps: ProtocolDeps, principal: McpPrincipal, params: unknown): Promise<Record<string, unknown> | null> {
  const p = isRpcMessage(params) ? params : {};
  const tool = findTool(p.name);
  if (tool === undefined) return null;
  const rawArgs = p.arguments === undefined || p.arguments === null ? {} : p.arguments;
  const startMs = performance.now();
  const log = (outcome: ToolLogEntry['outcome']): void => {
    deps.onToolCall?.({
      tool: tool.name,
      keyId: principal.keyId,
      siteId: principal.siteId,
      outcome,
      durationMs: Math.round(performance.now() - startMs),
    });
  };

  if (!isRpcMessage(rawArgs)) {
    log('invalid_arguments');
    return toolFailure(tool.name, 'invalid_arguments', 'arguments must be a JSON object');
  }
  try {
    const result = await tool.run({ pool: deps.pool, siteId: principal.siteId }, rawArgs);
    log('ok');
    return toolResult(
      {
        // First, so a reader meets the rule before any data.
        security_context: SECURITY_CONTEXT,
        tool: tool.name,
        site_id: principal.siteId,
        generated_at: new Date().toISOString(),
        ...(sanitizeDeep(result) as Record<string, unknown>),
      },
      false,
    );
  } catch (err) {
    if (err instanceof ToolInputError) {
      log('invalid_arguments');
      return toolFailure(tool.name, 'invalid_arguments', err.message);
    }
    if (pgErrorCode(err) === SQLSTATE.QUERY_CANCELED) {
      log('read_budget_exceeded');
      return toolFailure(
        tool.name,
        'read_budget_exceeded',
        `the query exceeded the ${READ_ONLY_STATEMENT_TIMEOUT_MS} ms read budget and was cancelled; narrow the request (smaller window or limit)`,
      );
    }
    if (isPoolBusy(err)) {
      log('busy');
      return toolFailure(tool.name, 'busy', 'all read connections are in use; retry shortly');
    }
    // Database messages can name tables and columns: log them, never return them.
    deps.logError?.(`tool ${tool.name} failed`, err);
    log('internal_error');
    return toolFailure(tool.name, 'internal_error', 'the tool failed; the error was logged on the server');
  }
}

function initializeResult(params: unknown): Record<string, unknown> {
  const requested = isRpcMessage(params) ? params.protocolVersion : undefined;
  const version = (SUPPORTED_PROTOCOL_VERSIONS as readonly unknown[]).includes(requested)
    ? (requested as string)
    : LATEST_PROTOCOL_VERSION;
  return {
    protocolVersion: version,
    capabilities: { tools: { listChanged: false } },
    serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
    instructions: SERVER_INSTRUCTIONS,
  };
}

function toolList(): Record<string, unknown> {
  return {
    tools: TOOLS.map((tool) => ({
      name: tool.name,
      description: tool.description,
      inputSchema: tool.inputSchema,
      annotations: {
        title: tool.title,
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    })),
  };
}

/**
 * Handles one JSON-RPC message on behalf of an authenticated principal.
 * Returns the response, or `null` for notifications and for responses sent
 * by the client (neither is answered).
 */
export async function handleMessage(
  deps: ProtocolDeps,
  principal: McpPrincipal,
  message: unknown,
): Promise<JsonRpcResponse | null> {
  if (!isRpcMessage(message) || message.jsonrpc !== '2.0') {
    return rpcError(null, JSONRPC_ERRORS.INVALID_REQUEST, 'not a JSON-RPC 2.0 message');
  }
  const hasId = 'id' in message;
  if (typeof message.method !== 'string') {
    // A response to a server request; this server never sends requests.
    if (hasId && ('result' in message || 'error' in message)) return null;
    return rpcError(null, JSONRPC_ERRORS.INVALID_REQUEST, 'method must be a string');
  }
  if (!hasId) return null; // notifications/initialized, notifications/cancelled, ...
  const id = message.id;
  if (!validId(id)) return rpcError(null, JSONRPC_ERRORS.INVALID_REQUEST, 'id must be a string or a number');

  switch (message.method) {
    case 'initialize':
      return rpcResult(id, initializeResult(message.params));
    case 'ping':
      return rpcResult(id, {});
    case 'tools/list':
      return rpcResult(id, toolList());
    case 'tools/call': {
      const result = await callTool(deps, principal, message.params);
      if (result === null) return rpcError(id, JSONRPC_ERRORS.INVALID_PARAMS, 'unknown tool');
      return rpcResult(id, result);
    }
    default:
      return rpcError(id, JSONRPC_ERRORS.METHOD_NOT_FOUND, 'method not found');
  }
}
