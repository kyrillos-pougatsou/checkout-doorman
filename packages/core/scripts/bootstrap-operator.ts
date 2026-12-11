import { realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import type { Pool, PoolClient } from 'pg';
import { createPool } from '../src/db/pool.ts';
import { CONFIG_CHANGED_CHANNEL } from '../src/server/caches.ts';
import {
  PASSWORD_MAX_LENGTH,
  generateApiKey,
  generatePublicSiteKey,
  generateWorkerSigningSecret,
  hashPassword,
  normalizeDomain,
} from '../src/server/console.ts';

/**
 * First-run setup of the operator console.
 *
 *     DATABASE_URL=postgres://... \
 *     DOORMAN_ADMIN_EMAIL=owner@shop.example DOORMAN_ADMIN_PASSWORD='...' \
 *     node --experimental-strip-types packages/core/scripts/bootstrap-operator.ts
 *
 * Creates, each only if it does not exist yet: the workspace, the owner
 * account, a default site with its public key and proxy signing secret, a
 * server API key (`dm_sk_live_...`) and a read-only MCP key (`dm_sk_mcp_...`).
 * Secrets are printed once, at the moment they are created; a second run
 * creates nothing and prints none. Run the migrations first.
 *
 * Optional environment:
 *   DOORMAN_WORKSPACE_NAME        default "Default workspace"
 *   DOORMAN_SITE_NAME             default "Default site"
 *   DOORMAN_SITE_DOMAIN           default: the domain of the admin e-mail
 *   DOORMAN_ADMIN_RESET_PASSWORD  set to 1 to replace the password of an existing owner
 */

export const BOOTSTRAP_MIN_PASSWORD_LENGTH = 12;

/** Arbitrary constant; serialises concurrent bootstrap runs on one database. */
const BOOTSTRAP_LOCK_KEY = '4739102264815524';

export interface BootstrapOperatorInput {
  email: string;
  password: string;
  workspaceName?: string;
  siteName?: string;
  siteDomain?: string;
  /** Replace the password when the operator already exists. */
  resetPassword?: boolean;
}

export interface BootstrapOperatorResult {
  workspace: { id: string; name: string; slug: string; created: boolean };
  operator: { id: string; email: string; role: string; created: boolean; passwordReset: boolean };
  site: { id: string; name: string; domain: string; publicSiteKey: string; created: boolean };
  /** Only what this run created; a secret that already existed is never read back. */
  secrets: { workerSigningSecret?: string; serverApiKey?: string; mcpApiKey?: string };
}

export class BootstrapError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BootstrapError';
  }
}

function slugify(name: string): string {
  const slug = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return slug.length > 0 ? slug : 'workspace';
}

async function bootstrapInTransaction(client: PoolClient, input: BootstrapOperatorInput): Promise<BootstrapOperatorResult> {
  const email = input.email.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 320) {
    throw new BootstrapError('DOORMAN_ADMIN_EMAIL must be an e-mail address');
  }
  if (input.password.length < BOOTSTRAP_MIN_PASSWORD_LENGTH || input.password.length > PASSWORD_MAX_LENGTH) {
    throw new BootstrapError(
      `DOORMAN_ADMIN_PASSWORD must be ${BOOTSTRAP_MIN_PASSWORD_LENGTH}..${PASSWORD_MAX_LENGTH} characters`,
    );
  }
  const workspaceName = input.workspaceName?.trim() || 'Default workspace';
  const siteName = input.siteName?.trim() || 'Default site';
  const siteDomain = normalizeDomain(input.siteDomain?.trim() || email.slice(email.lastIndexOf('@') + 1));
  if (siteDomain === null) throw new BootstrapError('DOORMAN_SITE_DOMAIN must be a host name such as shop.example');

  await client.query('SELECT pg_advisory_xact_lock($1::bigint)', [BOOTSTRAP_LOCK_KEY]);

  // -- operator and workspace ------------------------------------------------------
  const existing = await client.query<{ id: string; workspace_id: string; role: string }>(
    'SELECT id, workspace_id, role FROM operator_users WHERE lower(email) = $1 LIMIT 1',
    [email],
  );
  let operator = existing.rows[0] ?? null;
  const operatorCreated = operator === null;
  let workspaceCreated = false;
  let passwordReset = false;

  let workspaceId: string;
  if (operator !== null) {
    workspaceId = operator.workspace_id;
    if (input.resetPassword === true) {
      await client.query('UPDATE operator_users SET password_hash = $2 WHERE id = $1', [
        operator.id,
        await hashPassword(input.password),
      ]);
      passwordReset = true;
    }
  } else {
    const slug = slugify(workspaceName);
    const inserted = await client.query<{ id: string }>(
      `INSERT INTO workspaces (name, slug) VALUES ($1, $2) ON CONFLICT (slug) DO NOTHING RETURNING id`,
      [workspaceName, slug],
    );
    workspaceCreated = inserted.rows.length > 0;
    workspaceId =
      inserted.rows[0]?.id ??
      (await client.query<{ id: string }>('SELECT id FROM workspaces WHERE slug = $1', [slug])).rows[0]!.id;
    const created = await client.query<{ id: string; workspace_id: string; role: string }>(
      `INSERT INTO operator_users (workspace_id, email, password_hash, role)
       VALUES ($1, $2, $3, 'owner')
       RETURNING id, workspace_id, role`,
      [workspaceId, email, await hashPassword(input.password)],
    );
    operator = created.rows[0]!;
  }
  const workspace = (
    await client.query<{ id: string; name: string; slug: string }>('SELECT id, name, slug FROM workspaces WHERE id = $1', [
      workspaceId,
    ])
  ).rows[0]!;

  // -- default site ------------------------------------------------------------------
  const secrets: BootstrapOperatorResult['secrets'] = {};
  interface SiteRow {
    id: string;
    name: string;
    domain: string;
    public_site_key: string;
    worker_signing_secret: string | null;
  }
  const sites = await client.query<SiteRow>(
    `SELECT id, name, domain, public_site_key, worker_signing_secret
     FROM sites WHERE workspace_id = $1 ORDER BY created_at, id LIMIT 1`,
    [workspaceId],
  );
  let site = sites.rows[0] ?? null;
  const siteCreated = site === null;
  if (site === null) {
    secrets.workerSigningSecret = generateWorkerSigningSecret();
    const created = await client.query<SiteRow>(
      `INSERT INTO sites (workspace_id, name, domain, public_site_key, worker_signing_secret, default_mode)
       VALUES ($1, $2, $3, $4, $5, 'shadow')
       RETURNING id, name, domain, public_site_key, worker_signing_secret`,
      [workspaceId, siteName, siteDomain, generatePublicSiteKey(), secrets.workerSigningSecret],
    );
    site = created.rows[0]!;
  } else if (site.worker_signing_secret === null) {
    secrets.workerSigningSecret = generateWorkerSigningSecret();
    await client.query('UPDATE sites SET worker_signing_secret = $2 WHERE id = $1', [site.id, secrets.workerSigningSecret]);
  }

  // -- API keys -------------------------------------------------------------------------
  const keys = await client.query<{ is_mcp: boolean }>(
    `SELECT (scopes = ARRAY['mcp:read']) AS is_mcp FROM api_keys WHERE site_id = $1 AND revoked_at IS NULL`,
    [site.id],
  );
  const createKey = async (kind: 'server' | 'mcp', name: string): Promise<string> => {
    const key = generateApiKey(kind);
    await client.query(
      `INSERT INTO api_keys (site_id, name, key_prefix, key_sha256, scopes) VALUES ($1, $2, $3, $4, $5::text[])`,
      [site.id, name, key.prefix, key.sha256, key.scopes],
    );
    return key.secret;
  };
  if (!keys.rows.some((row) => !row.is_mcp)) secrets.serverApiKey = await createKey('server', 'Initial server key');
  if (!keys.rows.some((row) => row.is_mcp)) secrets.mcpApiKey = await createKey('mcp', 'Initial MCP key (read-only)');

  // A running Core API loads the new site and keys at once.
  await client.query('SELECT pg_notify($1, $2)', [CONFIG_CHANGED_CHANNEL, 'bootstrap']);

  return {
    workspace: { ...workspace, created: workspaceCreated },
    operator: { id: operator.id, email, role: operator.role, created: operatorCreated, passwordReset },
    site: { id: site.id, name: site.name, domain: site.domain, publicSiteKey: site.public_site_key, created: siteCreated },
    secrets,
  };
}

/** Idempotent first-run setup; everything happens in one transaction. */
export async function bootstrapOperator(pool: Pool, input: BootstrapOperatorInput): Promise<BootstrapOperatorResult> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await bootstrapInTransaction(client, input);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    if ((err as { code?: string }).code === '42P01') {
      throw new BootstrapError('the database schema is missing: run `npm run db:migrate` first');
    }
    throw err;
  } finally {
    client.release();
  }
}

/** The report printed by the CLI: `name=value` lines, secrets only when this run created them. */
export function formatBootstrapReport(result: BootstrapOperatorResult): string {
  const state = (created: boolean): string => (created ? 'created' : 'exists');
  const lines = [
    `workspace=${result.workspace.id} (${state(result.workspace.created)}) ${result.workspace.name}`,
    `operator=${result.operator.email} role=${result.operator.role} (${
      result.operator.created ? 'created' : result.operator.passwordReset ? 'password reset' : 'exists, password unchanged'
    })`,
    `site=${result.site.id} (${state(result.site.created)}) ${result.site.domain}`,
    `public_site_key=${result.site.publicSiteKey}`,
  ];
  const { workerSigningSecret, serverApiKey, mcpApiKey } = result.secrets;
  if (workerSigningSecret || serverApiKey || mcpApiKey) {
    lines.push('', 'Secrets created by this run. They are shown once; store them now:');
    if (workerSigningSecret) lines.push(`worker_signing_secret=${workerSigningSecret}`);
    if (serverApiKey) lines.push(`server_api_key=${serverApiKey}`);
    if (mcpApiKey) lines.push(`mcp_api_key=${mcpApiKey}`);
  } else {
    lines.push('', 'Nothing new was created; no secret is shown.');
  }
  return `${lines.join('\n')}\n`;
}

async function main(): Promise<void> {
  const email = process.env.DOORMAN_ADMIN_EMAIL;
  const password = process.env.DOORMAN_ADMIN_PASSWORD;
  if (!email || !password) {
    throw new BootstrapError('set DOORMAN_ADMIN_EMAIL and DOORMAN_ADMIN_PASSWORD');
  }
  const pool = createPool({ max: 2, application_name: 'doorman-bootstrap' });
  try {
    const result = await bootstrapOperator(pool, {
      email,
      password,
      workspaceName: process.env.DOORMAN_WORKSPACE_NAME,
      siteName: process.env.DOORMAN_SITE_NAME,
      siteDomain: process.env.DOORMAN_SITE_DOMAIN,
      resetPassword: process.env.DOORMAN_ADMIN_RESET_PASSWORD === '1',
    });
    process.stdout.write(formatBootstrapReport(result));
  } finally {
    await pool.end();
  }
}

function isCliEntryPoint(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return pathToFileURL(realpathSync(entry)).href === import.meta.url;
  } catch {
    return false;
  }
}

if (isCliEntryPoint()) {
  main().catch((err: unknown) => {
    console.error(`[bootstrap-operator] ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
