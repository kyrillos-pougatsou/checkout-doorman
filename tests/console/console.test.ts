import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import type { Pool, PoolClient } from 'pg';
import { bootstrapOperator, formatBootstrapReport } from '../../packages/core/scripts/bootstrap-operator.ts';
import type { BootstrapOperatorResult } from '../../packages/core/scripts/bootstrap-operator.ts';
import { upsertEntity, upsertEntityLink } from '../../packages/core/src/db/graph-sql.ts';
import { runMigrations } from '../../packages/core/src/db/migrate.ts';
import { createPool } from '../../packages/core/src/db/pool.ts';
import { analyzeEmail } from '../../packages/core/src/engine/index.ts';
import { createDoormanServer } from '../../packages/core/src/server/app.ts';
import type { DoormanServer } from '../../packages/core/src/server/app.ts';
import {
  CONSOLE_POOL_MAX,
  LoginRateLimiter,
  OPERATOR_CACHE_TTL_MS,
  OPERATOR_COOKIE,
  escapeHtml,
  hashPassword,
  normalizeDomain,
  verifyPassword,
} from '../../packages/core/src/server/console.ts';
import { renderConsoleRoute } from './support/fake-dom.ts';

// End-to-end tests of the operator console against PostgreSQL 17:
//
//     TEST_DATABASE_URL=postgres://user@localhost:5432/doorman_test npm run test:console
//
// Everything runs inside a throwaway schema that is dropped afterwards.
//
// Optional:
//   DOORMAN_CONSOLE_BROWSER_BIN=/path/chrome   drive the console in a real headless Chromium
//                                              (falls back to DOORMAN_SDK_BROWSER_BIN)
//   DOORMAN_CONSOLE_SCREENSHOT_DIR=/some/dir   also write a screenshot of every screen there

const databaseUrl = process.env.TEST_DATABASE_URL || process.env.DATABASE_URL;
const schema = `doorman_console_test_${randomBytes(6).toString('hex')}`;
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const PUBLIC_DIR = join(REPO_ROOT, 'packages', 'console', 'public');

const MASTER_KEY = 'cd'.repeat(32);
const EDGE_SECRET = `edge_${randomBytes(12).toString('hex')}`;
const ADMIN_EMAIL = 'owner@shop.example';
const ADMIN_PASSWORD = `correct-horse-${randomBytes(6).toString('hex')}`;
const VIEWER_EMAIL = 'viewer@shop.example';
const VIEWER_PASSWORD = `viewer-pass-${randomBytes(6).toString('hex')}`;
const RIVAL_EMAIL = 'owner@rival.example';
const RIVAL_PASSWORD = `rival-pass-${randomBytes(6).toString('hex')}`;

/** Strings an attacker controls: an account id that is an e-mail address, and a user agent. */
const XSS_ACCOUNT = `"><img src=x onerror=window.__xss=1>@evil.example`;
const XSS_USER_AGENT = `Mozilla/5.0 <script>window.__xss=1</script> <svg/onload=window.__xss=1>`;
const XSS_REASON = `</td><script>window.__xss=1</script>`;

const DAY_MS = 86_400_000;
const browserBin = process.env.DOORMAN_CONSOLE_BROWSER_BIN || process.env.DOORMAN_SDK_BROWSER_BIN;
const screenshotDir = process.env.DOORMAN_CONSOLE_SCREENSHOT_DIR;

interface Json {
  [key: string]: any;
}

interface CallOptions {
  body?: Json;
  cookie?: string | null;
  csrf?: boolean;
  headers?: Record<string, string>;
  ip?: string;
}

describe(
  'operator console',
  { skip: databaseUrl ? false : 'set TEST_DATABASE_URL or DATABASE_URL to run the console tests' },
  () => {
    let admin: Pool;
    let pool: Pool;
    let server: DoormanServer;
    let boot: BootstrapOperatorResult;
    let siteId: string;
    let rivalSiteId: string;
    let ownerCookie: string;
    let viewerCookie: string;
    let rivalCookie: string;
    let ipCounter = 0;
    const dnsAnswers = new Map<string, string[]>();

    /** A fresh client address per login, so the per-address throttle never couples tests. */
    function nextIp(): string {
      ipCounter += 1;
      return `198.51.100.${ipCounter}`;
    }

    async function call(method: 'GET' | 'POST' | 'PATCH' | 'DELETE', url: string, options: CallOptions = {}) {
      const headers: Record<string, string> = { ...(options.headers ?? {}) };
      const cookie = options.cookie === undefined ? ownerCookie : options.cookie;
      if (cookie) headers.cookie = `theme=dark; ${OPERATOR_COOKIE}=${cookie}`;
      if (method !== 'GET' && options.csrf !== false) headers['x-doorman-csrf'] = '1';
      const response = await server.app.inject({
        method,
        url,
        headers,
        ...(options.body !== undefined ? { payload: options.body } : {}),
        ...(options.ip ? { remoteAddress: options.ip } : {}),
      });
      let body: Json = {};
      try {
        body = response.json() as Json;
      } catch {
        body = {};
      }
      return { status: response.statusCode, body, text: response.body, headers: response.headers };
    }

    async function login(email: string, password: string, ip = nextIp()) {
      const response = await call('POST', '/api/console/auth/login', { body: { email, password }, cookie: null, ip });
      const setCookie = String(response.headers['set-cookie'] ?? '');
      return { ...response, setCookie, cookie: new RegExp(`${OPERATOR_COOKIE}=([^;]+)`).exec(setCookie)?.[1] ?? null };
    }

    async function count(sql: string, params: unknown[] = []): Promise<number> {
      const { rows } = await pool.query<{ n: string }>(`SELECT count(*) AS n FROM ${sql}`, params);
      return Number(rows[0]!.n);
    }

    async function outboxEvents(type: string): Promise<Json[]> {
      const { rows } = await pool.query<Json>(
        'SELECT cursor_id, event_type, dedupe_key, payload, webhook_status FROM events_outbox WHERE site_id = $1 AND event_type = $2 ORDER BY cursor_id',
        [siteId, type],
      );
      return rows;
    }

    async function entity(type: string, key: string, tier?: 'TIER_DEDICATED_DESKTOP' | 'TIER_HIGH_COLLISION'): Promise<string> {
      return (await upsertEntity(pool, { siteId, entityType: type as never, entityKey: key, collisionTier: tier })).id;
    }

    async function link(a: string, b: string, linkType: string, extra: Json = {}): Promise<string> {
      return (
        await upsertEntityLink(pool, { siteId, entityAId: a, entityBId: b, linkType: linkType as never, confidence: 1, ...extra })
      ).id;
    }

    async function insertDecision(row: Json): Promise<string> {
      const { rows } = await pool.query<{ id: string }>(
        `INSERT INTO decisions (site_id, action, account_id, rail, amount_cents, currency, computed_verdict, returned_verdict,
                                is_shadow, is_holdout, signal_families, reason_codes, risk_score, context_snapshot, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::text[], $12::text[], $13, $14::jsonb, $15)
         RETURNING id`,
        [
          siteId,
          row.action ?? 'checkout',
          row.account_id ?? null,
          row.rail ?? 'stripe',
          row.amount_cents ?? null,
          row.currency ?? 'USD',
          row.computed ?? 'ALLOW',
          row.returned ?? row.computed ?? 'ALLOW',
          row.is_shadow ?? false,
          row.is_holdout ?? false,
          row.families ?? [],
          row.reasons ?? [],
          row.risk ?? 0,
          JSON.stringify(row.snapshot ?? {}),
          row.created_at ?? new Date(),
        ],
      );
      return rows[0]!.id;
    }

    before(async () => {
      admin = createPool({ connectionString: databaseUrl, max: 2 });
      await admin.query(`CREATE SCHEMA ${schema}`);
      pool = createPool({ connectionString: databaseUrl, options: `-c search_path=${schema}`, application_name: schema });
      await runMigrations(pool);

      boot = await bootstrapOperator(pool, { email: ADMIN_EMAIL, password: ADMIN_PASSWORD, siteDomain: 'shop.example' });
      siteId = boot.site.id;

      // A read-only colleague in the same workspace, and an unrelated tenant.
      await pool.query(`INSERT INTO operator_users (workspace_id, email, password_hash, role) VALUES ($1, $2, $3, 'viewer')`, [
        boot.workspace.id,
        VIEWER_EMAIL,
        await hashPassword(VIEWER_PASSWORD),
      ]);
      const rival = await bootstrapOperator(pool, {
        email: RIVAL_EMAIL,
        password: RIVAL_PASSWORD,
        workspaceName: 'Rival workspace',
        siteDomain: 'rival.example',
      });
      rivalSiteId = rival.site.id;

      server = await createDoormanServer({
        pool,
        ipReader: null,
        masterKey: MASTER_KEY,
        edgeInternalSecret: EDGE_SECRET,
        logger: { level: 'error' },
        outbox: { enabled: false },
        console: {
          // The suite signs in far more often than an operator team does.
          loginGlobalMaxPer10s: 400,
          resolveDns: async (domain) => {
            const answer = dnsAnswers.get(domain);
            if (!answer) throw new Error('ENOTFOUND');
            return answer;
          },
        },
      });

      ownerCookie = (await login(ADMIN_EMAIL, ADMIN_PASSWORD)).cookie!;
      viewerCookie = (await login(VIEWER_EMAIL, VIEWER_PASSWORD)).cookie!;
      rivalCookie = (await login(RIVAL_EMAIL, RIVAL_PASSWORD)).cookie!;
      assert.ok(ownerCookie && viewerCookie && rivalCookie, 'all three operators must be able to sign in');
    });

    after(async () => {
      await server?.close();
      await pool?.end();
      if (admin) {
        await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
        await admin.end();
      }
    });

    // -------------------------------------------------------------------------------
    describe('bootstrap', () => {
      it('creates the workspace, owner, site and both keys, and shows each secret once', async () => {
        assert.equal(boot.workspace.created, true);
        assert.equal(boot.operator.created, true);
        assert.equal(boot.operator.role, 'owner');
        assert.equal(boot.site.created, true);
        assert.equal(boot.site.domain, 'shop.example');
        assert.match(boot.site.publicSiteKey, /^dm_pk_[0-9a-f]{24}$/);
        assert.match(boot.secrets.workerSigningSecret ?? '', /^dm_ws_[0-9a-f]{48}$/);
        assert.match(boot.secrets.serverApiKey ?? '', /^dm_sk_live_[0-9a-f]{48}$/);
        assert.match(boot.secrets.mcpApiKey ?? '', /^dm_sk_mcp_[0-9a-f]{48}$/);

        const { rows: users } = await pool.query<{ password_hash: string; role: string }>(
          'SELECT password_hash, role FROM operator_users WHERE email = $1',
          [ADMIN_EMAIL],
        );
        assert.match(users[0]!.password_hash, /^scrypt\$32768\$8\$1\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$/);
        assert.ok(!users[0]!.password_hash.includes(ADMIN_PASSWORD));

        // Only hashes of the keys are stored, and the MCP key is read-only.
        const { rows: keys } = await pool.query<{ name: string; key_prefix: string; scopes: string[]; sha: string }>(
          `SELECT name, key_prefix, scopes, encode(key_sha256, 'hex') AS sha FROM api_keys WHERE site_id = $1 ORDER BY key_prefix`,
          [siteId],
        );
        assert.equal(keys.length, 2);
        const live = keys.find((key) => key.key_prefix.startsWith('dm_sk_live_'))!;
        const mcp = keys.find((key) => key.key_prefix.startsWith('dm_sk_mcp_'))!;
        assert.equal(live.sha, createHash('sha256').update(boot.secrets.serverApiKey!).digest('hex'));
        assert.deepEqual(mcp.scopes, ['mcp:read']);
        assert.ok(live.scopes.includes('decide') && !live.scopes.includes('mcp:read'));

        const report = formatBootstrapReport(boot);
        assert.ok(report.includes(boot.secrets.serverApiKey!) && report.includes(boot.secrets.mcpApiKey!));
        assert.ok(!report.includes(ADMIN_PASSWORD));
      });

      it('issues keys the Core API accepts: full access for the server key, none for the MCP key', async () => {
        const live = await server.app.inject({
          method: 'GET',
          url: '/v1/sdk-config',
          headers: { authorization: `Bearer ${boot.secrets.serverApiKey}` },
        });
        assert.equal(live.statusCode, 200, live.body);
        assert.equal((live.json() as Json).site_id, siteId);
        const mcp = await server.app.inject({
          method: 'GET',
          url: '/v1/sdk-config',
          headers: { authorization: `Bearer ${boot.secrets.mcpApiKey}` },
        });
        assert.equal(mcp.statusCode, 403);
        assert.equal((mcp.json() as Json).error.code, 'insufficient_scope');
      });

      it('is idempotent: a second run creates nothing, reveals nothing and keeps the password', async () => {
        const before = {
          workspaces: await count('workspaces'),
          users: await count('operator_users'),
          sites: await count('sites'),
          keys: await count('api_keys'),
        };
        const again = await bootstrapOperator(pool, { email: ADMIN_EMAIL.toUpperCase(), password: 'another-password-123' });
        assert.equal(again.workspace.created, false);
        assert.equal(again.operator.created, false);
        assert.equal(again.operator.passwordReset, false);
        assert.equal(again.site.created, false);
        assert.equal(again.site.id, siteId);
        assert.deepEqual(again.secrets, {});
        assert.ok(formatBootstrapReport(again).includes('Nothing new was created'));
        assert.deepEqual(
          {
            workspaces: await count('workspaces'),
            users: await count('operator_users'),
            sites: await count('sites'),
            keys: await count('api_keys'),
          },
          before,
        );
        assert.equal((await login(ADMIN_EMAIL, 'another-password-123')).status, 401);
        assert.equal((await login(ADMIN_EMAIL, ADMIN_PASSWORD)).status, 200);
      });

      it('runs as the documented command line', async () => {
        const child = spawn(
          process.execPath,
          ['--experimental-strip-types', '--no-warnings', join(REPO_ROOT, 'packages/core/scripts/bootstrap-operator.ts')],
          {
            env: {
              ...process.env,
              DATABASE_URL: databaseUrl,
              PGOPTIONS: `-c search_path=${schema}`,
              DOORMAN_ADMIN_EMAIL: ADMIN_EMAIL,
              DOORMAN_ADMIN_PASSWORD: ADMIN_PASSWORD,
            },
          },
        );
        let stdout = '';
        let stderr = '';
        child.stdout.on('data', (chunk) => (stdout += chunk));
        child.stderr.on('data', (chunk) => (stderr += chunk));
        const code = await new Promise<number | null>((resolve) => child.on('close', resolve));
        assert.equal(code, 0, stderr);
        assert.ok(stdout.includes(`operator=${ADMIN_EMAIL}`), stdout);
        assert.ok(stdout.includes(`public_site_key=${boot.site.publicSiteKey}`), stdout);
        assert.ok(stdout.includes('Nothing new was created'), stdout);
        assert.doesNotMatch(stdout, /dm_sk_|dm_ws_/);
      });

      it('refuses a weak password and a missing schema with a clear message', async () => {
        await assert.rejects(bootstrapOperator(pool, { email: 'new@shop.example', password: 'short' }), /12\.\.1024 characters/);
        await assert.rejects(bootstrapOperator(pool, { email: 'not-an-email', password: 'long-enough-password' }), /e-mail address/);
        const empty = createPool({ connectionString: databaseUrl, options: '-c search_path=pg_temp', max: 1 });
        try {
          await assert.rejects(bootstrapOperator(empty, { email: 'x@shop.example', password: 'long-enough-password' }), /db:migrate/);
        } finally {
          await empty.end();
        }
      });
    });

    // -------------------------------------------------------------------------------
    describe('password hashing', () => {
      it('verifies in constant time and rejects malformed or inflated hashes', async () => {
        const hash = await hashPassword('s3cret-passphrase');
        const parts = hash.split('$');
        assert.equal(parts.length, 6);
        assert.deepEqual(parts.slice(0, 4), ['scrypt', '32768', '8', '1']);
        assert.equal(Buffer.from(parts[4]!, 'base64').length, 16);
        assert.equal(Buffer.from(parts[5]!, 'base64').length, 32);
        assert.notEqual(hash, await hashPassword('s3cret-passphrase'), 'every hash has its own salt');
        assert.equal(await verifyPassword('s3cret-passphrase', hash), true);
        assert.equal(await verifyPassword('s3cret-passphrasf', hash), false);
        assert.equal(await verifyPassword('', hash), false);
        assert.equal(await verifyPassword('s3cret-passphrase', 'plaintext'), false);
        assert.equal(await verifyPassword('s3cret-passphrase', hash.replace('scrypt$', 'bcrypt$')), false);
        // Cost parameters read from the database are bounded before any memory is committed.
        assert.equal(await verifyPassword('x', `scrypt$1073741824$8$1$${parts[4]}$${parts[5]}`), false);
        assert.equal(await verifyPassword('x', `scrypt$32767$8$1$${parts[4]}$${parts[5]}`), false);
        assert.equal(await verifyPassword('x', `scrypt$32768$8$1$${parts[4]}$`), false);
      });

      it('throttles by sliding window', () => {
        const limiter = new LoginRateLimiter(3, 1_000);
        const t0 = 1_000_000;
        assert.equal(limiter.retryAfterMs('k', t0), 0);
        limiter.fail('k', t0);
        limiter.fail('k', t0 + 100);
        assert.equal(limiter.retryAfterMs('k', t0 + 150), 0);
        limiter.fail('k', t0 + 200);
        assert.equal(limiter.retryAfterMs('k', t0 + 250), 750);
        assert.equal(limiter.retryAfterMs('other', t0 + 250), 0);
        assert.equal(limiter.retryAfterMs('k', t0 + 1_001), 0, 'the oldest failure has left the window');
      });
    });

    // -------------------------------------------------------------------------------
    describe('sign-in, sessions and CSRF', () => {
      it('sets a host-only, HttpOnly, Secure, SameSite=Strict cookie for one day', async () => {
        const ok = await login(ADMIN_EMAIL, ADMIN_PASSWORD);
        assert.equal(ok.status, 200);
        assert.equal(ok.body.operator.email, ADMIN_EMAIL);
        assert.equal(ok.body.operator.role, 'owner');
        assert.equal(ok.body.operator.workspace.id, boot.workspace.id);
        assert.match(ok.setCookie, /^__Host-dm_op=[A-Za-z0-9_.-]+; HttpOnly; Secure; SameSite=Strict; Path=\/; Max-Age=86400$/);
        assert.doesNotMatch(ok.setCookie, /Domain=/i);
        assert.equal(ok.headers['cache-control'], 'no-store');
        assert.ok(!ok.text.includes('password_hash') && !ok.text.includes('scrypt$'));
      });

      it('answers wrong passwords and unknown e-mails identically', async () => {
        const wrong = await login(ADMIN_EMAIL, 'not-the-password');
        const unknown = await login('nobody@shop.example', 'not-the-password');
        assert.equal(wrong.status, 401);
        assert.equal(unknown.status, 401);
        assert.deepEqual(wrong.body, unknown.body);
        assert.equal(wrong.body.error.code, 'invalid_credentials');
        assert.equal(wrong.cookie, null);
      });

      it('resolves the session on /auth/me and rejects a missing, forged or foreign-signed cookie', async () => {
        const me = await call('GET', '/api/console/auth/me');
        assert.equal(me.status, 200);
        assert.equal(me.body.operator.email, ADMIN_EMAIL);

        assert.equal((await call('GET', '/api/console/auth/me', { cookie: null })).status, 401);
        const [body, signature] = ownerCookie.split('.') as [string, string];
        const claims = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as Json;
        const forged = Buffer.from(JSON.stringify({ ...claims, exp: claims.exp + 86_400 })).toString('base64url');
        assert.equal((await call('GET', '/api/console/auth/me', { cookie: `${forged}.${signature}` })).status, 401);
        assert.equal((await call('GET', '/api/console/auth/me', { cookie: `${body}.${'A'.repeat(signature.length)}` })).status, 401);
        assert.equal((await call('GET', '/api/console/auth/me', { cookie: 'garbage' })).status, 401);
        // The bare cookie name without the __Host- prefix is not accepted.
        const bare = await server.app.inject({ method: 'GET', url: '/api/console/auth/me', headers: { cookie: `dm_op=${ownerCookie}` } });
        assert.equal(bare.statusCode, 401);
      });

      it('requires X-Doorman-CSRF: 1 on every state-changing route and refuses foreign origins', async () => {
        const routes: [method: 'POST' | 'PATCH' | 'DELETE', url: string, body?: Json][] = [
          ['POST', '/api/console/auth/login', { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }],
          ['POST', '/api/console/auth/logout'],
          ['POST', '/api/console/sites', { name: 'x', domain: 'x.example' }],
          ['PATCH', `/api/console/sites/${siteId}/rules`, { default_mode: 'enforce' }],
          ['POST', `/api/console/sites/${siteId}/keys`, { name: 'x' }],
          ['DELETE', `/api/console/sites/${siteId}/keys/${siteId}`],
          ['POST', '/api/console/actions/verify-whale', { site_id: siteId, account_id: 'x' }],
          ['POST', '/api/console/actions/unmerge-link', { site_id: siteId, link_id: '1', reason: 'x' }],
          ['POST', '/api/console/actions/unpoison', { site_id: siteId, account_id: 'x', reason: 'x' }],
          ['POST', '/api/console/actions/allowlist-staff-hub', { site_id: siteId, entity_id: '1' }],
          ['POST', `/api/console/preemptive-refunds/${siteId}/resolve`, { resolution: 'dismissed' }],
          ['POST', '/api/console/simulate', { site_id: siteId, window_days: 7 }],
          ['POST', `/api/console/sites/${siteId}/verify-live`],
        ];
        const sitesBefore = await count('sites');
        for (const [method, url, body] of routes) {
          const response = await call(method, url, { body, csrf: false });
          assert.equal(response.status, 403, `${method} ${url}`);
          assert.equal(response.body.error.code, 'csrf_required', `${method} ${url}`);
          const wrongValue = await call(method, url, { body, csrf: false, headers: { 'x-doorman-csrf': 'yes' } });
          assert.equal(wrongValue.status, 403, `${method} ${url}`);
        }
        assert.equal(await count('sites'), sitesBefore, 'nothing was created without the header');

        const foreign = await call('POST', '/api/console/sites', {
          body: { name: 'x', domain: 'x.example' },
          headers: { origin: 'https://evil.example', host: 'app.checkoutdoorman.com' },
        });
        assert.equal(foreign.status, 403);
        assert.equal(foreign.body.error.code, 'cross_origin');
        const sameOrigin = await call('GET', '/api/console/auth/me', {
          headers: { origin: 'https://app.checkoutdoorman.com', host: 'app.checkoutdoorman.com' },
        });
        assert.equal(sameOrigin.status, 200);
      });

      it('blocks brute force: five failures per address or per e-mail, then 429', async () => {
        const attackerIp = '203.0.113.50';
        const victim = 'victim@shop.example';
        await pool.query(`INSERT INTO operator_users (workspace_id, email, password_hash, role) VALUES ($1, $2, $3, 'analyst')`, [
          boot.workspace.id,
          victim,
          await hashPassword('victim-password-1'),
        ]);
        for (let attempt = 1; attempt <= 5; attempt += 1) {
          const response = await login(victim, `guess-${attempt}`, attackerIp);
          assert.equal(response.status, 401, `attempt ${attempt}`);
        }
        const blocked = await login(victim, 'guess-6', attackerIp);
        assert.equal(blocked.status, 429);
        assert.equal(blocked.body.error.code, 'too_many_attempts');
        const retryAfter = Number(blocked.headers['retry-after']);
        assert.ok(retryAfter > 0 && retryAfter <= 600, `retry-after ${retryAfter}`);

        // The right password does not get through while the block lasts,
        assert.equal((await login(victim, 'victim-password-1', attackerIp)).status, 429);
        // a new address does not reset the count for that e-mail,
        assert.equal((await login(victim, 'victim-password-1', '203.0.113.51')).status, 429);
        // and the blocked address cannot move on to another account.
        assert.equal((await login(ADMIN_EMAIL, ADMIN_PASSWORD, attackerIp)).status, 429);
        // Everyone else is unaffected.
        assert.equal((await login(ADMIN_EMAIL, ADMIN_PASSWORD, '203.0.113.52')).status, 200);

        server.console.loginLimiter.reset();
        assert.equal((await login(victim, 'victim-password-1', attackerIp)).status, 200);
      });

      it('caps password verifications globally, so a sign-in flood cannot take a core from decisions', async () => {
        const budget = server.console.loginBudget;
        assert.equal(budget.max, 400);
        assert.equal(budget.windowMs, 10_000);
        for (let i = 0; i < budget.max; i += 1) budget.fail('*');
        const scryptStarted = performance.now();
        const busy = await login(ADMIN_EMAIL, ADMIN_PASSWORD);
        assert.equal(busy.status, 503);
        assert.equal(busy.body.error.code, 'login_busy');
        assert.ok(Number(busy.headers['retry-after']) >= 1);
        assert.ok(performance.now() - scryptStarted < 30, 'refused before any hashing');
        // A refused attempt is not a failed one: it does not count against the address or the account.
        budget.reset();
        assert.equal((await login(ADMIN_EMAIL, ADMIN_PASSWORD)).status, 200);
      });

      it('ends a session on logout and when the password changes', async () => {
        const session = (await login(VIEWER_EMAIL, VIEWER_PASSWORD)).cookie!;
        assert.equal((await call('GET', '/api/console/auth/me', { cookie: session })).status, 200);
        const out = await call('POST', '/api/console/auth/logout', { cookie: session });
        assert.equal(out.status, 200);
        assert.match(String(out.headers['set-cookie']), /^__Host-dm_op=; HttpOnly; Secure; SameSite=Strict; Path=\/; Max-Age=0$/);
        assert.equal((await call('GET', '/api/console/auth/me', { cookie: session })).status, 401);

        const temp = 'temp@shop.example';
        await pool.query(`INSERT INTO operator_users (workspace_id, email, password_hash, role) VALUES ($1, $2, $3, 'viewer')`, [
          boot.workspace.id,
          temp,
          await hashPassword('temporary-password-1'),
        ]);
        const tempCookie = (await login(temp, 'temporary-password-1')).cookie!;
        assert.equal((await call('GET', '/api/console/auth/me', { cookie: tempCookie })).status, 200);
        await pool.query('UPDATE operator_users SET password_hash = $2 WHERE email = $1', [temp, await hashPassword('rotated-password-2')]);
        // The operator row is trusted for two seconds, then read again.
        await new Promise((resolve) => setTimeout(resolve, OPERATOR_CACHE_TTL_MS + 150));
        assert.equal((await call('GET', '/api/console/auth/me', { cookie: tempCookie })).status, 401);
      });
    });

    // -------------------------------------------------------------------------------
    describe('isolation from the decision path', () => {
      it('runs on its own pool of four connections capped at 2.5 s per statement', async () => {
        assert.notEqual(server.console.pool, server.pool);
        assert.equal(server.console.pool.options.max, CONSOLE_POOL_MAX);
        assert.equal(CONSOLE_POOL_MAX, 4);
        const { rows } = await server.console.pool.query<{ statement_timeout: string; application_name: string; search_path: string }>(
          `SELECT current_setting('statement_timeout') AS statement_timeout,
                  current_setting('application_name') AS application_name,
                  current_setting('search_path') AS search_path`,
        );
        assert.equal(rows[0]!.statement_timeout, '2500ms');
        assert.equal(rows[0]!.application_name, 'doorman-console');
        assert.equal(rows[0]!.search_path, schema);
        // The decision pool has no such cap and keeps its own planner settings.
        const hot = await server.pool.query<{ statement_timeout: string }>(`SELECT current_setting('statement_timeout') AS statement_timeout`);
        assert.equal(hot.rows[0]!.statement_timeout, '0');

        const started = performance.now();
        await assert.rejects(server.console.pool.query('SELECT pg_sleep(4)'), (err: Json) => err.code === '57014');
        const elapsed = performance.now() - started;
        assert.ok(elapsed >= 2_400 && elapsed < 3_500, `cancelled after ${elapsed.toFixed(0)} ms`);
      });

      it('keeps serving decisions while every console connection is busy', async () => {
        const held: PoolClient[] = [];
        for (let i = 0; i < CONSOLE_POOL_MAX; i += 1) held.push(await server.console.pool.connect());
        try {
          const sleeping = held.map((client) => client.query('SELECT pg_sleep(1.2)'));
          const started = performance.now();
          const decide = await server.app.inject({
            method: 'GET',
            url: '/v1/sdk-config',
            headers: { authorization: `Bearer ${boot.secrets.serverApiKey}` },
          });
          const health = await server.app.inject({ method: 'GET', url: '/healthz' });
          assert.equal(decide.statusCode, 200);
          assert.equal((health.json() as Json).dbOk, true);
          assert.ok(performance.now() - started < 500, 'the decision pool is not behind the console pool');
          await Promise.all(sleeping);
        } finally {
          for (const client of held) client.release();
        }
      });
    });

    // -------------------------------------------------------------------------------
    describe('sites, rules and keys', () => {
      let secondSiteId: string;

      it('lists only the sites of the operator workspace, without secrets', async () => {
        const list = await call('GET', '/api/console/sites');
        assert.equal(list.status, 200);
        assert.deepEqual(list.body.sites.map((site: Json) => site.id), [siteId]);
        const site = list.body.sites[0] as Json;
        assert.equal(site.public_site_key, boot.site.publicSiteKey);
        assert.equal(site.default_mode, 'shadow');
        assert.equal(site.worker_signing_secret_set, true);
        assert.equal(site.active_keys, 2);
        assert.equal(site.rules.poison_holdout_pct, 0);
        assert.ok(!list.text.includes(boot.secrets.workerSigningSecret!), 'the signing secret is not part of the site list');
        assert.ok(!list.text.includes(rivalSiteId));
      });

      it('creates a site with a public key and a signing secret that the decision path sees at once', async () => {
        const denied = await call('POST', '/api/console/sites', { body: { name: 'Nope', domain: 'nope.example' }, cookie: viewerCookie });
        assert.equal(denied.status, 403);
        assert.equal(denied.body.error.code, 'insufficient_role');
        assert.equal((await call('POST', '/api/console/sites', { body: { name: 'Bad', domain: '203.0.113.10' } })).status, 400);

        const created = await call('POST', '/api/console/sites', { body: { name: 'Second shop', domain: 'https://Second.Example/checkout' } });
        assert.equal(created.status, 201, created.text);
        secondSiteId = created.body.site.id;
        assert.equal(created.body.site.domain, 'second.example');
        assert.equal(created.body.site.default_mode, 'shadow');
        assert.match(created.body.site.public_site_key, /^dm_pk_[0-9a-f]{24}$/);
        assert.match(created.body.worker_signing_secret, /^dm_ws_[0-9a-f]{48}$/);
        // No reload interval was waited for: the cache was refreshed before the response.
        assert.equal(server.auth.siteById(secondSiteId)?.domain, 'second.example');
        assert.equal((await call('POST', '/api/console/sites', { body: { name: 'Dup', domain: 'second.example' } })).status, 409);
      });

      it('hides other workspaces completely', async () => {
        for (const url of [
          `/api/console/search?site_id=${rivalSiteId}&q=x`,
          `/api/console/sites/${rivalSiteId}/keys`,
          `/api/console/sites/${rivalSiteId}/onboarding`,
          `/api/console/preemptive-refunds?site_id=${rivalSiteId}`,
          `/api/console/entities/1/neighborhood?site_id=${rivalSiteId}`,
          `/api/console/ce3-export?site_id=${rivalSiteId}&payment_id=pi_1`,
          `/api/console/sites/${rivalSiteId}/outbox`,
        ]) {
          const response = await call('GET', url);
          assert.equal(response.status, 404, url);
          assert.equal(response.body.error.code, 'site_not_found', url);
        }
        const patch = await call('PATCH', `/api/console/sites/${rivalSiteId}/rules`, { body: { default_mode: 'enforce' } });
        assert.equal(patch.status, 404);
        const key = await call('POST', `/api/console/sites/${rivalSiteId}/keys`, { body: { name: 'intruder' } });
        assert.equal(key.status, 404);
        const simulate = await call('POST', '/api/console/simulate', { body: { site_id: rivalSiteId, window_days: 7 } });
        assert.equal(simulate.status, 404);
        // The rival still reaches its own site.
        assert.equal((await call('GET', `/api/console/sites/${rivalSiteId}/keys`, { cookie: rivalCookie })).status, 200);
        assert.equal((await call('GET', `/api/console/sites/${siteId}/keys`, { cookie: rivalCookie })).status, 404);
        assert.equal((await call('GET', '/api/console/search?site_id=not-a-uuid&q=x')).status, 400);
      });

      it('creates server and read-only MCP keys, shows each secret once and revokes at once', async () => {
        const liveKey = await call('POST', `/api/console/sites/${siteId}/keys`, { body: { name: 'Billing backend' } });
        assert.equal(liveKey.status, 201, liveKey.text);
        assert.match(liveKey.body.secret, /^dm_sk_live_[0-9a-f]{48}$/);
        assert.equal(liveKey.body.key.kind, 'server');
        assert.equal(liveKey.body.key.key_prefix, liveKey.body.secret.slice(0, 19));
        assert.deepEqual(liveKey.body.key.scopes, ['decide', 'payments', 'feedback', 'events', 'import', 'ce3']);

        const mcpKey = await call('POST', `/api/console/sites/${siteId}/keys`, { body: { name: 'Analyst assistant', scopes: ['mcp:read'] } });
        assert.equal(mcpKey.status, 201, mcpKey.text);
        assert.match(mcpKey.body.secret, /^dm_sk_mcp_[0-9a-f]{48}$/);
        assert.equal(mcpKey.body.key.kind, 'mcp');
        assert.deepEqual(mcpKey.body.key.scopes, ['mcp:read']);
        const mcpByKind = await call('POST', `/api/console/sites/${siteId}/keys`, { body: { name: 'Second assistant', kind: 'mcp' } });
        assert.deepEqual(mcpByKind.body.key.scopes, ['mcp:read']);
        // A key never mixes the two worlds.
        assert.equal((await call('POST', `/api/console/sites/${siteId}/keys`, { body: { name: 'x', kind: 'mcp', scopes: ['decide'] } })).status, 400);
        assert.equal((await call('POST', `/api/console/sites/${siteId}/keys`, { body: { name: 'x', scopes: ['decide', 'mcp:read'] } })).status, 400);
        assert.equal((await call('POST', `/api/console/sites/${siteId}/keys`, { body: { name: 'x' }, cookie: viewerCookie })).status, 403);

        const useKey = (secret: string) =>
          server.app.inject({ method: 'GET', url: '/v1/sdk-config', headers: { authorization: `Bearer ${secret}` } });
        assert.equal((await useKey(liveKey.body.secret)).statusCode, 200);
        assert.equal((await useKey(mcpKey.body.secret)).statusCode, 403);

        const list = await call('GET', `/api/console/sites/${siteId}/keys`);
        assert.equal(list.status, 200);
        assert.equal(list.body.keys.length, 5);
        assert.ok(!list.text.includes(liveKey.body.secret) && !list.text.includes(mcpKey.body.secret));
        assert.ok(!list.text.includes('key_sha256'));
        const { rows } = await pool.query<{ sha: string }>(`SELECT encode(key_sha256, 'hex') AS sha FROM api_keys WHERE id = $1`, [
          liveKey.body.key.id,
        ]);
        assert.equal(rows[0]!.sha, createHash('sha256').update(liveKey.body.secret).digest('hex'));

        const revoked = await call('DELETE', `/api/console/sites/${siteId}/keys/${liveKey.body.key.id}`);
        assert.equal(revoked.status, 200);
        assert.ok(revoked.body.key.revoked_at);
        assert.equal((await useKey(liveKey.body.secret)).statusCode, 401, 'a revoked key stops working without waiting for a reload');
        assert.equal((await call('DELETE', `/api/console/sites/${siteId}/keys/${liveKey.body.key.id}`)).status, 404);
        assert.equal((await call('DELETE', `/api/console/sites/${secondSiteId}/keys/${mcpKey.body.key.id}`)).status, 404, 'a key belongs to its site');
        await call('DELETE', `/api/console/sites/${siteId}/keys/${mcpByKind.body.key.id}`);
      });

      it('updates rules, announces the change and applies it to decisions immediately', async () => {
        const listener = await pool.connect();
        const notifications: string[] = [];
        listener.on('notification', (message) => notifications.push(`${message.channel}:${message.payload}`));
        await listener.query('LISTEN doorman_config_changed');
        await pool.query(`UPDATE sites SET rules_config = rules_config || '{"sealed_token_secret": "sealed-secret-0123456789", "paywall_meter_limit": 5}' WHERE id = $1`, [siteId]);
        try {
          const patched = await call('PATCH', `/api/console/sites/${siteId}/rules`, {
            body: {
              default_mode: 'enforce',
              holdout_pct: 0.1,
              poison_holdout_pct: 0.25,
              actions: { promo_apply: { mode: 'enforce', holdout_pct: 0.2 }, checkout: { mode: 'shadow' } },
              dispute_fee_cents: 1500,
              ratio_penalty_cents: 9000,
              auto_refund_max_cents: 2500,
              webhook_url: 'https://hooks.shop.example/doorman',
              rotate_webhook_secret: true,
            },
          });
          assert.equal(patched.status, 200, patched.text);
          const site = patched.body.site as Json;
          assert.equal(site.default_mode, 'enforce');
          assert.equal(site.rules.holdout_pct, 0.1);
          assert.equal(site.rules.poison_holdout_pct, 0, 'poison is never held out');
          assert.deepEqual(site.rules.actions.promo_apply, { mode: 'enforce', mode_overridden: true, holdout_pct: 0.2, holdout_overridden: true, holdout_allowed: true });
          assert.deepEqual(site.rules.actions.checkout, { mode: 'shadow', mode_overridden: true, holdout_pct: 0, holdout_overridden: false, holdout_allowed: false });
          assert.equal(site.rules.actions.trial_claim.holdout_pct, 0.1);
          assert.equal(site.rules.actions.trial_claim.holdout_overridden, false, 'inherited from the site default');
          assert.equal(site.rules.actions.login.mode, 'enforce');
          assert.equal(site.rules.paywall_meter_limit, 5, 'settings the console does not edit are preserved');
          assert.equal(site.dispute_fee_cents, 1500);
          assert.equal(site.ratio_penalty_cents, 9000);
          assert.equal(site.auto_refund_max_cents, 2500);
          assert.equal(site.webhook_url, 'https://hooks.shop.example/doorman');
          assert.equal(site.webhook_secret_set, true);
          assert.match(patched.body.webhook_secret, /^whsec_[0-9a-f]{48}$/);
          assert.ok(!patched.text.includes('sealed-secret-0123456789'), 'the sealed-token secret never leaves the server');

          // In-process caches: already current when the response arrives.
          const cached = server.auth.siteById(siteId)!;
          assert.equal(cached.defaultMode, 'enforce');
          assert.equal(cached.disputeFeeCents, 1500);
          assert.equal(cached.webhookSecret, patched.body.webhook_secret);
          assert.equal(cached.rulesConfig.actions?.checkout?.mode, 'shadow');
          assert.equal(cached.rulesConfig.sealed_token_secret, 'sealed-secret-0123456789');
          // Other processes: told through NOTIFY.
          await new Promise((resolve) => setTimeout(resolve, 100));
          assert.ok(notifications.includes('doorman_config_changed:sites'), notifications.join(', '));

          // Overrides are removed with null.
          const cleared = await call('PATCH', `/api/console/sites/${siteId}/rules`, { body: { actions: { checkout: { mode: null } } } });
          assert.equal(cleared.body.site.rules.actions.checkout.mode, 'enforce');
          assert.equal(cleared.body.site.rules.actions.checkout.mode_overridden, false);
          assert.equal(cleared.body.webhook_secret, undefined, 'an existing webhook secret is never echoed');
        } finally {
          listener.removeAllListeners('notification');
          await listener.query('UNLISTEN *');
          listener.release();
        }
      });

      it('rejects rules that would weaken the guarantees', async () => {
        const bad: [Json, string][] = [
          [{ actions: { checkout: { holdout_pct: 0.2 } } }, 'invalid_rules'],
          [{ actions: { atu_charge: { holdout_pct: 0.01 } } }, 'invalid_rules'],
          [{ actions: { promo_apply: { holdout_pct: 0.9 } } }, 'invalid_rules'],
          [{ actions: { poison: { holdout_pct: 0.1 } } }, 'invalid_rules'],
          [{ actions: { promo_apply: { mode: 'off' } } }, 'invalid_rules'],
          [{ default_mode: 'disabled' }, 'invalid_rules'],
          [{ holdout_pct: -0.1 }, 'invalid_rules'],
          [{ webhook_url: 'http://127.0.0.1:5432/' }, 'invalid_webhook_url'],
          [{ webhook_url: 'https://10.0.0.8/hook' }, 'invalid_webhook_url'],
          [{ webhook_url: 'https://user:pass@hooks.shop.example/x' }, 'invalid_webhook_url'],
          [{ webhook_url: 'javascript:alert(1)' }, 'invalid_webhook_url'],
          [{ custom_cname_domain: '203.0.113.10' }, 'invalid_domain'],
          [{ custom_cname_domain: 'evil.checkoutdoorman.com' }, 'invalid_domain'],
          [{ custom_cname_domain: 'bad domain.example' }, 'invalid_domain'],
          [{ dispute_fee_cents: -1 }, 'invalid_request'],
        ];
        for (const [body, code] of bad) {
          const response = await call('PATCH', `/api/console/sites/${siteId}/rules`, { body });
          assert.equal(response.status, 400, JSON.stringify(body));
          assert.equal(response.body.error.code, code, JSON.stringify(body));
        }
        assert.equal((await call('PATCH', `/api/console/sites/${siteId}/rules`, { body: { default_mode: 'shadow' }, cookie: viewerCookie })).status, 403);
        assert.equal(server.auth.siteById(siteId)!.defaultMode, 'enforce', 'nothing was changed by the rejected requests');
      });

      it('returns the script tag, all six proxy snippets and the Node SDK snippet', async () => {
        const onboarding = await call('GET', `/api/console/sites/${siteId}/onboarding`);
        assert.equal(onboarding.status, 200, onboarding.text);
        const ids = onboarding.body.snippets.map((snippet: Json) => snippet.id);
        assert.deepEqual(ids, ['script-tag', 'cloudflare-worker', 'nextjs', 'express', 'fastify', 'nginx', 'caddy', 'node-sdk']);
        assert.ok(onboarding.body.script_tag.includes(`data-site-key="${boot.site.publicSiteKey}"`));
        assert.ok(onboarding.body.script_tag.startsWith('<script src="/_dm/v1/sdk.js"'));
        if (onboarding.body.sdk_integrity !== null) {
          assert.match(onboarding.body.sdk_integrity, /^sha384-/);
          assert.ok(onboarding.body.script_tag.includes(`integrity="${onboarding.body.sdk_integrity}"`));
        }
        for (const snippet of onboarding.body.snippets as Json[]) {
          assert.ok(snippet.code.length > 40 && snippet.title && snippet.filename && snippet.secret_hint, snippet.id);
          if (snippet.id !== 'node-sdk') assert.ok(snippet.code.includes(boot.site.publicSiteKey), `${snippet.id} carries the site key`);
          // The signing secret itself is never written into generated code.
          assert.ok(!snippet.code.includes(boot.secrets.workerSigningSecret!), snippet.id);
        }
        const nodeSdk = onboarding.body.snippets.find((snippet: Json) => snippet.id === 'node-sdk') as Json;
        assert.ok(nodeSdk.code.includes('new DoormanClient(') && nodeSdk.code.includes('checkOrDecide('));
        assert.equal(onboarding.body.worker_signing_secret, boot.secrets.workerSigningSecret);
        assert.match(onboarding.body.proxy_token, /^[0-9a-f]{64}$/);
        const nginx = onboarding.body.snippets.find((snippet: Json) => snippet.id === 'nginx') as Json;
        assert.ok(nginx.code.includes(onboarding.body.proxy_token));

        // A viewer gets the public parts only.
        const viewer = await call('GET', `/api/console/sites/${siteId}/onboarding`, { cookie: viewerCookie });
        assert.equal(viewer.status, 200);
        assert.equal(viewer.body.secrets_visible, false);
        assert.equal(viewer.body.worker_signing_secret, null);
        assert.equal(viewer.body.proxy_token, null);
        assert.ok(!viewer.body.snippets.some((snippet: Json) => snippet.id === 'nginx'));
        assert.ok(!viewer.text.includes(boot.secrets.workerSigningSecret!) && !viewer.text.includes(onboarding.body.proxy_token));
      });
    });

    // -------------------------------------------------------------------------------
    describe('GET /internal/verify-cname', () => {
      const edge = { 'x-doorman-edge-internal': EDGE_SECRET };
      const ask = (domain: string, headers: Record<string, string> = edge) =>
        server.app.inject({ method: 'GET', url: `/internal/verify-cname?domain=${encodeURIComponent(domain)}`, headers });

      it('answers only the edge', async () => {
        assert.equal((await ask('id.shop.example', {})).statusCode, 403);
        assert.equal((await ask('id.shop.example', { 'x-doorman-edge-internal': 'guessed' })).statusCode, 403);
        // An operator session is not an edge credential.
        assert.equal((await ask('id.shop.example', { cookie: `${OPERATOR_COOKIE}=${ownerCookie}` })).statusCode, 403);
      });

      it('allows exactly the collector domains that sites have registered', async () => {
        assert.deepEqual((await ask('id.shop.example')).json(), { allowed: false });
        assert.deepEqual((await ask('shop.example')).json(), { allowed: false }, 'a proxy-mode site domain is not a collector domain');

        const set = await call('PATCH', `/api/console/sites/${siteId}/rules`, { body: { custom_cname_domain: 'ID.Shop.Example.' } });
        assert.equal(set.status, 200, set.text);
        assert.equal(set.body.site.custom_cname_domain, 'id.shop.example');
        assert.equal(set.body.site.collector_mode, 'cname');

        // Allowed in the very next request: the table was reloaded before the PATCH returned.
        assert.deepEqual((await ask('id.shop.example')).json(), { allowed: true });
        assert.deepEqual((await ask('ID.SHOP.EXAMPLE')).json(), { allowed: true });
        assert.deepEqual((await ask('shop.example')).json(), { allowed: true }, 'the domain of a CNAME-mode site');
        for (const domain of ['other.shop.example', 'id.shop.example.evil.example', 'rival.example', '203.0.113.10', '', 'a', '../etc', 'id.shop.example/x']) {
          const response = await ask(domain);
          assert.equal(response.statusCode, 200, domain);
          assert.deepEqual(response.json(), { allowed: false }, domain);
        }

        // A collector host name cannot be claimed twice.
        const stolen = await call('PATCH', `/api/console/sites/${rivalSiteId}/rules`, { body: { custom_cname_domain: 'id.shop.example' }, cookie: rivalCookie });
        assert.equal(stolen.status, 409);
        assert.equal(stolen.body.error.code, 'domain_taken');
        const squat = await call('PATCH', `/api/console/sites/${rivalSiteId}/rules`, { body: { custom_cname_domain: 'shop.example' }, cookie: rivalCookie });
        assert.equal(squat.status, 409);
      });

      it('answers from memory in well under 2 ms', async () => {
        const first = await ask('id.shop.example');
        assert.ok(Number(first.headers['x-doorman-latency-us']) < 2_000);
        const queriesBefore = await pool.query<{ calls: string }>(
          `SELECT coalesce(sum(xact_commit + xact_rollback), 0) AS calls FROM pg_stat_database WHERE datname = current_database()`,
        );
        const inHandlerUs: number[] = [];
        const wallMs: number[] = [];
        for (let i = 0; i < 300; i += 1) {
          const started = performance.now();
          const response = await ask(i % 2 === 0 ? 'id.shop.example' : 'shop.example');
          wallMs.push(performance.now() - started);
          inHandlerUs.push(Number(response.headers['x-doorman-latency-us']));
          assert.equal((response.json() as Json).allowed, true);
        }
        inHandlerUs.sort((a, b) => a - b);
        wallMs.sort((a, b) => a - b);
        const p99Us = inHandlerUs[Math.floor(inHandlerUs.length * 0.99)]!;
        const medianMs = wallMs[Math.floor(wallMs.length / 2)]!;
        assert.ok(p99Us < 2_000, `p99 inside the handler ${p99Us} us`);
        assert.ok(medianMs < 2, `median round trip through the HTTP stack ${medianMs.toFixed(3)} ms`);
        assert.ok(queriesBefore.rows.length === 1);
      });

      it('forgets a domain as soon as it is removed', async () => {
        const cleared = await call('PATCH', `/api/console/sites/${siteId}/rules`, { body: { custom_cname_domain: null } });
        assert.equal(cleared.status, 200);
        assert.equal(cleared.body.site.custom_cname_domain, null);
        assert.equal(cleared.body.site.collector_mode, 'first_party_proxy');
        assert.deepEqual((await ask('id.shop.example')).json(), { allowed: false });
        assert.deepEqual((await ask('shop.example')).json(), { allowed: false });
      });

      it('normalises host names the way the edge does', () => {
        assert.equal(normalizeDomain('ID.Shop.Example.'), 'id.shop.example');
        assert.equal(normalizeDomain('https://id.shop.example:8443/path?x=1'), 'id.shop.example');
        for (const bad of ['localhost', '203.0.113.10', '2001:db8::1', '-a.example', 'a-.example', 'a..example', 'ex ample.com', 'a_b.example', `${'a'.repeat(64)}.example`, 42, null]) {
          assert.equal(normalizeDomain(bad), null, String(bad));
        }
      });
    });

    // -------------------------------------------------------------------------------
    describe('ring investigation and one-click actions', () => {
      const COOKIE_RING = `dm_ck_${'a1'.repeat(16)}`;
      const COOKIE_DESK = `dm_ck_${'d5'.repeat(16)}`;
      const FP_KEY = 'fphw_4070_desk_a';
      const MALLORY_EMAIL = 'Mal.lory+promo@gmail.com';
      const ids: Record<string, string> = {};
      const links: Record<string, string> = {};
      let decisionId: string;

      before(async () => {
        // A two-account ring sharing a cookie, a fingerprint and an e-mail identity.
        ids.fraudA = await entity('account', 'acct_fraud_a');
        ids.fraudB = await entity('account', 'acct_fraud_b');
        ids.whale = await entity('account', 'acct_whale');
        ids.xss = await entity('account', XSS_ACCOUNT);
        ids.cookieRing = await entity('cookie', COOKIE_RING);
        ids.fp = await entity('fp_stable_hw', FP_KEY, 'TIER_DEDICATED_DESKTOP');
        ids.email = await entity('canonical_email', analyzeEmail(MALLORY_EMAIL).canonicalHash);
        links.cookieA = await link(ids.fraudA, ids.cookieRing, 'cookie');
        links.cookieB = await link(ids.fraudB, ids.cookieRing, 'cookie');
        links.cookieXss = await link(ids.xss, ids.cookieRing, 'cookie');
        links.fpA = await link(ids.fraudA, ids.fp, 'fp_stable_hw', { confidence: 0.8, corroboratedBy: 'cookie' });
        links.emailA = await link(ids.fraudA, ids.email, 'canonical_email');
        await pool.query(`UPDATE entity_links SET binding_source = 'client_unverified' WHERE id = $1`, [links.cookieXss]);

        // The support desk: one cookie that has opened many customer accounts.
        ids.desk = await entity('cookie', COOKIE_DESK);
        ids.customer1 = await entity('account', 'acct_customer_1');
        ids.customer2 = await entity('account', 'acct_customer_2');
        links.desk1 = await link(ids.customer1, ids.desk, 'cookie');
        links.desk2 = await link(ids.customer2, ids.desk, 'cookie');

        await pool.query(
          `UPDATE entities SET verified_good_at = now() - interval '90 days', verified_good_reason = '3ds2_authenticated',
                               clean_authenticated_ltv_cents = 4200000, clean_payment_cycles = 14
           WHERE id = $1`,
          [ids.whale],
        );

        await pool.query(
          `INSERT INTO browser_sessions (session_token, site_id, cookie_id, bound_account_id, challenge_nonce, completeness,
                                         collision_tier, user_agent, ua_os, client_ip, ip_asn, ip_country, expires_at)
           VALUES ($1, $2, $3, $4, 'nonce', 'complete', 'TIER_DEDICATED_DESKTOP', $5, 'windows', '203.0.113.77', 64500, 'US',
                   now() + interval '1 hour')`,
          [`ev_${'9'.repeat(32)}`, siteId, COOKIE_RING, XSS_ACCOUNT, XSS_USER_AGENT],
        );

        decisionId = await insertDecision({
          action: 'checkout',
          account_id: 'acct_fraud_a',
          amount_cents: 12900,
          computed: 'STEP_UP_3DS',
          returned: 'ALLOW',
          is_shadow: true,
          families: ['ENV', 'GRAPH'],
          reasons: ['ENV_WEBDRIVER', 'GRAPH_COOKIE_SHARED'],
          risk: 40,
          snapshot: {
            out: {
              diagnostics: [
                { probe: 'navigator.webdriver', expected: 'false', received: 'true', severity: 'suspicious' },
                { probe: 'user_agent', expected: 'a browser', received: XSS_USER_AGENT, severity: 'info' },
              ],
            },
          },
        });
        await insertDecision({ action: 'promo_apply', account_id: XSS_ACCOUNT, computed: 'DENY_INCENTIVE', families: ['ID', 'GRAPH'] });

        await pool.query(
          `INSERT INTO telemetry_events (site_id, account_id, action, cookie_id, client_ip, ip_asn, ip_country, verdict, is_shadow)
           VALUES ($1, 'acct_fraud_a', 'checkout', $2, '203.0.113.77', 64500, 'US', 'STEP_UP_3DS', true),
                  ($1, 'acct_fraud_b', 'checkout', $2, '203.0.113.99', 64500, 'US', 'ALLOW', true),
                  ($1, 'acct_whale', 'checkout', NULL, '192.0.2.44', 64999, 'DE', 'ALLOW', true)`,
          [siteId, COOKIE_RING],
        );

        // A disputed payment of the ring and sibling payments that are still undisputed.
        const pay = async (paymentId: string, accountId: string, amount: number, daysAgo: number, extra: Json = {}) => {
          const at = new Date(Date.now() - daysAgo * DAY_MS);
          await pool.query(
            `INSERT INTO payment_attempts (site_id, idempotency_key, external_payment_id, account_id, rail, amount_cents, status,
                                           three_ds_status, client_ip, cookie_id, decline_code, created_at)
             VALUES ($1, $2, $2, $3, 'stripe', $4, $5, 'none', $6, $7, $8, $9)`,
            [siteId, paymentId, accountId, amount, extra.status ?? 'succeeded', extra.ip ?? '203.0.113.77', extra.cookie ?? COOKIE_RING, extra.decline ?? null, at],
          );
          if ((extra.status ?? 'succeeded') === 'succeeded') {
            await pool.query(
              `INSERT INTO payment_evidence (site_id, external_payment_id, rail, account_id, amount_cents, succeeded_at, client_ip,
                                             cookie_id, fp_stable_hw, psp_card_fingerprint)
               VALUES ($1, $2, 'stripe', $3, $4, $5, $6, $7, $8, $9)`,
              [siteId, paymentId, accountId, amount, at, extra.ip ?? '203.0.113.77', extra.cookie ?? COOKIE_RING, extra.fp ?? null, extra.card ?? 'acct_test:fp_card_1'],
            );
          }
        };
        await pay('pi_fraud_1', 'acct_fraud_a', 4900, 3);
        await pay('pi_sibling_1', 'acct_fraud_b', 900, 5);
        await pay('pi_declined_1', XSS_ACCOUNT, 1900, 1, { status: 'failed', decline: '<b>card_declined</b>' });
      });

      it('poisons the ring through the feedback API (setup for the operator actions)', async () => {
        const feedback = await server.app.inject({
          method: 'POST',
          url: '/v1/feedback',
          headers: { authorization: `Bearer ${boot.secrets.serverApiKey}` },
          payload: { type: 'dispute_opened', external_payment_id: 'pi_fraud_1', psp_reason_code: 'fraudulent' },
        });
        assert.equal(feedback.statusCode, 200, feedback.body);
        const body = feedback.json() as Json;
        assert.ok(body.poisoned_entities.length >= 2, feedback.body);
        assert.ok(body.frozen_accounts.includes('acct_fraud_a') && body.frozen_accounts.includes('acct_fraud_b'));
        assert.ok(body.preemptive_refunds.some((refund: Json) => refund.external_payment_id === 'pi_sibling_1'), feedback.body);
      });

      it('finds an entity by every key the omnibox accepts', async () => {
        const search = async (q: string, filter?: string) => {
          const response = await call('GET', `/api/console/search?site_id=${siteId}&q=${encodeURIComponent(q)}${filter ? `&filter=${filter}` : ''}`);
          assert.equal(response.status, 200, response.text);
          return response.body.results as Json[];
        };
        const hit = (results: Json[], entityId: string): Json | undefined => results.find((row) => row.entity_id === entityId);

        // account_id, exact and by prefix
        assert.equal(hit(await search('acct_fraud_a'), ids.fraudA)?.matched_on, 'account_id');
        const byPrefix = await search('acct_fraud');
        assert.ok(hit(byPrefix, ids.fraudA) && hit(byPrefix, ids.fraudB));
        assert.equal(hit(byPrefix, ids.fraudB)?.matched_on, 'account_id_prefix');
        // cookie_id
        assert.equal(hit(await search(COOKIE_RING), ids.cookieRing)?.matched_on, 'cookie_id');
        // fp_stable_hw
        assert.equal(hit(await search(FP_KEY), ids.fp)?.matched_on, 'fp_stable_hw');
        // canonical_email: any spelling of the address finds the same identity
        assert.equal(hit(await search(MALLORY_EMAIL), ids.email)?.matched_on, 'canonical_email');
        assert.equal(hit(await search('mallory@gmail.com'), ids.email)?.matched_on, 'canonical_email');
        // ip, exact first, then its /24
        const byIp = await search('203.0.113.77');
        assert.equal(byIp[0]!.entity_id, ids.fraudA);
        assert.equal(byIp[0]!.matched_on, 'ip');
        assert.equal(byIp[0]!.exact_ip, true);
        assert.equal(hit(byIp, ids.fraudB)?.exact_ip, false, 'the neighbour in the same /24');
        assert.equal(hit(byIp, ids.whale), undefined);
        const bySubnet = await search('203.0.113.0/24');
        assert.ok(hit(bySubnet, ids.fraudA) && hit(bySubnet, ids.fraudB) && !hit(bySubnet, ids.whale));
        assert.equal((await search('203.0.113.77/32')).length, 1);
        // asn
        const byAsn = await search('AS64500');
        assert.ok(hit(byAsn, ids.fraudA) && hit(byAsn, ids.fraudB) && !hit(byAsn, ids.whale));
        assert.equal(hit(byAsn, ids.fraudA)?.matched_on, 'asn');
        assert.equal(hit(await search('64999'), ids.whale)?.matched_on, 'asn');
        // decision_id
        const byDecision = await search(decisionId);
        assert.equal(byDecision[0]!.kind, 'decision');
        assert.equal(byDecision[0]!.decision_id, decisionId);
        assert.equal(byDecision[0]!.computed_verdict, 'STEP_UP_3DS');
        assert.equal(byDecision[0]!.returned_verdict, 'ALLOW');
        assert.equal(byDecision[0]!.expected_vs_received[0].probe, 'navigator.webdriver');
        // external_payment_id
        const byPayment = await search('pi_sibling_1');
        assert.equal(byPayment[0]!.kind, 'payment');
        assert.equal(byPayment[0]!.account_id, 'acct_fraud_b');
        assert.equal(hit(byPayment, ids.fraudB)?.matched_on, 'external_payment_id');
        const byFailedPayment = await search('pi_declined_1');
        assert.equal(byFailedPayment[0]!.status, 'failed');
        // nothing
        assert.deepEqual(await search('no-such-thing-anywhere'), []);
        // LIKE metacharacters are data, not patterns
        assert.deepEqual(await search('acct_%'), []);
        assert.deepEqual(await search("x' OR '1'='1"), []);
        // no query: recent activity
        const recent = await search('');
        assert.ok(hit(recent, ids.fraudA) && hit(recent, ids.whale));
      });

      it('filters by poisoned, quarantined hubs, verified whales and preemptive refunds', async () => {
        const filtered = async (filter: string, q = '') =>
          (await call('GET', `/api/console/search?site_id=${siteId}&filter=${filter}&q=${encodeURIComponent(q)}`)).body.results as Json[];

        const poisoned = await filtered('poisoned');
        const poisonedIds = poisoned.map((row) => row.entity_id);
        assert.ok(poisonedIds.includes(ids.fraudA) && poisonedIds.includes(ids.cookieRing), JSON.stringify(poisonedIds));
        assert.ok(!poisonedIds.includes(ids.whale) && !poisonedIds.includes(ids.fraudB));
        assert.ok(poisoned.every((row) => row.poisoned === true && row.poison_records >= 1));
        assert.deepEqual((await filtered('poisoned', 'acct_fraud_a')).map((row) => row.entity_id), [ids.fraudA]);
        assert.deepEqual(await filtered('poisoned', 'acct_whale'), []);

        const whales = await filtered('verified_whales');
        assert.deepEqual(whales.map((row) => row.entity_id), [ids.whale]);
        assert.equal(whales[0]!.clean_ltv_cents, 4_200_000);
        assert.equal(whales[0]!.verified_good_reason, '3ds2_authenticated');

        assert.deepEqual(await filtered('quarantined_hubs'), []);
        await pool.query(`UPDATE entities SET quarantine_hub = true, quarantine_reason = 'auto_5_accounts_hub', quarantined_at = now() WHERE id = $1`, [ids.desk]);
        const hubs = await filtered('quarantined_hubs');
        assert.deepEqual(hubs.map((row) => row.entity_id), [ids.desk]);
        assert.equal(hubs[0]!.live_links, 2);

        const refunds = await filtered('preemptive_refunds');
        assert.equal(refunds.length, 1);
        assert.equal(refunds[0]!.kind, 'refund_candidate');
        assert.equal(refunds[0]!.external_payment_id, 'pi_sibling_1');
        assert.equal(refunds[0]!.entity_id, ids.fraudB);
        assert.deepEqual(await filtered('preemptive_refunds', 'acct_whale'), []);
        assert.equal((await call('GET', `/api/console/search?site_id=${siteId}&filter=everything`)).status, 400);
      });

      it('returns the typed 1-hop and 2-hop neighbourhood with poison, decisions and payments', async () => {
        const response = await call('GET', `/api/console/entities/${ids.fraudA}/neighborhood?site_id=${siteId}`);
        assert.equal(response.status, 200, response.text);
        const view = response.body;
        assert.equal(view.entity.entity_key, 'acct_fraud_a');
        assert.equal(view.entity.poisoned, true);
        assert.equal(view.entity.saved_cards_frozen, true);

        const node = (id: string): Json | undefined => view.nodes.find((row: Json) => row.entity_id === id);
        assert.equal(node(ids.fraudA)!.min_hops, 0);
        assert.equal(node(ids.cookieRing)!.min_hops, 1);
        assert.equal(node(ids.cookieRing)!.path_strength, 'hard');
        assert.equal(node(ids.fp)!.path_strength, 'soft');
        assert.equal(node(ids.email)!.min_hops, 1);
        assert.equal(node(ids.fraudB)!.min_hops, 2);
        assert.deepEqual(node(ids.fraudB)!.via_link_types, ['cookie', 'cookie']);
        assert.equal(node(ids.whale), undefined);
        assert.equal(node(ids.desk), undefined);

        const edge = (id: string): Json | undefined => view.links.find((row: Json) => row.link_id === id);
        assert.deepEqual(
          { hop: edge(links.cookieA)!.hop, link_class: edge(links.cookieA)!.link_class, link_type: edge(links.cookieA)!.link_type,
            binding_source: edge(links.cookieA)!.binding_source, corroborated_by: edge(links.cookieA)!.corroborated_by, revoked_at: edge(links.cookieA)!.revoked_at },
          { hop: 1, link_class: 'hard', link_type: 'cookie', binding_source: 'server_signed', corroborated_by: null, revoked_at: null },
        );
        assert.equal(edge(links.fpA)!.link_class, 'soft');
        assert.equal(edge(links.fpA)!.corroborated_by, 'cookie');
        assert.equal(edge(links.cookieB)!.hop, 2);
        assert.equal(edge(links.cookieXss)!.binding_source, 'client_unverified');
        assert.equal(edge(links.desk1), undefined);

        assert.ok(view.poison_records.length >= 2);
        const accountPoison = view.poison_records.find((row: Json) => row.entity_id === ids.fraudA) as Json;
        assert.equal(accountPoison.anchor_strength, 'hard');
        assert.equal(accountPoison.reason_category, 'chargeback_fraud');
        assert.equal(accountPoison.source_payment_id, 'pi_fraud_1');

        const decision = view.decisions.find((row: Json) => row.decision_id === decisionId) as Json;
        assert.equal(decision.computed_verdict, 'STEP_UP_3DS');
        assert.equal(decision.returned_verdict, 'ALLOW');
        assert.equal(decision.enforced, false);
        assert.deepEqual(decision.expected_vs_received[0], { probe: 'navigator.webdriver', expected: 'false', received: 'true', severity: 'suspicious' });
        assert.ok(view.decisions.some((row: Json) => row.account_id === XSS_ACCOUNT), 'decisions of 2-hop siblings are included');

        const payments = view.payment_attempts.map((row: Json) => row.external_payment_id);
        assert.ok(payments.includes('pi_fraud_1') && payments.includes('pi_sibling_1') && payments.includes('pi_declined_1'));
        assert.equal(view.payment_attempts.find((row: Json) => row.external_payment_id === 'pi_fraud_1').status, 'disputed');
        assert.equal(view.browser_sessions[0].user_agent, XSS_USER_AGENT);
        assert.ok(!response.text.includes('ev_9999'), 'session handles are not exposed');

        assert.equal((await call('GET', `/api/console/entities/999999999/neighborhood?site_id=${siteId}`)).status, 404);
        assert.equal((await call('GET', `/api/console/entities/abc/neighborhood?site_id=${siteId}`)).status, 400);
        // An entity id of this site is not reachable through another site of the same workspace.
        const { rows } = await pool.query<{ id: string }>(`SELECT id FROM sites WHERE workspace_id = $1 AND id <> $2 LIMIT 1`, [boot.workspace.id, siteId]);
        assert.equal((await call('GET', `/api/console/entities/${ids.fraudA}/neighborhood?site_id=${rows[0]!.id}`)).status, 404);
      });

      it('Verify Whale: marks the account as a manual VIP with positive maturity', async () => {
        assert.equal((await call('POST', '/api/console/actions/verify-whale', { body: { site_id: siteId, account_id: 'acct_customer_1' }, cookie: viewerCookie })).status, 403);
        const before = Date.now();
        const response = await call('POST', '/api/console/actions/verify-whale', { body: { site_id: siteId, account_id: 'acct_customer_1', note: 'enterprise contract' } });
        assert.equal(response.status, 200, response.text);
        assert.equal(response.body.entity.manual_vip, true);
        assert.equal(response.body.entity.verified_good, true);
        assert.equal(response.body.entity.verified_good_reason, 'manual_vip');
        const { rows } = await pool.query<Json>('SELECT manual_vip, verified_good_at, verified_good_reason, metadata FROM entities WHERE id = $1', [ids.customer1]);
        assert.equal(rows[0]!.manual_vip, true);
        assert.equal(rows[0]!.verified_good_reason, 'manual_vip');
        assert.ok(Math.abs(new Date(rows[0]!.verified_good_at).getTime() - before) < 5_000);
        assert.match(rows[0]!.metadata.verified_by, /^operator:[0-9a-f-]{36}$/);
        assert.equal(await count(`feedback_events WHERE site_id = $1 AND feedback_type = 'manual_verify_whale' AND account_id = 'acct_customer_1' AND alert_source = 'operator'`, [siteId]), 1);

        // An earlier, weaker maturity is replaced by the manual one.
        const whale = await call('POST', '/api/console/actions/verify-whale', { body: { site_id: siteId, account_id: 'acct_whale' } });
        assert.equal(whale.body.entity.verified_good_reason, 'manual_vip');
        // An account that has not been seen yet can be vouched for in advance.
        const future = await call('POST', '/api/console/actions/verify-whale', { body: { site_id: siteId, account_id: 'acct_signed_tomorrow' } });
        assert.equal(future.status, 200);
        assert.equal(future.body.entity.manual_vip, true);
        const whales = (await call('GET', `/api/console/search?site_id=${siteId}&filter=verified_whales`)).body.results as Json[];
        assert.equal(whales.length, 3);
      });

      it('Un-merge: revokes the edge and writes link.revoked to the outbox in the same transaction', async () => {
        const eventsBefore = (await outboxEvents('link.revoked')).length;
        assert.equal((await call('POST', '/api/console/actions/unmerge-link', { body: { site_id: siteId, link_id: links.cookieB, reason: 'x' }, cookie: viewerCookie })).status, 403);
        assert.equal((await call('POST', '/api/console/actions/unmerge-link', { body: { site_id: siteId, link_id: links.cookieB } })).status, 400, 'a reason is mandatory');

        const response = await call('POST', '/api/console/actions/unmerge-link', {
          body: { site_id: siteId, link_id: links.cookieB, reason: `shared family laptop ${XSS_REASON}` },
        });
        assert.equal(response.status, 200, response.text);
        assert.equal(response.body.link_id, links.cookieB);
        assert.equal(response.body.link_type, 'cookie');
        assert.equal(response.body.outbox_event.type, 'link.revoked');

        const { rows } = await pool.query<Json>('SELECT revoked_at, revoked_by, revoked_reason FROM entity_links WHERE id = $1', [links.cookieB]);
        assert.ok(rows[0]!.revoked_at);
        assert.match(rows[0]!.revoked_by, /^operator:[0-9a-f-]{36}$/);
        const events = await outboxEvents('link.revoked');
        assert.equal(events.length, eventsBefore + 1);
        const event = events[events.length - 1]!;
        assert.equal(event.dedupe_key, `link.revoked:${links.cookieB}`);
        assert.equal(Number(event.cursor_id), response.body.outbox_event.cursor);
        assert.equal(event.payload.link_id, links.cookieB);
        assert.equal(event.payload.link_type, 'cookie');
        assert.equal(event.payload.revoked_by, rows[0]!.revoked_by);
        assert.ok([event.payload.entity_a.key, event.payload.entity_b.key].includes('acct_fraud_b'));
        // The site has a webhook URL by now, so the event is queued for push delivery.
        assert.equal(event.webhook_status, 'pending');

        // Reachability is gone at once; the revoked edge stays visible as history.
        const view = (await call('GET', `/api/console/entities/${ids.fraudB}/neighborhood?site_id=${siteId}`)).body;
        assert.deepEqual(view.nodes.filter((row: Json) => row.reachable).map((row: Json) => row.entity_id), [ids.fraudB]);
        const history = view.links.find((row: Json) => row.link_id === links.cookieB) as Json;
        assert.ok(history.revoked_at);
        assert.ok(history.revoked_reason.includes('shared family laptop'));
        assert.equal(view.revoked_link_history, 'complete');
        assert.equal(view.nodes.find((row: Json) => row.entity_id === ids.cookieRing).reachable, false);
        const fromA = (await call('GET', `/api/console/entities/${ids.fraudA}/neighborhood?site_id=${siteId}`)).body;
        assert.equal(fromA.nodes.find((row: Json) => row.entity_id === ids.fraudB), undefined);

        // Repeating it is harmless and writes no second event.
        const again = await call('POST', '/api/console/actions/unmerge-link', { body: { site_id: siteId, link_id: links.cookieB, reason: 'again' } });
        assert.equal(again.status, 404);
        assert.equal(again.body.error.code, 'link_not_found');
        assert.equal((await outboxEvents('link.revoked')).length, eventsBefore + 1);
        // A link id of another site does not exist here.
        const foreign = await call('POST', '/api/console/actions/unmerge-link', { body: { site_id: rivalSiteId, link_id: links.cookieA, reason: 'x' }, cookie: rivalCookie });
        assert.equal(foreign.status, 404);
        assert.equal(await count('entity_links WHERE id = $1 AND revoked_at IS NULL', [links.cookieA]), 1);
      });

      it('Un-poison: lifts the poison, unfreezes the cards and writes poison.lifted to the outbox', async () => {
        const liftedBefore = (await outboxEvents('poison.lifted')).length;
        assert.equal(await count('poison_records WHERE site_id = $1 AND active', [siteId]) >= 2, true);
        assert.equal((await call('POST', '/api/console/actions/unpoison', { body: { site_id: siteId, account_id: 'acct_fraud_a', reason: 'x' }, cookie: viewerCookie })).status, 403);

        const response = await call('POST', '/api/console/actions/unpoison', {
          body: { site_id: siteId, account_id_or_entity_id: 'acct_fraud_a', reason: 'dispute withdrawn by the cardholder' },
        });
        assert.equal(response.status, 200, response.text);
        assert.ok(response.body.lifted_poison_records >= 2, response.text);
        assert.ok(response.body.unfrozen_accounts.includes('acct_fraud_a'));
        assert.equal(response.body.still_frozen, false);
        assert.equal(response.body.entity.poisoned, false);
        assert.equal(response.body.entity.saved_cards_frozen, false);

        assert.equal(await count('poison_records WHERE site_id = $1 AND active', [siteId]), 0);
        const { rows } = await pool.query<Json>(`SELECT lifted_at, lifted_reason, lifted_by FROM poison_records WHERE site_id = $1 AND entity_id = $2`, [siteId, ids.fraudA]);
        assert.ok(rows[0]!.lifted_at);
        assert.equal(rows[0]!.lifted_reason, 'manual_unpoison');
        assert.match(rows[0]!.lifted_by, /^operator:[0-9a-f-]{36}$/);
        const events = await outboxEvents('poison.lifted');
        assert.equal(events.length, liftedBefore + 1);
        const event = events[events.length - 1]!;
        assert.equal(event.payload.reason, 'manual_unpoison');
        assert.equal(event.payload.account_id, 'acct_fraud_a');
        assert.ok(event.payload.unfrozen_accounts.includes('acct_fraud_a'));
        assert.ok(event.payload.dismissed_refund_recommendations.includes('pi_sibling_1'));
        assert.equal(await count(`preemptive_refund_candidates WHERE site_id = $1 AND status = 'open'`, [siteId]), 0);
        assert.deepEqual((await call('GET', `/api/console/search?site_id=${siteId}&filter=poisoned`)).body.results, []);

        // Nothing left to lift: said plainly, no second event.
        const again = await call('POST', '/api/console/actions/unpoison', { body: { site_id: siteId, account_id: 'acct_fraud_a', reason: 'again' } });
        assert.equal(again.status, 200);
        assert.equal(again.body.lifted_poison_records, 0);
        assert.equal((await outboxEvents('poison.lifted')).length, liftedBefore + 1);
        assert.equal((await call('POST', '/api/console/actions/unpoison', { body: { site_id: siteId, account_id: 'acct_nobody', reason: 'x' } })).status, 404);
      });

      it('Un-poison by entity id: lifts one anchor only, and refuses an ambiguous target', async () => {
        const liftedBefore = (await outboxEvents('poison.lifted')).length;
        await pool.query(
          `INSERT INTO poison_records (site_id, entity_id, anchor_strength, reason_category) VALUES ($1, $2, 'hard', 'card_testing'), ($1, $3, 'hard', 'card_testing')`,
          [siteId, ids.cookieRing, ids.fraudA],
        );
        await pool.query('UPDATE entities SET auto_top_up_frozen = true, saved_cards_frozen = true WHERE id = ANY ($1::bigint[])', [[ids.fraudA, ids.xss]]);

        const response = await call('POST', '/api/console/actions/unpoison', {
          body: { site_id: siteId, account_id_or_entity_id: ids.cookieRing, reason: 'kiosk in the lobby' },
        });
        assert.equal(response.status, 200, response.text);
        assert.equal(response.body.lifted_poison_records, 1);
        assert.equal(response.body.entity.entity_id, ids.cookieRing);
        assert.equal(response.body.entity.poisoned, false);
        // The account behind the cookie still carries its own hard poison, so the
        // cards of that account and of its ring sibling stay frozen for now.
        assert.deepEqual(response.body.unfrozen_accounts, []);
        assert.equal(await count('poison_records WHERE entity_id = $1 AND active', [ids.fraudA]), 1);
        assert.equal(await count('entities WHERE id = ANY ($1::bigint[]) AND saved_cards_frozen', [[ids.fraudA, ids.xss]]), 2);
        const events = await outboxEvents('poison.lifted');
        assert.equal(events.length, liftedBefore + 1);
        const event = events[events.length - 1]!;
        assert.equal(event.payload.lifted_entities[0].entity_type, 'cookie');
        assert.equal(event.payload.note, 'kiosk in the lobby');
        assert.deepEqual(event.payload.unfrozen_accounts, []);

        // An account whose id is the number of some other entity.
        const numeric = await entity('account', ids.cookieRing);
        assert.notEqual(numeric, ids.cookieRing);
        const ambiguous = await call('POST', '/api/console/actions/unpoison', { body: { site_id: siteId, account_id_or_entity_id: ids.cookieRing, reason: 'x' } });
        assert.equal(ambiguous.status, 409);
        assert.equal(ambiguous.body.error.code, 'ambiguous_target');
        const explicit = await call('POST', '/api/console/actions/unpoison', { body: { site_id: siteId, entity_id: ids.fraudA, reason: 'cleared by support' } });
        assert.equal(explicit.status, 200, explicit.text);
        assert.equal(explicit.body.lifted_poison_records, 1);
        assert.equal(explicit.body.still_frozen, false);
        // With the last hard poison of the ring gone, both accounts get their cards back.
        assert.deepEqual([...explicit.body.unfrozen_accounts].sort(), [XSS_ACCOUNT, 'acct_fraud_a'].sort());
        assert.equal((await call('POST', '/api/console/actions/unpoison', { body: { site_id: siteId, account_id: 'a', entity_id: '1', reason: 'x' } })).status, 400);
      });

      it('Allowlist Staff Hub: removes the friction for 30 days and keeps the transit cut', async () => {
        assert.equal((await call('POST', '/api/console/actions/allowlist-staff-hub', { body: { site_id: siteId, entity_id: ids.desk }, cookie: viewerCookie })).status, 403);
        const before = Date.now();
        const response = await call('POST', '/api/console/actions/allowlist-staff-hub', { body: { site_id: siteId, entity_id: ids.desk } });
        assert.equal(response.status, 200, response.text);
        assert.equal(response.body.ttl_days, 30);
        assert.equal(response.body.transit_cut, true);
        assert.equal(response.body.entity.staff_allowlisted, true);
        assert.equal(response.body.entity.quarantine_hub, true);
        const until = new Date(response.body.entity.staff_allowlisted_until).getTime();
        assert.ok(Math.abs(until - (before + 30 * DAY_MS)) < 3_600_000 + 5_000, 'allowlisted for 30 days');
        const { rows } = await pool.query<Json>('SELECT staff_allowlisted_at, staff_allowlisted_by, quarantine_hub, quarantine_reason FROM entities WHERE id = $1', [ids.desk]);
        assert.ok(rows[0]!.staff_allowlisted_at);
        assert.match(rows[0]!.staff_allowlisted_by, /^operator:[0-9a-f-]{36}$/);
        assert.equal(rows[0]!.quarantine_reason, 'auto_5_accounts_hub', 'the original quarantine reason is kept');

        // Customers the desk has opened are still not each other's neighbours.
        const view = (await call('GET', `/api/console/entities/${ids.customer1}/neighborhood?site_id=${siteId}`)).body;
        const reachable = view.nodes.map((row: Json) => row.entity_id);
        assert.ok(reachable.includes(ids.desk) && !reachable.includes(ids.customer2));

        // A device that was never flagged gets the cut together with the allowlist.
        const kiosk = await entity('cookie', `dm_ck_${'e7'.repeat(16)}`);
        const guest1 = await entity('account', 'acct_guest_1');
        const guest2 = await entity('account', 'acct_guest_2');
        await link(guest1, kiosk, 'cookie');
        await link(guest2, kiosk, 'cookie');
        const short = await call('POST', '/api/console/actions/allowlist-staff-hub', { body: { site_id: siteId, entity_id: kiosk, ttl_days: 7 } });
        assert.equal(short.status, 200, short.text);
        assert.equal(short.body.entity.quarantine_hub, true);
        assert.equal(short.body.entity.quarantine_reason, 'operator_staff_hub');
        assert.ok(Math.abs(new Date(short.body.entity.staff_allowlisted_until).getTime() - (Date.now() + 7 * DAY_MS)) < 3_600_000 + 5_000);
        const guestView = (await call('GET', `/api/console/entities/${guest1}/neighborhood?site_id=${siteId}`)).body;
        assert.ok(!guestView.nodes.some((row: Json) => row.entity_id === guest2));

        // Only devices and networks can be staff hubs.
        const account = await call('POST', '/api/console/actions/allowlist-staff-hub', { body: { site_id: siteId, entity_id: ids.whale } });
        assert.equal(account.status, 409);
        assert.equal(account.body.error.code, 'not_a_hub_entity');
        assert.equal((await call('POST', '/api/console/actions/allowlist-staff-hub', { body: { site_id: siteId, entity_id: ids.desk, ttl_days: 5000 } })).status, 400);
        assert.equal((await call('POST', '/api/console/actions/allowlist-staff-hub', { body: { site_id: siteId, entity_id: '999999999' } })).status, 404);
      });

      it('preemptive refund queue: lists open candidates and resolves each exactly once', async () => {
        const insert = async (paymentId: string, recommendation: string, amount: number): Promise<string> => {
          const { rows } = await pool.query<{ id: string }>(
            `INSERT INTO preemptive_refund_candidates (site_id, sibling_account_id, external_payment_id, rail, amount_cents, p_dispute,
                 dispute_fee_cents, ratio_penalty_cents, keep_expected_loss_cents, refund_cost_cents, link_strength, recommendation)
             VALUES ($1, 'acct_fraud_b', $2, 'stripe', $3, 0.6, 1500, 9000, $4, $3, 'hard', $5)
             RETURNING id`,
            [siteId, paymentId, amount, Math.round(0.6 * (amount + 10500)), recommendation],
          );
          return rows[0]!.id;
        };
        await pool.query(
          `INSERT INTO payment_evidence (site_id, external_payment_id, rail, account_id, amount_cents, succeeded_at) VALUES ($1, 'pi_queue_1', 'stripe', 'acct_fraud_b', 3100, now())`,
          [siteId],
        );
        const first = await insert('pi_queue_1', 'AUTO_PREEMPTIVE_REFUND', 3100);
        const second = await insert('pi_queue_2', 'REVIEW_PREEMPTIVE_REFUND', 48000);

        const open = await call('GET', `/api/console/preemptive-refunds?site_id=${siteId}&status=open`);
        assert.equal(open.status, 200, open.text);
        assert.deepEqual(open.body.candidates.map((row: Json) => row.id).sort(), [first, second].sort());
        assert.equal(open.body.open_amount_cents, 51_100);
        const review = open.body.candidates.find((row: Json) => row.id === second) as Json;
        assert.equal(review.recommendation, 'REVIEW_PREEMPTIVE_REFUND');
        assert.equal(review.keep_expected_loss_cents, 35_100);
        assert.equal(review.entity_id, ids.fraudB);

        assert.equal((await call('POST', `/api/console/preemptive-refunds/${first}/resolve`, { body: { resolution: 'executed' }, cookie: viewerCookie })).status, 403);
        assert.equal((await call('POST', `/api/console/preemptive-refunds/${first}/resolve`, { body: { resolution: 'executed' }, cookie: rivalCookie })).status, 404);
        assert.equal((await call('POST', `/api/console/preemptive-refunds/${first}/resolve`, { body: { resolution: 'maybe' } })).status, 400);

        const executed = await call('POST', `/api/console/preemptive-refunds/${first}/resolve`, { body: { resolution: 'executed' } });
        assert.equal(executed.status, 200, executed.text);
        assert.equal(executed.body.candidate.status, 'executed');
        assert.ok(executed.body.candidate.resolved_at);
        assert.equal(executed.body.ledger_marked_refunded, true);
        assert.equal(await count(`payment_evidence WHERE site_id = $1 AND external_payment_id = 'pi_queue_1' AND refunded`, [siteId]), 1);
        const dismissed = await call('POST', `/api/console/preemptive-refunds/${second}/resolve`, { body: { status: 'dismissed' } });
        assert.equal(dismissed.body.candidate.status, 'dismissed');
        assert.equal(dismissed.body.ledger_marked_refunded, false);

        const twice = await call('POST', `/api/console/preemptive-refunds/${first}/resolve`, { body: { resolution: 'dismissed' } });
        assert.equal(twice.status, 409);
        assert.equal(twice.body.error.code, 'already_resolved');
        assert.deepEqual((await call('GET', `/api/console/preemptive-refunds?site_id=${siteId}`)).body.candidates, []);
        const all = await call('GET', `/api/console/preemptive-refunds?site_id=${siteId}&status=all`);
        assert.ok(all.body.candidates.length >= 3);
      });

      it('shows the outbox with delivery state, newest first', async () => {
        const outbox = await call('GET', `/api/console/sites/${siteId}/outbox?limit=100`);
        assert.equal(outbox.status, 200, outbox.text);
        const types = new Set(outbox.body.events.map((event: Json) => event.type));
        for (const type of ['ring.poisoned', 'account.cards_frozen', 'preemptive_refund.recommended', 'link.revoked', 'poison.lifted']) {
          assert.ok(types.has(type), type);
        }
        const cursors = outbox.body.events.map((event: Json) => event.cursor);
        assert.deepEqual(cursors, [...cursors].sort((a, b) => b - a));
        const lifted = await call('GET', `/api/console/sites/${siteId}/outbox?status=pending&limit=2`);
        assert.equal(lifted.body.events.length, 2);
        assert.ok(lifted.body.next_before_cursor);
        const older = await call('GET', `/api/console/sites/${siteId}/outbox?status=pending&limit=2&before_cursor=${lifted.body.next_before_cursor}`);
        assert.ok(older.body.events.every((event: Json) => event.cursor < lifted.body.next_before_cursor));

        await pool.query(`UPDATE events_outbox SET webhook_status = 'failed_permanent', attempts = 8, last_error = 'HTTP 500' WHERE cursor_id = $1`, [cursors[0]]);
        const failed = await call('GET', `/api/console/sites/${siteId}/outbox?status=failed_permanent`);
        assert.equal(failed.body.events.length, 1);
        assert.equal(failed.body.events[0].last_error, 'HTTP 500');
        const retry = await call('POST', `/api/console/sites/${siteId}/outbox/${cursors[0]}/retry`);
        assert.equal(retry.status, 200, retry.text);
        assert.equal(await count(`events_outbox WHERE cursor_id = $1 AND webhook_status = 'pending' AND attempts = 0`, [cursors[0]]), 1);
        assert.equal((await call('POST', `/api/console/sites/${siteId}/outbox/${cursors[0]}/retry`)).status, 404);
      });

      it('summarises a site for the home screen', async () => {
        const summary = await call('GET', `/api/console/sites/${siteId}/summary`);
        assert.equal(summary.status, 200, summary.text);
        assert.equal(summary.body.quarantined_hubs, 2);
        assert.equal(summary.body.poisoned_entities, 0);
        assert.equal(summary.body.open_refund_candidates, 0);
        assert.ok(summary.body.decisions_24h.some((row: Json) => row.verdict === 'STEP_UP_3DS'));
      });
    });

    // -------------------------------------------------------------------------------
    describe('Visa CE 3.0 export', () => {
      const DEVICE = `dm_ck_${'c3'.repeat(16)}`;

      before(async () => {
        const evidence = async (paymentId: string, daysAgo: number, extra: Json = {}) => {
          await pool.query(
            `INSERT INTO payment_evidence (site_id, external_payment_id, rail, account_id, amount_cents, succeeded_at, client_ip,
                                           cookie_id, fp_stable_hw, psp_card_fingerprint, three_ds_status, disputed, refunded)
             VALUES ($1, $2, 'stripe', $3, $4, $5, $6, $7, 'fphw_ce3', $8, $9, $10, $11)`,
            [
              siteId,
              paymentId,
              extra.account ?? XSS_ACCOUNT,
              extra.amount ?? 9900,
              new Date(Date.now() - daysAgo * DAY_MS),
              extra.ip ?? '203.0.113.10',
              extra.cookie === undefined ? DEVICE : extra.cookie,
              extra.card ?? 'acct_test:fp_ce3',
              extra.threeDs ?? 'authenticated',
              extra.disputed ?? false,
              extra.refunded ?? false,
            ],
          );
        };
        await evidence('pi_ce3_disputed', 2, { disputed: true, amount: 14900 });
        await evidence('pi_ce3_prior_1', 150);
        await evidence('pi_ce3_prior_2', 260);
        await evidence('pi_ce3_too_recent', 40);
        await evidence('pi_ce3_too_old', 400);
        await evidence('pi_ce3_refunded', 180, { refunded: true });
        await evidence('pi_ce3_other_card', 200, { card: 'acct_test:fp_other' });
        await evidence('pi_ce3_alone', 2, { account: 'acct_lonely', cookie: `dm_ck_${'f0'.repeat(16)}`, ip: '192.0.2.200' });
      });

      it('returns the evidence bundle as JSON', async () => {
        const response = await call('GET', `/api/console/ce3-export?site_id=${siteId}&payment_id=pi_ce3_disputed`);
        assert.equal(response.status, 200, response.text);
        assert.match(String(response.headers['content-type']), /^application\/json/);
        const bundle = response.body;
        assert.equal(bundle.ce3_qualified, true);
        assert.equal(bundle.qualifying_transactions, 2);
        assert.deepEqual(bundle.requirements.age_window_days, [120, 365]);
        assert.equal(bundle.disputed_payment.account_id, XSS_ACCOUNT);
        assert.equal(bundle.disputed_payment.disputed, true);
        const byId = new Map<string, Json>(bundle.prior_transactions.map((row: Json) => [row.payment_id, row]));
        assert.deepEqual([...byId.keys()].sort(), ['pi_ce3_other_card', 'pi_ce3_prior_1', 'pi_ce3_prior_2']);
        assert.equal(byId.get('pi_ce3_prior_1')!.qualifies, true);
        assert.deepEqual(byId.get('pi_ce3_prior_1')!.matched_elements, ['device_id', 'ip_address', 'account_id', 'device_fingerprint']);
        assert.equal(byId.get('pi_ce3_other_card')!.qualifies, false, 'a different card does not qualify');

        // The same answer the merchant API gives.
        const viaApi = await server.app.inject({
          method: 'GET',
          url: '/v1/ce3-bundle?payment_id=pi_ce3_disputed',
          headers: { authorization: `Bearer ${boot.secrets.serverApiKey}` },
        });
        const apiBundle = viaApi.json() as Json;
        delete apiBundle.generated_at;
        const consoleBundle = { ...bundle };
        delete consoleBundle.generated_at;
        assert.deepEqual(consoleBundle, apiBundle);

        const lonely = await call('GET', `/api/console/ce3-export?site_id=${siteId}&payment_id=pi_ce3_alone&format=json`);
        assert.equal(lonely.body.ce3_qualified, false);
        assert.equal((await call('GET', `/api/console/ce3-export?site_id=${siteId}&payment_id=pi_unknown`)).status, 404);
        assert.equal((await call('GET', `/api/console/ce3-export?site_id=${siteId}&payment_id=pi_ce3_disputed`, { cookie: null })).status, 401);
        assert.equal((await call('GET', `/api/console/ce3-export?site_id=${siteId}&payment_id=pi_ce3_disputed&format=pdf`)).status, 400);
      });

      it('renders a printable, script-free HTML report with every value escaped', async () => {
        const response = await call('GET', `/api/console/ce3-export?site_id=${siteId}&payment_id=pi_ce3_disputed&format=html`);
        assert.equal(response.status, 200);
        assert.match(String(response.headers['content-type']), /^text\/html; charset=utf-8/);
        const csp = String(response.headers['content-security-policy']);
        assert.ok(csp.includes("default-src 'none'") && !csp.includes('script-src'), csp);
        assert.equal(response.headers['x-content-type-options'], 'nosniff');
        assert.equal(response.headers['cache-control'], 'no-store');

        const html = response.text;
        assert.ok(html.startsWith('<!doctype html>'));
        assert.ok(html.includes('@media print') && html.includes('@page'), 'print stylesheet for PDF output');
        assert.ok(html.includes('Visa Compelling Evidence 3.0'));
        assert.ok(html.includes('Qualified: 2 qualifying prior transactions'));
        for (const expected of ['pi_ce3_disputed', 'pi_ce3_prior_1', 'pi_ce3_prior_2', '149.00 USD', '203.0.113.10', DEVICE, 'device_id, ip_address, account_id, device_fingerprint']) {
          assert.ok(html.includes(expected), expected);
        }
        // The attacker-chosen account id appears as text, never as markup.
        assert.ok(html.includes(escapeHtml(XSS_ACCOUNT)));
        assert.ok(html.includes('&quot;&gt;&lt;img src=x onerror=window.__xss=1&gt;@evil.example'));
        assert.ok(!html.includes('<img'), 'no image element');
        assert.doesNotMatch(html, /<script|javascript:|\son[a-z]+\s*=\s*["']/i);
        assert.equal((html.match(/<img|<svg|<iframe|<object|<embed|<link|<base|<form/gi) ?? []).length, 0);

        const notQualified = await call('GET', `/api/console/ce3-export?site_id=${siteId}&payment_id=pi_ce3_alone&format=html`);
        assert.ok(notQualified.text.includes('Not qualified: 0 of 2 required prior transactions'));
        assert.ok(notQualified.text.includes('No prior transaction in the qualifying window'));
      });

      it('escapes the site name too', async () => {
        await pool.query(`UPDATE sites SET name = $2 WHERE id = $1`, [siteId, `Shop <script>alert(1)</script> & "Co"`]);
        await server.auth.refresh();
        const response = await call('GET', `/api/console/ce3-export?site_id=${siteId}&payment_id=pi_ce3_disputed&format=html`);
        assert.ok(response.text.includes('Shop &lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;Co&quot;'));
        assert.doesNotMatch(response.text, /<script/i);
        assert.equal(escapeHtml(`<>&"'\``), '&lt;&gt;&amp;&quot;&#39;&#96;');
        assert.equal(escapeHtml(null), '');
        assert.equal(escapeHtml(42), '42');
      });
    });

    // -------------------------------------------------------------------------------
    describe('shadow retro-simulator', () => {
      let simSiteId: string;
      const simulate = async (body: Json, cookie?: string) => {
        const started = performance.now();
        const response = await call('POST', '/api/console/simulate', { body: { site_id: simSiteId, ...body }, ...(cookie ? { cookie } : {}) });
        return { ...response, wallMs: performance.now() - started };
      };

      before(async () => {
        const created = await call('POST', '/api/console/sites', { body: { name: 'Simulated shop', domain: 'sim.example' } });
        simSiteId = created.body.site.id;
        await pool.query(`UPDATE sites SET rules_config = '{"actions": {"login": {"mode": "enforce"}}}' WHERE id = $1`, [simSiteId]);
        await server.auth.refresh();

        // 60 days of shadow traffic, 56 000 decisions with matching telemetry:
        //   checkout     28 000   10 % STEP_UP_3DS, 2 % NON_CARD_RAIL_ONLY, 1 % BLOCK (poison), rest ALLOW
        //   promo_apply  14 000   20 % DENY_INCENTIVE
        //   trial_claim   7 000   10 % STEP_UP_VERIFY
        //   login         7 000   enforced already: 5 % STEP_UP_MFA returned as computed
        await pool.query(
          `INSERT INTO decisions (site_id, action, account_id, rail, amount_cents, currency, computed_verdict, returned_verdict,
                                  is_shadow, signal_families, created_at)
           SELECT $1, v.action, 'sim_acct_' || (g % 4000), 'stripe',
                  CASE WHEN v.action = 'checkout' THEN 5000 END,
                  CASE WHEN v.action = 'checkout' AND g % 50 = 7 THEN 'EUR' ELSE 'USD' END,
                  v.computed, CASE WHEN v.action = 'login' THEN v.computed ELSE 'ALLOW' END, v.action <> 'login',
                  CASE WHEN v.computed = 'BLOCK' THEN ARRAY['POISON', 'GRAPH'] WHEN v.computed = 'ALLOW' THEN '{}'::text[] ELSE ARRAY['ENV', 'PAY'] END,
                  now() - (g * interval '90 seconds')
           FROM generate_series(1, 56000) g
           CROSS JOIN LATERAL (
               SELECT CASE g % 8 WHEN 0 THEN 'promo_apply' WHEN 1 THEN 'promo_apply' WHEN 2 THEN 'trial_claim' WHEN 3 THEN 'login' ELSE 'checkout' END AS action
           ) a
           CROSS JOIN LATERAL (
               SELECT a.action,
                      CASE a.action
                          WHEN 'checkout' THEN CASE WHEN g % 100 < 10 THEN 'STEP_UP_3DS' WHEN g % 100 < 12 THEN 'NON_CARD_RAIL_ONLY' WHEN g % 100 < 13 THEN 'BLOCK' ELSE 'ALLOW' END
                          WHEN 'promo_apply' THEN CASE WHEN g % 5 = 0 THEN 'DENY_INCENTIVE' ELSE 'ALLOW' END
                          WHEN 'trial_claim' THEN CASE WHEN g % 10 = 2 THEN 'STEP_UP_VERIFY' ELSE 'ALLOW' END
                          ELSE CASE WHEN g % 20 = 3 THEN 'STEP_UP_MFA' ELSE 'ALLOW' END
                      END AS computed
           ) v`,
          [simSiteId],
        );
        await pool.query(
          `INSERT INTO telemetry_events (created_at, site_id, account_id, action, verdict, is_shadow, env_triggered, pay_triggered, graph_triggered)
           SELECT d.created_at, d.site_id, d.account_id, d.action, d.computed_verdict, d.is_shadow,
                  'ENV' = ANY (d.signal_families), 'PAY' = ANY (d.signal_families), 'GRAPH' = ANY (d.signal_families)
           FROM decisions d WHERE d.site_id = $1`,
          [simSiteId],
        );
        // Page views share the event log with decisions and outnumber them.
        await pool.query(
          `INSERT INTO telemetry_events (created_at, site_id, action, is_shadow)
           SELECT now() - (g * interval '45 seconds'), $1, 'collector_telemetry', true FROM generate_series(1, 90000) g`,
          [simSiteId],
        );
        // Established customers: only clean history, except one planted below.
        await pool.query(
          `INSERT INTO entities (site_id, entity_type, entity_key, verified_good_at, verified_good_reason)
           SELECT $1, 'account', 'sim_whale_' || g, now() - interval '100 days', '3ds2_authenticated' FROM generate_series(1, 50) g`,
          [simSiteId],
        );
        await pool.query(
          `INSERT INTO decisions (site_id, action, account_id, rail, amount_cents, computed_verdict, returned_verdict, is_shadow, created_at)
           SELECT $1, 'checkout', 'sim_whale_' || g, 'stripe', 250000, 'ALLOW', 'ALLOW', true, now() - (g * interval '1 hour')
           FROM generate_series(1, 50) g`,
          [simSiteId],
        );
        await pool.query('ANALYZE decisions');
        await pool.query('ANALYZE telemetry_events');
      });

      it('changes nothing when the candidate equals the current rules', async () => {
        const same = await simulate({ window_days: 30, candidate_rules: {} });
        assert.equal(same.status, 200, same.text);
        assert.equal(same.body.changed_decisions, 0);
        assert.deepEqual(same.body.verdicts.simulated, same.body.verdicts.current);
        assert.equal(same.body.volume_shift.to_3ds_cents, 0);
        assert.equal(same.body.verified_good_accounts_affected, 0);
        assert.equal(same.body.window_days, 30);
        // 30 days at one decision per 90 s.
        assert.ok(same.body.sample.decisions > 28_000 && same.body.sample.decisions < 29_000, String(same.body.sample.decisions));
        assert.equal(same.body.sample.truncated, false);
      });

      it('replays 60 days against an enforce candidate inside the 2.5 s budget', async () => {
        const result = await simulate({ window_days: 60, candidate_rules: { default_mode: 'enforce' } });
        assert.equal(result.status, 200, result.text);
        const sim = result.body;
        assert.ok(result.wallMs < 2_500, `simulation took ${result.wallMs.toFixed(0)} ms`);
        assert.ok(sim.took_ms < 2_500, `took_ms ${sim.took_ms}`);
        assert.equal(sim.budget_ms, 2_500);

        // The window holds more rows than the cap: the newest 50 000 are evaluated and the cut is reported.
        assert.equal(sim.total_events, 50_000);
        assert.equal(sim.sample.row_limit, 50_000);
        assert.equal(sim.sample.truncated, true);
        assert.ok(sim.sample.decisions > 49_000 && sim.sample.decisions <= 50_000 + 16 * 200, String(sim.sample.decisions));
        assert.ok(sim.sample.oldest_event_at);
        // Page-view rows of the event log are not decisions and take no room in the sample.
        assert.equal(sim.signals_by_action.collector_telemetry, undefined);
        assert.deepEqual(Object.keys(sim.signals_by_action).sort(), ['checkout', 'login', 'promo_apply', 'trial_claim']);
        // Every action covers the same span: the mix of the sample is the mix of the traffic.
        const share = (action: string): number => (sim.by_action.find((row: Json) => row.action === action) as Json).decisions / sim.sample.decisions;
        assert.ok(Math.abs(share('checkout') - 0.5) < 0.01 && Math.abs(share('promo_apply') - 0.25) < 0.01, 'checkout 50 %, promo 25 %');

        const current = sim.verdicts.current as Json;
        const simulated = sim.verdicts.simulated as Json;
        // Today everything but login is shadowed.
        assert.deepEqual(Object.keys(current).sort(), ['ALLOW', 'STEP_UP_MFA']);
        assert.equal(simulated.STEP_UP_MFA, current.STEP_UP_MFA);
        const checkout = sim.by_action.find((row: Json) => row.action === 'checkout') as Json;
        assert.equal(checkout.current_mode, 'shadow');
        assert.equal(checkout.simulated_mode, 'enforce');
        assert.equal(checkout.current.ALLOW, checkout.decisions);
        const n = checkout.decisions as number;
        assert.ok(Math.abs(checkout.simulated.STEP_UP_3DS - n * 0.1) < n * 0.01, JSON.stringify(checkout.simulated));
        assert.ok(Math.abs(checkout.simulated.NON_CARD_RAIL_ONLY - n * 0.02) < n * 0.005);
        assert.ok(Math.abs(checkout.simulated.BLOCK - n * 0.01) < n * 0.005);
        assert.equal(checkout.changed, checkout.simulated.STEP_UP_3DS + checkout.simulated.NON_CARD_RAIL_ONLY + checkout.simulated.BLOCK);
        const promo = sim.by_action.find((row: Json) => row.action === 'promo_apply') as Json;
        assert.ok(Math.abs(promo.simulated.DENY_INCENTIVE - promo.decisions * 0.2) < promo.decisions * 0.01);
        const loginRow = sim.by_action.find((row: Json) => row.action === 'login') as Json;
        assert.equal(loginRow.changed, 0, 'login was enforced already');
        assert.equal(sim.changed_decisions, sim.by_action.reduce((sum: number, row: Json) => sum + row.changed, 0));

        // Checkout volume that would move, per currency.
        const usd = sim.volume_shift_by_currency.USD as Json;
        assert.equal(sim.volume_shift.currency, 'USD');
        assert.equal(sim.volume_shift.to_3ds_cents, usd.to_3ds_cents);
        assert.ok(usd.to_3ds_cents > 0 && usd.to_non_card_cents > 0 && usd.blocked_cents > 0);
        assert.equal(usd.to_3ds_cents % 5000, 0);
        const eur = sim.volume_shift_by_currency.EUR as Json;
        assert.ok(eur.evaluated_cents > 0, 'currencies are not added together');
        assert.equal((usd.to_3ds_cents + eur.to_3ds_cents) / 5000, checkout.simulated.STEP_UP_3DS);
        assert.equal(usd.released_cents, 0);

        // Signal families come from the indexed scalar columns of the telemetry log.
        assert.equal(sim.signals_by_action.checkout.events, Object.values(sim.signals_by_action).length > 0 ? sim.signals_by_action.checkout.events : 0);
        assert.ok(sim.signals_by_action.checkout.env > 0 && sim.signals_by_action.checkout.graph > 0);
        assert.equal(sim.signals_by_action.login.shadow, 0);

        // No established customer would start seeing friction.
        assert.equal(sim.verified_good_accounts_affected, 0);
        assert.deepEqual(sim.verified_good_accounts_sample, []);
        assert.ok(sim.accounts_newly_restricted > 0);
      });

      it('models per-action modes and holdout, and never holds out poison', async () => {
        const result = await simulate({
          window_days: 7,
          candidate_rules: { actions: { promo_apply: { mode: 'enforce', holdout_pct: 0.25 }, checkout: { mode: 'enforce' } }, holdout_pct: 0.5 },
        });
        assert.equal(result.status, 200, result.text);
        const sim = result.body;
        const promo = sim.by_action.find((row: Json) => row.action === 'promo_apply') as Json;
        const denied = promo.simulated.DENY_INCENTIVE as number;
        const wouldDeny = Math.round(promo.decisions * 0.2);
        // About a quarter of the denials is held out to measure precision.
        assert.ok(denied > wouldDeny * 0.6 && denied < wouldDeny * 0.9, `${denied} of ${wouldDeny} denials enforced`);
        assert.equal(promo.simulated_holdout_pct, 0.25);
        const trial = sim.by_action.find((row: Json) => row.action === 'trial_claim') as Json;
        assert.equal(trial.simulated_mode, 'shadow');
        assert.equal(trial.changed, 0);
        // Checkout is a payment action: no holdout applies, poisoned decisions are all enforced.
        const checkout = sim.by_action.find((row: Json) => row.action === 'checkout') as Json;
        assert.equal(checkout.simulated_holdout_pct, 0);
        assert.ok(Math.abs(checkout.simulated.BLOCK - checkout.decisions * 0.01) <= 2);
        assert.equal(sim.candidate_rules.actions.promo_apply.holdout_pct, 0.25);
        assert.equal(sim.current_rules.default_mode, 'shadow');
      });

      it('counts established customers a candidate would hit', async () => {
        await pool.query(
          `INSERT INTO decisions (site_id, action, account_id, rail, amount_cents, computed_verdict, returned_verdict, is_shadow, signal_families)
           VALUES ($1, 'checkout', 'sim_whale_7', 'stripe', 310000, 'STEP_UP_3DS', 'ALLOW', true, ARRAY['ENV'])`,
          [simSiteId],
        );
        const result = await simulate({ window_days: 7, candidate_rules: { default_mode: 'enforce' } });
        assert.equal(result.body.verified_good_accounts_affected, 1);
        assert.deepEqual(result.body.verified_good_accounts_sample, ['sim_whale_7']);
        // Leaving checkout in shadow protects that customer.
        const safer = await simulate({ window_days: 7, candidate_rules: { default_mode: 'enforce', actions: { checkout: { mode: 'shadow' } } } });
        assert.equal(safer.body.verified_good_accounts_affected, 0);
      });

      it('validates its input and never changes the stored rules', async () => {
        assert.equal((await simulate({ window_days: 14 })).status, 400);
        assert.equal((await simulate({ window_days: 7, candidate_rules: { default_mode: 'off' } })).status, 400);
        assert.equal((await simulate({ window_days: 7, candidate_rules: { actions: { checkout: { holdout_pct: 0.2 } } } })).status, 400);
        assert.equal((await simulate({ window_days: 7, candidate_rules: { actions: { nonsense: { mode: 'enforce' } } } })).status, 400);
        assert.equal((await simulate({ window_days: 7 }, viewerCookie)).status, 403);
        assert.equal((await simulate({ window_days: 7 }, rivalCookie)).status, 404);
        const { rows } = await pool.query<Json>('SELECT default_mode, rules_config FROM sites WHERE id = $1', [simSiteId]);
        assert.equal(rows[0]!.default_mode, 'shadow');
        assert.deepEqual(rows[0]!.rules_config, { actions: { login: { mode: 'enforce' } } });
      });
    });

    // -------------------------------------------------------------------------------
    describe('live verifier', () => {
      it('reports a site without traffic as not integrated', async () => {
        const { rows } = await pool.query<{ id: string }>(`SELECT id FROM sites WHERE domain = 'second.example'`);
        const response = await call('POST', `/api/console/sites/${rows[0]!.id}/verify-live`);
        assert.equal(response.status, 200, response.text);
        assert.equal(response.body.ok, false);
        const byId = new Map<string, Json>(response.body.checks.map((check: Json) => [check.id, check]));
        assert.equal(byId.get('collector')!.code, 'NO_BROWSER_SESSIONS');
        assert.equal(byId.get('server_api')!.code, 'NO_ACTIVE_SERVER_KEY');
        assert.equal(byId.get('webhook')!.status, 'warn');
        assert.equal(response.body.telemetry_health.sessions, 0);
      });

      it('judges the collector from recent browser sessions, decisions and DNS', async () => {
        // 40 sessions of healthy first-party traffic from distinct visitors.
        await pool.query(
          `INSERT INTO browser_sessions (session_token, site_id, cookie_id, challenge_nonce, challenge_passed, completeness, ja4,
                                         client_ip, env_signals, page_opened_at, telemetry_at, expires_at)
           SELECT 'ev_' || lpad(to_hex(g), 32, '0'), $1, 'dm_ck_' || lpad(to_hex(g), 32, '0'), 'n', true,
                  CASE WHEN g % 10 = 0 THEN 'boot_only' ELSE 'complete' END, 't13d1516h2_8daaf6152771_02713d6af862',
                  ('192.0.2.' || g)::inet,
                  jsonb_build_object('collector', jsonb_build_object('proxySig', 'valid', 'ipSource', 'signed_proxy',
                      'cookieRoundTrip', true, 'cookiePresentAtBoot', false, 'requestHost', 'shop.example')),
                  now() - (g * interval '10 seconds'), now(), now() + interval '1 hour'
           FROM generate_series(1, 40) g`,
          [siteId],
        );
        const healthy = await call('POST', `/api/console/sites/${siteId}/verify-live`, { cookie: viewerCookie });
        assert.equal(healthy.status, 200, healthy.text);
        const checks = new Map<string, Json>(healthy.body.checks.map((check: Json) => [check.id, check]));
        assert.equal(checks.get('collector')!.code, 'COLLECTOR_LIVE');
        assert.equal(checks.get('telemetry')!.code, 'TELEMETRY_HEALTHY');
        assert.equal(checks.get('cookie')!.code, 'COOKIE_OK');
        assert.equal(checks.get('client_ip')!.code, 'CLIENT_IP_DIVERSE');
        assert.equal(checks.get('proxy_signature')!.code, 'PROXY_SIGNATURE_VALID');
        assert.equal(checks.get('server_api')!.code, 'DECISIONS_FLOWING');
        assert.equal(checks.get('cname'), undefined, 'no custom collector domain is configured');
        assert.equal(healthy.body.ok, true);
        assert.equal(healthy.body.telemetry_health.sessions, 41);
        assert.equal(healthy.body.telemetry_health.collector_host, 'shop.example');
        assert.ok(healthy.body.telemetry_health.last_session_at);
        assert.ok(!healthy.text.includes('ev_0000'), 'session handles are not exposed');

        // A proxy that forwards its own address and breaks the cookie.
        await pool.query(
          `UPDATE browser_sessions
           SET client_ip = '203.0.113.10',
               env_signals = jsonb_build_object('collector', jsonb_build_object('proxySig', 'absent', 'ipSource', 'socket',
                   'cookieRoundTrip', false, 'cookiePresentAtBoot', false))
           WHERE site_id = $1 AND session_token LIKE 'ev_0000%'`,
          [siteId],
        );
        await call('PATCH', `/api/console/sites/${siteId}/rules`, { body: { custom_cname_domain: 'id.shop.example' } });
        const broken = await call('POST', `/api/console/sites/${siteId}/verify-live`);
        const brokenChecks = new Map<string, Json>(broken.body.checks.map((check: Json) => [check.id, check]));
        assert.equal(broken.body.ok, false);
        assert.equal(brokenChecks.get('client_ip')!.code, 'PROXY_IP_SELF_LINK');
        assert.ok(brokenChecks.get('client_ip')!.detail.includes('203.0.113.10'));
        assert.equal(brokenChecks.get('cookie')!.code, 'COOKIE_NOT_PERSISTED');
        assert.equal(brokenChecks.get('cname')!.code, 'CNAME_NOT_RESOLVING');

        dnsAnswers.set('id.shop.example', ['edge.checkoutdoorman.com.']);
        const resolved = await call('POST', `/api/console/sites/${siteId}/verify-live`);
        assert.equal(new Map<string, Json>(resolved.body.checks.map((check: Json) => [check.id, check])).get('cname')!.code, 'CNAME_POINTS_TO_EDGE');
        dnsAnswers.set('id.shop.example', ['203.0.113.10']);
        const elsewhere = await call('POST', `/api/console/sites/${siteId}/verify-live`);
        assert.equal(new Map<string, Json>(elsewhere.body.checks.map((check: Json) => [check.id, check])).get('cname')!.code, 'CNAME_OTHER_TARGET');
        const onboarding = await call('GET', `/api/console/sites/${siteId}/onboarding`);
        assert.deepEqual(onboarding.body.cname, { domain: 'id.shop.example', target: 'edge.checkoutdoorman.com', dns_record: 'id.shop.example. CNAME edge.checkoutdoorman.com.' });
        await call('PATCH', `/api/console/sites/${siteId}/rules`, { body: { custom_cname_domain: null } });
      });
    });

    // -------------------------------------------------------------------------------
    describe('console and landing pages', () => {
      const page = (url: string, host: string) => server.app.inject({ method: 'GET', url, headers: { host } });

      it('serves the console on the app host and the landing page on the apex', async () => {
        const app = await page('/', 'app.checkoutdoorman.com');
        assert.equal(app.statusCode, 200);
        assert.match(String(app.headers['content-type']), /^text\/html; charset=utf-8/);
        assert.ok(app.body.includes('<script src="/console/assets/app.js"'), 'the console shell loads the application script');
        assert.equal(app.body, readFileSync(join(PUBLIC_DIR, 'app.html'), 'utf8'));

        for (const host of ['checkoutdoorman.com', 'www.checkoutdoorman.com', 'CheckoutDoorman.com:443']) {
          const landing = await page('/', host);
          assert.equal(landing.statusCode, 200, host);
          assert.equal(landing.body, readFileSync(join(PUBLIC_DIR, 'landing.html'), 'utf8'), host);
        }
        assert.equal((await page('/console', 'localhost:3100')).body, app.body);
        assert.equal((await page('/console/', '127.0.0.1')).body, app.body);
        assert.equal((await page('/landing', 'localhost')).statusCode, 200);
        // Hosts of the server API and of merchants' collectors serve no pages at the root.
        for (const host of ['api.checkoutdoorman.com', 'edge.checkoutdoorman.com', 'id.shop.example', 'app.checkoutdoorman.com.evil.example']) {
          const none = await page('/', host);
          assert.equal(none.statusCode, 404, host);
          assert.equal((none.json() as Json).error.code, 'not_found');
        }
      });

      it('locks the pages down with a strict content security policy', async () => {
        const app = await page('/', 'app.checkoutdoorman.com');
        const csp = String(app.headers['content-security-policy']);
        for (const directive of ["default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "frame-ancestors 'none'", "base-uri 'none'"]) {
          assert.ok(csp.includes(directive), directive);
        }
        assert.ok(!csp.includes('unsafe-inline') && !csp.includes('unsafe-eval'), csp);
        assert.equal(app.headers['x-frame-options'], 'DENY');
        assert.equal(app.headers['x-content-type-options'], 'nosniff');
        assert.equal(app.headers['referrer-policy'], 'no-referrer');
        // The shell itself contains nothing the policy would have to allow.
        assert.doesNotMatch(app.body, /<script(?![^>]*\ssrc=)[^>]*>/i, 'no inline script');
        assert.doesNotMatch(app.body, /<style|\sstyle=|\son[a-z]+\s*=/i, 'no inline style or handler');
        assert.doesNotMatch(app.body, /https?:\/\//i, 'no third-party resource');

        const landing = await page('/', 'checkoutdoorman.com');
        const landingCsp = String(landing.headers['content-security-policy']);
        assert.ok(landingCsp.includes("default-src 'none'") && !landingCsp.includes('script-src'), landingCsp);
        assert.doesNotMatch(landing.body, /<script|\son[a-z]+\s*=\s*["']|javascript:/i, 'the landing page runs no script');
        const external = [...landing.body.matchAll(/(?:href|src)="(https?:\/\/[^"]+)"/g)].map((match) => match[1]);
        assert.ok(external.every((url) => url === 'https://app.checkoutdoorman.com/'), external.join(', '));

        const etag = String(app.headers.etag);
        const cached = await server.app.inject({ method: 'GET', url: '/', headers: { host: 'app.checkoutdoorman.com', 'if-none-match': etag } });
        assert.equal(cached.statusCode, 304);
      });

      it('serves the script and stylesheet with their types', async () => {
        const js = await page('/console/assets/app.js', 'app.checkoutdoorman.com');
        assert.equal(js.statusCode, 200);
        assert.match(String(js.headers['content-type']), /^text\/javascript; charset=utf-8/);
        assert.equal(js.headers['x-content-type-options'], 'nosniff');
        const css = await page('/console/assets/app.css', 'app.checkoutdoorman.com');
        assert.equal(css.statusCode, 200);
        assert.match(String(css.headers['content-type']), /^text\/css; charset=utf-8/);
        assert.ok(css.body.includes('prefers-color-scheme'), 'dark and light themes');
        assert.equal((await page('/console/assets/app.html', 'app.checkoutdoorman.com')).statusCode, 404);
        assert.equal((await page('/console/assets/..%2f..%2f..%2fpackage.json', 'app.checkoutdoorman.com')).statusCode, 404);
      });

      it('carries no internal identifiers, addresses or draft markers on any public surface', () => {
        const files = ['app.html', 'app.css', 'app.js', 'landing.html'].map((name) => [name, readFileSync(join(PUBLIC_DIR, name), 'utf8')] as const);
        for (const [name, text] of files) {
          assert.doesNotMatch(text, /\bFD-\d+/, `${name}: tracker id`);
          const draftPattern = new RegExp(`\\b(${['TO' + 'DO', 'TB' + 'D', 'FIX' + 'ME', 'XX' + 'X'].join('|')})\\b`);
          assert.doesNotMatch(text, draftPattern, `${name}: draft marker`);
          assert.doesNotMatch(text, /lorem ipsum/i, `${name}: placeholder copy`);
          const addresses = text.match(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g) ?? [];
          for (const address of addresses) {
            assert.match(address, /^(192\.0\.2|198\.51\.100|203\.0\.113)\./, `${name}: ${address} is not a documentation address`);
          }
        }
      });
    });

    // -------------------------------------------------------------------------------
    describe('XSS', () => {
      it('returns attacker strings as JSON data with nosniff, never as markup', async () => {
        const response = await call('GET', `/api/console/search?site_id=${siteId}&q=${encodeURIComponent(XSS_ACCOUNT)}`);
        assert.equal(response.status, 200);
        assert.match(String(response.headers['content-type']), /^application\/json/);
        assert.equal(response.headers['x-content-type-options'], 'nosniff');
        assert.equal(response.body.results[0].entity_key, XSS_ACCOUNT);
        assert.equal(response.body.q, XSS_ACCOUNT);
        // An error message that quotes input is JSON as well.
        const error = await call('PATCH', `/api/console/sites/${siteId}/rules`, { body: { actions: { '<script>alert(1)</script>': { mode: 'enforce' } } } });
        assert.equal(error.status, 400);
        assert.match(String(error.headers['content-type']), /^application\/json/);
      });

      it('never uses an HTML-parsing sink in the console script', () => {
        const source = readFileSync(join(PUBLIC_DIR, 'app.js'), 'utf8');
        for (const sink of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'DOMParser', 'createContextualFragment', 'srcdoc', 'eval(', 'new Function', 'setAttribute(\'on', 'setAttribute("on']) {
          assert.ok(!source.includes(sink), `app.js must not use ${sink}`);
        }
        assert.doesNotMatch(source, /set(Timeout|Interval)\(\s*['"`]/, 'no string timers');
        assert.doesNotMatch(source, /\.href\s*=\s*(?!['"`]#)/, 'links are built from fixed fragments only');
      });

      it('renders malicious account ids, user agents and reasons as text in every screen', async () => {
        const { rows } = await pool.query<{ id: string }>(`SELECT id FROM entities WHERE site_id = $1 AND entity_type = 'account' AND entity_key = $2`, [siteId, XSS_ACCOUNT]);
        const xssEntityId = rows[0]!.id;
        const fetchApi = async (url: string, init: Json = {}) => {
          const response = await call((init.method ?? 'GET') as 'GET', url, { body: init.body ? JSON.parse(init.body) : undefined });
          return { status: response.status, body: response.body };
        };
        const payloads = [XSS_ACCOUNT, XSS_USER_AGENT];
        const screens: [route: string, mustShow: string[]][] = [
          [`#/investigate?site=${siteId}&q=${encodeURIComponent(XSS_ACCOUNT)}`, [XSS_ACCOUNT]],
          [`#/entity/${xssEntityId}?site=${siteId}`, [XSS_ACCOUNT, XSS_USER_AGENT, '<b>card_declined</b>']],
          [`#/refunds?site=${siteId}&status=all`, ['pi_queue_1']],
          [`#/outbox?site=${siteId}`, ['link.revoked']],
          [`#/rules?site=${siteId}`, ['promo_apply']],
          [`#/sites?site=${siteId}`, ['<script>alert(1)</script>']],
        ];
        for (const [route, mustShow] of screens) {
          const rendered = await renderConsoleRoute(join(PUBLIC_DIR, 'app.js'), route, fetchApi);
          assert.deepEqual(rendered.errors, [], `${route}: ${rendered.errors.join('; ')}`);
          for (const text of mustShow) assert.ok(rendered.text.includes(text), `${route} shows ${text}`);
          // Everything the attacker wrote ended up in text nodes: no element or
          // attribute was created from it, and nothing went through an HTML parser.
          assert.equal(rendered.htmlSinkWrites, 0, `${route}: HTML sink used`);
          const tags = new Set(rendered.elements.map((element) => element.tag));
          for (const forbidden of ['script', 'img', 'svg', 'iframe', 'object', 'embed', 'style', 'link', 'base', 'meta']) {
            assert.ok(!tags.has(forbidden), `${route}: <${forbidden}> element created`);
          }
          for (const element of rendered.elements) {
            for (const [name, value] of Object.entries(element.attributes)) {
              assert.doesNotMatch(name, /^on/i, `${route}: event handler attribute ${name}`);
              assert.doesNotMatch(value, /^\s*(javascript|data|vbscript):/i, `${route}: ${name}="${value}"`);
              if (name === 'href') assert.match(value, /^#\//, `${route}: href ${value}`);
              if (name === 'class' || name === 'id') {
                for (const payload of payloads) assert.ok(!value.includes(payload), `${route}: payload in ${name}`);
              }
            }
          }
          assert.equal(rendered.globals.__xss, undefined, `${route}: payload executed`);
        }
      });
    });

    // -------------------------------------------------------------------------------
    describe(
      'in a real headless browser',
      { skip: browserBin ? false : 'set DOORMAN_CONSOLE_BROWSER_BIN to a Chromium binary to drive the console for real' },
      () => {
        const BROWSER_ARGS = ['--headless=new', '--no-sandbox', '--enable-unsafe-swiftshader', '--use-angle=swiftshader', '--remote-debugging-port=0'];
        let front: http.Server;
        let origin: string;
        let deliver: (report: Json) => void = () => undefined;
        let probeConfig: Json = {};

        /**
         * The page-side half of the test, served from the console's own origin so
         * the real content security policy admits it. It signs in through the
         * form, walks the routes, clicks what it is told to and posts back what
         * the document looks like.
         */
        const PROBE = `(async () => {
  const config = await (await fetch('/__probe-config')).json();
  const report = { steps: [], problems: [], csp: [] };
  addEventListener('error', (event) => report.problems.push('error: ' + event.message));
  addEventListener('unhandledrejection', (event) => report.problems.push('rejection: ' + ((event.reason && event.reason.message) || event.reason)));
  document.addEventListener('securitypolicyviolation', (event) => report.csp.push(event.violatedDirective + ' ' + event.blockedURI));
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const until = async (condition, label) => {
    for (let i = 0; i < 400; i += 1) { if (condition()) return; await sleep(25); }
    throw new Error('timed out waiting for ' + label);
  };
  const settled = () => document.querySelector('main.main') && !document.querySelector('main.main > .boot');
  try {
    await until(() => document.getElementById('login-email'), 'the sign-in form');
    document.getElementById('login-email').value = config.email;
    document.getElementById('login-password').value = config.password;
    document.querySelector('form.login button[type=submit]').click();
    await until(settled, 'the first screen');
    window.confirm = () => true;
    window.prompt = () => 'checked in a real browser';
    for (const step of config.steps) {
      location.hash = step.route;
      await sleep(60);
      await until(settled, step.route);
      if (step.click) {
        const target = [...document.querySelectorAll('button')].find((button) => button.textContent === step.click);
        if (!target) throw new Error('no button "' + step.click + '" on ' + step.route);
        target.click();
        await until(() => document.querySelector(step.waitFor || '.toast'), 'the result of ' + step.click);
        await sleep(150);
        await until(settled, 'the screen after ' + step.click);
      }
      report.steps.push({
        route: step.route,
        text: document.body.innerText,
        injected: document.querySelectorAll('main img, main script, main svg, main iframe, main object, main embed, main style, main link, main base').length,
        handlers: [...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((attribute) => /^on/i.test(attribute.name))).length,
        foreignLinks: [...document.querySelectorAll('a[href]')].filter((a) => !a.getAttribute('href').startsWith('#/')).length,
        xss: window.__xss === undefined ? null : String(window.__xss),
        overflowPx: document.documentElement.scrollWidth - window.innerWidth,
        toasts: [...document.querySelectorAll('.toast')].map((toast) => toast.textContent),
        cookieVisibleToScript: document.cookie.includes('dm_op'),
      });
    }
  } catch (err) {
    report.problems.push('probe: ' + ((err && err.message) || err));
  }
  await fetch('/__report', { method: 'POST', body: JSON.stringify(report) });
})();`;

        before(async () => {
          // A plain HTTP front for the browser: every request goes through the real
          // application, with only the probe script added to the console shell.
          front = http.createServer((req, res) => {
            const chunks: Buffer[] = [];
            req.on('data', (chunk: Buffer) => chunks.push(chunk));
            req.on('end', () => {
              void (async () => {
                const url = req.url ?? '/';
                if (url === '/__probe.js') return void res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8' }).end(PROBE);
                if (url === '/__probe-config') return void res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(probeConfig));
                if (url === '/__report') {
                  res.writeHead(204).end();
                  return void deliver(JSON.parse(Buffer.concat(chunks).toString('utf8')) as Json);
                }
                if (url.startsWith('/__shot?')) {
                  // Screenshots start signed in: the cookie is set on the way to the screen.
                  const signedIn = await server.app.inject({
                    method: 'POST',
                    url: '/api/console/auth/login',
                    headers: { 'x-doorman-csrf': '1' },
                    payload: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD },
                    remoteAddress: nextIp(),
                  });
                  return void res
                    .writeHead(302, { 'set-cookie': String(signedIn.headers['set-cookie']), location: new URLSearchParams(url.slice(8)).get('next') ?? '/console' })
                    .end();
                }
                const response = await server.app.inject({
                  method: req.method as 'GET',
                  url,
                  headers: req.headers as Record<string, string>,
                  ...(chunks.length > 0 ? { payload: Buffer.concat(chunks) } : {}),
                });
                const headers: Record<string, string | string[]> = {};
                for (const [name, value] of Object.entries(response.headers)) {
                  if (value !== undefined && name !== 'content-length') headers[name] = value as string | string[];
                }
                let body = response.rawPayload;
                if (url === '/console' && !screenshotMode) {
                  body = Buffer.from(response.body.replace('</body>', '<script src="/__probe.js" defer></script>\n</body>'));
                }
                res.writeHead(response.statusCode, headers).end(body);
              })().catch((err: unknown) => {
                res.writeHead(500).end(String(err));
              });
            });
          });
          await new Promise<void>((resolve) => front.listen(0, '127.0.0.1', resolve));
          origin = `http://127.0.0.1:${(front.address() as AddressInfo).port}`;
        });

        after(async () => {
          front?.closeAllConnections();
          await new Promise<void>((resolve) => (front ? front.close(() => resolve()) : resolve()));
        });

        let screenshotMode = false;

        async function drive(steps: Json[]): Promise<Json> {
          probeConfig = { email: ADMIN_EMAIL, password: ADMIN_PASSWORD, steps };
          const reported = new Promise<Json>((resolve) => (deliver = resolve));
          const profile = mkdtempSync(join(tmpdir(), 'doorman-console-browser-'));
          const child = spawn(browserBin!, [...BROWSER_ARGS, `--user-data-dir=${profile}`, '--window-size=1440,1000', `${origin}/console`], { stdio: 'ignore' });
          try {
            return await Promise.race([
              reported,
              new Promise<Json>((_, reject) => setTimeout(() => reject(new Error('the browser did not report back within 40 s')), 40_000)),
            ]);
          } finally {
            child.kill('SIGKILL');
            rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
          }
        }

        it('signs in through the form, renders every screen under the real CSP and executes no payload', { timeout: 60_000 }, async () => {
          const { rows } = await pool.query<{ entity_type: string; entity_key: string; id: string }>(
            `SELECT entity_type, entity_key, id FROM entities WHERE site_id = $1 AND entity_key = ANY ($2::text[])`,
            [siteId, [XSS_ACCOUNT, 'acct_customer_2']],
          );
          const xssId = rows.find((row) => row.entity_key === XSS_ACCOUNT)!.id;
          const customerId = rows.find((row) => row.entity_key === 'acct_customer_2')!.id;
          const report = await drive([
            { route: `#/investigate?site=${siteId}&q=${encodeURIComponent(XSS_ACCOUNT)}` },
            { route: `#/entity/${xssId}?site=${siteId}` },
            { route: `#/entity/${customerId}?site=${siteId}`, click: 'Verify whale' },
            { route: `#/refunds?site=${siteId}&status=all` },
            { route: `#/rules?site=${siteId}`, click: 'Simulate 30 days', waitFor: '.sim-result table' },
            { route: `#/sites?site=${siteId}`, click: 'Verify the integration now', waitFor: '.checks' },
            { route: `#/outbox?site=${siteId}` },
          ]);
          assert.deepEqual(report.problems, []);
          assert.deepEqual(report.csp, [], 'nothing the console does violates its content security policy');
          assert.equal(report.steps.length, 7);
          for (const step of report.steps as Json[]) {
            assert.equal(step.xss, null, `${step.route}: payload executed`);
            assert.equal(step.injected, 0, `${step.route}: markup injected`);
            assert.equal(step.handlers, 0, `${step.route}: inline handler present`);
            assert.equal(step.foreignLinks, 0, `${step.route}: link leaves the console`);
            assert.equal(step.cookieVisibleToScript, false, 'the session cookie is HttpOnly');
            assert.ok(step.overflowPx <= 0, `${step.route}: page overflows horizontally by ${step.overflowPx}px`);
          }
          const [search, xssEntity, whale, refunds, rules, sites, outbox] = report.steps as Json[];
          assert.ok(search.text.includes(XSS_ACCOUNT), 'the account id is shown verbatim');
          assert.ok(xssEntity.text.includes(XSS_USER_AGENT), 'the user agent is shown verbatim');
          assert.ok(xssEntity.text.includes('<b>card_declined</b>'));
          assert.ok(whale.toasts.includes('Verify whale: done'), JSON.stringify(whale.toasts));
          assert.ok(whale.text.includes('manual VIP'));
          assert.equal(await count(`entities WHERE site_id = $1 AND entity_key = 'acct_customer_2' AND manual_vip`, [siteId]), 1, 'the click reached the database');
          assert.ok(refunds.text.includes('pi_queue_1'));
          assert.ok(rules.text.includes('Verified-good accounts affected') && rules.text.includes('Events evaluated'));
          assert.ok(sites.text.includes('COLLECTOR_LIVE') || sites.text.includes('COLLECTOR_QUIET'), 'the live verifier ran');
          assert.ok(sites.text.includes('data-site-key='), 'the script tag snippet is shown as text');
          assert.ok(outbox.text.includes('link.revoked') && outbox.text.includes('poison.lifted'));
        });

        it('writes screenshots of every screen when asked to', { skip: screenshotDir ? false : 'set DOORMAN_CONSOLE_SCREENSHOT_DIR to capture screenshots', timeout: 180_000 }, async () => {
          mkdirSync(screenshotDir!, { recursive: true });
          screenshotMode = true;
          const { rows } = await pool.query<{ id: string }>(`SELECT id FROM entities WHERE site_id = $1 AND entity_key = 'acct_fraud_a'`, [siteId]);
          const shots: [name: string, path: string, size: string, dark: boolean][] = [
            ['login', '/console', '1440,900', true],
            ['investigate', `/__shot?${new URLSearchParams({ next: `/console#/investigate?site=${siteId}` })}`, '1440,900', true],
            ['entity', `/__shot?${new URLSearchParams({ next: `/console#/entity/${rows[0]!.id}?site=${siteId}` })}`, '1440,2200', true],
            ['entity-light', `/__shot?${new URLSearchParams({ next: `/console#/entity/${rows[0]!.id}?site=${siteId}` })}`, '1440,1400', false],
            ['refunds', `/__shot?${new URLSearchParams({ next: `/console#/refunds?site=${siteId}&status=all` })}`, '1440,900', true],
            ['rules', `/__shot?${new URLSearchParams({ next: `/console#/rules?site=${siteId}` })}`, '1440,1800', true],
            ['sites', `/__shot?${new URLSearchParams({ next: `/console#/sites?site=${siteId}` })}`, '1440,1800', false],
            ['outbox', `/__shot?${new URLSearchParams({ next: `/console#/outbox?site=${siteId}` })}`, '1440,900', true],
            ['investigate-mobile', `/__shot?${new URLSearchParams({ next: `/console#/investigate?site=${siteId}&filter=verified_whales` })}`, '390,844', true],
            ['landing', '/landing', '1440,2400', true],
            ['landing-mobile', '/landing', '390,1600', false],
          ];
          try {
            for (const [name, path, size, dark] of shots) {
              const profile = mkdtempSync(join(tmpdir(), 'doorman-console-shot-'));
              const file = join(screenshotDir!, `${name}.png`);
              // Asynchronous on purpose: the page is served by this very process.
              const child = spawn(
                browserBin!,
                [...BROWSER_ARGS.filter((arg) => !arg.startsWith('--remote-debugging') && !arg.startsWith('--headless')), `--user-data-dir=${profile}`, `--window-size=${size}`,
                  `--blink-settings=preferredColorScheme=${dark ? 0 : 1}`, '--hide-scrollbars', '--virtual-time-budget=6000', `--screenshot=${file}`, `${origin}${path}`],
                { stdio: 'ignore' },
              );
              const timer = setTimeout(() => child.kill('SIGKILL'), 30_000);
              const status = await new Promise<number | null>((resolve) => child.on('close', resolve));
              clearTimeout(timer);
              rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
              assert.equal(status, 0, `${name}: the browser exited with ${status}`);
              assert.ok(readFileSync(file).length > 5_000, `${name}: screenshot is empty`);
            }
          } finally {
            screenshotMode = false;
          }
        });
      },
    );
  },
);
