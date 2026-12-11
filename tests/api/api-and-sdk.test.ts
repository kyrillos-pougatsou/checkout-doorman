import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, statSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import type { Pool } from 'pg';
import { runMigrations } from '../../packages/core/src/db/migrate.ts';
import { createPool } from '../../packages/core/src/db/pool.ts';
import { SEALED_TOKEN_LENGTH } from '../../packages/core/src/engine/index.ts';
import type { HardwareTelemetryInput } from '../../packages/core/src/engine/index.ts';
import { createDoormanServer } from '../../packages/core/src/server/app.ts';
import type { DoormanServer } from '../../packages/core/src/server/app.ts';
import { signProxyHeaders } from '../../packages/core/src/server/edge-headers.ts';
import { compileDisjointIpIndex } from '../../packages/ip-intel/src/compiler.ts';
import { writeFileAtomic } from '../../packages/ip-intel/src/builder.ts';
import { FLAG_HOSTING } from '../../packages/ip-intel/src/format.ts';
import { parseCidrOrIp } from '../../packages/ip-intel/src/ip.ts';
import { IpIntelReader } from '../../packages/ip-intel/src/reader.ts';
import { DoormanClient, failModeVerdict, verifyWebhookSignature } from '../../packages/sdk-node/src/index.ts';
import type { OutboxEvent } from '../../packages/sdk-node/src/index.ts';

// End-to-end tests of the Core API and the Node SDK against PostgreSQL 17:
//
//     TEST_DATABASE_URL=postgres://user@localhost:5432/doorman_test npm run test:api
//
// Everything runs inside a throwaway schema that is dropped afterwards.

const databaseUrl = process.env.TEST_DATABASE_URL || process.env.DATABASE_URL;
const schema = `doorman_api_test_${randomBytes(6).toString('hex')}`;

const DAY_MS = 86_400_000;
const MASTER_KEY = 'ab'.repeat(32);
const EDGE_SECRET = `edge_${randomBytes(12).toString('hex')}`;
const WORKER_SECRET = `whsec_worker_${randomBytes(12).toString('hex')}`;
const WEBHOOK_SECRET = `whsec_${randomBytes(12).toString('hex')}`;
const SECRET_KEY = `dm_sk_test_${randomBytes(16).toString('hex')}`;
const OTHER_SECRET_KEY = `dm_sk_test_${randomBytes(16).toString('hex')}`;
const PUBLIC_KEY = `dm_pk_test_${randomBytes(8).toString('hex')}`;
const OTHER_PUBLIC_KEY = `dm_pk_test_${randomBytes(8).toString('hex')}`;

/** Home broadband visitor addresses. */
const RESIDENTIAL_NET = '192.0.2';
/** Hosting network. */
const HOSTING_IP = '198.51.100.7';
/** The merchant backend's own address. */
const MERCHANT_SERVER_IP = '203.0.113.10';

function range(cidr: string, attrs: { asn: number; country: string; flags?: number }) {
  const parsed = parseCidrOrIp(cidr);
  assert.ok(parsed && parsed.version === 4, cidr);
  return { start: parsed.start as number, end: parsed.end as number, ...attrs };
}

interface Json {
  [key: string]: any;
}

function desktopTelemetry(device: string): HardwareTelemetryInput {
  return {
    userAgent:
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36',
    platform: 'Win32',
    gpuVendor: 'Google Inc. (NVIDIA)',
    gpuRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 (0x00002786) Direct3D11 vs_5_0 ps_5_0, D3D11)',
    deviceMemoryGb: 8,
    hardwareConcurrency: 16,
    screenWidth: 2560,
    screenHeight: 1440,
    devicePixelRatio: 1,
    colorDepth: 24,
    intlTimezone: 'America/New_York',
    intlLocale: 'en-US',
    languages: ['en-US', 'en'],
    maxTouchPoints: 0,
    audioHash: `audio_${device}`,
    fontVectorHash: `fonts_${device}`,
    fpuHash: 'fpu_x86',
    wasmCpuArch: 'x86_64',
  };
}

function percentile(sorted: number[], p: number): number {
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)]!;
}

async function waitFor(condition: () => boolean | Promise<boolean>, timeoutMs = 5_000, label = 'condition'): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await condition()) return;
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${label}`);
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

describe(
  'Core API server, outbox dispatcher and Node SDK',
  { skip: databaseUrl ? false : 'set TEST_DATABASE_URL or DATABASE_URL to run the API tests' },
  () => {
    let admin: Pool;
    let pool: Pool;
    let server: DoormanServer;
    let baseUrl: string;
    let socketPath: string;
    let tmpDir: string;
    let siteId: string;
    let otherSiteId: string;
    let apiKeyId: string;
    let sdk: DoormanClient;
    let webhookServer: http.Server;
    const webhookDeliveries: { signature: string; body: string; type: string }[] = [];
    let webhookFailuresLeft = 1;
    let ipCounter = 10;

    const auth = { authorization: `Bearer ${SECRET_KEY}` };

    async function api(method: 'GET' | 'POST', url: string, payload?: Json, headers: Json = auth, remoteAddress?: string) {
      const response = await server.app.inject({ method, url, payload, headers, remoteAddress });
      return { status: response.statusCode, body: response.json() as Json, headers: response.headers };
    }

    async function count(sql: string, params: unknown[] = []): Promise<number> {
      const { rows } = await pool.query<{ n: string }>(`SELECT count(*) AS n FROM ${sql}`, params);
      return Number(rows[0]!.n);
    }

    function nextIp(): string {
      ipCounter += 1;
      return `${RESIDENTIAL_NET}.${ipCounter}`;
    }

    interface BrowserSession {
      sessionToken: string;
      cookieId: string;
      sealedToken: string;
      ip: string;
    }

    /** Wave 0 only. */
    async function boot(options: { ip?: string; cookie?: string; headers?: Json; siteKey?: string } = {}) {
      const ip = options.ip ?? nextIp();
      const headers: Json = { ...(options.headers ?? {}) };
      if (options.cookie) headers.cookie = `theme=dark; __Host-dm_id=${options.cookie}`;
      const response = await server.app.inject({
        method: 'POST',
        url: '/_dm/v1/session',
        payload: { site_key: options.siteKey ?? PUBLIC_KEY },
        headers,
        remoteAddress: ip,
      });
      assert.equal(response.statusCode, 200, response.body);
      const setCookie = response.headers['set-cookie'] as string | undefined;
      const cookieId = options.cookie ?? /__Host-dm_id=(dm_ck_[0-9a-f]{32})/.exec(setCookie ?? '')?.[1];
      assert.ok(cookieId, 'a cookie id must be known after Wave 0');
      return { body: response.json() as Json, setCookie, cookieId, ip };
    }

    /** Wave 0 + Wave 1 of a real page view, opened long enough ago not to look like a bot sprint. */
    async function openSession(
      options: {
        ip?: string;
        cookie?: string;
        device?: string;
        telemetry?: Partial<HardwareTelemetryInput>;
        responseHash?: string | null;
        completeness?: 'complete' | 'partial_downgrade';
        headers?: Json;
        siteKey?: string;
        fresh?: boolean;
      } = {},
    ): Promise<BrowserSession> {
      const started = await boot(options);
      const sessionToken = started.body.session_token as string;
      const response = await server.app.inject({
        method: 'POST',
        url: '/_dm/v1/telemetry',
        payload: {
          site_key: options.siteKey ?? PUBLIC_KEY,
          session_token: sessionToken,
          challenge_response_hash: options.responseHash === undefined ? 'render_hash_rtx4070_v1' : options.responseHash,
          completeness: options.completeness,
          telemetry: { ...desktopTelemetry(options.device ?? 'desk-a'), ...(options.telemetry ?? {}) },
        },
        headers: { ...(options.headers ?? {}), cookie: `__Host-dm_id=${started.cookieId}` },
        remoteAddress: started.ip,
      });
      assert.equal(response.statusCode, 200, response.body);
      const body = response.json() as Json;
      if (!options.fresh) {
        const cached = server.sessions.get(sessionToken);
        assert.ok(cached, 'session must be in the L1 cache after Wave 1');
        cached.pageOpenedAtMs -= 90_000;
      }
      return { sessionToken, cookieId: started.cookieId, sealedToken: body.sealed_token as string, ip: started.ip };
    }

    function card(fingerprint: string, holder: string, extra: Json = {}): Json {
      return {
        psp_card_fingerprint: fingerprint,
        psp_account_id: 'acct_test',
        brand: 'visa',
        last4: '4242',
        exp_ym: '2029-09',
        country: 'US',
        funding: 'credit',
        cardholder_name: holder,
        ...extra,
      };
    }

    async function decide(payload: Json) {
      const result = await api('POST', '/v1/decide', payload);
      assert.equal(result.status, 200, JSON.stringify(result.body));
      return result;
    }

    async function pay(payload: Json): Promise<Json> {
      const result = await api('POST', '/v1/payment-attempt', { rail: 'stripe', currency: 'USD', ...payload });
      assert.equal(result.status, 200, JSON.stringify(result.body));
      return result.body;
    }

    async function allEvents(): Promise<OutboxEvent[]> {
      const events: OutboxEvent[] = [];
      let cursor = 0;
      for (;;) {
        const page = await api('GET', `/v1/events?after_cursor=${cursor}&limit=50`);
        assert.equal(page.status, 200);
        events.push(...(page.body.events as OutboxEvent[]));
        if (page.body.next_cursor === cursor) break;
        cursor = page.body.next_cursor as number;
        if (!page.body.has_more) break;
      }
      return events;
    }

    before(async () => {
      tmpDir = mkdtempSync(join(tmpdir(), 'doorman-api-test-'));
      socketPath = join(tmpDir, 'core.sock');

      // -- offline IP index over documentation prefixes ---------------------------
      const indexPath = join(tmpDir, 'ip-intel.bin');
      writeFileAtomic(
        indexPath,
        compileDisjointIpIndex({
          v4Ranges: [
            range('192.0.2.0/24', { asn: 64500, country: 'US' }),
            range('198.51.100.0/24', { asn: 64501, country: 'DE', flags: FLAG_HOSTING }),
            range('203.0.113.0/24', { asn: 64502, country: 'US' }),
          ],
          v6Ranges: [],
          builtAtUnix: 1_767_225_600,
          includeReservedRanges: false,
        }),
      );

      // -- database -------------------------------------------------------------------
      admin = createPool({ connectionString: databaseUrl, max: 2 });
      await admin.query(`CREATE SCHEMA ${schema}`);
      pool = createPool({
        connectionString: databaseUrl,
        options: `-c search_path=${schema}`,
        application_name: schema,
      });
      await runMigrations(pool);
      // One challenge keeps the render-hash reference table deterministic.
      await pool.query(`UPDATE picasso_challenges SET active = (challenge_id = 'pc_v1_01')`);

      // -- webhook receiver --------------------------------------------------------------
      webhookServer = http.createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => chunks.push(chunk));
        req.on('end', () => {
          if (webhookFailuresLeft > 0) {
            webhookFailuresLeft -= 1;
            res.writeHead(500).end('try again');
            return;
          }
          webhookDeliveries.push({
            signature: String(req.headers['x-doorman-signature'] ?? ''),
            type: String(req.headers['x-doorman-event-type'] ?? ''),
            body: Buffer.concat(chunks).toString('utf8'),
          });
          res.writeHead(204).end();
        });
      });
      await new Promise<void>((resolve) => webhookServer.listen(0, '127.0.0.1', resolve));
      const webhookUrl = `http://127.0.0.1:${(webhookServer.address() as AddressInfo).port}/doorman-webhook`;

      // -- tenants -------------------------------------------------------------------------
      const workspace = await pool.query<{ id: string }>(
        `INSERT INTO workspaces (name, slug) VALUES ('Api Test', $1) RETURNING id`,
        [`ws-${schema}`],
      );
      const createSite = async (publicKey: string, secretKey: string, extra: Json = {}) => {
        const site = await pool.query<{ id: string }>(
          `INSERT INTO sites (workspace_id, name, domain, public_site_key, worker_signing_secret, webhook_url,
                              webhook_secret, default_mode)
           VALUES ($1, $2, $3, $4, $5, $6, $7, 'enforce') RETURNING id`,
          [
            workspace.rows[0]!.id,
            `Shop ${publicKey}`,
            extra.domain ?? 'shop.example',
            publicKey,
            extra.workerSecret ?? null,
            extra.webhookUrl ?? null,
            extra.webhookSecret ?? null,
          ],
        );
        const key = await pool.query<{ id: string }>(
          `INSERT INTO api_keys (site_id, name, key_prefix, key_sha256) VALUES ($1, 'test', $2, $3) RETURNING id`,
          [site.rows[0]!.id, secretKey.slice(0, 18), createHash('sha256').update(secretKey).digest()],
        );
        return { siteId: site.rows[0]!.id, keyId: key.rows[0]!.id };
      };
      const main = await createSite(PUBLIC_KEY, SECRET_KEY, {
        workerSecret: WORKER_SECRET,
        webhookUrl,
        webhookSecret: WEBHOOK_SECRET,
      });
      siteId = main.siteId;
      apiKeyId = main.keyId;
      otherSiteId = (await createSite(OTHER_PUBLIC_KEY, OTHER_SECRET_KEY, { domain: 'other.example' })).siteId;

      // -- server ----------------------------------------------------------------------------
      server = await createDoormanServer({
        pool,
        ipReader: new IpIntelReader({ path: indexPath }),
        masterKey: MASTER_KEY,
        edgeInternalSecret: EDGE_SECRET,
        // Silent unless a request fails unexpectedly; then the cause is in the test output.
        logger: { level: 'error' },
        outbox: { pollIntervalMs: 40, backoffBaseMs: 40, allowPrivateTargets: true },
      });
      const bound = await server.listen({ unixSocket: socketPath, host: '127.0.0.1', port: 0 });
      baseUrl = bound.find((address) => address.startsWith('http://'))!;
      sdk = new DoormanClient({ apiKey: SECRET_KEY, baseUrl, reportLocalFastAllow: false });
      await sdk.init();
    });

    after(async () => {
      sdk?.stop();
      await server?.close();
      await new Promise<void>((resolve) => (webhookServer ? webhookServer.close(() => resolve()) : resolve()));
      await pool?.end();
      if (admin) {
        await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
        await admin.end();
      }
      if (tmpDir) rmSync(tmpDir, { recursive: true, force: true });
    });

    // -------------------------------------------------------------------------------
    describe('infrastructure', () => {
      it('reports health with the IP index and the database', async () => {
        const health = await api('GET', '/healthz', undefined, {});
        assert.equal(health.status, 200);
        assert.equal(health.body.ok, true);
        assert.equal(health.body.ipIndexLoaded, true);
        assert.equal(health.body.dbOk, true);
        assert.equal(typeof health.body.usingMmap, 'boolean');
      });

      it('listens on a Unix domain socket with mode 0660 and on TCP', async () => {
        assert.equal(statSync(socketPath).mode & 0o777, 0o660);
        const viaTcp = await fetch(`${baseUrl}/healthz`);
        assert.equal(viaTcp.status, 200);
        const viaSocket = await new Promise<Json>((resolve, reject) => {
          const req = http.request({ socketPath, path: '/healthz', method: 'GET' }, (res) => {
            let data = '';
            res.on('data', (chunk) => (data += chunk));
            res.on('end', () => resolve(JSON.parse(data) as Json));
          });
          req.on('error', reject);
          req.end();
        });
        assert.equal(viaSocket.ok, true);
      });

      it('rejects missing, unknown and under-scoped API keys', async () => {
        const missing = await api('POST', '/v1/decide', { action: 'login' }, {});
        assert.equal(missing.status, 401);
        assert.equal(missing.body.error.code, 'missing_api_key');
        const unknown = await api('POST', '/v1/decide', { action: 'login' }, { authorization: 'Bearer dm_sk_test_nope' });
        assert.equal(unknown.status, 401);
        const invalid = await api('POST', '/v1/decide', { action: 'teleport' });
        assert.equal(invalid.status, 400);
        assert.equal(invalid.body.error.code, 'invalid_request');
      });
    });

    // -------------------------------------------------------------------------------
    describe('Wave 0 session and trusted edge headers', () => {
      it('issues a host-only cookie, a session handle and a challenge, never a verdict', async () => {
        const started = await boot();
        assert.match(
          started.setCookie ?? '',
          /^__Host-dm_id=dm_ck_[0-9a-f]{32}; Secure; HttpOnly; Path=\/; SameSite=Lax; Max-Age=34560000$/,
        );
        assert.doesNotMatch(started.setCookie ?? '', /domain/i);
        assert.match(started.body.session_token, /^ev_[0-9a-f]{32}$/);
        assert.deepEqual(Object.keys(started.body).sort(), ['challenge', 'session_token']);
        assert.deepEqual(Object.keys(started.body.challenge).sort(), ['id', 'nonce', 'params', 'seed', 'variant']);
        assert.equal(started.body.challenge.id, 'pc_v1_01');

        const { rows } = await pool.query<Json>(
          'SELECT completeness, cookie_id, host(client_ip) AS ip, ip_country, sealed_token_issued FROM browser_sessions WHERE session_token = $1',
          [started.body.session_token],
        );
        assert.equal(rows[0]!.completeness, 'boot_only');
        assert.equal(rows[0]!.cookie_id, started.cookieId);
        assert.equal(rows[0]!.ip, started.ip);
        assert.equal(rows[0]!.ip_country, 'US');
        assert.equal(rows[0]!.sealed_token_issued, false);
        assert.ok(server.sessions.get(started.body.session_token), 'Wave 0 populates the L1 session cache');
      });

      it('keeps an existing cookie and does not set a new one', async () => {
        const first = await boot();
        const second = await boot({ cookie: first.cookieId });
        assert.equal(second.setCookie, undefined);
        const { rows } = await pool.query<Json>('SELECT cookie_id FROM browser_sessions WHERE session_token = $1', [
          second.body.session_token,
        ]);
        assert.equal(rows[0]!.cookie_id, first.cookieId);
      });

      it('ignores spoofed client-IP headers from an untrusted caller', async () => {
        const started = await boot({
          ip: `${RESIDENTIAL_NET}.201`,
          headers: {
            'x-forwarded-for': '198.51.100.99',
            'x-doorman-client-ip': '198.51.100.99',
            'x-doorman-ja4': 't13d1516h2_spoofed',
            'x-doorman-edge-internal': 'wrong-secret',
          },
        });
        const cached = server.sessions.get(started.body.session_token)!;
        assert.equal(cached.clientIp, `${RESIDENTIAL_NET}.201`);
        assert.equal(cached.ja4, null);
        assert.equal(cached.collector.ipSource, 'socket');
      });

      it('rejects a forged or stale proxy signature and falls back to the socket address', async () => {
        const now = String(Math.floor(Date.now() / 1000));
        const forged = await boot({
          ip: MERCHANT_SERVER_IP,
          headers: {
            'x-doorman-client-ip': `${RESIDENTIAL_NET}.77`,
            'x-doorman-timestamp': now,
            'x-doorman-proxy-sig': signProxyHeaders('not-the-secret', now, `${RESIDENTIAL_NET}.77`, PUBLIC_KEY),
          },
        });
        assert.equal(server.sessions.get(forged.body.session_token)!.clientIp, MERCHANT_SERVER_IP);
        assert.equal(server.sessions.get(forged.body.session_token)!.collector.proxySig, 'invalid');

        const old = String(Math.floor(Date.now() / 1000) - 600);
        const stale = await boot({
          ip: MERCHANT_SERVER_IP,
          headers: {
            'x-doorman-client-ip': `${RESIDENTIAL_NET}.77`,
            'x-doorman-timestamp': old,
            'x-doorman-proxy-sig': signProxyHeaders(WORKER_SECRET, old, `${RESIDENTIAL_NET}.77`, PUBLIC_KEY),
          },
        });
        assert.equal(server.sessions.get(stale.body.session_token)!.clientIp, MERCHANT_SERVER_IP);
        assert.equal(server.sessions.get(stale.body.session_token)!.collector.proxySig, 'stale');
      });

      it('trusts the client IP signed by the first-party proxy', async () => {
        const now = String(Math.floor(Date.now() / 1000));
        const started = await boot({
          ip: MERCHANT_SERVER_IP,
          headers: {
            'x-doorman-client-ip': `${RESIDENTIAL_NET}.78`,
            'x-doorman-timestamp': now,
            'x-doorman-proxy-sig': signProxyHeaders(WORKER_SECRET, now, `${RESIDENTIAL_NET}.78`, PUBLIC_KEY),
            // Fingerprints seen behind a TLS-terminating proxy describe the proxy and are dropped.
            'x-doorman-ja4': 't13d1516h2_of_the_proxy',
          },
        });
        const cached = server.sessions.get(started.body.session_token)!;
        assert.equal(cached.clientIp, `${RESIDENTIAL_NET}.78`);
        assert.equal(cached.collector.ipSource, 'signed_proxy');
        assert.equal(cached.ja4, null);
      });

      it('trusts edge headers presented with the edge secret or over the Unix socket', async () => {
        const viaSecret = await boot({
          ip: '127.0.0.1',
          headers: {
            'x-doorman-edge-internal': EDGE_SECRET,
            'x-doorman-client-ip': `${RESIDENTIAL_NET}.79`,
            'x-doorman-ja4': 't13d1516h2_8daaf6152771_b186095e22b6',
            'x-doorman-h2': '1:65536;4:6291456|15663105|0|m,a,s,p',
            'x-doorman-tcp-os': 'Windows',
          },
        });
        const cached = server.sessions.get(viaSecret.body.session_token)!;
        assert.equal(cached.clientIp, `${RESIDENTIAL_NET}.79`);
        assert.equal(cached.ja4, 't13d1516h2_8daaf6152771_b186095e22b6');
        assert.equal(cached.tcpSynOs, 'Windows');
        assert.equal(cached.collector.ipSource, 'edge');

        const viaSocket = await new Promise<Json>((resolve, reject) => {
          const payload = JSON.stringify({ site_key: PUBLIC_KEY });
          const req = http.request(
            {
              socketPath,
              path: '/_dm/v1/session',
              method: 'POST',
              headers: {
                'content-type': 'application/json',
                'content-length': Buffer.byteLength(payload),
                'x-doorman-client-ip': `${RESIDENTIAL_NET}.80`,
              },
            },
            (res) => {
              let data = '';
              res.on('data', (chunk) => (data += chunk));
              res.on('end', () => resolve(JSON.parse(data) as Json));
            },
          );
          req.on('error', reject);
          req.end(payload);
        });
        assert.equal(server.sessions.get(viaSocket.session_token)!.clientIp, `${RESIDENTIAL_NET}.80`);
      });
    });

    // -------------------------------------------------------------------------------
    describe('Wave 1 telemetry, render challenge and sealed token', () => {
      it('learns a render hash, then passes matching and fails foreign answers', async () => {
        // Learning phase: nothing is trusted yet, so nothing can fail.
        const learners = [await openSession(), await openSession(), await openSession()];
        for (const learner of learners) {
          assert.equal(server.sessions.get(learner.sessionToken)!.challengePassed, null);
        }
        const { rows } = await pool.query<Json>(
          `SELECT obs_count, trusted FROM picasso_reference_hashes WHERE response_hash = 'render_hash_rtx4070_v1'`,
        );
        assert.equal(Number(rows[0]!.obs_count), 3);
        assert.equal(rows[0]!.trusted, true, 'three clean observations promote the answer');

        const matching = await openSession();
        assert.equal(server.sessions.get(matching.sessionToken)!.challengePassed, true);
        const foreign = await openSession({ responseHash: 'render_hash_from_a_script' });
        assert.equal(server.sessions.get(foreign.sessionToken)!.challengePassed, false);
        const missing = await openSession({ responseHash: null });
        assert.equal(server.sessions.get(missing.sessionToken)!.challengePassed, false);
      });

      it('returns a 230-char sealed token of identical shape whatever the risk', async () => {
        const clean = await openSession();
        const automated = await openSession({ telemetry: { webdriver: true, automationGlobals: true } });
        const hosted = await openSession({ ip: HOSTING_IP });
        const partial = await openSession({ completeness: 'partial_downgrade' });
        for (const session of [clean, automated, hosted, partial]) {
          assert.equal(session.sealedToken.length, SEALED_TOKEN_LENGTH);
          assert.equal(session.sealedToken.length, 230);
        }
        const cleanPayload = sdk.inspectSealedToken(clean.sealedToken)!;
        assert.equal(cleanPayload.fastAllow, true);
        assert.equal(cleanPayload.envClean, true);
        assert.equal(cleanPayload.graphClean, true);
        assert.equal(cleanPayload.sessionToken, clean.sessionToken);
        assert.equal(cleanPayload.cookieId, clean.cookieId);
        assert.equal(cleanPayload.collisionTier, 'TIER_DEDICATED_DESKTOP');
        assert.equal(sdk.inspectSealedToken(automated.sealedToken)!.fastAllow, false);
        assert.equal(sdk.inspectSealedToken(automated.sealedToken)!.envClean, false);
        assert.equal(sdk.inspectSealedToken(hosted.sealedToken)!.fastAllow, false);
        assert.equal(sdk.inspectSealedToken(partial.sealedToken)!.fastAllow, false);

        const stored = await pool.query<Json>(
          'SELECT completeness, collision_tier, fp_stable_hw, sealed_token_issued, precomputed_eval FROM browser_sessions WHERE session_token = $1',
          [clean.sessionToken],
        );
        assert.equal(stored.rows[0]!.completeness, 'complete');
        assert.equal(stored.rows[0]!.collision_tier, 'TIER_DEDICATED_DESKTOP');
        assert.equal(stored.rows[0]!.sealed_token_issued, true);
        assert.equal(stored.rows[0]!.precomputed_eval.eval.fastAllow, true);
        assert.match(stored.rows[0]!.fp_stable_hw, /^dm_fphw_/);
      });

      it('links cookie and device for a dedicated desktop, and only with a second anchor for a phone', async () => {
        const desktop = await openSession({ device: 'desk-link' });
        const deviceKey = server.sessions.get(desktop.sessionToken)!.fpEntityKey!;
        assert.match(deviceKey, /^dm_fphw_[0-9a-f]+$/);
        assert.equal(
          await count(
            `entity_links l JOIN entities c ON c.id = l.entity_a_id OR c.id = l.entity_b_id
             WHERE l.link_type = 'fp_stable_hw' AND c.entity_type = 'cookie' AND c.entity_key = $1`,
            [desktop.cookieId],
          ),
          1,
        );

        const phone: Partial<HardwareTelemetryInput> = {
          userAgent:
            'Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1',
          platform: 'iPhone',
          gpuVendor: 'Apple Inc.',
          gpuRenderer: 'Apple GPU',
          maxTouchPoints: 5,
          screenWidth: 393,
          screenHeight: 852,
          devicePixelRatio: 3,
          wasmCpuArch: 'arm64',
        };
        const onBroadband = await openSession({ telemetry: phone, responseHash: 'render_hash_iphone' });
        const broadband = server.sessions.get(onBroadband.sessionToken)!;
        assert.equal(broadband.taxonomy!.collisionTier, 'TIER_HIGH_COLLISION');
        assert.equal(broadband.fpCorroboratedBy, 'eligible_ip_subnet');
        assert.ok(broadband.fpEntityKey!.endsWith(`@v4:${RESIDENTIAL_NET}.0/24`), 'the subnet is part of the device key');
        const link = await pool.query<Json>(
          `SELECT l.corroborated_by FROM entity_links l JOIN entities f ON f.id IN (l.entity_a_id, l.entity_b_id)
           WHERE f.entity_type = 'fp_stable_hw' AND f.entity_key = $1`,
          [broadband.fpEntityKey],
        );
        assert.equal(link.rows[0]!.corroborated_by, 'eligible_ip_subnet');

        // Same phone model on a hosting / VPN address: no second anchor, no device node.
        const onHosting = await openSession({ telemetry: phone, responseHash: 'render_hash_iphone', ip: HOSTING_IP });
        assert.equal(server.sessions.get(onHosting.sessionToken)!.fpEntityKey, null);
      });

      it('answers a repeated telemetry post from the stored evaluation', async () => {
        const session = await openSession({ telemetry: { webdriver: true } });
        const again = await server.app.inject({
          method: 'POST',
          url: '/_dm/v1/telemetry',
          payload: {
            site_key: PUBLIC_KEY,
            session_token: session.sessionToken,
            challenge_response_hash: 'render_hash_rtx4070_v1',
            telemetry: desktopTelemetry('desk-a'),
          },
        });
        assert.equal(again.statusCode, 200);
        const token = (again.json() as Json).sealed_token as string;
        assert.equal(token.length, 230);
        assert.equal(sdk.inspectSealedToken(token)!.envClean, false, 'a second post cannot launder the first');
      });
    });

    // -------------------------------------------------------------------------------
    describe('SDK local fast path and fail modes', () => {
      it('answers eligible actions locally with zero network round trips', async () => {
        const session = await openSession();
        let networkCalls = 0;
        const offline = new DoormanClient({
          apiKey: SECRET_KEY,
          baseUrl,
          siteId,
          sealedTokenSecret: (await (await fetch(`${baseUrl}/v1/sdk-config`, { headers: auth })).json() as Json).sealed_token_secret,
          reportLocalFastAllow: false,
          fetch: (() => {
            networkCalls += 1;
            return Promise.reject(new Error('network must not be used'));
          }) as typeof fetch,
        });
        const latencies: number[] = [];
        for (let i = 0; i < 400; i += 1) {
          const action = (['signup', 'login', 'pricing_tier_check', 'session_heartbeat'] as const)[i % 4]!;
          const outcome = await offline.checkOrDecide({
            action,
            sealedToken: session.sealedToken,
            eventToken: session.sessionToken,
            accountId: 'acct-fast',
          });
          assert.equal(outcome.verdict, 'ALLOW');
          assert.equal(outcome.source, 'local_fast_allow');
          latencies.push(outcome.latencyUs);
        }
        const checkout = await offline.checkOrDecide({
          action: 'checkout',
          sealedToken: session.sealedToken,
          accountId: 'acct-fast',
          knownVerifiedGoodAccount: true,
          knownVerifiedGoodInstrument: true,
        });
        assert.equal(checkout.source, 'local_fast_allow');
        assert.equal(networkCalls, 0);
        latencies.sort((a, b) => a - b);
        const p50 = percentile(latencies, 50);
        console.log(`    local fast-allow: p50 ${p50} us, p95 ${percentile(latencies, 95)} us`);
        assert.ok(p50 < 100, `local verification p50 ${p50} us should be far below a network round trip`);
      });

      it('never short-circuits incentives, new cards, dirty or foreign tokens', async () => {
        const clean = await openSession();
        const dirty = await openSession({ telemetry: { webdriver: true } });
        const promo = await sdk.checkOrDecide({
          action: 'promo_apply',
          sealedToken: clean.sealedToken,
          eventToken: clean.sessionToken,
          accountId: 'acct-sdk-promo',
          incentiveScope: 'promo:SDK10',
        });
        assert.equal(promo.source, 'remote');
        assert.ok(promo.decision?.decision_id);

        const newCard = await sdk.checkOrDecide({
          action: 'checkout',
          sealedToken: clean.sealedToken,
          eventToken: clean.sessionToken,
          accountId: 'acct-sdk-new',
          knownVerifiedGoodAccount: true,
          knownVerifiedGoodInstrument: false,
        });
        assert.equal(newCard.source, 'remote');

        const dirtyLogin = await sdk.checkOrDecide({
          action: 'login',
          sealedToken: dirty.sealedToken,
          eventToken: dirty.sessionToken,
          accountId: 'acct-sdk-dirty',
        });
        assert.equal(dirtyLogin.source, 'remote');

        const tampered = `${clean.sealedToken.slice(0, 100)}${clean.sealedToken[100] === 'A' ? 'B' : 'A'}${clean.sealedToken.slice(101)}`;
        assert.equal(sdk.inspectSealedToken(tampered), null);
        const otherSite = new DoormanClient({ apiKey: OTHER_SECRET_KEY, baseUrl, reportLocalFastAllow: false });
        await otherSite.init();
        assert.equal(otherSite.inspectSealedToken(clean.sealedToken), null, 'a token is only valid for its own site');
        assert.notEqual(otherSiteId, siteId);
      });

      it('reports a local fast-allow in the background so the graph still learns the binding', async () => {
        const session = await openSession();
        const reporting = new DoormanClient({ apiKey: SECRET_KEY, baseUrl });
        await reporting.init();
        const outcome = await reporting.checkOrDecide({
          action: 'login',
          sealedToken: session.sealedToken,
          eventToken: session.sessionToken,
          accountId: 'acct-reported',
        });
        assert.equal(outcome.source, 'local_fast_allow');
        await waitFor(
          async () =>
            (await count(
              `decisions WHERE account_id = 'acct-reported' AND (context_snapshot->>'sdk_local_fast_allow')::boolean`,
            )) === 1,
          5_000,
          'background fast-allow report',
        );
        assert.equal(
          await count(
            `entity_links l JOIN entities a ON a.id IN (l.entity_a_id, l.entity_b_id)
             WHERE a.entity_type = 'account' AND a.entity_key = 'acct-reported' AND l.link_type = 'cookie'`,
          ),
          1,
        );
      });

      it('applies the deterministic fail-mode verdicts when the service is unreachable', async () => {
        const closed = http.createServer();
        await new Promise<void>((resolve) => closed.listen(0, '127.0.0.1', resolve));
        const port = (closed.address() as AddressInfo).port;
        await new Promise<void>((resolve) => closed.close(() => resolve()));
        const down = new DoormanClient({ apiKey: SECRET_KEY, baseUrl: `http://127.0.0.1:${port}`, timeoutMs: 350 });

        const expectations: [Json, string][] = [
          [{ action: 'promo_apply', accountId: 'a' }, 'DENY_INCENTIVE'],
          [{ action: 'trial_claim', accountId: 'a' }, 'DENY_INCENTIVE'],
          [{ action: 'checkout', accountId: 'a' }, 'STEP_UP_3DS'],
          [{ action: 'checkout', accountId: 'a', knownVerifiedGoodAccount: true }, 'STEP_UP_3DS'],
          [{ action: 'checkout', accountId: 'a', knownVerifiedGoodAccount: true, knownVerifiedGoodInstrument: true }, 'ALLOW'],
          [{ action: 'card_save', accountId: 'a', amountCents: 0 }, 'BLOCK'],
          [{ action: 'atu_enable', accountId: 'a', amountCents: 0 }, 'BLOCK'],
          [{ action: 'signup', accountId: 'a' }, 'ALLOW'],
          [{ action: 'login', accountId: 'a' }, 'ALLOW'],
        ];
        for (const [request, verdict] of expectations) {
          const outcome = await down.checkOrDecide(request as never);
          assert.equal(outcome.source, 'fail_mode_fallback', JSON.stringify(request));
          assert.equal(outcome.verdict, verdict, JSON.stringify(request));
          assert.ok(outcome.failure);
        }
        assert.equal(failModeVerdict({ action: 'atu_charge' }, true).verdict, 'BLOCK');
        assert.equal(failModeVerdict({ action: 'atu_charge' }, false).verdict, 'ALLOW');
      });

      it('gives up after the 350 ms deadline on a hanging service', async () => {
        const sockets = new Set<import('node:net').Socket>();
        const hanging = http.createServer(() => undefined);
        hanging.on('connection', (socket) => sockets.add(socket));
        await new Promise<void>((resolve) => hanging.listen(0, '127.0.0.1', resolve));
        const slow = new DoormanClient({
          apiKey: SECRET_KEY,
          baseUrl: `http://127.0.0.1:${(hanging.address() as AddressInfo).port}`,
        });
        const started = Date.now();
        const outcome = await slow.checkOrDecide({ action: 'promo_apply', accountId: 'acct-timeout' });
        const elapsed = Date.now() - started;
        for (const socket of sockets) socket.destroy();
        await new Promise<void>((resolve) => hanging.close(() => resolve()));
        assert.equal(outcome.source, 'fail_mode_fallback');
        assert.equal(outcome.verdict, 'DENY_INCENTIVE');
        assert.ok(elapsed >= 300 && elapsed < 1_500, `timed out after ${elapsed} ms`);
      });
    });

    // -------------------------------------------------------------------------------
    describe('/v1/decide', () => {
      it('lets exactly one of two parallel one-per-human promo claims win', async () => {
        // Two tabs of one browser (same cookie), two accounts, one promo.
        const tabA = await openSession({ device: 'desk-promo' });
        const tabB = await openSession({ device: 'desk-promo', cookie: tabA.cookieId, ip: tabA.ip });
        const request = (session: BrowserSession, account: string) =>
          decide({
            action: 'promo_apply',
            event_token: session.sessionToken,
            account_id: account,
            email: `${account}@corp-buyer.example`,
            incentive_scope: 'promo:WELCOME20',
            external_order_id: `order-${account}`,
          });
        const [a, b] = await Promise.all([request(tabA, 'promo-racer-a'), request(tabB, 'promo-racer-b')]);
        const verdicts = [a.body.verdict, b.body.verdict].sort();
        assert.deepEqual(verdicts, ['ALLOW', 'DENY_INCENTIVE']);
        const loser = a.body.verdict === 'DENY_INCENTIVE' ? a.body : b.body;
        const winner = a.body.verdict === 'ALLOW' ? a.body : b.body;
        assert.ok(
          loser.reason_codes.includes('GRAPH_PRIOR_INCENTIVE_CLAIM') ||
            loser.reason_codes.includes('GRAPH_INCENTIVE_CLAIM_CONTENTION'),
          loser.reason_codes.join(','),
        );
        assert.equal(loser.rail_instruction.apply_incentive, false);
        assert.equal(loser.rail_instruction.allow_card_transaction_create, true, 'full price stays open');
        assert.ok(winner.incentive_claim_id);
        assert.equal(await count(`incentive_claims WHERE incentive_scope = 'promo:WELCOME20' AND status <> 'released'`), 1);

        // A later attempt from the losing account keeps being denied, now with an explanation.
        const tabC = await openSession({ device: 'desk-promo', cookie: tabA.cookieId, ip: tabA.ip });
        const loserAccount = a.body.verdict === 'DENY_INCENTIVE' ? 'promo-racer-a' : 'promo-racer-b';
        const retry = await request(tabC, loserAccount);
        assert.equal(retry.body.verdict, 'DENY_INCENTIVE');
        assert.ok(retry.body.reason_codes.includes('GRAPH_PRIOR_INCENTIVE_CLAIM'));
        assert.ok(retry.body.edge_reasons.some((edge: Json) => edge.has_prior_incentive_claim === true));
      });

      it('replays an idempotency key without deciding twice', async () => {
        const session = await openSession();
        const payload = {
          action: 'login',
          event_token: session.sessionToken,
          account_id: 'acct-idem',
          idempotency_key: `idem-${randomBytes(6).toString('hex')}`,
        };
        const first = await decide(payload);
        const second = await decide(payload);
        assert.equal(second.body.decision_id, first.body.decision_id);
        assert.equal(first.body.idempotent_replay, false);
        assert.equal(second.body.idempotent_replay, true);
        assert.equal(await count('decisions WHERE idempotency_key = $1', [payload.idempotency_key]), 1);

        const fetched = await api('GET', `/v1/decisions/${first.body.decision_id}`);
        assert.equal(fetched.status, 200);
        assert.equal(fetched.body.verdict, first.body.verdict);
        assert.deepEqual(fetched.body.reason_codes, first.body.reason_codes);
        const foreign = await api('GET', `/v1/decisions/${first.body.decision_id}`, undefined, {
          authorization: `Bearer ${OTHER_SECRET_KEY}`,
        });
        assert.equal(foreign.status, 404, 'decisions are scoped to their site');
      });

      it('returns the latency header and a full decision body', async () => {
        const session = await openSession();
        const result = await decide({ action: 'signup', event_token: session.sessionToken, account_id: 'acct-shape', email: 'shape@corp-buyer.example' });
        assert.equal(result.body.verdict, 'ALLOW');
        assert.equal(result.body.computed_verdict, 'ALLOW');
        assert.equal(result.body.is_shadow, false);
        assert.equal(result.body.is_holdout, false);
        assert.deepEqual(result.body.signal_families, []);
        assert.equal(result.body.session_completeness, 'complete');
        assert.equal(typeof result.body.rail_instruction.summary, 'string');
        assert.ok(Array.isArray(result.body.edge_reasons));
        assert.ok(Array.isArray(result.body.diagnostics));
        assert.ok(result.body.latency_us > 0);
        assert.equal(Number(result.headers['x-doorman-latency-us']), result.body.latency_us);
        // The account is now linked to its cookie, its e-mail and its device.
        const links = await pool.query<Json>(
          `SELECT l.link_type, l.link_class, l.binding_source FROM entity_links l
           JOIN entities a ON a.id IN (l.entity_a_id, l.entity_b_id)
           WHERE a.entity_type = 'account' AND a.entity_key = 'acct-shape' ORDER BY l.link_type`,
        );
        assert.deepEqual(links.rows.map((row) => row.link_type), ['canonical_email', 'cookie', 'fp_stable_hw']);
        assert.ok(links.rows.every((row) => row.binding_source === 'server_signed'));
      });

      it('treats one environment family as a 3DS step-up, never a block', async () => {
        const antidetect = await openSession({ ip: HOSTING_IP, telemetry: { webdriver: true, workerMismatch: true } });
        const result = await decide({
          action: 'checkout',
          event_token: antidetect.sessionToken,
          account_id: 'acct-antidetect-buyer',
          rail: 'stripe',
          amount_cents: 12_900,
          currency: 'USD',
          card: card('fp_antidetect', 'Erin Gray', { country: 'DE' }),
        });
        assert.deepEqual(result.body.signal_families, ['ENV']);
        assert.equal(result.body.verdict, 'STEP_UP_3DS');
        assert.equal(result.body.rail_instruction.allow_card_transaction_create, true);
        assert.equal(result.body.rail_instruction.require_three_d_secure_authenticated_before_capture, true);
        assert.ok(result.body.diagnostics.some((d: Json) => d.probe === 'navigator.webdriver'));
      });

      it('binds a session to its account and hard-links a second account used in it', async () => {
        const session = await openSession();
        await decide({ action: 'login', event_token: session.sessionToken, account_id: 'acct-first' });
        const second = await decide({ action: 'login', event_token: session.sessionToken, account_id: 'acct-second' });
        assert.ok(second.body.reason_codes.includes('GRAPH_SAME_SESSION_MULTI_ACCOUNT'));
        const link = await pool.query<Json>(
          `SELECT l.link_class, l.confidence FROM entity_links l
           JOIN entities a ON a.id = l.entity_a_id JOIN entities b ON b.id = l.entity_b_id
           WHERE l.link_type = 'same_session' AND a.entity_type = 'account' AND b.entity_type = 'account'
             AND 'acct-first' IN (a.entity_key, b.entity_key) AND 'acct-second' IN (a.entity_key, b.entity_key)`,
        );
        assert.equal(link.rows.length, 1);
        assert.equal(link.rows[0]!.link_class, 'hard');
        assert.equal(Number(link.rows[0]!.confidence), 1);
        const bound = await pool.query<Json>('SELECT bound_account_id, actions_count FROM browser_sessions WHERE session_token = $1', [
          session.sessionToken,
        ]);
        assert.equal(bound.rows[0]!.bound_account_id, 'acct-first');
        // The L1 session counts every action; the database copy is refreshed in steps.
        assert.equal(server.sessions.get(session.sessionToken)!.actionsCount, 2);
        assert.ok(bound.rows[0]!.actions_count >= 1);
      });

      it('never links or binds a staff session', async () => {
        const session = await openSession();
        const result = await decide({
          action: 'login',
          event_token: session.sessionToken,
          account_id: 'acct-visited-by-support',
          session_role: 'staff',
          impersonated_by: 'support:17',
        });
        assert.equal(result.body.verdict, 'ALLOW');
        assert.deepEqual(result.body.reason_codes, ['STAFF_SESSION_BYPASS']);
        assert.equal(await count(`entities WHERE entity_type = 'account' AND entity_key = 'acct-visited-by-support'`), 0);
        assert.equal(server.sessions.get(session.sessionToken)!.boundAccountId, null);
      });

      it('quarantines a device that signs in to five long-standing accounts', async () => {
        const hubCookie = (await boot()).cookieId;
        const accounts = ['hub-a', 'hub-b', 'hub-c', 'hub-d', 'hub-e'];
        await pool.query(
          `INSERT INTO entities (site_id, entity_type, entity_key, first_seen_at)
           SELECT $1, 'account', k, now() - interval '90 days' FROM unnest($2::text[]) AS k`,
          [siteId, accounts],
        );
        for (const account of accounts) {
          const session = await openSession({ cookie: hubCookie, device: 'desk-hub' });
          await decide({ action: 'login', event_token: session.sessionToken, account_id: account });
        }
        // The flag is set right after the fifth link is stored, off the request path.
        const hubState = () =>
          pool.query<Json>(
            `SELECT quarantine_hub, quarantine_reason, quarantined_at FROM entities WHERE entity_type = 'cookie' AND entity_key = $1`,
            [hubCookie],
          );
        await waitFor(async () => (await hubState()).rows[0]!.quarantine_hub === true, 3_000, 'hub quarantine');
        const hub = await hubState();
        assert.equal(hub.rows[0]!.quarantine_reason, 'auto_5_accounts_hub');
        assert.ok(hub.rows[0]!.quarantined_at);

        // No immunity for the hub itself: its next action is scored as a hub.
        const next = await openSession({ cookie: hubCookie, device: 'desk-hub' });
        const scored = (await decide({ action: 'login', event_token: next.sessionToken, account_id: 'hub-a' })).body;
        assert.ok(scored.reason_codes.includes('GRAPH_QUARANTINED_HUB_DEVICE'));
        assert.equal(scored.verdict, 'STEP_UP_MFA');
        assert.equal(sdk.inspectSealedToken(next.sealedToken)!.graphClean, false, 'and it never gets a fast-allow token');

        // A device used by a handful of freshly created accounts is a farm, not a hub:
        // it stays in the graph so its accounts keep seeing each other.
        const farmCookie = (await boot()).cookieId;
        for (const account of ['farm-a', 'farm-b', 'farm-c', 'farm-d', 'farm-e', 'farm-f']) {
          const session = await openSession({ cookie: farmCookie, device: 'desk-farm' });
          await decide({ action: 'signup', event_token: session.sessionToken, account_id: account });
        }
        await new Promise((resolve) => setTimeout(resolve, 100));
        const farm = await pool.query<Json>(`SELECT quarantine_hub FROM entities WHERE entity_type = 'cookie' AND entity_key = $1`, [farmCookie]);
        assert.equal(farm.rows[0]!.quarantine_hub, false);
      });

      it('meters an anonymous paywall per device across cleared cookies', async () => {
        const verdicts: string[] = [];
        for (let i = 0; i < 5; i += 1) {
          // A new cookie every time, the same hardware on the same network.
          const session = await openSession({ device: 'desk-paywall', ip: `${RESIDENTIAL_NET}.240` });
          verdicts.push(
            (await decide({ action: 'paywall_meter', event_token: session.sessionToken, paywall_subject_key: 'free-export', paywall_meter_limit: 3 }))
              .body.verdict,
          );
        }
        assert.deepEqual(verdicts, ['ALLOW', 'ALLOW', 'ALLOW', 'DENY_INCENTIVE', 'DENY_INCENTIVE']);
      });
    });

    // -------------------------------------------------------------------------------
    describe('payments, feedback, outbox and evidence', () => {
      it('blocks card-testing velocity on one account', async () => {
        const session = await openSession({ device: 'desk-tester' });
        let velocity: Json = {};
        for (let i = 0; i < 4; i += 1) {
          const result = await pay({
            status: 'failed',
            external_payment_id: `pi_tester_${i}`,
            account_id: 'acct-card-tester',
            event_token: session.sessionToken,
            amount_cents: 100,
            decline_code: 'card_declined',
            card: card(`fp_stolen_${i}`, `Stolen Holder ${String.fromCharCode(65 + i)}`),
          });
          velocity = result.velocity;
        }
        assert.equal(velocity.declines_24h, 4);
        assert.equal(velocity.distinct_declined_cardholders_24h, 4);
        assert.equal(velocity.card_testing_suspected, true);

        const result = await decide({
          action: 'checkout',
          event_token: session.sessionToken,
          account_id: 'acct-card-tester',
          rail: 'stripe',
          amount_cents: 100,
          card: card('fp_stolen_9', 'Stolen Holder Z'),
        });
        assert.equal(result.body.verdict, 'BLOCK');
        assert.ok(result.body.reason_codes.includes('PAY_SEVERE_CARD_TESTING'));
        assert.ok(result.body.signal_families.includes('PAY'));
      });

      it('records 540-day evidence and positive maturity on an authenticated payment', async () => {
        const session = await openSession({ device: 'desk-whale' });
        const first = await decide({
          action: 'checkout',
          event_token: session.sessionToken,
          account_id: 'acct-whale',
          email: 'whale@corp-buyer.example',
          rail: 'stripe',
          amount_cents: 49_900,
          card: card('fp_whale_1', 'Wendy Whale'),
        });
        assert.equal(first.body.verdict, 'ALLOW');

        const pending = await pay({
          status: 'pending',
          external_payment_id: 'pi_whale_1',
          account_id: 'acct-whale',
          decision_id: first.body.decision_id,
          amount_cents: 49_900,
          card: card('fp_whale_1', 'Wendy Whale'),
        });
        assert.equal(pending.evidence_recorded, false);
        const paid = await pay({
          status: 'succeeded',
          external_payment_id: 'pi_whale_1',
          account_id: 'acct-whale',
          decision_id: first.body.decision_id,
          amount_cents: 49_900,
          email: 'whale@corp-buyer.example',
          card: card('fp_whale_1', 'Wendy Whale', { three_ds_status: 'authenticated' }),
        });
        assert.equal(paid.attempt_id, pending.attempt_id, 'one payment, one attempt row');
        assert.equal(paid.evidence_recorded, true);
        assert.equal(paid.account.verified_good, true);
        assert.equal(paid.account.verified_good_reason, '3ds2_authenticated');
        assert.equal(paid.instrument.verified_good, true);
        assert.equal(paid.instrument.anchor_class, 'hard');
        assert.equal(paid.instrument.instrument_key, 'stripe:acct_test:fp_whale_1');

        const replay = await pay({
          status: 'succeeded',
          external_payment_id: 'pi_whale_1',
          account_id: 'acct-whale',
          amount_cents: 49_900,
          card: card('fp_whale_1', 'Wendy Whale', { three_ds_status: 'authenticated' }),
        });
        assert.equal(replay.duplicate, true);

        const evidence = await pool.query<Json>(
          `SELECT cookie_id, host(client_ip) AS ip, fp_stable_hw, three_ds_status,
                  round(extract(epoch FROM retain_until - succeeded_at) / 86400) AS days
           FROM payment_evidence WHERE external_payment_id = 'pi_whale_1'`,
        );
        assert.equal(evidence.rows.length, 1);
        assert.equal(evidence.rows[0]!.cookie_id, session.cookieId, 'device context comes from the decision session');
        assert.equal(evidence.rows[0]!.ip, session.ip);
        assert.match(evidence.rows[0]!.fp_stable_hw, /^dm_fphw_/);
        assert.equal(Number(evidence.rows[0]!.days), 540);
        const ltv = await pool.query<Json>(
          `SELECT clean_authenticated_ltv_cents, clean_payment_cycles FROM entities WHERE entity_type = 'account' AND entity_key = 'acct-whale'`,
        );
        assert.equal(Number(ltv.rows[0]!.clean_authenticated_ltv_cents), 49_900);
        assert.equal(ltv.rows[0]!.clean_payment_cycles, 1);

        // Positive maturity now carries the next checkout, even from a noisy environment.
        const noisy = await openSession({ device: 'desk-whale', cookie: session.cookieId, telemetry: { cdpDetected: true } });
        const next = await decide({
          action: 'checkout',
          event_token: noisy.sessionToken,
          account_id: 'acct-whale',
          rail: 'stripe',
          amount_cents: 49_900,
          card: card('fp_whale_1', 'Wendy Whale'),
        });
        assert.equal(next.body.verdict, 'ALLOW');
        assert.ok(next.body.reason_codes.some((code: string) => code.startsWith('VERIFIED_GOOD')));
      });

      it('inherits trust on a reissued card only from a familiar device', async () => {
        const known = await pool.query<Json>(`SELECT cookie_id FROM payment_evidence WHERE external_payment_id = 'pi_whale_1'`);
        const familiar = await openSession({ device: 'desk-whale', cookie: known.rows[0]!.cookie_id });
        const reissued = card('fp_whale_2_reissued', 'Wendy Whale', { last4: '5151', exp_ym: '2032-01' });
        const fromFamiliar = await decide({
          action: 'checkout',
          event_token: familiar.sessionToken,
          account_id: 'acct-whale',
          rail: 'stripe',
          amount_cents: 49_900,
          card: reissued,
        });
        assert.equal(fromFamiliar.body.verdict, 'ALLOW');

        const stranger = await openSession({ device: 'desk-stranger' });
        const fromStranger = await decide({
          action: 'checkout',
          event_token: stranger.sessionToken,
          account_id: 'acct-whale',
          rail: 'stripe',
          amount_cents: 49_900,
          card: card('fp_whale_3_unknown', 'Wendy Whale', { last4: '6161', exp_ym: '2032-02' }),
        });
        assert.notEqual(fromStranger.body.verdict, 'ALLOW', 'the same name typed on a new device does not inherit trust');

        const paid = await pay({
          status: 'succeeded',
          external_payment_id: 'pi_whale_2',
          account_id: 'acct-whale',
          event_token: familiar.sessionToken,
          amount_cents: 49_900,
          card: reissued,
        });
        assert.equal(paid.instrument.reissue_inherited, true);
        assert.equal(paid.instrument.verified_good, true);
        assert.ok(paid.instrument.predecessor_instrument_id);
      });

      it('settles the incentive claim of a paid order and releases it on a terminal failure', async () => {
        const settled = await pay({
          status: 'succeeded',
          external_payment_id: 'pi_promo_winner',
          external_order_id: (await pool.query<Json>(
            `SELECT external_order_id FROM incentive_claims WHERE incentive_scope = 'promo:WELCOME20' AND status = 'pending_settlement'`,
          )).rows[0]!.external_order_id,
          account_id: 'promo-racer-a',
          amount_cents: 2_000,
          card: card('fp_promo_winner', 'Paula Promo'),
        });
        assert.equal(settled.claims.settled, 1);
        assert.equal(await count(`incentive_claims WHERE incentive_scope = 'promo:WELCOME20' AND status = 'settled'`), 1);

        const session = await openSession({ device: 'desk-release' });
        const claim = await decide({
          action: 'promo_apply',
          event_token: session.sessionToken,
          account_id: 'acct-release',
          incentive_scope: 'promo:RELEASE',
          external_order_id: 'order-release-1',
        });
        assert.equal(claim.body.verdict, 'ALLOW');
        const failed = await pay({
          status: 'failed',
          external_payment_id: 'pi_release_1',
          external_order_id: 'order-release-1',
          account_id: 'acct-release',
          amount_cents: 2_000,
          card: card('fp_release', 'Rhea Lease'),
        });
        assert.equal(failed.claims.released, 1);
        assert.equal(await count(`incentive_claim_anchors a JOIN incentive_claims c ON c.id = a.claim_id WHERE c.incentive_scope = 'promo:RELEASE' AND a.active`), 0);
      });

      it('never poisons on a service dispute', async () => {
        const session = await openSession({ device: 'desk-service' });
        await decide({ action: 'signup', event_token: session.sessionToken, account_id: 'acct-service' });
        await pay({
          status: 'succeeded',
          external_payment_id: 'pi_service_1',
          account_id: 'acct-service',
          event_token: session.sessionToken,
          amount_cents: 5_900,
          card: card('fp_service', 'Sam Service'),
        });
        for (const [key, payload] of [
          ['svc-1', { psp_reason_code: 'product_not_received' }],
          ['svc-2', { psp_reason_code: 'fraudulent', is_fraud_reason: false }],
        ] as const) {
          const result = await api('POST', '/v1/feedback', {
            idempotency_key: key,
            type: 'dispute_opened',
            external_payment_id: 'pi_service_1',
            ...payload,
          });
          assert.equal(result.status, 200);
          assert.equal(result.body.is_fraud, false);
          assert.deepEqual(result.body.poisoned_entities, []);
          assert.deepEqual(result.body.frozen_accounts, []);
        }
        assert.equal(
          await count(`poison_records p JOIN entities e ON e.id = p.entity_id WHERE e.entity_key IN ('acct-service', $1)`, [session.cookieId]),
          0,
        );
        const evidence = await pool.query<Json>(`SELECT disputed FROM payment_evidence WHERE external_payment_id = 'pi_service_1'`);
        assert.equal(evidence.rows[0]!.disputed, true, 'the payment is still excluded from compelling evidence');
      });

      let ringCookie = '';

      it('poisons a ring on a fraud dispute, freezes siblings and recommends preemptive refunds', async () => {
        // Three accounts and one manually verified whale on a single browser.
        const tabs: Record<string, BrowserSession> = {};
        for (const account of ['ring-1', 'ring-2', 'ring-3', 'ring-vip']) {
          const session = await openSession({ device: 'desk-ring', cookie: ringCookie || undefined, ip: `${RESIDENTIAL_NET}.150` });
          ringCookie = session.cookieId;
          tabs[account] = session;
          await decide({ action: 'signup', event_token: session.sessionToken, account_id: account });
        }
        const verified = await api('POST', '/v1/feedback', { type: 'manual_verify_whale', account_id: 'ring-vip', operator: '7' });
        assert.equal(verified.status, 200);

        const charge = (id: string, account: string, cents: number, fp: string, holder: string, status = 'succeeded') =>
          pay({
            status,
            external_payment_id: id,
            account_id: account,
            event_token: tabs[account]!.sessionToken,
            amount_cents: cents,
            fee_loss_cents: 85,
            card: card(fp, holder),
          });
        await charge('pi_ring_1', 'ring-1', 3_000, 'fp_ring_1', 'Alice Smith');
        await charge('pi_ring_2_small', 'ring-2', 1_900, 'fp_ring_2', 'Bob Jones');
        // ring-3 pays under two different names: a foreign cardholder.
        await charge('pi_ring_3_declined', 'ring-3', 45_000, 'fp_ring_3a', 'Dan Black', 'failed');
        await charge('pi_ring_3_big', 'ring-3', 45_000, 'fp_ring_3b', 'Carol White');
        await charge('pi_ring_vip', 'ring-vip', 9_900, 'fp_ring_vip', 'Vera Important');

        const dispute = await api('POST', '/v1/feedback', {
          idempotency_key: 'dp_ring_1',
          type: 'dispute_opened',
          external_payment_id: 'pi_ring_1',
          psp_reason_code: 'fraudulent',
          amount_cents: 3_000,
          currency: 'USD',
        });
        assert.equal(dispute.status, 200, JSON.stringify(dispute.body));
        assert.equal(dispute.body.is_fraud, true);
        const poisoned = Object.fromEntries(dispute.body.poisoned_entities.map((e: Json) => [e.entity_type, e.strength]));
        assert.deepEqual(poisoned, { account: 'hard', psp_card_fp: 'hard', cookie: 'hard', fp_stable_hw: 'soft' });
        assert.deepEqual([...dispute.body.frozen_accounts].sort(), ['ring-1', 'ring-2', 'ring-3']);
        assert.deepEqual(dispute.body.review_required_accounts, ['ring-vip'], 'a verified whale is queued, not frozen');

        const refunds = Object.fromEntries(dispute.body.preemptive_refunds.map((r: Json) => [r.external_payment_id, r.recommendation]));
        assert.equal(refunds.pi_ring_2_small, 'AUTO_PREEMPTIVE_REFUND');
        assert.equal(refunds.pi_ring_3_big, 'REVIEW_PREEMPTIVE_REFUND');
        assert.equal(refunds.pi_ring_vip, undefined, 'a whale payment without confirmed theft is never queued');
        assert.equal(refunds.pi_ring_1, undefined);
        const candidates = await pool.query<Json>(
          `SELECT external_payment_id, recommendation, refund_cost_cents, keep_expected_loss_cents, cardholder_mismatch
           FROM preemptive_refund_candidates ORDER BY external_payment_id`,
        );
        assert.deepEqual(
          candidates.rows.map((row) => [row.external_payment_id, row.recommendation, row.cardholder_mismatch]),
          [
            ['pi_ring_2_small', 'AUTO_PREEMPTIVE_REFUND', false],
            ['pi_ring_3_big', 'REVIEW_PREEMPTIVE_REFUND', true],
          ],
        );
        // $19 + fee < 0.2 * ($19 + $21 + $75)
        assert.equal(Number(candidates.rows[0]!.refund_cost_cents), 1_985);
        assert.equal(Number(candidates.rows[0]!.keep_expected_loss_cents), 2_300);

        const flags = await pool.query<Json>(
          `SELECT entity_key, auto_top_up_frozen, saved_cards_frozen FROM entities
           WHERE entity_type = 'account' AND entity_key LIKE 'ring-%' ORDER BY entity_key`,
        );
        assert.deepEqual(
          flags.rows.map((row) => [row.entity_key, row.auto_top_up_frozen && row.saved_cards_frozen]),
          [['ring-1', true], ['ring-2', true], ['ring-3', true], ['ring-vip', false]],
        );

        // Replaying the dispute changes nothing.
        const replay = await api('POST', '/v1/feedback', {
          idempotency_key: 'dp_ring_1',
          type: 'dispute_opened',
          external_payment_id: 'pi_ring_1',
          psp_reason_code: 'fraudulent',
        });
        assert.equal(replay.body.duplicate, true);
        assert.equal(await count(`events_outbox WHERE event_type = 'ring.poisoned'`), 1);

        // Enforcement: a sibling loses the card rail, a cron charge is blocked, the whale is held for review.
        const sibling = await decide({
          action: 'checkout',
          event_token: tabs['ring-2']!.sessionToken,
          account_id: 'ring-2',
          rail: 'stripe',
          amount_cents: 1_900,
          card: card('fp_ring_2', 'Bob Jones'),
        });
        assert.equal(sibling.body.verdict, 'NON_CARD_RAIL_ONLY');
        assert.ok(sibling.body.signal_families.includes('POISON'));
        assert.equal(sibling.body.rail_instruction.reroute_to_rail, 'crypto_or_bank_transfer');
        assert.ok(sibling.body.edge_reasons.some((edge: Json) => edge.has_poison && edge.poison_strength === 'hard'));
        const cron = await decide({ action: 'atu_charge', account_id: 'ring-3', rail: 'stripe', amount_cents: 5_000 });
        assert.equal(cron.body.verdict, 'BLOCK');
        const whale = await decide({
          action: 'checkout',
          event_token: tabs['ring-vip']!.sessionToken,
          account_id: 'ring-vip',
          rail: 'stripe',
          amount_cents: 9_900,
          card: card('fp_ring_vip', 'Vera Important'),
        });
        assert.equal(whale.body.verdict, 'HOLD_MANUAL_REVIEW');

        // A fresh visitor on the poisoned device (new cookie) only loses incentives.
        const sameDesk = await openSession({ device: 'desk-ring', ip: `${RESIDENTIAL_NET}.151` });
        assert.equal(sdk.inspectSealedToken(sameDesk.sealedToken)!.graphClean, false);
        const promo = await decide({
          action: 'promo_apply',
          event_token: sameDesk.sessionToken,
          account_id: 'acct-same-desk',
          incentive_scope: 'promo:DESK',
        });
        assert.equal(promo.body.verdict, 'DENY_INCENTIVE');
        assert.ok(promo.body.reason_codes.includes('GRAPH_SOFT_POISON'));
        assert.ok(!promo.body.signal_families.includes('POISON'), 'fingerprint-only poison stays soft');
      });

      it('serves the outbox through a gap-free pull cursor', async () => {
        const events = await allEvents();
        const types = events.map((event) => event.type);
        assert.equal(types.filter((type) => type === 'ring.poisoned').length, 1);
        assert.equal(types.filter((type) => type === 'account.cards_frozen').length, 3);
        assert.equal(types.filter((type) => type === 'preemptive_refund.recommended').length, 2);
        for (let i = 1; i < events.length; i += 1) assert.ok(events[i]!.cursor > events[i - 1]!.cursor);
        const ring = events.find((event) => event.type === 'ring.poisoned')!;
        assert.equal(ring.payload.account_id, 'ring-1');
        assert.equal(ring.payload.source_payment_id, 'pi_ring_1');

        const firstPage = await api('GET', '/v1/events?after_cursor=0&limit=2');
        assert.equal(firstPage.body.events.length, 2);
        assert.equal(firstPage.body.has_more, true);
        assert.equal(firstPage.body.next_cursor, firstPage.body.events[1].cursor);
        const tail = await api('GET', `/v1/events?after_cursor=${events[events.length - 1]!.cursor}`);
        assert.deepEqual(tail.body.events, []);
        assert.equal(tail.body.has_more, false);
        const foreign = await api('GET', '/v1/events?after_cursor=0', undefined, { authorization: `Bearer ${OTHER_SECRET_KEY}` });
        assert.deepEqual(foreign.body.events, [], 'events are scoped to their site');
      });

      it('holds the cursor back while an earlier event is still uncommitted', async () => {
        const before = await allEvents();
        const lastCursor = before[before.length - 1]!.cursor;
        const insert = `INSERT INTO events_outbox (site_id, event_type, dedupe_key, payload, webhook_status)
                        VALUES ($1, 'account.cards_frozen', $2, '{"account_id": "gap-test"}'::jsonb, 'skipped_no_url')
                        RETURNING cursor_id`;
        const slow = await pool.connect();
        try {
          await slow.query('BEGIN');
          const early = await slow.query<Json>(insert, [siteId, 'gap:early']);
          // A later event commits first.
          const late = await pool.query<Json>(insert, [siteId, 'gap:late']);
          assert.ok(Number(late.rows[0]!.cursor_id) > Number(early.rows[0]!.cursor_id));

          const during = await api('GET', `/v1/events?after_cursor=${lastCursor}`);
          assert.deepEqual(during.body.events, [], 'the committed later event must not be handed out yet');
          assert.equal(during.body.next_cursor, lastCursor);
          assert.equal(during.body.has_more, true);
          await slow.query('COMMIT');
        } finally {
          slow.release();
        }
        const afterCommit = await api('GET', `/v1/events?after_cursor=${lastCursor}`);
        assert.deepEqual(
          afterCommit.body.events.map((event: Json) => event.payload.account_id),
          ['gap-test', 'gap-test'],
        );
        assert.ok(afterCommit.body.events[0].cursor < afterCommit.body.events[1].cursor);
      });

      it('pushes signed webhooks with retries, and the SDK verifies them', async () => {
        await waitFor(
          async () => (await count(`events_outbox WHERE site_id = $1 AND webhook_status = 'pending'`, [siteId])) === 0,
          10_000,
          'webhook delivery',
        );
        assert.equal(webhookFailuresLeft, 0);
        assert.ok(webhookDeliveries.length >= 6);
        assert.ok(
          (await count(`events_outbox WHERE site_id = $1 AND webhook_status = 'delivered' AND attempts >= 2`, [siteId])) >= 1,
          'the delivery that got a 500 was retried',
        );
        assert.equal(await count(`events_outbox WHERE site_id = $1 AND webhook_status = 'failed_permanent'`, [siteId]), 0);
        for (const delivery of webhookDeliveries) {
          assert.match(delivery.signature, /^t=\d+,v1=[0-9a-f]{64}$/);
          assert.equal(sdk.verifyWebhookSignature(delivery.body, delivery.signature, WEBHOOK_SECRET), true);
          assert.equal(verifyWebhookSignature(`${delivery.body} `, delivery.signature, WEBHOOK_SECRET), false);
          assert.equal(verifyWebhookSignature(delivery.body, delivery.signature, 'whsec_wrong'), false);
        }
        const sample = JSON.parse(webhookDeliveries.find((d) => d.type === 'ring.poisoned')!.body) as Json;
        assert.equal(sample.type, 'ring.poisoned');
        assert.equal(sample.data.account_id, 'ring-1');
        // A signature older than the tolerance is refused (replay protection).
        const first = webhookDeliveries[0]!;
        assert.equal(verifyWebhookSignature(first.body, first.signature, WEBHOOK_SECRET, 300, Date.now() + 3_600_000), false);
      });

      it('mirrors poison into the SDK for offline cron and fast-allow safety', async () => {
        const seen: string[] = [];
        const mirror = new DoormanClient({ apiKey: SECRET_KEY, baseUrl, reportLocalFastAllow: false, onEvent: (event) => seen.push(event.type) });
        await mirror.init();
        const applied = await mirror.syncOutboxEvents();
        assert.ok(applied >= 6);
        assert.ok(mirror.outboxCursor > 0);
        assert.equal(mirror.isLocallyPoisoned('ring-1'), true);
        assert.equal(mirror.isLocallyPoisoned('ring-2'), true);
        assert.equal(mirror.isLocallyPoisoned('ring-3'), true);
        assert.equal(mirror.isLocallyPoisoned('ring-vip'), false);
        assert.equal(mirror.isLocallyPoisoned('acct-whale'), false);
        assert.ok(seen.includes('ring.poisoned'));
        assert.equal(await mirror.syncOutboxEvents(), 0, 'nothing new on a second sync');

        // A frozen account is never fast-allowed on checkout, whatever the merchant believes.
        const session = await openSession({ device: 'desk-other' });
        const outcome = await mirror.checkOrDecide({
          action: 'checkout',
          sealedToken: session.sealedToken,
          eventToken: session.sessionToken,
          accountId: 'ring-2',
          knownVerifiedGoodAccount: true,
          knownVerifiedGoodInstrument: true,
        });
        assert.equal(outcome.source, 'remote');
        assert.equal(outcome.verdict, 'NON_CARD_RAIL_ONLY');
        assert.equal(failModeVerdict({ action: 'atu_charge' }, mirror.isLocallyPoisoned('ring-3')).verdict, 'BLOCK');

        // dispute_won: un-poison, unfreeze, announce.
        const won = await api('POST', '/v1/feedback', { idempotency_key: 'dw_ring_1', type: 'dispute_won', external_payment_id: 'pi_ring_1' });
        assert.equal(won.status, 200, JSON.stringify(won.body));
        assert.equal(won.body.lifted_poison_records, 4);
        assert.deepEqual([...won.body.unfrozen_accounts].sort(), ['ring-1', 'ring-2', 'ring-3']);
        assert.equal(await count(`poison_records WHERE source_payment_id = 'pi_ring_1' AND active`), 0);
        assert.equal(await count(`poison_records WHERE source_payment_id = 'pi_ring_1' AND lifted_at IS NOT NULL AND lifted_reason = 'dispute_won'`), 4);
        assert.equal(await count(`entities WHERE entity_key LIKE 'ring-%' AND (auto_top_up_frozen OR saved_cards_frozen)`), 0);
        assert.equal(await count(`preemptive_refund_candidates WHERE status = 'open'`), 0);
        const evidence = await pool.query<Json>(`SELECT disputed FROM payment_evidence WHERE external_payment_id = 'pi_ring_1'`);
        assert.equal(evidence.rows[0]!.disputed, false);

        const events = await allEvents();
        const lifted = events.find((event) => event.type === 'poison.lifted')!;
        assert.deepEqual([...(lifted.payload.unfrozen_accounts as string[])].sort(), ['ring-1', 'ring-2', 'ring-3']);
        assert.equal(lifted.payload.reason, 'dispute_won');
        const revoked = events.find((event) => event.type === 'link.revoked')!;
        assert.equal(revoked.payload.reason, 'dispute_won');
        assert.ok(revoked.cursor > lifted.cursor);

        await mirror.syncOutboxEvents();
        assert.equal(mirror.isLocallyPoisoned('ring-2'), false);
        const recovered = await decide({ action: 'atu_charge', account_id: 'ring-3', rail: 'stripe', amount_cents: 5_000 });
        assert.ok(!recovered.body.signal_families.includes('POISON'));
        assert.notEqual(recovered.body.verdict, 'BLOCK');
      });

      it('routes the unified outcomes facade into the same handlers', async () => {
        const session = await openSession({ device: 'desk-outcomes' });
        await decide({ action: 'signup', event_token: session.sessionToken, account_id: 'acct-outcomes' });
        const declined = await api('POST', '/v1/outcomes', {
          type: 'payment_declined',
          payment_id: 'pi_out_declined',
          account_id: 'acct-outcomes',
          rail: 'stripe',
          amount_cents: 2_500,
          decline_code: 'insufficient_funds',
          card_fingerprint: 'fp_outcomes',
        });
        assert.equal(declined.status, 200, JSON.stringify(declined.body));
        assert.equal(declined.body.status, 'failed');
        assert.equal(declined.body.velocity.declines_24h, 1);
        const paid = await api('POST', '/v1/outcomes', {
          type: 'payment_succeeded',
          payment_id: 'pi_out_ok',
          account_id: 'acct-outcomes',
          event_token: session.sessionToken,
          rail: 'stripe',
          amount_cents: 2_500,
          card_fingerprint: 'fp_outcomes',
        });
        assert.equal(paid.body.status, 'succeeded');
        assert.equal(paid.body.evidence_recorded, true);
        const chargeback = await api('POST', '/v1/outcomes', { type: 'chargeback_received', payment_id: 'pi_out_ok', reason_code: 'fraudulent' });
        assert.equal(chargeback.body.feedback_type, 'dispute_opened');
        assert.ok(chargeback.body.poisoned_entities.length >= 2);
        assert.deepEqual(chargeback.body.frozen_accounts, ['acct-outcomes']);
        const won = await api('POST', '/v1/outcomes', { type: 'dispute_won', payment_id: 'pi_out_ok' });
        assert.deepEqual(won.body.unfrozen_accounts, ['acct-outcomes']);
        const promo = await api('POST', '/v1/outcomes', { type: 'promo_claimed', account_id: 'acct-outcomes', promo_code: 'SPRING', event_token: session.sessionToken });
        assert.equal(promo.body.recorded, true);
        assert.equal(await count(`incentive_claims WHERE incentive_scope = 'promo:SPRING' AND status = 'settled'`), 1);
        const missing = await api('POST', '/v1/outcomes', { type: 'payment_succeeded', payment_id: 'pi_no_account' });
        assert.equal(missing.status, 400);
      });

      it('imports history for a zero cold start and builds a qualifying CE 3.0 bundle', async () => {
        const now = Date.now();
        const cookie = `dm_ck_${randomBytes(16).toString('hex')}`;
        const historic = (id: string, daysAgo: number, extra: Json = {}) => ({
          external_payment_id: id,
          account_id: 'acct-historic',
          rail: 'stripe',
          amount_cents: 7_900,
          currency: 'USD',
          succeeded_at: new Date(now - daysAgo * DAY_MS).toISOString(),
          email: 'h.i.storic+billing@gmail.com',
          client_ip: `${RESIDENTIAL_NET}.200`,
          cookie_id: cookie,
          card: card('fp_historic', 'Hana Historic'),
          ...extra,
        });
        const payments = [
          historic('pi_hist_1', 300),
          historic('pi_hist_2', 200),
          historic('pi_hist_3', 150),
          historic('pi_hist_recent', 10),
          // Outside the 120..365 day window on both sides.
          historic('pi_hist_too_old', 400),
          historic('pi_hist_too_new', 60),
          {
            ...historic('pi_hist_fraud', 220, { disputed: true, dispute_reason_code: 'fraudulent' }),
            account_id: 'acct-historic-fraud',
            email: 'burned@corp-buyer.example',
            cookie_id: `dm_ck_${randomBytes(16).toString('hex')}`,
            card: card('fp_historic_fraud', 'Frank Fraud'),
          },
          {
            ...historic('pi_hist_service', 230, { disputed: true, dispute_is_fraud: false }),
            account_id: 'acct-historic-service',
            email: 'unhappy@corp-buyer.example',
            cookie_id: `dm_ck_${randomBytes(16).toString('hex')}`,
            card: card('fp_historic_service', 'Sara Service'),
          },
        ];
        const imported = await api('POST', '/v1/import/historical-payments', { payments });
        assert.equal(imported.status, 200, JSON.stringify(imported.body));
        assert.equal(imported.body.received, 8);
        assert.equal(imported.body.imported, 8);
        assert.equal(imported.body.evidence_rows, 8);
        assert.equal(imported.body.accounts_verified_good, 1);
        assert.equal(imported.body.instruments_verified_good, 1);
        assert.equal(imported.body.poison_records, 3, 'account, card and cookie of the fraud dispute');

        const again = await api('POST', '/v1/import/historical-payments', { payments });
        assert.equal(again.body.imported, 0);
        assert.equal(again.body.skipped_existing, 8);

        const retention = await pool.query<Json>(
          `SELECT bool_and(retain_until = succeeded_at + interval '540 days') AS exact FROM payment_evidence WHERE external_payment_id LIKE 'pi_hist_%'`,
        );
        assert.equal(retention.rows[0]!.exact, true);
        const account = await pool.query<Json>(
          `SELECT verified_good_reason, clean_payment_cycles, first_seen_at < now() - interval '390 days' AS backdated
           FROM entities WHERE entity_type = 'account' AND entity_key = 'acct-historic'`,
        );
        assert.equal(account.rows[0]!.verified_good_reason, 'historical_import');
        assert.equal(account.rows[0]!.clean_payment_cycles, 6);
        assert.equal(account.rows[0]!.backdated, true);

        // Recognised from the first live request, even without browser data.
        const live = await decide({
          action: 'checkout',
          account_id: 'acct-historic',
          rail: 'stripe',
          amount_cents: 7_900,
          card: card('fp_historic', 'Hana Historic'),
        });
        assert.equal(live.body.verdict, 'ALLOW');
        assert.equal(live.body.session_completeness, 'no_data');
        // ...but a new card without browser data still has to authenticate.
        const newCard = await decide({
          action: 'checkout',
          account_id: 'acct-historic',
          rail: 'stripe',
          amount_cents: 7_900,
          card: card('fp_historic_new', 'Hana Historic'),
        });
        assert.equal(newCard.body.verdict, 'STEP_UP_3DS');
        const burned = await decide({
          action: 'checkout',
          account_id: 'acct-historic-fraud',
          rail: 'stripe',
          amount_cents: 7_900,
          card: card('fp_historic_fraud', 'Frank Fraud'),
        });
        assert.equal(burned.body.verdict, 'NON_CARD_RAIL_ONLY');
        assert.equal(
          await count(`poison_records p JOIN entities e ON e.id = p.entity_id WHERE e.entity_key = 'acct-historic-service'`),
          0,
          'a historical service dispute does not poison',
        );
        const service = await pool.query<Json>(
          `SELECT verified_good_at FROM entities WHERE entity_type = 'account' AND entity_key = 'acct-historic-service'`,
        );
        assert.equal(service.rows[0]!.verified_good_at, null, 'nor does it earn trust');
        // Gmail dots and plus tags collapse into one canonical e-mail node.
        const collision = await decide({ action: 'signup', account_id: 'acct-alias', email: 'historic@gmail.com' });
        assert.ok(collision.body.reason_codes.includes('ID_CANONICAL_EMAIL_COLLISION'));

        const bundle = await api('GET', '/v1/ce3-bundle?payment_id=pi_hist_recent');
        assert.equal(bundle.status, 200, JSON.stringify(bundle.body));
        assert.equal(bundle.body.ce3_qualified, true);
        assert.equal(bundle.body.qualifying_transactions, 3);
        assert.deepEqual(
          bundle.body.prior_transactions.map((row: Json) => row.payment_id).sort(),
          ['pi_hist_1', 'pi_hist_2', 'pi_hist_3'],
        );
        const prior = bundle.body.prior_transactions[0];
        assert.deepEqual([...prior.matched_elements].sort(), ['account_id', 'device_id', 'ip_address']);
        assert.equal(prior.same_card, true);
        assert.equal(prior.cookie_id, cookie);
        assert.equal(prior.client_ip, `${RESIDENTIAL_NET}.200`);
        assert.ok(prior.days_before_disputed >= 120 && prior.days_before_disputed <= 365);
        assert.equal(bundle.body.disputed_payment.account_id, 'acct-historic');

        const thin = await api('GET', '/v1/ce3-bundle?payment_id=pi_whale_2');
        assert.equal(thin.body.ce3_qualified, false, 'recent payments alone do not qualify');
        const unknown = await api('GET', '/v1/ce3-bundle?payment_id=pi_missing');
        assert.equal(unknown.status, 404);
      });
    });

    // -------------------------------------------------------------------------------
    describe('integration verifier', () => {
      it('catches a first-party proxy that hides the visitor behind its own IP', async () => {
        // The merchant proxy forwards collector calls without signed headers.
        const broken = await openSession({ ip: MERCHANT_SERVER_IP, headers: { origin: 'https://shop.example', host: 'shop.example' } });
        const report = await api('POST', '/v1/verify-integration', { event_token: broken.sessionToken, first_party_path: '/_dm/v1/session' }, auth, MERCHANT_SERVER_IP);
        assert.equal(report.status, 200);
        assert.equal(report.body.ok, false);
        const byId = Object.fromEntries(report.body.checks.map((check: Json) => [check.id, check]));
        assert.equal(byId.client_ip.status, 'fail');
        assert.equal(byId.client_ip.code, 'PROXY_IP_SELF_LINK');
        assert.equal(byId.first_party_path.status, 'pass');
        assert.equal(byId.cookie.status, 'pass');
        assert.equal(byId.proxy_signature.code, 'PROXY_SIGNATURE_ABSENT');
        assert.equal(report.body.signals.ja4, 'not_collected_behind_tls_proxy');
        assert.equal(report.body.signals.h2, 'not_collected_behind_tls_proxy');
        assert.equal(report.body.signals.tcp_os, 'not_collected_behind_tls_proxy');

        const datacenter = await openSession({ ip: HOSTING_IP });
        const hosted = await api('POST', '/v1/verify-integration', { event_token: datacenter.sessionToken }, auth, MERCHANT_SERVER_IP);
        const hostedCheck = hosted.body.checks.find((check: Json) => check.id === 'client_ip');
        assert.equal(hostedCheck.code, 'CLIENT_IP_IS_DATACENTER_PROXY');
        assert.equal(hosted.body.ok, false);
      });

      it('passes a correctly signed proxy and reports collected edge signals', async () => {
        const now = String(Math.floor(Date.now() / 1000));
        const visitor = `${RESIDENTIAL_NET}.90`;
        const signed = {
          'x-doorman-client-ip': visitor,
          'x-doorman-timestamp': now,
          'x-doorman-proxy-sig': signProxyHeaders(WORKER_SECRET, now, visitor, PUBLIC_KEY),
          origin: 'https://shop.example',
          host: 'shop.example',
        };
        const good = await openSession({ ip: MERCHANT_SERVER_IP, headers: signed });
        const report = await api('POST', '/v1/verify-integration', { event_token: good.sessionToken, first_party_path: '/_dm/v1/session' }, auth, MERCHANT_SERVER_IP);
        assert.equal(report.body.ok, true, JSON.stringify(report.body.checks));
        const byId = Object.fromEntries(report.body.checks.map((check: Json) => [check.id, check]));
        assert.equal(byId.client_ip.code, 'CLIENT_IP_SIGNED_BY_PROXY');
        assert.equal(byId.proxy_signature.code, 'PROXY_SIGNATURE_VALID');
        assert.equal(report.body.signals.client_ip_source, 'signed_proxy');
        assert.equal(report.body.signals.ja4, 'not_collected_behind_tls_proxy');

        const viaEdge = await openSession({
          ip: '127.0.0.1',
          headers: {
            'x-doorman-edge-internal': EDGE_SECRET,
            'x-doorman-client-ip': `${RESIDENTIAL_NET}.91`,
            'x-doorman-ja4': 't13d1516h2_8daaf6152771_b186095e22b6',
            'x-doorman-h2': '1:65536;4:6291456|15663105|0|m,a,s,p',
            'x-doorman-tcp-os': 'Windows',
          },
        });
        const edge = await api('POST', '/v1/verify-integration', { event_token: viaEdge.sessionToken }, auth, MERCHANT_SERVER_IP);
        assert.equal(edge.body.ok, true);
        assert.deepEqual(
          [edge.body.signals.ja4, edge.body.signals.h2, edge.body.signals.tcp_os],
          ['collected', 'collected', 'collected'],
        );

        const wrongPath = await api('POST', '/v1/verify-integration', { event_token: good.sessionToken, first_party_path: '/collect' });
        assert.equal(wrongPath.body.checks.find((check: Json) => check.id === 'first_party_path').code, 'COLLECTOR_PATH_NOT_FIRST_PARTY');
      });
    });

    // -------------------------------------------------------------------------------
    describe('caches and off-path writers', () => {
      it('writes api_keys.last_used_at only in the batched flush', async () => {
        await pool.query('UPDATE api_keys SET last_used_at = NULL WHERE id = $1', [apiKeyId]);
        await decide({ action: 'login', account_id: 'acct-last-used' });
        const during = await pool.query<Json>('SELECT last_used_at FROM api_keys WHERE id = $1', [apiKeyId]);
        assert.equal(during.rows[0]!.last_used_at, null, 'never written on the request path');
        assert.ok(server.auth.pendingLastUsed >= 1);
        await server.auth.flushLastUsed();
        const afterFlush = await pool.query<Json>('SELECT last_used_at FROM api_keys WHERE id = $1', [apiKeyId]);
        assert.ok(afterFlush.rows[0]!.last_used_at instanceof Date);
      });

      it('writes raw telemetry off the request path in micro-batches', async () => {
        await server.telemetry.flush();
        const rowsBefore = await count('telemetry_events WHERE site_id = $1', [siteId]);
        const batchesBefore = server.telemetry.flushedBatches;
        const session = await openSession();
        await Promise.all(
          Array.from({ length: 30 }, (_, i) =>
            decide({ action: 'session_heartbeat', event_token: session.sessionToken, account_id: `acct-telemetry-${i % 3}` }),
          ),
        );
        await server.telemetry.flush();
        assert.equal(server.telemetry.pendingRows, 0);
        // 30 decisions + 1 collector row, written in far fewer statements.
        assert.equal((await count('telemetry_events WHERE site_id = $1', [siteId])) - rowsBefore, 31);
        assert.ok(server.telemetry.flushedBatches - batchesBefore <= 6, 'rows are batched, not inserted one by one');
        assert.equal(server.telemetry.droppedRows, 0);
      });

      it('serves a warm decision from the L1 context cache and invalidates it on local writes', async () => {
        const session = await openSession({ device: 'desk-ctx-cache' });
        const payload = {
          action: 'checkout',
          event_token: session.sessionToken,
          account_id: 'acct-ctx-cache',
          rail: 'stripe',
          amount_cents: 4_200,
          card: card('fp_ctx_cache', 'Cora Cache'),
        };
        // First request reads the context and writes the links; the second reads the fresh graph.
        await decide(payload);
        const cold = await decide(payload);
        const hitsBefore = server.decisionContexts.hits;
        const warm = await decide(payload);
        assert.equal(server.decisionContexts.hits, hitsBefore + 1, 'the third request does not read the context again');
        assert.equal(warm.body.verdict, cold.body.verdict);
        assert.deepEqual(warm.body.reason_codes, cold.body.reason_codes);
        assert.notEqual(warm.body.decision_id, cold.body.decision_id);
        assert.equal(await count(`decisions WHERE account_id = 'acct-ctx-cache'`), 3, 'every decision is stored');

        // A burst of declines must be visible to the very next decision.
        for (let i = 0; i < 4; i += 1) {
          await pay({
            status: 'failed',
            external_payment_id: `pi_ctx_cache_${i}`,
            account_id: 'acct-ctx-cache',
            amount_cents: 4_200,
            card: card(`fp_ctx_cache_stolen_${i}`, `Other Holder ${String.fromCharCode(65 + i)}`),
          });
        }
        const after = await decide(payload);
        assert.equal(after.body.verdict, 'BLOCK');
        assert.ok(after.body.reason_codes.includes('PAY_SEVERE_CARD_TESTING'));

        // Feedback drops every cached context.
        await decide({ action: 'login', account_id: 'acct-ctx-other' });
        await decide({ action: 'login', account_id: 'acct-ctx-other' });
        const poisoned = await api('POST', '/v1/feedback', { type: 'manual_poison', account_id: 'acct-ctx-other', operator: '9' });
        assert.equal(poisoned.status, 200, JSON.stringify(poisoned.body));
        const blocked = await decide({ action: 'atu_charge', account_id: 'acct-ctx-other', rail: 'stripe', amount_cents: 100 });
        assert.ok(blocked.body.signal_families.includes('POISON'));
        const cleared = await api('POST', '/v1/feedback', { type: 'manual_unpoison', account_id: 'acct-ctx-other', operator: '9' });
        assert.ok(cleared.body.lifted_poison_records >= 1);
        const unblocked = await decide({ action: 'atu_charge', account_id: 'acct-ctx-other', rail: 'stripe', amount_cents: 100 });
        assert.ok(!unblocked.body.signal_families.includes('POISON'));
      });

      it('serves a session from the database after an L1 eviction', async () => {
        const session = await openSession();
        await decide({ action: 'login', event_token: session.sessionToken, account_id: 'acct-evicted' });
        server.sessions.delete(session.sessionToken);
        const result = await decide({ action: 'session_heartbeat', event_token: session.sessionToken, account_id: 'acct-evicted' });
        assert.equal(result.body.session_completeness, 'complete');
        const restored = server.sessions.get(session.sessionToken)!;
        assert.equal(restored.boundAccountId, 'acct-evicted');
        assert.equal(restored.taxonomy!.collisionTier, 'TIER_DEDICATED_DESKTOP');
        assert.equal(restored.precomputed!.fastAllow, true);
      });

      it('stops honouring a session handle replayed past its action budget', async () => {
        const session = await openSession();
        let last: Json = {};
        for (let i = 0; i < 16; i += 1) {
          last = (await decide({ action: 'login', event_token: session.sessionToken, account_id: 'acct-budget' })).body;
        }
        assert.equal(last.session_completeness, 'no_data');
        assert.ok(last.diagnostics.some((d: Json) => d.probe === 'session_action_budget'));
      });

      it('drops a revoked key as soon as the config change is notified', async () => {
        const secret = `dm_sk_test_${randomBytes(16).toString('hex')}`;
        const key = await pool.query<{ id: string }>(
          `INSERT INTO api_keys (site_id, name, key_prefix, key_sha256) VALUES ($1, 'rotating', 'dm_sk_test_rot', $2) RETURNING id`,
          [siteId, createHash('sha256').update(secret).digest()],
        );
        const headers = { authorization: `Bearer ${secret}` };
        // A key created seconds ago works at once (database fallback), then from memory.
        assert.equal((await api('POST', '/v1/decide', { action: 'login' }, headers)).status, 200);
        assert.equal((await api('POST', '/v1/decide', { action: 'login' }, headers)).status, 200);

        await pool.query('UPDATE api_keys SET revoked_at = now() WHERE id = $1', [key.rows[0]!.id]);
        await pool.query('NOTIFY doorman_config_changed');
        await waitFor(async () => (await api('POST', '/v1/decide', { action: 'login' }, headers)).status === 401, 2_000, 'key revocation');
      });
    });

    // -------------------------------------------------------------------------------
    describe('latency', () => {
      it('serves warm /v1/decide well inside the budget (p50 < 2.5 ms, p95 < 5 ms)', async () => {
        const ACCOUNTS = 25;
        const WARMUP_PER_ACCOUNT = 2;
        const MEASURED_PER_ACCOUNT = 8;
        const buyers: { account: string; session: BrowserSession; card: Json }[] = [];
        for (let i = 0; i < ACCOUNTS; i += 1) {
          const account = `bench-buyer-${i}`;
          const session = await openSession({ device: `desk-bench-${i}` });
          const instrument = card(`fp_bench_${i}`, `Bench Buyer ${i}`);
          await pay({
            status: 'succeeded',
            external_payment_id: `pi_bench_${i}`,
            account_id: account,
            event_token: session.sessionToken,
            amount_cents: 9_900,
            email: `${account}@corp-buyer.example`,
            card: { ...instrument, three_ds_status: 'authenticated' },
          });
          buyers.push({ account, session, card: instrument });
        }
        const request = (buyer: (typeof buyers)[number]) =>
          server.app.inject({
            method: 'POST',
            url: '/v1/decide',
            headers: auth,
            payload: {
              action: 'checkout',
              event_token: buyer.session.sessionToken,
              account_id: buyer.account,
              email: `${buyer.account}@corp-buyer.example`,
              rail: 'stripe',
              amount_cents: 9_900,
              currency: 'USD',
              card: buyer.card,
            },
          });

        for (let round = 0; round < WARMUP_PER_ACCOUNT; round += 1) {
          for (const buyer of buyers) assert.equal((await request(buyer)).statusCode, 200);
        }
        const latencies: number[] = [];
        for (let round = 0; round < MEASURED_PER_ACCOUNT; round += 1) {
          for (const buyer of buyers) {
            const response = await request(buyer);
            const body = response.json() as Json;
            assert.equal(response.statusCode, 200);
            assert.equal(body.verdict, 'ALLOW', body.reason_codes.join(','));
            assert.equal(body.session_completeness, 'complete');
            assert.equal(Number(response.headers['x-doorman-latency-us']), body.latency_us);
            latencies.push(body.latency_us);
          }
        }
        assert.equal(latencies.length, 200);
        latencies.sort((a, b) => a - b);
        const p50 = percentile(latencies, 50);
        const p95 = percentile(latencies, 95);
        console.log(
          `    /v1/decide warm x200: p50 ${p50} us, p95 ${p95} us, p99 ${percentile(latencies, 99)} us, max ${latencies[latencies.length - 1]} us`,
        );
        assert.ok(p50 < 2_500, `p50 ${p50} us must stay below 2500 us`);
        assert.ok(p95 < 5_000, `p95 ${p95} us must stay below 5000 us`);
      });
    });
  },
);
