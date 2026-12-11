import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import * as nodeModule from 'node:module';
import { isIP } from 'node:net';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, afterEach, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { gunzipSync } from 'node:zlib';
import Fastify from 'fastify';
import {
  createCloudflarePagesMiddleware,
  createCloudflareWorker,
  createExpressMiddleware,
  createNextRouteHandlers,
  deriveProxyToken,
  doormanFastifyPlugin,
  integrationSnippets,
  isPublicAddress,
  normalizeClientIp,
  renderCaddyConfig,
  renderCloudflareWorkerSnippet,
  renderExpressSnippet,
  renderFastifySnippet,
  renderNextSnippet,
  renderNginxConfig,
  renderScriptTag,
  signClientIp,
} from '../../packages/adapters/src/index.ts';
import type { ProxyWarning } from '../../packages/adapters/src/index.ts';
import { isIpv4, isIpv6 } from '../../packages/adapters/src/shared.ts';
import type { Pool } from 'pg';
import { spawn } from 'node:child_process';
import { runMigrations } from '../../packages/core/src/db/migrate.ts';
import { createPool } from '../../packages/core/src/db/pool.ts';
import { SEALED_TOKEN_LENGTH, classifyHardwareTelemetry, verifySealedToken } from '../../packages/core/src/engine/index.ts';
import { createDoormanServer } from '../../packages/core/src/server/app.ts';
import type { DoormanServer } from '../../packages/core/src/server/app.ts';
import { resolveClientNetwork, signProxyHeaders } from '../../packages/core/src/server/edge-headers.ts';
import { picassoRng } from '../../packages/sdk-browser/src/picasso.ts';
import { sha256Hex } from '../../packages/sdk-browser/src/sha256.ts';
import { createSyntheticBrowser } from './support/browser-vm.ts';
import type { BrowserOptions, Json, SyntheticBrowser } from './support/browser-vm.ts';
import { CHALLENGES, startCollector, startEchoUpstream, startServer } from './support/servers.ts';
import type { CollectorOptions, CollectorStandIn, RecordedRequest, TestServer } from './support/servers.ts';

// Tests of the browser SDK bundle and the first-party proxy adapters:
//
//     npm run test:sdk
//
// Everything runs against loopback servers; nothing leaves the machine.
// Two optional suites need more than Node.js and are skipped otherwise:
//   TEST_DATABASE_URL=postgres://...     SDK -> adapter -> the real Core API
//   DOORMAN_SDK_BROWSER_BIN=/path/chrome the bundle in a real headless browser

const REPO_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const SDK_SRC_DIR = join(REPO_DIR, 'packages', 'sdk-browser', 'src');
const BUILD_SCRIPT = join(REPO_DIR, 'packages', 'sdk-browser', 'scripts', 'build-sdk.mjs');
const DIST_DIR = join(REPO_DIR, 'dist', 'sdk');

const SITE_KEY = `dm_pk_test_${randomBytes(8).toString('hex')}`;
const WORKER_SECRET = `whsec_worker_${randomBytes(12).toString('hex')}`;

/** A visitor on home broadband. */
const VISITOR_IP = '203.0.113.7';
/** An address a visitor pretends to have. */
const FORGED_IP = '198.51.100.66';
/** The merchant backend, as the edge sees its connections. */
const MERCHANT_SERVER_IP = '192.0.2.10';

const GZIP_LIMIT_BYTES = 18_432;
const DEFAULT_MAX_WAIT_MS = 400;
/** Timer and scheduling slack allowed on top of a deadline. */
const DEADLINE_SLACK_MS = 50;

const unhandledRejections: unknown[] = [];
process.on('unhandledRejection', (reason) => unhandledRejections.push(reason));

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

let bundle = '';

describe('browser SDK bundle', () => {
  before(() => {
    execFileSync(process.execPath, [BUILD_SCRIPT, '--quiet'], { stdio: 'pipe' });
    bundle = readFileSync(join(DIST_DIR, 'sdk.js'), 'utf8');
  });

  // -----------------------------------------------------------------------------
  describe('build artefacts', () => {
    it('writes sdk.js, sdk.js.gz and sdk.sri.json, strictly under 18 KB gzipped', () => {
      const js = readFileSync(join(DIST_DIR, 'sdk.js'));
      const gz = readFileSync(join(DIST_DIR, 'sdk.js.gz'));
      const manifest = JSON.parse(readFileSync(join(DIST_DIR, 'sdk.sri.json'), 'utf8')) as Json;

      assert.ok(gz.length < GZIP_LIMIT_BYTES, `sdk.js.gz is ${gz.length} bytes`);
      assert.ok(gz.length > 2_000, 'an implausibly small bundle means the build dropped code');
      assert.deepEqual(gunzipSync(gz), js, 'sdk.js.gz must decompress to exactly sdk.js');

      assert.equal(manifest.file, 'sdk.js');
      assert.equal(manifest.integrity, `sha384-${createHash('sha384').update(js).digest('base64')}`);
      assert.match(manifest.integrity, /^sha384-[A-Za-z0-9+/]{64}$/);
      assert.equal(manifest.sha256, createHash('sha256').update(js).digest('hex'));
      assert.equal(manifest.bytes, js.length);
      assert.equal(manifest.gzipBytes, gz.length);
      assert.equal(manifest.gzipLimitBytes, GZIP_LIMIT_BYTES);
    });

    it('is reproducible: a second build yields the same bytes', () => {
      const scratch = mkdtempSync(join(tmpdir(), 'doorman-sdk-build-'));
      try {
        execFileSync(process.execPath, [BUILD_SCRIPT, '--quiet', '--out-dir', scratch], { stdio: 'pipe' });
        assert.deepEqual(readFileSync(join(scratch, 'sdk.js')), readFileSync(join(DIST_DIR, 'sdk.js')));
        assert.deepEqual(readFileSync(join(scratch, 'sdk.js.gz')), readFileSync(join(DIST_DIR, 'sdk.js.gz')));
      } finally {
        rmSync(scratch, { recursive: true, force: true });
      }
    });

    it('is one classic script that parses on its own', () => {
      assert.doesNotThrow(() => new vm.Script(bundle, { filename: 'sdk.js' }));
      assert.match(bundle, /^\/\*! Checkout Doorman browser SDK v\d+\.\d+\.\d+ \*\/\n\(function\(\)\{"use strict";/);
      assert.match(bundle, /\}\)\(\);\n$/);
    });
  });

  // -----------------------------------------------------------------------------
  describe('static hygiene of the bundle and its sources', () => {
    const sources = (): Array<{ name: string; text: string }> =>
      readdirSync(SDK_SRC_DIR)
        .filter((name) => name.endsWith('.ts'))
        .map((name) => ({ name, text: readFileSync(join(SDK_SRC_DIR, name), 'utf8') }));
    /** The bundle and every source file, as (label, text) pairs. */
    const everything = (): Array<{ name: string; text: string }> => [{ name: 'dist/sdk/sdk.js', text: bundle }, ...sources()];

    it('contains no dynamic import and no way to load or evaluate more code', () => {
      for (const { name, text } of everything()) {
        assert.doesNotMatch(text, /\bimport\s*\(/, `${name}: dynamic import`);
        assert.doesNotMatch(text, /\bimportScripts\b/, `${name}: importScripts`);
        assert.doesNotMatch(text, /\beval\s*\(|\bnew\s+Function\b/, `${name}: dynamic evaluation`);
        assert.doesNotMatch(text, /createElement\(\s*['"]script['"]/, `${name}: script injection`);
        assert.doesNotMatch(text, /document\.write/, `${name}: document.write`);
      }
      // The bundle itself has no module syntax left at all.
      assert.doesNotMatch(bundle, /\bimport\b|\bexport\b|\brequire\s*\(/);
    });

    it('never touches a prototype and never replaces fetch or XMLHttpRequest', () => {
      for (const { name, text } of everything()) {
        assert.doesNotMatch(text, /\.prototype\b|__proto__|setPrototypeOf/, `${name}: prototype access`);
        assert.doesNotMatch(text, /define(Property|Properties)\b|__defineGetter__|__defineSetter__/, `${name}: property redefinition`);
        assert.doesNotMatch(text, /\b(fetch|XMLHttpRequest|sendBeacon|WebSocket)\s*=[^=]/, `${name}: network API replaced`);
        assert.doesNotMatch(text, /\bXMLHttpRequest\b/, `${name}: XMLHttpRequest`);
        for (const host of ['HTMLCanvasElement', 'AudioContext', 'Navigator', 'Screen', 'CanvasRenderingContext2D', 'WebGL2RenderingContext']) {
          assert.ok(!new RegExp(`\\b${host}\\b`).test(text), `${name}: references ${host}`);
        }
      }
    });

    it('listens to nothing but the first pointer press, tab visibility and pagehide', () => {
      const allowed = new Set(['pointerdown', 'visibilitychange', 'pagehide']);
      const forbidden =
        /['"](?:input|beforeinput|change|keydown|keyup|keypress|paste|copy|cut|submit|focus|blur|focusin|focusout|click|mousedown|mousemove|touchstart|compositionend|selectionchange)['"]/;
      for (const { name, text } of everything()) {
        const listened = [...text.matchAll(/addEventListener\(\s*(['"])([^'"]+)\1/g)].map((match) => match[2]!);
        for (const event of listened) assert.ok(allowed.has(event), `${name}: listens to "${event}"`);
        // Every addEventListener call names its event with a literal, so none can hide.
        assert.equal(listened.length, [...text.matchAll(/\baddEventListener\b/g)].length, `${name}: computed event name`);
        assert.doesNotMatch(text, forbidden, `${name}: names a form, keyboard or clipboard event`);
        assert.doesNotMatch(text, /\.on(?:input|change|key\w+|paste|copy|cut|submit|click)\s*=/, `${name}: on-event handler`);
      }
      assert.ok([...bundle.matchAll(/addEventListener\(/g)].length >= 3, 'the cadence listeners are present');
    });

    it('never looks at the page: no element lookups, no form or field access, no storage', () => {
      for (const { name, text } of everything()) {
        assert.doesNotMatch(text, /querySelector|getElementById|getElementsBy|\.forms\b|\.elements\b/, `${name}: element lookup`);
        assert.doesNotMatch(text, /\.value\b|\.selectionStart\b|\.clipboardData\b|\.innerHTML\b|\.textContent\b/, `${name}: reads page content`);
        assert.doesNotMatch(text, /localStorage|sessionStorage|indexedDB|\bcaches\b|document\.cookie/, `${name}: client storage`);
      }
    });

    it('stays within ES2017 syntax, since nothing transpiles it', () => {
      assert.doesNotMatch(bundle, /\?\.[A-Za-z_$(\[]|\?\?/, 'optional chaining / nullish coalescing');
      assert.doesNotMatch(bundle, /catch\s*\{/, 'optional catch binding');
    });
  });

  // -----------------------------------------------------------------------------
  describe('in a synthetic browser', () => {
    const open: SyntheticBrowser[] = [];
    const servers: TestServer[] = [];

    /** Loads the bundle into a fresh page. */
    function openPage(origin: string, options: Partial<BrowserOptions> = {}): SyntheticBrowser {
      const browser = createSyntheticBrowser({ origin, ...options });
      open.push(browser);
      browser.run(bundle);
      return browser;
    }

    async function collector(options: CollectorOptions = {}): Promise<CollectorStandIn> {
      const server = await startCollector(options);
      servers.push(server);
      return server;
    }

    /** `init()` + wait until Wave 1 has been answered. */
    async function collected(server: CollectorStandIn, options: Partial<BrowserOptions> = {}): Promise<{ browser: SyntheticBrowser; result: Json; telemetry: Json }> {
      const browser = openPage(server.origin, options);
      browser.sdk.init({ siteKey: SITE_KEY, endpoint: '/_dm' });
      const result = (await browser.sdk.ready({ maxWaitMs: 3000 })) as Json;
      const telemetry = server.bodiesTo('/_dm/v1/telemetry')[0];
      assert.ok(telemetry, `no telemetry arrived; collector problems: ${server.problems.join('; ')}`);
      return { browser, result, telemetry };
    }

    afterEach(async () => {
      for (const browser of open.splice(0)) browser.dispose();
      await Promise.all(servers.splice(0).map((server) => server.close()));
    });

    after(async () => {
      // Give late rejections a chance to surface before they are counted.
      await sleep(30);
      assert.deepEqual(unhandledRejections, [], 'the SDK must never leave a promise rejection unhandled');
    });

    it('exposes init, ready, identify and getEventToken on a frozen window.CheckoutDoorman', async () => {
      const browser = openPage('http://127.0.0.1:9');
      const sdk = browser.sdk;
      assert.deepEqual(Object.keys(sdk).sort(), ['getEventToken', 'identify', 'init', 'ready', 'version']);
      for (const name of ['init', 'ready', 'identify', 'getEventToken']) assert.equal(typeof sdk[name], 'function');
      assert.ok(Object.isFrozen(sdk));
      assert.equal(sdk.getEventToken(), null);
      assert.equal(browser.fetchCalls.length, 0, 'nothing is sent before init()');
      assert.deepEqual(browser.stats.listeners, [], 'nothing is observed before init()');

      // A second copy of the script leaves the first one in charge.
      browser.run(bundle);
      assert.equal(browser.sdk, sdk);
    });

    for (const variant of Object.keys(CHALLENGES)) {
      it(`Wave 0 -> ${variant} render -> Wave 1 -> identify() is ready`, async () => {
        const server = await collector({ challenge: CHALLENGES[variant]! });
        const browser = openPage(server.origin);
        const startedAt = performance.now();
        browser.sdk.init({ siteKey: SITE_KEY, endpoint: '/_dm' });

        // Wave 0 leaves from inside init(), before it returns.
        assert.equal(browser.fetchCalls.length, 1);
        const wave0 = browser.fetchCalls[0]!;
        assert.equal(wave0.url, '/_dm/v1/session');
        assert.equal(wave0.init.method, 'POST');
        assert.equal(wave0.init.credentials, 'same-origin');
        assert.equal(wave0.init.keepalive, true);
        assert.equal(wave0.init.headers['content-type'], 'application/json');
        assert.deepEqual(JSON.parse(wave0.init.body), { site_key: SITE_KEY });

        const result = (await browser.sdk.identify({ action: 'checkout', maxWaitMs: 3000 })) as Json;
        const elapsed = performance.now() - startedAt;
        assert.deepEqual(server.problems, [], 'every request must satisfy the collector schema');

        // -- the tokens ------------------------------------------------------------
        assert.deepEqual(Object.keys(result).sort(), ['elapsedMs', 'eventToken', 'sealedToken', 'status']);
        assert.equal(result.status, 'ready');
        assert.match(result.eventToken, /^ev_[0-9a-f]{32}$/);
        assert.equal(result.sealedToken.length, SEALED_TOKEN_LENGTH);
        const sealed = verifySealedToken(result.sealedToken, server.aeadKey);
        assert.ok(sealed, 'the sealed token must arrive byte-exact');
        assert.equal(sealed.sessionToken, result.eventToken);
        assert.equal(browser.sdk.getEventToken(), result.eventToken);
        assert.ok(result.elapsedMs >= 0 && result.elapsedMs <= elapsed + 1);

        // -- Wave 1 request ----------------------------------------------------------
        assert.equal(browser.fetchCalls.length, 2);
        const wave1 = browser.fetchCalls[1]!;
        assert.equal(wave1.url, '/_dm/v1/telemetry');
        assert.equal(wave1.init.credentials, 'same-origin');
        assert.equal(wave1.init.keepalive, true);
        const sent = server.requestsTo('/_dm/v1/telemetry')[0]!;
        assert.match(String(sent.headers.cookie), /^__Host-dm_id=dm_ck_[0-9a-f]{32}$/, 'Wave 1 carries the cookie set by Wave 0');
        const body = JSON.parse(sent.body) as Json;
        assert.equal(body.site_key, SITE_KEY);
        assert.equal(body.session_token, result.eventToken);
        assert.equal(body.completeness, 'complete');

        // -- the render challenge ------------------------------------------------------
        assert.match(body.challenge_response_hash, /^[0-9a-f]{64}$/);
        assert.equal(browser.readbackHashes.length, 1, 'the challenge is rendered exactly once');
        assert.equal(body.challenge_response_hash, browser.readbackHashes[0], 'the answer is the SHA-256 of the rendered pixels');

        // -- the telemetry ---------------------------------------------------------------
        const telemetry = body.telemetry as Json;
        assert.equal(telemetry.platform, 'Win32');
        assert.equal(telemetry.gpuVendor, 'Google Inc. (NVIDIA)');
        assert.match(telemetry.gpuRenderer, /RTX 4070/);
        assert.equal(telemetry.hardwareConcurrency, 16);
        assert.equal(telemetry.deviceMemoryGb, 8);
        assert.equal(telemetry.screenWidth, 2560);
        assert.equal(telemetry.screenHeight, 1440);
        assert.equal(telemetry.devicePixelRatio, 1);
        assert.equal(telemetry.colorDepth, 24);
        assert.deepEqual(telemetry.languages, ['en-US', 'en']);
        assert.equal(telemetry.maxTouchPoints, 0);
        assert.equal(telemetry.intlTimezone, Intl.DateTimeFormat().resolvedOptions().timeZone);
        assert.equal(telemetry.intlLocale, Intl.DateTimeFormat().resolvedOptions().locale);
        assert.match(telemetry.fontVectorHash, /^[0-9a-f]{32}$/);
        assert.match(telemetry.fpuHash, /^[0-9a-f]{32}$/);
        assert.ok(['x86_64', 'arm64'].includes(telemetry.wasmCpuArch), `CPU probe returned ${telemetry.wasmCpuArch}`);
        assert.equal(telemetry.wasmCpuArch, process.arch === 'arm64' ? 'arm64' : 'x86_64');
        for (const flag of [
          'webdriver',
          'automationGlobals',
          'workerMismatch',
          'oopifViewportMismatch',
          'canvasWebglMismatch',
          'braveDetected',
          'firefoxRfpDetected',
          'safariAfpDetected',
        ]) {
          assert.equal(telemetry[flag], false, flag);
        }
        // What the engine makes of it: a dedicated desktop in a standard browser.
        const taxonomy = classifyHardwareTelemetry(telemetry as never);
        assert.equal(taxonomy.collisionTier, 'TIER_DEDICATED_DESKTOP');
        assert.equal(taxonomy.privacyBrowserFamily, 'standard');
        assert.match(taxonomy.gpuClass, /^nvidia:.*rtx-4070.*:windows$/);

        // -- the documented extension --------------------------------------------------
        assert.equal(typeof body.aux.pageOpenedAtMs, 'number');
        assert.equal(body.aux.pointerSeen, false);
        assert.equal(body.aux.visibilitySwitches, 0);
        assert.deepEqual(body.aux.viewport, [1280, 720]);
        assert.equal(body.aux.glMaxTextureSize, 16384);
        assert.deepEqual(body.aux.glMaxViewport, [32768, 32768]);
        assert.equal(typeof body.aux.wasmSimd, 'boolean');
        assert.ok(Array.isArray(body.aux.sliceMs) && body.aux.sliceMs.length >= 8);

        // -- nothing left behind -----------------------------------------------------------
        assert.equal(browser.stats.framesCreated, 1);
        assert.equal(browser.stats.framesAttached, 0, 'the probe frame is removed');
        assert.equal(browser.stats.workersCreated, 1);
        assert.equal(browser.stats.workersTerminated, 1, 'the probe worker is terminated');
        assert.equal(browser.stats.glContextsLost, 1, 'the WebGL context is released');
        assert.equal(browser.stats.consoleCalls, 0, 'the SDK writes nothing to the console');
        assert.deepEqual([...new Set(browser.stats.listeners)].sort(), ['document:visibilitychange', 'window:pagehide', 'window:pointerdown']);

        // -- later calls answer from the cache ---------------------------------------------
        const again = (await browser.sdk.identify({ action: 'checkout' })) as Json;
        assert.equal(again.status, 'ready');
        assert.equal(again.sealedToken, result.sealedToken);
        assert.ok(again.elapsedMs <= 5);
        assert.equal(browser.fetchCalls.length, 2, 'no further request');
      });
    }

    it('renders the same picture for the same seed and params, whatever the nonce', async () => {
      const hashOf = async (challenge: Json): Promise<string> => {
        const server = await collector({ challenge: challenge as never });
        const { telemetry } = await collected(server);
        return telemetry.challenge_response_hash as string;
      };
      for (const variant of Object.keys(CHALLENGES)) {
        const base = CHALLENGES[variant]!;
        // The stand-in issues a fresh random nonce per session.
        const first = await hashOf(base);
        assert.equal(await hashOf(base), first, `${variant}: stable across sessions`);
        assert.notEqual(await hashOf({ ...base, seed: base.seed + 1 }), first, `${variant}: depends on the seed`);
        assert.notEqual(await hashOf({ ...base, params: { ...base.params, width: 200 } }), first, `${variant}: depends on the params`);
      }
      // The generator behind every seed-derived value is pinned.
      const rnd = picassoRng(1103515245);
      assert.deepEqual([rnd(), rnd(), rnd()].map((value) => value.toFixed(12)), ['0.188176825643', '0.295881755184', '0.695671665017']);
    });

    it('falls back to its own SHA-256 where crypto.subtle is missing, with the same answer', async () => {
      const secure = await collected(await collector());
      const insecure = await collected(await collector(), { subtle: false });
      assert.match(insecure.telemetry.challenge_response_hash, /^[0-9a-f]{64}$/);
      assert.equal(insecure.telemetry.challenge_response_hash, secure.telemetry.challenge_response_hash);
      assert.equal(insecure.result.status, 'ready');

      for (const length of [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000, 131_072]) {
        const data = randomBytes(length);
        assert.equal(sha256Hex(new Uint8Array(data)), createHash('sha256').update(data).digest('hex'), `length ${length}`);
      }
    });

    it('auto-initialises from the script tag and derives the endpoint from its URL', async () => {
      const server = await collector();
      const browser = openPage(server.origin, {
        scriptAttributes: { src: '/_dm/v1/sdk.js?v=3', 'data-site-key': SITE_KEY },
      });
      assert.equal(browser.fetchCalls[0]?.url, '/_dm/v1/session', 'Wave 0 starts while the script is still executing');
      const result = (await browser.sdk.identify({ maxWaitMs: 3000 })) as Json;
      assert.equal(result.status, 'ready');
      assert.equal(server.bodiesTo('/_dm/v1/session')[0]!.site_key, SITE_KEY);

      const custom = await collector();
      const prefixed = openPage(custom.origin, {
        scriptAttributes: { src: `${custom.origin}/shop/_dm/v1/sdk.js`, 'data-site-key': SITE_KEY },
      });
      assert.equal(prefixed.fetchCalls[0]?.url, `${custom.origin}/shop/_dm/v1/session`);
      assert.equal(((await prefixed.sdk.ready({ maxWaitMs: 3000 })) as Json).status, 'ready');

      const explicit = openPage(server.origin, {
        scriptAttributes: { src: '/assets/vendor.js', 'data-site-key': SITE_KEY, 'data-endpoint': '/_dm/' },
      });
      assert.equal(explicit.fetchCalls[0]?.url, '/_dm/v1/session');

      const noKey = openPage(server.origin, { scriptAttributes: { src: '/_dm/v1/sdk.js' } });
      assert.equal(noKey.fetchCalls.length, 0, 'without a site key the tag only installs the API');
    });

    it('records coarse cadence only: a pointer press, tab switches and time to identify()', async () => {
      const server = await collector({ sessionDelayMs: 80 });
      const browser = openPage(server.origin);
      browser.sdk.init({ siteKey: SITE_KEY });
      browser.dispatchWindow('pointerdown');
      browser.dispatchWindow('pointerdown');
      browser.dispatchDocument('visibilitychange', 'hidden');
      browser.dispatchDocument('visibilitychange', 'visible');
      browser.dispatchDocument('visibilitychange', 'hidden');
      await sleep(20);
      const pending = browser.sdk.identify({ action: 'promo_apply', maxWaitMs: 3000 }) as Promise<Json>;
      assert.equal((await pending).status, 'ready');

      const aux = server.bodiesTo('/_dm/v1/telemetry')[0]!.aux as Json;
      assert.equal(aux.pointerSeen, true);
      assert.equal(aux.visibilitySwitches, 2);
      assert.equal(aux.identify.action, 'promo_apply');
      assert.ok(aux.identify.elapsedMs >= 15 && aux.identify.elapsedMs < 80, `identify after ${aux.identify.elapsedMs} ms`);
      assert.ok(Math.abs(aux.pageOpenedAtMs - Date.now()) < 5000);
      // The whole record: nothing else about the visitor's behaviour is kept.
      assert.deepEqual(
        Object.keys(aux).sort(),
        ['glMaxTextureSize', 'glMaxViewport', 'identify', 'pageOpenedAtMs', 'pointerSeen', 'sdk', 'sliceMs', 'viewport', 'visibilitySwitches', 'wasmSimd'],
      );
    });

    it('separates privacy browsers from spoofing', async () => {
      // -- an automated, patched browser ------------------------------------------
      const spoofed = await collected(await collector(), {
        navigator: { webdriver: true },
        globals: { cdc_adoQpoasnfa76pfcZLmcfl_Array: [] },
        workerNavigator: { userAgent: 'Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/156.0.0.0' },
        frameScreen: { width: 800, height: 600 },
        canvasNoise: true,
      });
      assert.equal(spoofed.telemetry.telemetry.webdriver, true);
      assert.equal(spoofed.telemetry.telemetry.automationGlobals, true);
      assert.equal(spoofed.telemetry.telemetry.workerMismatch, true);
      assert.equal(spoofed.telemetry.telemetry.oopifViewportMismatch, true);
      assert.equal(spoofed.telemetry.telemetry.canvasWebglMismatch, true);
      assert.equal(spoofed.telemetry.telemetry.braveDetected, false);
      assert.equal(spoofed.telemetry.telemetry.firefoxRfpDetected, false);
      assert.equal(spoofed.telemetry.telemetry.safariAfpDetected, false);
      assert.equal(classifyHardwareTelemetry(spoofed.telemetry.telemetry).privacyBrowserFamily, 'standard');

      for (const name of ['__playwright', '__puppeteer_evaluation_script__', '_phantom', '$cdc_asdjflasutopfhvcZLmcfl_']) {
        const { telemetry } = await collected(await collector({ challenge: null }), { globals: { [name]: 1 } });
        assert.equal(telemetry.telemetry.automationGlobals, true, name);
      }

      // -- Brave: randomised read-backs and core count are its own business ---------
      const brave = await collected(await collector(), {
        navigator: { brave: { isBrave: () => Promise.resolve(true) }, hardwareConcurrency: 6 },
        workerNavigator: { hardwareConcurrency: 4 },
        frameScreen: { width: 1920, height: 1080 },
        canvasNoise: true,
      });
      assert.equal(brave.telemetry.telemetry.braveDetected, true);
      assert.equal(brave.telemetry.telemetry.workerMismatch, false);
      assert.equal(brave.telemetry.telemetry.oopifViewportMismatch, false);
      assert.equal(brave.telemetry.telemetry.webdriver, false);
      assert.equal(brave.telemetry.telemetry.automationGlobals, false);
      const braveTaxonomy = classifyHardwareTelemetry(brave.telemetry.telemetry);
      assert.equal(braveTaxonomy.privacyBrowserFamily, 'brave');
      assert.equal(braveTaxonomy.collisionTier, 'TIER_HIGH_COLLISION');
      // A user agent that differs between scopes is not something Brave does.
      const fakeBrave = await collected(await collector({ challenge: null }), {
        navigator: { brave: { isBrave: () => Promise.resolve(true) } },
        workerNavigator: { userAgent: 'something else' },
      });
      assert.equal(fakeBrave.telemetry.telemetry.workerMismatch, true);

      // -- Firefox with resistFingerprinting ------------------------------------------
      const firefox = await collected(await collector(), {
        gecko: true,
        canvasNoise: true,
        navigator: { userAgent: 'Mozilla/5.0 (Windows NT 10.0; rv:145.0) Gecko/20100101 Firefox/145.0', vendor: '' },
        gpuVendor: 'Mozilla',
        gpuRenderer: 'Mozilla',
      });
      assert.equal(firefox.telemetry.telemetry.firefoxRfpDetected, true);
      assert.equal(firefox.telemetry.telemetry.safariAfpDetected, false);
      assert.equal(classifyHardwareTelemetry(firefox.telemetry.telemetry).privacyBrowserFamily, 'firefox_rfp');
      // Gecko is asked for the plain parameters, never for the deprecated debug extension.
      assert.equal(firefox.telemetry.telemetry.gpuRenderer, 'WebKit WebGL');

      // -- Safari with Advanced Fingerprinting Protection -----------------------------
      const safari = await collected(await collector(), {
        canvasNoise: true,
        navigator: {
          userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15',
          platform: 'MacIntel',
          vendor: 'Apple Computer, Inc.',
        },
        gpuVendor: 'Apple Inc.',
        gpuRenderer: 'Apple GPU',
      });
      assert.equal(safari.telemetry.telemetry.safariAfpDetected, true);
      assert.equal(safari.telemetry.telemetry.firefoxRfpDetected, false);
      assert.equal(classifyHardwareTelemetry(safari.telemetry.telemetry).privacyBrowserFamily, 'safari_afp');
    });

    it('reports a challenge it cannot render as a partial downgrade instead of guessing', async () => {
      const noWebgl2 = await collected(await collector({ challenge: CHALLENGES.webgl2_trig_mix! }), { webgl2: false });
      assert.equal(noWebgl2.telemetry.challenge_response_hash, null);
      assert.equal(noWebgl2.telemetry.completeness, 'partial_downgrade');
      assert.match(noWebgl2.telemetry.telemetry.gpuRenderer, /RTX 4070/, 'WebGL 1 still names the GPU');
      assert.equal(noWebgl2.result.status, 'ready');

      // The 2D challenge does not need WebGL at all.
      const noWebgl = await collected(await collector({ challenge: CHALLENGES.canvas2d_bezier_aa! }), { webgl2: null });
      assert.match(noWebgl.telemetry.challenge_response_hash, /^[0-9a-f]{64}$/);
      assert.equal(noWebgl.telemetry.completeness, 'complete');
      assert.equal(noWebgl.telemetry.telemetry.gpuRenderer, undefined);

      const unknown = await collected(await collector({ challenge: { id: 'pc_v9', variant: 'webgpu_future', seed: 1, params: {} } }));
      assert.equal(unknown.telemetry.challenge_response_hash, null);
      assert.equal(unknown.telemetry.completeness, 'partial_downgrade');

      const none = await collected(await collector({ challenge: null }));
      assert.equal(none.telemetry.challenge_response_hash, null);
      assert.equal(none.telemetry.completeness, 'complete');
    });

    it('keeps working when the page CSP refuses the worker and the frame', async () => {
      const blocked = await collected(await collector(), { worker: false, frame: false, wasm: false });
      assert.equal(blocked.result.status, 'ready');
      assert.equal(blocked.telemetry.completeness, 'complete');
      assert.equal('workerMismatch' in blocked.telemetry.telemetry, false, 'not measured is not reported');
      assert.equal('oopifViewportMismatch' in blocked.telemetry.telemetry, false);
      // The time zone normally comes from the worker; without one it is read on the main thread.
      assert.equal(blocked.telemetry.telemetry.intlTimezone, Intl.DateTimeFormat().resolvedOptions().timeZone);
      assert.equal(blocked.browser.stats.framesAttached, 0);
      // The CPU family is still read, through the typed-array path.
      assert.equal(blocked.telemetry.telemetry.wasmCpuArch, process.arch === 'arm64' ? 'arm64' : 'x86_64');
      assert.equal(blocked.browser.stats.wasmCompiles, 1);

      // The probes can also be switched off outright.
      const server = await collector();
      const browser = openPage(server.origin);
      browser.sdk.init({ siteKey: SITE_KEY, workerProbe: false, frameProbe: false, wasmProbe: false });
      assert.equal(((await browser.sdk.ready({ maxWaitMs: 3000 })) as Json).status, 'ready');
      assert.equal(browser.stats.workersCreated, 0);
      assert.equal(browser.stats.framesCreated, 0);
      assert.equal(browser.stats.wasmCompiles, 0, 'nothing is compiled, so nothing can trip the CSP');
      const quiet = server.bodiesTo('/_dm/v1/telemetry')[0]!;
      assert.equal(quiet.telemetry.wasmCpuArch, process.arch === 'arm64' ? 'arm64' : 'x86_64');
      assert.equal(typeof quiet.aux.wasmSimd, 'boolean', 'the SIMD check validates without compiling');

      const viaTag = openPage(server.origin, {
        scriptAttributes: { src: '/_dm/v1/sdk.js', 'data-site-key': SITE_KEY, 'data-worker-probe': 'off', 'data-frame-probe': 'off', 'data-wasm-probe': 'off' },
      });
      await viaTag.sdk.ready({ maxWaitMs: 3000 });
      assert.equal(viaTag.stats.workersCreated + viaTag.stats.framesCreated + viaTag.stats.wasmCompiles, 0);
    });

    it('hands the telemetry to sendBeacon when the tab goes away before the answer', async () => {
      const server = await collector({ telemetry: 'hang' });
      const browser = openPage(server.origin);
      browser.sdk.init({ siteKey: SITE_KEY });
      browser.dispatchWindow('pagehide');
      assert.equal(browser.beacons.length, 0, 'nothing to hand over before the telemetry exists');

      await server.waitFor('/_dm/v1/telemetry');
      server.options.telemetry = 'ok';
      browser.dispatchWindow('pagehide');
      await server.waitFor('/_dm/v1/telemetry', 2);
      assert.equal(browser.beacons.length, 1);
      assert.equal(browser.beacons[0]!.url, '/_dm/v1/telemetry');
      assert.equal(browser.beacons[0]!.type, 'application/json');
      const [viaFetch, viaBeacon] = server.requestsTo('/_dm/v1/telemetry');
      assert.equal(viaBeacon!.body, viaFetch!.body, 'the beacon carries the same body');
      assert.deepEqual(server.problems, []);
    });

    it('re-mints the short-lived sealed token on a page that has been open for a while', async () => {
      const server = await collector();
      const { browser, result } = await collected(server);
      browser.advanceClock(30_000);
      const early = (await browser.sdk.identify()) as Json;
      assert.equal(early.sealedToken, result.sealedToken, 'a fresh token is reused');
      assert.equal(server.requestsTo('/_dm/v1/telemetry').length, 1);

      browser.advanceClock(45_000);
      const later = (await browser.sdk.identify({ action: 'checkout' })) as Json;
      assert.equal(later.status, 'ready');
      assert.equal(later.eventToken, result.eventToken);
      assert.notEqual(later.sealedToken, result.sealedToken);
      assert.ok(verifySealedToken(later.sealedToken, server.aeadKey));
      const [first, second] = server.requestsTo('/_dm/v1/telemetry');
      assert.equal(second!.body, first!.body, 'the collector sees a repeat of the same telemetry');

      // If the collector cannot be reached then, the cached token is still returned in time.
      server.options.telemetry = 'hang';
      browser.advanceClock(120_000);
      const startedAt = performance.now();
      const stale = (await browser.sdk.identify()) as Json;
      assert.ok(performance.now() - startedAt <= DEFAULT_MAX_WAIT_MS + DEADLINE_SLACK_MS);
      assert.equal(stale.status, 'ready');
      assert.equal(stale.sealedToken, later.sealedToken);
    });

    // ---------------------------------------------------------------------------
    describe('when the collector cannot be reached', () => {
      /** Calls identify() and checks the degraded contract and the deadline. */
      async function expectDegraded(browser: SyntheticBrowser, maxWaitMs?: number, eventToken: 'null' | 'set' = 'null'): Promise<Json> {
        const startedAt = performance.now();
        const result = (await browser.sdk.identify(maxWaitMs === undefined ? { action: 'checkout' } : { action: 'checkout', maxWaitMs })) as Json;
        const elapsed = performance.now() - startedAt;
        const budget = maxWaitMs ?? DEFAULT_MAX_WAIT_MS;
        assert.ok(elapsed <= budget + DEADLINE_SLACK_MS, `identify() took ${elapsed.toFixed(0)} ms with a ${budget} ms budget`);
        assert.deepEqual(Object.keys(result).sort(), ['elapsedMs', 'eventToken', 'sealedToken', 'status']);
        assert.equal(result.status, 'degraded');
        assert.equal(result.sealedToken, null);
        if (eventToken === 'null') assert.equal(result.eventToken, null);
        else assert.match(result.eventToken, /^ev_[0-9a-f]{32}$/);
        assert.ok(result.elapsedMs <= budget + DEADLINE_SLACK_MS);
        return result;
      }

      it('a blackholed collector: resolves degraded at the 400 ms deadline', async () => {
        const server = await collector({ session: 'hang' });
        const browser = openPage(server.origin);
        browser.sdk.init({ siteKey: SITE_KEY });
        const result = await expectDegraded(browser);
        assert.ok(result.elapsedMs >= DEFAULT_MAX_WAIT_MS - 20, 'it waits for the full budget before giving up');
        // A shorter budget is honoured, and so is ready().
        await expectDegraded(browser, 120);
        const startedAt = performance.now();
        const viaReady = (await browser.sdk.ready({ maxWaitMs: 60 })) as Json;
        assert.ok(performance.now() - startedAt <= 60 + DEADLINE_SLACK_MS);
        assert.equal(viaReady.status, 'degraded');
      });

      it('a refused connection: resolves degraded well inside the deadline', async () => {
        const dead = await startServer(() => undefined);
        await dead.close();
        const browser = openPage(dead.origin);
        browser.sdk.init({ siteKey: SITE_KEY });
        await expectDegraded(browser);
      });

      it('HTTP 500 from Wave 0: resolves degraded with no event token', async () => {
        const server = await collector({ session: 'error500' });
        const browser = openPage(server.origin);
        browser.sdk.init({ siteKey: SITE_KEY });
        await expectDegraded(browser);
        assert.equal(browser.sdk.getEventToken(), null);
      });

      it('HTTP 500 from Wave 1: resolves degraded but keeps the event token', async () => {
        const server = await collector({ telemetry: 'error500' });
        const browser = openPage(server.origin);
        browser.sdk.init({ siteKey: SITE_KEY });
        await server.waitFor('/_dm/v1/telemetry');
        const result = await expectDegraded(browser, undefined, 'set');
        assert.equal(browser.sdk.getEventToken(), result.eventToken);
      });

      it('a transient failure is retried once and then succeeds', async () => {
        const server = await collector({ session: 'error500' });
        const browser = openPage(server.origin);
        browser.sdk.init({ siteKey: SITE_KEY });
        await server.waitFor('/_dm/v1/session');
        server.options.session = 'ok';
        await expectDegraded(browser, 100);
        const result = (await browser.sdk.ready({ maxWaitMs: 4000 })) as Json;
        assert.equal(result.status, 'ready');
        assert.equal(server.requestsTo('/_dm/v1/session').length, 2);
      });

      it('a rejected request (4xx) is final: later calls answer at once', async () => {
        const server = await collector({ session: 'reject400' });
        const browser = openPage(server.origin);
        browser.sdk.init({ siteKey: SITE_KEY });
        await server.waitFor('/_dm/v1/session');
        await sleep(30);
        const startedAt = performance.now();
        const result = (await browser.sdk.identify()) as Json;
        assert.ok(performance.now() - startedAt < 50, 'no waiting once collection is known to have failed');
        assert.equal(result.status, 'degraded');
        assert.equal(server.requests.length, 1, '4xx is not retried');
      });

      it('a content blocker that makes fetch throw, reject or return junk', async () => {
        const failures: Array<[string, BrowserOptions['fetch']]> = [
          ['throws', () => { throw new TypeError('blocked'); }],
          ['rejects', () => Promise.reject(new TypeError('Failed to fetch'))],
          ['resolves to nothing', () => Promise.resolve(undefined)],
          ['returns invalid JSON', () => Promise.resolve({ ok: true, status: 200, json: () => Promise.reject(new SyntaxError('bad json')) })],
          ['returns a non-object', () => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve('nope') })],
          ['returns no token', () => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ challenge: null }) })],
        ];
        for (const [label, fetchImpl] of failures) {
          const browser = openPage('http://127.0.0.1:9', { fetch: fetchImpl });
          assert.doesNotThrow(() => browser.sdk.init({ siteKey: SITE_KEY }), label);
          await expectDegraded(browser);
        }
        const noFetch = openPage('http://127.0.0.1:9', { fetch: null });
        noFetch.sdk.init({ siteKey: SITE_KEY });
        const startedAt = performance.now();
        await expectDegraded(noFetch);
        assert.ok(performance.now() - startedAt < 50, 'without fetch there is nothing to wait for');
      });

      it('misuse never throws and never hangs', async () => {
        const server = await collector();
        const browser = openPage(server.origin);
        const sdk = browser.sdk;
        for (const bad of [undefined, null, {}, { siteKey: 42 }, { siteKey: '' }, { siteKey: 'short' }, 'dm_pk_string']) {
          assert.doesNotThrow(() => sdk.init(bad));
        }
        assert.equal(browser.fetchCalls.length, 0, 'an invalid site key starts nothing');

        // Before init(): waits for the budget, then degraded.
        const startedAt = performance.now();
        const early = (await sdk.identify({ maxWaitMs: 80 })) as Json;
        assert.ok(performance.now() - startedAt <= 80 + DEADLINE_SLACK_MS);
        assert.deepEqual({ status: early.status, eventToken: early.eventToken, sealedToken: early.sealedToken }, { status: 'degraded', eventToken: null, sealedToken: null });

        // A call made before init() is answered as soon as a later init() completes.
        const waiting = sdk.ready({ maxWaitMs: 3000 }) as Promise<Json>;
        sdk.init({ siteKey: SITE_KEY });
        sdk.init({ siteKey: SITE_KEY });
        sdk.init({ siteKey: 'dm_pk_another_site_key' });
        assert.equal((await waiting).status, 'ready');
        assert.equal(server.requestsTo('/_dm/v1/session').length, 1, 'init() is idempotent');
        assert.equal(server.bodiesTo('/_dm/v1/session')[0]!.site_key, SITE_KEY);

        // Odd budgets fall back to sane ones.
        for (const maxWaitMs of [Number.NaN, -5, Number.POSITIVE_INFINITY, '100', null]) {
          const result = (await sdk.identify({ maxWaitMs, action: { not: 'a string' } })) as Json;
          assert.equal(result.status, 'ready');
        }
        assert.equal(((await sdk.ready(null)) as Json).status, 'ready');
        assert.equal(((await sdk.identify(42)) as Json).status, 'ready');
      });

      it('an unhandled rejection inside a vm context is observable (control for the check above)', () => {
        const out = execFileSync(
          process.execPath,
          [
            '-e',
            `const vm = require('node:vm'); let seen = 0;
             process.on('unhandledRejection', () => { seen++; });
             vm.runInContext('Promise.reject(new Error("control"))', vm.createContext({}));
             setTimeout(() => console.log(seen), 20);`,
          ],
          { encoding: 'utf8' },
        );
        assert.equal(out.trim(), '1');
      });
    });
  });

  // -----------------------------------------------------------------------------
  describe('outside a browser', () => {
    it('the ES module loads and answers without a window (server-side rendering)', () => {
      const out = execFileSync(
        process.execPath,
        [
          '--experimental-strip-types',
          '--no-warnings',
          '--input-type=module',
          '-e',
          `import * as sdk from ${JSON.stringify(join(SDK_SRC_DIR, 'index.ts'))};
           sdk.init({ siteKey: 'dm_pk_test_server_side' });
           const started = performance.now();
           const result = await sdk.identify({ action: 'checkout' });
           console.log(JSON.stringify({ result, token: sdk.getEventToken(), fast: performance.now() - started < 50, api: Object.keys(sdk).sort() }));`,
        ],
        { encoding: 'utf8' },
      );
      const parsed = JSON.parse(out) as Json;
      assert.deepEqual(parsed.api, ['getEventToken', 'identify', 'init', 'ready', 'version']);
      assert.equal(parsed.result.status, 'degraded');
      assert.equal(parsed.result.eventToken, null);
      assert.equal(parsed.result.sealedToken, null);
      assert.equal(parsed.token, null);
      assert.equal(parsed.fast, true);
    });
  });
});

// =================================================================================
// First-party proxy adapters
// =================================================================================

/** What a hostile visitor sends to the merchant's `/_dm/*` route. */
const DOORMAN_COOKIE = `__Host-dm_id=dm_ck_${'cd'.repeat(16)}`;
const HOSTILE_HEADERS: Record<string, string> = {
  'content-type': 'application/json',
  cookie: `session=merchant-session-secret; ${DOORMAN_COOKIE}; cart=42`,
  authorization: 'Bearer merchant-user-token',
  'user-agent': 'Mozilla/5.0 (adapter test)',
  'accept-language': 'en-US',
  'x-doorman-client-ip': FORGED_IP,
  'x-doorman-timestamp': '1700000000',
  'x-doorman-proxy-sig': 'f'.repeat(64),
  'x-doorman-edge-internal': 'guessed-edge-secret',
  'x-doorman-ja4': 'forged-ja4',
};
const SESSION_BODY = JSON.stringify({ site_key: SITE_KEY });
const CORE_SITE = { publicSiteKey: SITE_KEY, workerSigningSecret: WORKER_SECRET };
const PROXY_KEYS = { sitePublicKey: SITE_KEY, workerSigningSecret: WORKER_SECRET };

/** Addresses no visitor can have; assembled so no such literal sits in the source. */
const INTERNAL_ADDRESSES = [
  [10, 0, 0, 5],
  [172, 16, 0, 1],
  [172, 31, 255, 254],
  [192, 168, 1, 5],
  [100, 64, 0, 1],
  [169, 254, 1, 1],
  [127, 0, 0, 1],
  [0, 0, 0, 0],
  [224, 0, 0, 1],
  [255, 255, 255, 255],
].map((octets) => octets.join('.'));

/**
 * The forwarded request must carry a signature the Core accepts, for exactly
 * this visitor address, and nothing the visitor tried to smuggle in.
 */
function assertSignedForward(forwarded: RecordedRequest, expectedIp: string, label: string): void {
  const headers = forwarded.headers;
  const timestamp = String(headers['x-doorman-timestamp']);
  const signature = String(headers['x-doorman-proxy-sig']);
  assert.equal(headers['x-doorman-client-ip'], expectedIp, `${label}: client ip`);
  assert.match(timestamp, /^\d{10}$/, `${label}: unix seconds`);
  assert.ok(Math.abs(Number(timestamp) * 1000 - Date.now()) < 5000, `${label}: fresh timestamp`);

  // Byte for byte what the Core computes, and the formula spelled out.
  assert.equal(signature, signProxyHeaders(WORKER_SECRET, timestamp, expectedIp, SITE_KEY), `${label}: signature`);
  assert.equal(
    signature,
    createHmac('sha256', WORKER_SECRET).update(`${timestamp}.${expectedIp}.${SITE_KEY}`).digest('hex'),
    `${label}: HMAC-SHA256 over timestamp.clientIp.sitePublicKey`,
  );

  // The Core's own verifier, seeing the connection come from the merchant's server.
  const network = resolveClientNetwork({ headers, ip: MERCHANT_SERVER_IP, viaUnixSocket: false }, CORE_SITE, {}, Date.now());
  assert.deepEqual(
    { ip: network.ip, ipSource: network.ipSource, proxySig: network.proxySig, edgeTrusted: network.edgeTrusted },
    { ip: expectedIp, ipSource: 'signed_proxy', proxySig: 'valid', edgeTrusted: false },
    label,
  );
  // With another site's secret the same headers are worthless.
  const other = resolveClientNetwork({ headers, ip: MERCHANT_SERVER_IP, viaUnixSocket: false }, { ...CORE_SITE, workerSigningSecret: 'another-site-secret-000' }, {}, Date.now());
  assert.equal(other.proxySig, 'invalid', label);
  assert.equal(other.ip, MERCHANT_SERVER_IP, label);

  assertCleanForward(forwarded, label);
}

/** Checks that hold for every forwarded request, signed or not. */
function assertCleanForward(forwarded: RecordedRequest, label: string): void {
  const headers = forwarded.headers;
  assert.equal(headers['x-doorman-edge-internal'], undefined, `${label}: edge secret header dropped`);
  assert.equal(headers['x-doorman-ja4'], undefined, `${label}: forged fingerprint dropped`);
  assert.equal(headers.authorization, undefined, `${label}: merchant credentials stay home`);
  assert.equal(headers['x-forwarded-for'], undefined, `${label}: X-Forwarded-For is not passed on`);
  assert.equal(headers.cookie, DOORMAN_COOKIE, `${label}: only the Doorman cookie is forwarded`);
  assert.equal(headers['user-agent'], HOSTILE_HEADERS['user-agent'], label);
  assert.equal(headers['accept-language'], 'en-US', label);
  assert.equal(headers['content-type'], 'application/json', label);
  assert.notEqual(headers['x-doorman-client-ip'], FORGED_IP, `${label}: forged address`);
  assert.notEqual(headers['x-doorman-proxy-sig'], 'f'.repeat(64), `${label}: forged signature`);
}

/** The edge's answer must reach the browser intact: status, body and both cookies. */
async function assertEchoedResponse(response: Response, expectedUrl: string, label: string): Promise<void> {
  assert.equal(response.status, 200, label);
  assert.match(String(response.headers.get('content-type')), /^application\/json/, label);
  assert.equal(response.headers.get('cache-control'), 'no-store', label);
  assert.deepEqual(
    response.headers.getSetCookie(),
    [`__Host-dm_id=dm_ck_${'ab'.repeat(16)}; Secure; HttpOnly; Path=/; SameSite=Lax; Max-Age=34560000`, 'dm_probe=1; Path=/_dm'],
    `${label}: Set-Cookie passes through unchanged`,
  );
  assert.equal(response.headers.get('x-internal-debug'), null, `${label}: unlisted response headers are dropped`);
  assert.deepEqual(await response.json(), { method: 'POST', url: expectedUrl, body: SESSION_BODY }, label);
}

/** Imports generated JavaScript as an ES module. */
async function importSource(code: string): Promise<Json> {
  return (await import(`data:text/javascript;base64,${Buffer.from(code).toString('base64')}`)) as Json;
}

describe('first-party proxy adapters', () => {
  let upstream: TestServer;
  const closers: Array<() => Promise<unknown>> = [];
  const warnings: ProxyWarning[] = [];
  const onWarning = (warning: ProxyWarning): void => void warnings.push(warning);
  const baseConfig = () => ({ sitePublicKey: SITE_KEY, workerSigningSecret: WORKER_SECRET, upstream: upstream.origin, onWarning });

  /** A plain Node server running the Express-style middleware, optionally with `req.ip` set as Express would. */
  async function expressServer(middleware: (req: any, res: any, next: (err?: unknown) => void) => void, options: { ip?: string; parseJsonFirst?: boolean } = {}): Promise<{ origin: string; nextCalls: unknown[] }> {
    const nextCalls: unknown[] = [];
    const server = http.createServer((req, res) => {
      const run = (): void => {
        if (options.ip) (req as Json).ip = options.ip;
        middleware(req, res, (err?: unknown) => {
          nextCalls.push(err);
          res.statusCode = 404;
          res.end('handled by the application');
        });
      };
      if (!options.parseJsonFirst) return run();
      // What express.json() does: drain the stream and leave the parsed body behind.
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        (req as Json).body = chunks.length > 0 ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
        run();
      });
    });
    await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
    closers.push(() => new Promise((done) => { server.closeAllConnections(); server.close(done); }));
    return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, nextCalls };
  }

  const post = (origin: string, extraHeaders: Record<string, string> = {}): Promise<Response> =>
    fetch(`${origin}/_dm/v1/session?x=1`, { method: 'POST', headers: { ...HOSTILE_HEADERS, ...extraHeaders }, body: SESSION_BODY });

  before(async () => {
    upstream = await startEchoUpstream();
  });

  afterEach(async () => {
    upstream.requests.length = 0;
    warnings.length = 0;
    await Promise.all(closers.splice(0).map((close) => close()));
  });

  after(async () => {
    await upstream.close();
  });

  // -----------------------------------------------------------------------------
  describe('visitor address handling', () => {
    it('accepts exactly the addresses node:net accepts, in the form the collector verifies', () => {
      const samples = [
        VISITOR_IP, '0.0.0.0', '255.255.255.255', '1.2.3', '1.2.3.4.5', '256.1.1.1', '01.2.3.4', '1.2.3.04', ' 203.0.113.7 ', '',
        '::', '::1', '2001:db8::7', '2001:DB8:0:0:0:0:0:7', '1:2:3:4:5:6:7:8', '1:2:3:4:5:6:7::', '::2:3:4:5:6:7:8', '1::8',
        '1:2:3:4:5:6:7:8:9', '1:2:3:4:5:6:7', ':::', '1:::2', '::ffff:203.0.113.7', '::ffff:999.0.113.7', '64:ff9b::203.0.113.7',
        '1:2:3:4:5:6:203.0.113.7', '1:2:3:4:5:6:7:203.0.113.7', '203.0.113.7:1', 'fe80::1%eth0', '12345::', 'g::1', '2001:db8::7 ',
        'localhost', '203.0.113.7, 198.51.100.66', '[2001:db8::7]',
      ];
      const alphabet = '0123456789abcdefABCDEF:.:::';
      for (let i = 0; i < 4000; i++) {
        let sample = '';
        const length = 2 + Math.floor(Math.random() * 24);
        for (let j = 0; j < length; j++) sample += alphabet[Math.floor(Math.random() * alphabet.length)];
        samples.push(sample);
      }
      for (const sample of samples) {
        // Zone identifiers are the one thing node accepts that is refused here.
        const expected = sample.includes('%') ? 0 : isIP(sample);
        assert.equal(isIpv4(sample) ? 4 : isIpv6(sample) ? 6 : 0, expected, JSON.stringify(sample));
        const normalized = normalizeClientIp(sample);
        if (normalized !== null) assert.notEqual(isIP(normalized), 0, `${JSON.stringify(sample)} -> ${normalized}`);
      }
      assert.equal(normalizeClientIp(` ${VISITOR_IP} `), VISITOR_IP);
      assert.equal(normalizeClientIp(`::ffff:${VISITOR_IP}`), VISITOR_IP, 'IPv4-mapped IPv6 is sent as IPv4, as the collector normalises it');
      assert.equal(normalizeClientIp(`::FFFF:${VISITOR_IP}`), VISITOR_IP);
      assert.equal(normalizeClientIp('2001:db8::7'), '2001:db8::7');
      for (const bad of [null, undefined, '', 'unknown', `${VISITOR_IP}, ${FORGED_IP}`, `${VISITOR_IP}:443`]) {
        assert.equal(normalizeClientIp(bad), null, String(bad));
      }
    });

    it('signs public addresses and refuses the proxy\'s own neighbourhood', async () => {
      for (const ip of [VISITOR_IP, FORGED_IP, MERCHANT_SERVER_IP, '2001:db8::7', '2a00::1']) assert.equal(isPublicAddress(ip), true, ip);
      const internal = [...INTERNAL_ADDRESSES, '::1', '::', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'febf::1', 'ff02::1'];
      for (const ip of internal) {
        assert.equal(isPublicAddress(ip), false, ip);
        assert.equal(await signClientIp(PROXY_KEYS, ip), null, `${ip} must not be signed`);
        assert.equal(await signClientIp(PROXY_KEYS, `::ffff:${ip}`), null, `mapped ${ip}`);
      }
      const nowMs = 1_800_000_000_123;
      const signed = await signClientIp(PROXY_KEYS, `::ffff:${VISITOR_IP}`, nowMs);
      assert.deepEqual(signed, {
        'X-Doorman-Client-IP': VISITOR_IP,
        'X-Doorman-Timestamp': '1800000000',
        'X-Doorman-Proxy-Sig': signProxyHeaders(WORKER_SECRET, '1800000000', VISITOR_IP, SITE_KEY),
      });
      const v6 = await signClientIp(PROXY_KEYS, '2001:db8::7', nowMs);
      assert.equal(v6!['X-Doorman-Proxy-Sig'], signProxyHeaders(WORKER_SECRET, '1800000000', '2001:db8::7', SITE_KEY));
      const lower = Object.fromEntries(Object.entries(v6!).map(([name, value]) => [name.toLowerCase(), value]));
      assert.equal(resolveClientNetwork({ headers: lower, ip: MERCHANT_SERVER_IP, viaUnixSocket: false }, CORE_SITE, {}, nowMs).proxySig, 'valid');
      // The Core refuses the same headers once they are older than a minute.
      assert.equal(resolveClientNetwork({ headers: lower, ip: MERCHANT_SERVER_IP, viaUnixSocket: false }, CORE_SITE, {}, nowMs + 61_000).proxySig, 'stale');
    });

    it('derives the static proxy token from the signing secret', async () => {
      const token = await deriveProxyToken(WORKER_SECRET, SITE_KEY);
      assert.equal(token, createHmac('sha256', WORKER_SECRET).update(`proxy-token.v1.${SITE_KEY}`).digest('hex'));
      assert.notEqual(token, await deriveProxyToken(WORKER_SECRET, `${SITE_KEY}x`));
    });
  });

  // -----------------------------------------------------------------------------
  describe('runtime handlers', () => {
    it('Cloudflare Worker: signs CF-Connecting-IP, passes other paths through', async () => {
      const passed: string[] = [];
      const worker = createCloudflareWorker({
        upstream: upstream.origin,
        onWarning,
        passThrough: (request) => {
          passed.push(new URL(request.url).pathname);
          return new Response('origin');
        },
      });
      const env = { DOORMAN_SITE_KEY: SITE_KEY, DOORMAN_WORKER_SIGNING_SECRET: WORKER_SECRET };
      const request = (headers: Record<string, string>): Request =>
        new Request('https://shop.example/_dm/v1/session?x=1', { method: 'POST', headers: { ...HOSTILE_HEADERS, host: 'shop.example', ...headers }, body: SESSION_BODY });

      await assertEchoedResponse(await worker.fetch(request({ 'cf-connecting-ip': VISITOR_IP }), env), '/_dm/v1/session?x=1', 'worker');
      assertSignedForward(upstream.requests[0]!, VISITOR_IP, 'worker');
      assert.equal(upstream.requests[0]!.headers['x-forwarded-host'], 'shop.example');
      assert.equal(warnings.length, 0);

      // An X-Forwarded-For a visitor sends is not a source of truth.
      await worker.fetch(request({ 'cf-connecting-ip': VISITOR_IP, 'x-forwarded-for': FORGED_IP, 'x-real-ip': FORGED_IP }), env);
      assertSignedForward(upstream.requests[1]!, VISITOR_IP, 'worker with forged forwarding headers');

      // No platform address (local dev): forwarded, but unsigned.
      await worker.fetch(request({}), env);
      assert.equal(upstream.requests[2]!.headers['x-doorman-proxy-sig'], undefined);
      assert.equal(upstream.requests[2]!.headers['x-doorman-client-ip'], undefined);
      assert.equal(upstream.requests[2]!.headers['x-doorman-timestamp'], undefined);
      assertCleanForward(upstream.requests[2]!, 'worker without an address');
      assert.equal(warnings[0]?.code, 'client_ip_not_signable');

      assert.equal(await (await worker.fetch(new Request('https://shop.example/checkout'), env)).text(), 'origin');
      assert.equal(await (await worker.fetch(new Request('https://shop.example/blog/_dm/v1/session'), env)).text(), 'origin');
      assert.deepEqual(passed, ['/checkout', '/blog/_dm/v1/session']);

      // A Worker deployed without its secret says so instead of forwarding blindly.
      const before = upstream.requests.length;
      const misconfigured = await worker.fetch(request({ 'cf-connecting-ip': VISITOR_IP }), { DOORMAN_SITE_KEY: SITE_KEY });
      assert.equal(misconfigured.status, 500);
      assert.deepEqual(await misconfigured.json(), { error: { code: 'doorman_proxy_misconfigured' } });
      assert.equal(upstream.requests.length, before);

      // Pages middleware: same handler, `next()` for the rest of the site.
      const middleware = createCloudflarePagesMiddleware({ upstream: upstream.origin });
      const viaPages = await middleware({ request: request({ 'cf-connecting-ip': VISITOR_IP }), env, next: async () => new Response('page') });
      assert.equal(viaPages.status, 200);
      assertSignedForward(upstream.requests.at(-1)!, VISITOR_IP, 'pages middleware');
      const other = await middleware({ request: new Request('https://shop.example/'), env, next: async () => new Response('page') });
      assert.equal(await other.text(), 'page');
    });

    it('Next.js route handlers: sign the platform header and demand an explicit address source', async () => {
      assert.throws(() => createNextRouteHandlers(baseConfig()), /clientIpHeader, forwardedForTrustedHops or getClientIp/);
      assert.throws(() => createNextRouteHandlers({ ...baseConfig(), sitePublicKey: '', clientIpHeader: 'x-real-ip' }), /sitePublicKey/);
      assert.throws(() => createNextRouteHandlers({ ...baseConfig(), workerSigningSecret: '', clientIpHeader: 'x-real-ip' }), /workerSigningSecret/);
      assert.throws(() => createNextRouteHandlers({ ...baseConfig(), upstream: 'http://edge.example', clientIpHeader: 'x-real-ip' }), /https/);

      const request = (headers: Record<string, string>, path = '/_dm/v1/session?x=1'): Request =>
        new Request(`https://shop.example${path}`, { method: 'POST', headers: { ...HOSTILE_HEADERS, host: 'shop.example', ...headers }, body: SESSION_BODY });

      const vercel = createNextRouteHandlers({ ...baseConfig(), clientIpHeader: 'x-real-ip' });
      assert.deepEqual(Object.keys(vercel).sort(), ['GET', 'HEAD', 'POST']);
      await assertEchoedResponse(await vercel.POST(request({ 'x-real-ip': VISITOR_IP, 'x-forwarded-for': FORGED_IP })), '/_dm/v1/session?x=1', 'next');
      assertSignedForward(upstream.requests[0]!, VISITOR_IP, 'next (platform header)');

      // Behind one reverse proxy: the last X-Forwarded-For entry counts, the rest is the visitor's word.
      const proxied = createNextRouteHandlers({ ...baseConfig(), forwardedForTrustedHops: 1 });
      await proxied.POST(request({ 'x-forwarded-for': `${FORGED_IP}, ${VISITOR_IP}` }));
      assertSignedForward(upstream.requests[1]!, VISITOR_IP, 'next (forwarded-for, 1 hop)');

      // A base path in front of the route is not forwarded.
      await vercel.POST(request({ 'x-real-ip': `::ffff:${VISITOR_IP}` }, '/shop/_dm/v1/session?x=1'));
      assert.equal(upstream.requests[2]!.url, '/_dm/v1/session?x=1');
      assertSignedForward(upstream.requests[2]!, VISITOR_IP, 'next (IPv4-mapped address)');

      const custom = createNextRouteHandlers({ ...baseConfig(), getClientIp: () => '2001:db8::7' });
      await custom.POST(request({}));
      assertSignedForward(upstream.requests[3]!, '2001:db8::7', 'next (custom resolver, IPv6)');

      const head = await vercel.HEAD(new Request('https://shop.example/_dm/v1/sdk.js', { method: 'HEAD', headers: { 'x-real-ip': VISITOR_IP } }));
      assert.equal(head.status, 200);
      assert.equal(await head.text(), '');
      assert.equal(upstream.requests[4]!.method, 'HEAD');
    });

    it('Express middleware: signs req.ip, leaves other routes alone, works around body parsers', async () => {
      const middleware = createExpressMiddleware(baseConfig());

      const direct = await expressServer(middleware, { ip: VISITOR_IP });
      await assertEchoedResponse(await post(direct.origin, { 'x-forwarded-for': FORGED_IP }), '/_dm/v1/session?x=1', 'express');
      assertSignedForward(upstream.requests[0]!, VISITOR_IP, 'express (req.ip)');
      assert.match(String(upstream.requests[0]!.headers['x-forwarded-host']), /^127\.0\.0\.1:\d+$/);

      const other = await fetch(`${direct.origin}/checkout`);
      assert.equal(other.status, 404);
      assert.equal(await other.text(), 'handled by the application');
      assert.deepEqual(direct.nextCalls, [undefined], 'next() is called without an error');
      assert.equal(upstream.requests.length, 1);

      // Mounted after a JSON body parser: the parsed body is re-serialised.
      const parsed = await expressServer(middleware, { ip: `::ffff:${VISITOR_IP}`, parseJsonFirst: true });
      await assertEchoedResponse(await post(parsed.origin), '/_dm/v1/session?x=1', 'express after a body parser');
      assertSignedForward(upstream.requests[1]!, VISITOR_IP, 'express (IPv4-mapped req.ip)');

      // Plain Connect: the socket address is loopback here, so nothing is signed.
      const loopback = await expressServer(middleware);
      const unsigned = await post(loopback.origin, { 'x-forwarded-for': VISITOR_IP, 'x-real-ip': VISITOR_IP });
      assert.equal(unsigned.status, 200);
      assert.equal(upstream.requests[2]!.headers['x-doorman-proxy-sig'], undefined, 'forwarding headers from the visitor are never trusted by default');
      assert.equal(upstream.requests[2]!.headers['x-doorman-client-ip'], undefined);
      assertCleanForward(upstream.requests[2]!, 'express unsigned');
      assert.equal(warnings.at(-1)?.code, 'client_ip_not_signable');

      // Explicit opt-in to one trusted hop.
      const hop = await expressServer(createExpressMiddleware({ ...baseConfig(), forwardedForTrustedHops: 1 }));
      await post(hop.origin, { 'x-forwarded-for': `${FORGED_IP}, ${VISITOR_IP}` });
      assertSignedForward(upstream.requests[3]!, VISITOR_IP, 'express (forwarded-for, 1 hop)');
    });

    it('Fastify plugin: signs request.ip, keeps its raw-body parser to itself', async () => {
      const app = Fastify({ trustProxy: '127.0.0.1' });
      closers.push(() => app.close());
      await app.register(doormanFastifyPlugin, baseConfig());
      app.post('/api/echo', async (request) => ({ parsed: request.body }));
      const origin = await app.listen({ host: '127.0.0.1', port: 0 });

      // The load balancer (loopback here) is trusted: its entry counts, the visitor's does not.
      await assertEchoedResponse(await post(origin, { 'x-forwarded-for': `${FORGED_IP}, ${VISITOR_IP}` }), '/_dm/v1/session?x=1', 'fastify');
      assertSignedForward(upstream.requests[0]!, VISITOR_IP, 'fastify (request.ip)');

      const api = await fetch(`${origin}/api/echo`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"a":1}' });
      assert.deepEqual(await api.json(), { parsed: { a: 1 } }, 'JSON parsing of the application is untouched');

      const get = await fetch(`${origin}/_dm/v1/sdk.js`, { headers: { 'x-forwarded-for': VISITOR_IP } });
      assert.equal(get.status, 200);
      assert.equal(upstream.requests[1]!.method, 'GET');
      const head = await fetch(`${origin}/_dm/v1/sdk.js`, { method: 'HEAD' });
      assert.equal(head.status, 200);
      assert.equal(upstream.requests[2]!.method, 'HEAD');

      // Without trustProxy the same header is ignored and the loopback peer is not signed.
      const strict = Fastify();
      closers.push(() => strict.close());
      await strict.register(doormanFastifyPlugin, baseConfig());
      const strictOrigin = await strict.listen({ host: '127.0.0.1', port: 0 });
      await post(strictOrigin, { 'x-forwarded-for': VISITOR_IP });
      assert.equal(upstream.requests[3]!.headers['x-doorman-proxy-sig'], undefined);
      assertCleanForward(upstream.requests[3]!, 'fastify unsigned');
    });

    it('refuses anything that is not a plain collector request', async () => {
      const { origin } = await expressServer(createExpressMiddleware(baseConfig()), { ip: VISITOR_IP });
      const raw = (method: string, path: string, body?: string): Promise<{ status: number; body: string }> =>
        new Promise((done, fail) => {
          const url = new URL(origin);
          const request = http.request({ host: url.hostname, port: url.port, method, path }, (res) => {
            let data = '';
            res.on('data', (chunk) => (data += chunk));
            res.on('end', () => done({ status: res.statusCode ?? 0, body: data }));
          });
          request.on('error', fail);
          request.end(body);
        });

      for (const path of ['/_dm/../v1/decide', '/_dm/%2e%2e/v1/decide', '/_dm/v1/../../v1/decide', '/_dm/..%2fv1/decide?x=/_dm/', '/_dm/\\..\\v1']) {
        const escaped = await raw('POST', path, SESSION_BODY);
        if (escaped.status === 200) {
          // The parser may keep an odd segment literal; then it must still be under /_dm/.
          assert.ok(upstream.requests.at(-1)!.url.startsWith('/_dm/'), `${path} left the collector prefix`);
        } else {
          assert.equal(escaped.status, 404, path);
        }
      }
      assert.ok(upstream.requests.every((request) => request.url.startsWith('/_dm/')), 'nothing outside /_dm/ ever reaches the edge');
      const forwardedBefore = upstream.requests.length;

      for (const method of ['PUT', 'DELETE', 'PATCH', 'OPTIONS']) {
        // node's client only frames a body for methods that normally carry one.
        const refused = await raw(method, '/_dm/v1/session', method === 'PUT' || method === 'PATCH' ? SESSION_BODY : undefined);
        assert.equal(refused.status, 405, method);
        assert.deepEqual(JSON.parse(refused.body), { error: { code: 'method_not_allowed' } });
      }
      const large = await raw('POST', '/_dm/v1/telemetry', 'x'.repeat(256 * 1024 + 1));
      assert.equal(large.status, 413);
      assert.equal(upstream.requests.length, forwardedBefore, 'refused requests are not forwarded');
    });

    it('turns an unreachable edge into a 502 without throwing into the application', async () => {
      const dead = await startServer(() => undefined);
      await dead.close();
      const config = { ...baseConfig(), upstream: dead.origin, timeoutMs: 300 };

      const viaExpress = await expressServer(createExpressMiddleware(config), { ip: VISITOR_IP });
      const response = await post(viaExpress.origin);
      assert.equal(response.status, 502);
      assert.equal(response.headers.get('cache-control'), 'no-store');
      assert.deepEqual(await response.json(), { error: { code: 'doorman_upstream_unavailable' } });
      assert.deepEqual(viaExpress.nextCalls, [], 'the error is not handed to the application');
      assert.equal(warnings.at(-1)?.code, 'upstream_unavailable');

      const next = createNextRouteHandlers({ ...config, clientIpHeader: 'x-real-ip' });
      const viaNext = await next.POST(new Request('https://shop.example/_dm/v1/session', { method: 'POST', headers: { 'x-real-ip': VISITOR_IP }, body: SESSION_BODY }));
      assert.equal(viaNext.status, 502);

      // A hanging edge is cut off at the configured budget.
      const hanging = await startServer(() => undefined);
      closers.push(() => hanging.close());
      const slow = createCloudflareWorker({ ...config, upstream: hanging.origin, timeoutMs: 150 });
      const startedAt = performance.now();
      const timedOut = await slow.fetch(new Request('https://shop.example/_dm/v1/session', { method: 'POST', headers: { 'cf-connecting-ip': VISITOR_IP }, body: SESSION_BODY }), {});
      assert.equal(timedOut.status, 502);
      assert.ok(performance.now() - startedAt < 1000);

      // A warning callback that throws does not break the request either.
      const noisy = createNextRouteHandlers({ ...config, clientIpHeader: 'x-real-ip', onWarning: () => { throw new Error('observer failed'); } });
      assert.equal((await noisy.GET(new Request('https://shop.example/_dm/v1/sdk.js'))).status, 502);
    });

    it('gzips the SDK on the last hop for Node servers', async () => {
      const sdkUpstream = await startServer((_request, res) => {
        res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'public, max-age=3600', etag: '"sdk-v1"' });
        res.end(bundle);
      });
      closers.push(() => sdkUpstream.close());
      const { origin } = await expressServer(createExpressMiddleware({ ...baseConfig(), upstream: sdkUpstream.origin }), { ip: VISITOR_IP });
      const url = new URL(`${origin}/_dm/v1/sdk.js`);
      const raw = await new Promise<{ headers: http.IncomingHttpHeaders; body: Buffer }>((done, fail) => {
        http
          .get({ host: url.hostname, port: url.port, path: url.pathname, headers: { 'accept-encoding': 'gzip, br' } }, (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (chunk: Buffer) => chunks.push(chunk));
            res.on('end', () => done({ headers: res.headers, body: Buffer.concat(chunks) }));
          })
          .on('error', fail);
      });
      assert.equal(raw.headers['content-encoding'], 'gzip');
      assert.equal(raw.headers.vary, 'Accept-Encoding');
      assert.equal(raw.headers.etag, '"sdk-v1"');
      assert.equal(raw.headers['cache-control'], 'public, max-age=3600');
      assert.ok(raw.body.length < GZIP_LIMIT_BYTES, `${raw.body.length} bytes on the wire`);
      assert.equal(gunzipSync(raw.body).toString('utf8'), bundle, 'the SRI hash still matches after decompression');
    });
  });

  // -----------------------------------------------------------------------------
  describe('copy-paste snippets', () => {
    const snippetOptions = () => ({ sitePublicKey: SITE_KEY, upstream: upstream.origin });

    before(() => {
      process.env.DOORMAN_WORKER_SIGNING_SECRET = WORKER_SECRET;
    });

    after(() => {
      delete process.env.DOORMAN_WORKER_SIGNING_SECRET;
    });

    it('Cloudflare Worker snippet runs as pasted and signs like the Core expects', async () => {
      const code = renderCloudflareWorkerSnippet(snippetOptions());
      assert.doesNotMatch(code, /\bimport\b|\brequire\b/, 'nothing to install');
      const worker = (await importSource(code)).default as { fetch(request: Request, env: Json): Promise<Response> };
      const response = await worker.fetch(
        new Request('https://shop.example/_dm/v1/session?x=1', { method: 'POST', headers: { ...HOSTILE_HEADERS, host: 'shop.example', 'cf-connecting-ip': VISITOR_IP, 'x-forwarded-for': FORGED_IP }, body: SESSION_BODY }),
        { DOORMAN_WORKER_SIGNING_SECRET: WORKER_SECRET },
      );
      await assertEchoedResponse(response, '/_dm/v1/session?x=1', 'worker snippet');
      assertSignedForward(upstream.requests[0]!, VISITOR_IP, 'worker snippet');

      const refused = await worker.fetch(new Request('https://shop.example/_dm/v1/session', { method: 'DELETE' }), {});
      assert.equal(refused.status, 405);
      const local = await worker.fetch(new Request('https://shop.example/_dm/v1/session', { method: 'POST', headers: HOSTILE_HEADERS, body: SESSION_BODY }), { DOORMAN_WORKER_SIGNING_SECRET: WORKER_SECRET });
      assert.equal(local.status, 200);
      assert.equal(upstream.requests[1]!.headers['x-doorman-proxy-sig'], undefined, 'no visitor address, no signature');
      assertCleanForward(upstream.requests[1]!, 'worker snippet unsigned');
    });

    it('Next.js snippet is strict TypeScript, lives in app/%5Fdm and signs like the Core expects', async () => {
      const code = renderNextSnippet({ ...snippetOptions(), clientIp: { header: 'x-real-ip' } });
      assert.match(code, /^\/\/ app\/%5Fdm\/\[\.\.\.path\]\/route\.ts\n/, 'underscore folders are private in the App Router');
      assert.match(code, /export const dynamic = "force-dynamic";/);

      // Type-check it the way a strict Next.js project would.
      const scratch = mkdtempSync(join(tmpdir(), 'doorman-next-snippet-'));
      try {
        writeFileSync(join(scratch, 'route.ts'), code);
        execFileSync(
          process.execPath,
          [
            join(REPO_DIR, 'node_modules', 'typescript', 'bin', 'tsc'),
            '--noEmit', '--strict', '--target', 'es2022', '--module', 'esnext', '--moduleResolution', 'bundler',
            '--lib', 'es2022,dom,dom.iterable', '--types', 'node', '--typeRoots', join(REPO_DIR, 'node_modules', '@types'),
            '--skipLibCheck', join(scratch, 'route.ts'),
          ],
          { stdio: 'pipe', encoding: 'utf8' },
        );
      } catch (err) {
        assert.fail(`the Next.js snippet does not type-check:\n${(err as Json).stdout ?? err}`);
      } finally {
        rmSync(scratch, { recursive: true, force: true });
      }

      const strip = (nodeModule as Json).stripTypeScriptTypes as (source: string) => string;
      const route = await importSource(strip(code));
      assert.deepEqual(Object.keys(route).sort(), ['GET', 'HEAD', 'POST', 'dynamic']);
      const request = (headers: Record<string, string>): Request =>
        new Request('https://shop.example/_dm/v1/session?x=1', { method: 'POST', headers: { ...HOSTILE_HEADERS, host: 'shop.example', ...headers }, body: SESSION_BODY });
      await assertEchoedResponse(await route.POST(request({ 'x-real-ip': VISITOR_IP, 'x-forwarded-for': FORGED_IP })), '/_dm/v1/session?x=1', 'next snippet');
      assertSignedForward(upstream.requests[0]!, VISITOR_IP, 'next snippet');

      const hops = await importSource(strip(renderNextSnippet({ ...snippetOptions(), clientIp: { forwardedForTrustedHops: 2 } })));
      await hops.POST(request({ 'x-forwarded-for': `${FORGED_IP}, ${VISITOR_IP}, ${MERCHANT_SERVER_IP}` }));
      assertSignedForward(upstream.requests[1]!, VISITOR_IP, 'next snippet (2 trusted hops)');
    });

    it('Express snippet runs as pasted, before or after a body parser', async () => {
      const code = renderExpressSnippet(snippetOptions());
      const { doormanProxy } = await importSource(code);
      const direct = await expressServer(doormanProxy, { ip: VISITOR_IP });
      await assertEchoedResponse(await post(direct.origin, { 'x-forwarded-for': FORGED_IP }), '/_dm/v1/session?x=1', 'express snippet');
      assertSignedForward(upstream.requests[0]!, VISITOR_IP, 'express snippet');
      assert.equal((await fetch(`${direct.origin}/checkout`)).status, 404, 'other routes go to next()');
      assert.equal((await fetch(`${direct.origin}/_dm/v1/session`, { method: 'DELETE' })).status, 405);

      const parsed = await expressServer(doormanProxy, { ip: VISITOR_IP, parseJsonFirst: true });
      await assertEchoedResponse(await post(parsed.origin), '/_dm/v1/session?x=1', 'express snippet after a body parser');

      const commonjs = renderExpressSnippet({ ...snippetOptions(), moduleFormat: 'commonjs' });
      assert.doesNotThrow(() => new vm.Script(commonjs));
      assert.match(commonjs, /require\("node:crypto"\)/);
      assert.match(commonjs, /module\.exports = \{ doormanProxy \};/);
      assert.doesNotMatch(commonjs, /^export |^import /m);
    });

    it('Fastify snippet runs as pasted', async () => {
      const { doormanProxy } = await importSource(renderFastifySnippet(snippetOptions()));
      const app = Fastify({ trustProxy: '127.0.0.1' });
      closers.push(() => app.close());
      await app.register(doormanProxy);
      app.post('/api/echo', async (request) => ({ parsed: request.body }));
      const origin = await app.listen({ host: '127.0.0.1', port: 0 });
      await assertEchoedResponse(await post(origin, { 'x-forwarded-for': `${FORGED_IP}, ${VISITOR_IP}` }), '/_dm/v1/session?x=1', 'fastify snippet');
      assertSignedForward(upstream.requests[0]!, VISITOR_IP, 'fastify snippet');
      const api = await fetch(`${origin}/api/echo`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"a":1}' });
      assert.deepEqual(await api.json(), { parsed: { a: 1 } });
      assert.equal((await fetch(`${origin}/_dm/v1/sdk.js`)).status, 200);
      assert.doesNotThrow(() => new vm.Script(renderFastifySnippet({ ...snippetOptions(), moduleFormat: 'commonjs' })));
    });

    it('Nginx and Caddy configs route /_dm/ with the shared token and strip what visitors send', async () => {
      const token = await deriveProxyToken(WORKER_SECRET, SITE_KEY);
      const nginx = renderNginxConfig({ sitePublicKey: SITE_KEY, proxyToken: token });
      assert.match(nginx, /^location \^~ \/_dm\/ \{$/m);
      assert.match(nginx, /^ {4}proxy_pass https:\/\/edge\.checkoutdoorman\.com;$/m, 'no URI part: the path is passed unchanged');
      assert.match(nginx, /proxy_ssl_server_name on;/);
      assert.match(nginx, /proxy_set_header Host edge\.checkoutdoorman\.com;/);
      assert.match(nginx, /proxy_set_header X-Doorman-Client-IP \$remote_addr;/);
      assert.ok(nginx.includes(`proxy_set_header X-Doorman-Site-Key "${SITE_KEY}";`));
      assert.ok(nginx.includes(`proxy_set_header X-Doorman-Proxy-Token "${token}";`));
      for (const header of ['X-Doorman-Proxy-Sig', 'X-Doorman-Timestamp', 'X-Doorman-Edge-Internal', 'X-Doorman-JA4', 'X-Forwarded-For', 'Authorization']) {
        assert.ok(nginx.includes(`proxy_set_header ${header} "";`), `nginx clears ${header}`);
      }
      assert.match(nginx, /proxy_set_header Cookie \$doorman_cookie;/);
      assert.equal(nginx.split('{').length, nginx.split('}').length, 'balanced braces');
      // Every directive line ends properly.
      for (const line of nginx.split('\n').map((text) => text.trim()).filter((text) => text !== '' && !text.startsWith('#'))) {
        assert.match(line, /[;{}]$/, line);
      }

      const caddy = renderCaddyConfig({ sitePublicKey: SITE_KEY });
      assert.match(caddy, /^handle_path \/_dm\/\* \{$/m);
      assert.match(caddy, /^\trewrite \* \/_dm\{uri\}$/m, 'handle_path strips the prefix; it is put back');
      assert.match(caddy, /^\treverse_proxy https:\/\/edge\.checkoutdoorman\.com \{$/m);
      assert.match(caddy, /header_up X-Doorman-Client-IP \{client_ip\}/);
      assert.ok(caddy.includes(`header_up X-Doorman-Site-Key "${SITE_KEY}"`));
      assert.ok(caddy.includes('header_up X-Doorman-Proxy-Token "{$DOORMAN_PROXY_TOKEN}"'), 'the token comes from the environment by default');
      for (const header of ['X-Doorman-Proxy-Sig', 'X-Doorman-Timestamp', 'X-Doorman-Edge-Internal', 'X-Forwarded-For', 'Authorization']) {
        assert.ok(caddy.includes(`header_up -${header}`), `caddy deletes ${header}`);
      }
      assert.equal(caddy.split('{').length, caddy.split('}').length, 'balanced braces');
      assert.ok(renderCaddyConfig({ sitePublicKey: SITE_KEY, proxyToken: token }).includes(`header_up X-Doorman-Proxy-Token "${token}"`));

      // The cookie filter both configs embed keeps only the Doorman cookie.
      const caddyFilter = /header_up Cookie "(.+)" "\$1"/.exec(caddy)![1]!;
      const nginxFilter = /\$http_cookie ~ "(.+)"\) \{/.exec(nginx)![1]!;
      const cookieCases: Array<[string, string]> = [
        [`session=secret; ${DOORMAN_COOKIE}; cart=42`, DOORMAN_COOKIE],
        [DOORMAN_COOKIE, DOORMAN_COOKIE],
        ['session=secret; cart=42', ''],
        [`x__Host-dm_id=evil; ${DOORMAN_COOKIE}`, DOORMAN_COOKIE],
        ['', ''],
      ];
      for (const [header, expected] of cookieCases) {
        assert.equal(header.replace(new RegExp(caddyFilter), '$1'), expected, `caddy: ${header}`);
        assert.equal(new RegExp(nginxFilter).exec(header)?.[1] ?? '', expected, `nginx: ${header}`);
      }
    });

    it('never embeds the signing secret and rejects values that could inject code or config', async () => {
      const token = await deriveProxyToken(WORKER_SECRET, SITE_KEY);
      const all = integrationSnippets({ sitePublicKey: SITE_KEY, proxyToken: token, sdkIntegrity: `sha384-${'A'.repeat(64)}` });
      assert.deepEqual(all.map((snippet) => snippet.id), ['script-tag', 'cloudflare-worker', 'nextjs', 'express', 'fastify', 'nginx', 'caddy']);
      assert.deepEqual(integrationSnippets({ sitePublicKey: SITE_KEY }).map((snippet) => snippet.id), ['script-tag', 'cloudflare-worker', 'nextjs', 'express', 'fastify', 'caddy'], 'no Nginx entry without a token to put in it');
      for (const snippet of all) {
        assert.ok(snippet.code.includes(SITE_KEY), `${snippet.id} names the site`);
        assert.ok(!snippet.code.includes(WORKER_SECRET), `${snippet.id} must not contain the signing secret`);
        assert.ok(snippet.title && snippet.filename && snippet.secretHint, snippet.id);
        if (snippet.id !== 'script-tag') assert.ok(snippet.code.includes('edge.checkoutdoorman.com'), `${snippet.id} targets the edge`);
      }
      assert.equal(all.find((snippet) => snippet.id === 'nextjs')!.filename, 'app/%5Fdm/[...path]/route.ts');
      assert.equal(
        renderScriptTag({ sitePublicKey: SITE_KEY, sdkIntegrity: `sha384-${'A'.repeat(64)}` }),
        `<script src="/_dm/v1/sdk.js" data-site-key="${SITE_KEY}" integrity="sha384-${'A'.repeat(64)}" async></script>\n`,
      );
      assert.equal(renderScriptTag({ sitePublicKey: SITE_KEY }), `<script src="/_dm/v1/sdk.js" data-site-key="${SITE_KEY}" async></script>\n`);

      const hostileKeys = ['dm_pk_"; process.exit(1); //', 'dm_pk_x";\n}\nlocation / {', 'dm_pk_<script>', 'short', '', 'dm_pk_with space'];
      for (const sitePublicKey of hostileKeys) {
        for (const render of [renderCloudflareWorkerSnippet, renderNextSnippet, renderExpressSnippet, renderFastifySnippet, renderCaddyConfig, renderScriptTag]) {
          assert.throws(() => render({ sitePublicKey }), TypeError, `${render.name}(${JSON.stringify(sitePublicKey)})`);
        }
        assert.throws(() => renderNginxConfig({ sitePublicKey, proxyToken: token }), TypeError);
      }
      assert.throws(() => renderNginxConfig({ sitePublicKey: SITE_KEY, proxyToken: 'tok"; return 200 "x' }), TypeError);
      assert.throws(() => renderNginxConfig({ sitePublicKey: SITE_KEY } as never), TypeError);
      assert.throws(() => renderCaddyConfig({ sitePublicKey: SITE_KEY, proxyToken: 'tok"\n}\nrespond "x' }), TypeError);
      assert.throws(() => renderCloudflareWorkerSnippet({ sitePublicKey: SITE_KEY, secretEnvVar: 'x; fetch("//evil")' }), TypeError);
      assert.throws(() => renderCloudflareWorkerSnippet({ sitePublicKey: SITE_KEY, upstream: 'https://edge.example/path' }), TypeError);
      assert.throws(() => renderCloudflareWorkerSnippet({ sitePublicKey: SITE_KEY, upstream: 'http://edge.example' }), TypeError);
      assert.throws(() => renderNextSnippet({ sitePublicKey: SITE_KEY, clientIp: { header: 'X-Real-IP") || ("' } }), TypeError);
      assert.throws(() => renderNextSnippet({ sitePublicKey: SITE_KEY, clientIp: { forwardedForTrustedHops: 0 } }), TypeError);
      assert.throws(() => renderScriptTag({ sitePublicKey: SITE_KEY, sdkIntegrity: '"><script>' }), TypeError);
    });
  });
});

// =================================================================================
// Optional: the whole chain against the real Core API
// =================================================================================

const databaseUrl = process.env.TEST_DATABASE_URL || process.env.DATABASE_URL;

describe(
  'browser SDK -> Fastify adapter -> Core API',
  { skip: databaseUrl ? false : 'set TEST_DATABASE_URL to run against PostgreSQL 17' },
  () => {
    const schema = `doorman_sdk_test_${randomBytes(6).toString('hex')}`;
    const secretKey = `dm_sk_test_${randomBytes(16).toString('hex')}`;
    let admin: Pool;
    let pool: Pool;
    let core: DoormanServer;
    let coreUrl = '';
    let merchantOrigin = '';
    let merchant: ReturnType<typeof Fastify>;
    const browsers: SyntheticBrowser[] = [];

    /** One page view through the merchant's first-party route. */
    async function pageView(options: Partial<BrowserOptions> = {}): Promise<{ result: Json; row: Json }> {
      const browser = createSyntheticBrowser({ origin: merchantOrigin, ...options });
      browsers.push(browser);
      browser.run(bundle);
      browser.sdk.init({ siteKey: SITE_KEY, endpoint: '/_dm' });
      const result = (await browser.sdk.identify({ action: 'checkout', maxWaitMs: 5000 })) as Json;
      assert.equal(result.status, 'ready', 'the real collector accepted both waves');
      const { rows } = await pool.query(
        `SELECT host(client_ip) AS client_ip, completeness, collision_tier, privacy_browser_family, gpu_class,
                challenge_id, challenge_passed, intl_timezone, cookie_id, sealed_token_issued
         FROM browser_sessions WHERE session_token = $1`,
        [result.eventToken],
      );
      return { result, row: rows[0] as Json };
    }

    async function verifyIntegration(eventToken: string): Promise<Json> {
      const response = await fetch(`${coreUrl}/v1/verify-integration`, {
        method: 'POST',
        headers: { authorization: `Bearer ${secretKey}`, 'content-type': 'application/json' },
        body: JSON.stringify({ event_token: eventToken, first_party_path: '/_dm/v1/session' }),
      });
      assert.equal(response.status, 200);
      return (await response.json()) as Json;
    }

    const check = (report: Json, id: string): Json => report.checks.find((item: Json) => item.id === id) as Json;

    before(async () => {
      if (bundle === '') bundle = readFileSync(join(DIST_DIR, 'sdk.js'), 'utf8');
      admin = createPool({ connectionString: databaseUrl, max: 2 });
      await admin.query(`CREATE SCHEMA ${schema}`);
      pool = createPool({ connectionString: databaseUrl, options: `-c search_path=${schema}`, application_name: schema });
      await runMigrations(pool);
      // One challenge, so that repeated page views answer the same one.
      await pool.query(`UPDATE picasso_challenges SET active = (challenge_id = 'pc_v1_01')`);
      const workspace = await pool.query<{ id: string }>(`INSERT INTO workspaces (name, slug) VALUES ('Sdk Test', $1) RETURNING id`, [`ws-${schema}`]);
      const site = await pool.query<{ id: string }>(
        `INSERT INTO sites (workspace_id, name, domain, public_site_key, worker_signing_secret, default_mode)
         VALUES ($1, 'Shop', 'shop.example', $2, $3, 'enforce') RETURNING id`,
        [workspace.rows[0]!.id, SITE_KEY, WORKER_SECRET],
      );
      await pool.query(`INSERT INTO api_keys (site_id, name, key_prefix, key_sha256) VALUES ($1, 'test', $2, $3)`, [
        site.rows[0]!.id,
        secretKey.slice(0, 18),
        createHash('sha256').update(secretKey).digest(),
      ]);

      core = await createDoormanServer({ pool, ipReader: null, masterKey: 'ab'.repeat(32), logger: { level: 'error' }, outbox: { enabled: false } });
      coreUrl = (await core.listen({ host: '127.0.0.1', port: 0 })).find((address) => address.startsWith('http://'))!;

      // The merchant's server: its load balancer (loopback here) is trusted to name the visitor.
      merchant = Fastify({ trustProxy: '127.0.0.1' });
      await merchant.register(doormanFastifyPlugin, { sitePublicKey: SITE_KEY, workerSigningSecret: WORKER_SECRET, upstream: coreUrl });
      merchantOrigin = await merchant.listen({ host: '127.0.0.1', port: 0 });
    });

    after(async () => {
      for (const browser of browsers) browser.dispose();
      await merchant?.close();
      await core?.close();
      await pool?.end();
      if (admin) {
        await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
        await admin.end();
      }
    });

    it('a page view lands in the collector with the visitor address, signed by the adapter', async () => {
      const { result, row } = await pageView({ forwardedFor: VISITOR_IP });
      assert.equal(result.sealedToken.length, SEALED_TOKEN_LENGTH);
      assert.equal(row.client_ip, VISITOR_IP, 'the collector files the session under the visitor, not the proxy');
      assert.equal(row.completeness, 'complete');
      assert.equal(row.collision_tier, 'TIER_DEDICATED_DESKTOP');
      assert.equal(row.privacy_browser_family, 'standard');
      assert.match(row.gpu_class, /^nvidia:/);
      assert.equal(row.challenge_id, 'pc_v1_01');
      assert.equal(row.intl_timezone, Intl.DateTimeFormat().resolvedOptions().timeZone);
      assert.match(row.cookie_id, /^dm_ck_[0-9a-f]{32}$/);
      assert.equal(row.sealed_token_issued, true);

      const report = await verifyIntegration(result.eventToken);
      assert.equal(report.session_found, true);
      assert.deepEqual(
        Object.fromEntries(report.checks.map((item: Json) => [item.id, item.code])),
        {
          api_key: 'API_KEY_VALID',
          first_party_path: 'COLLECTOR_FIRST_PARTY',
          cookie: 'COOKIE_OK',
          client_ip: 'CLIENT_IP_SIGNED_BY_PROXY',
          proxy_signature: 'PROXY_SIGNATURE_VALID',
        },
      );
      assert.equal(report.ok, true);
      assert.equal(report.signals.client_ip_source, 'signed_proxy');
      assert.equal(report.signals.hardware_telemetry, 'complete');
    });

    it('a visitor cannot choose their address by sending Doorman or forwarding headers', async () => {
      const forged = createSyntheticBrowser({
        origin: merchantOrigin,
        forwardedFor: `${FORGED_IP}, ${VISITOR_IP}`,
        fetch: (url, init) =>
          fetch(new URL(url, merchantOrigin), {
            method: init.method,
            body: init.body,
            headers: {
              ...init.headers,
              'x-forwarded-for': `${FORGED_IP}, ${VISITOR_IP}`,
              'x-doorman-client-ip': FORGED_IP,
              'x-doorman-timestamp': String(Math.floor(Date.now() / 1000)),
              'x-doorman-proxy-sig': 'f'.repeat(64),
            },
          }),
      });
      browsers.push(forged);
      forged.run(bundle);
      forged.sdk.init({ siteKey: SITE_KEY });
      await forged.sdk.ready({ maxWaitMs: 5000 });
      const token = forged.sdk.getEventToken() as string;
      assert.match(token, /^ev_[0-9a-f]{32}$/);
      const { rows } = await pool.query(`SELECT host(client_ip) AS client_ip FROM browser_sessions WHERE session_token = $1`, [token]);
      assert.equal(rows[0]!.client_ip, VISITOR_IP);
    });

    it('the same device answers the challenge identically, so the collector comes to trust it', async () => {
      // Three matching observations promote the answer; from then on it is verified.
      const verdicts: unknown[] = [];
      for (let view = 0; view < 5; view++) verdicts.push((await pageView({ forwardedFor: VISITOR_IP })).row.challenge_passed);
      assert.equal(verdicts.at(-1), true, `challenge verdicts over consecutive page views: ${JSON.stringify(verdicts)}`);
      assert.ok(!verdicts.includes(false), 'an honest device never fails its own answer');
      const { rows } = await pool.query(`SELECT response_hash, obs_count, trusted FROM picasso_reference_hashes WHERE challenge_id = 'pc_v1_01'`);
      assert.equal(rows.length, 1, 'every page view produced the same hash');
      assert.match(rows[0]!.response_hash, /^[0-9a-f]{64}$/);
      assert.equal(rows[0]!.trusted, true);

      // A different render (another GPU's output) does not match the trusted answer.
      const other = await pageView({ forwardedFor: VISITOR_IP, canvasNoise: true });
      assert.equal(other.row.challenge_passed, false);
    });

    it('without a visitor address the adapter does not sign, and the verifier says so', async () => {
      // No load balancer header: the adapter only sees its loopback peer.
      const { result, row } = await pageView();
      assert.notEqual(row.client_ip, VISITOR_IP);
      const report = await verifyIntegration(result.eventToken);
      assert.equal(check(report, 'proxy_signature').code, 'PROXY_SIGNATURE_ABSENT');
      assert.equal(check(report, 'client_ip').code, 'PROXY_IP_SELF_LINK', 'the Core flags the proxy address instead of trusting it');
      assert.equal(report.ok, false);
    });
  },
);

// =================================================================================
// Optional: the bundle in a real headless browser
// =================================================================================

const browserBin = process.env.DOORMAN_SDK_BROWSER_BIN;

describe(
  'in a real headless browser',
  { skip: browserBin ? false : 'set DOORMAN_SDK_BROWSER_BIN to a Chromium binary to compile the shaders for real' },
  () => {
    const PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Doorman SDK check</title>
<script>
  window.__problems = [];
  addEventListener('error', (event) => __problems.push('error: ' + event.message));
  addEventListener('unhandledrejection', (event) => __problems.push('rejection: ' + event.reason));
  document.addEventListener('securitypolicyviolation', (event) => __problems.push('csp: ' + event.violatedDirective));
  for (const level of ['log', 'info', 'warn', 'error', 'debug']) {
    const original = console[level];
    console[level] = (...args) => { __problems.push('console.' + level + ': ' + args.join(' ')); original.apply(console, args); };
  }
</script>
<script src="/_dm/v1/sdk.js" data-site-key="${SITE_KEY}" async></script></head>
<body><form><input name="cardnumber" autocomplete="cc-number"></form>
<script>
(async () => {
  while (!window.CheckoutDoorman) await new Promise((resolve) => setTimeout(resolve, 5));
  const first = await CheckoutDoorman.identify({ action: 'checkout' });
  const settled = await CheckoutDoorman.ready({ maxWaitMs: 5000 });
  await fetch('/report', { method: 'POST', body: JSON.stringify({
    first, settled, problems: window.__problems,
    frames: document.getElementsByTagName('iframe').length,
    fetchIsNative: /\\{\\s*\\[native code\\]\\s*\\}/.test(Function.prototype.toString.call(window.fetch)),
    canvasIsNative: /\\[native code\\]/.test(Function.prototype.toString.call(HTMLCanvasElement.prototype.toDataURL)),
  }) });
})();
</script></body></html>`;

    /** Serves the page and the SDK, and proxies /_dm/* to the collector stand-in through the Express adapter. */
    async function runInBrowser(variant: string): Promise<{ report: Json; collector: CollectorStandIn }> {
      const collector = await startCollector({ challenge: CHALLENGES[variant]! });
      const proxy = createExpressMiddleware({ sitePublicKey: SITE_KEY, workerSigningSecret: WORKER_SECRET, upstream: collector.origin });
      let deliver: (report: Json) => void = () => undefined;
      const reported = new Promise<Json>((done) => (deliver = done));
      const site = http.createServer((req, res) => {
        if (req.url === '/') return void res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(PAGE);
        if (req.url === '/_dm/v1/sdk.js') return void res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8' }).end(bundle);
        if (req.url === '/report') {
          let body = '';
          req.on('data', (chunk) => (body += chunk));
          req.on('end', () => {
            res.writeHead(204).end();
            deliver(JSON.parse(body) as Json);
          });
          return;
        }
        proxy(req as never, res as never, () => void res.writeHead(404).end());
      });
      await new Promise<void>((done) => site.listen(0, '127.0.0.1', done));
      const profile = mkdtempSync(join(tmpdir(), 'doorman-sdk-browser-'));
      const child = spawn(
        browserBin!,
        ['--headless=new', '--no-sandbox', '--enable-unsafe-swiftshader', '--use-angle=swiftshader', `--user-data-dir=${profile}`, '--remote-debugging-port=0', `http://127.0.0.1:${(site.address() as AddressInfo).port}/`],
        { stdio: 'ignore' },
      );
      try {
        const report = await Promise.race([
          reported,
          sleep(25_000).then(() => {
            throw new Error('the browser did not report back within 25 s');
          }),
        ]);
        return { report, collector };
      } finally {
        child.kill('SIGKILL');
        site.closeAllConnections();
        await new Promise((done) => site.close(done));
        await collector.close();
        rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    }

    before(() => {
      if (bundle === '') bundle = readFileSync(join(DIST_DIR, 'sdk.js'), 'utf8');
    });

    for (const variant of Object.keys(CHALLENGES)) {
      it(`compiles and renders ${variant}, quietly`, { timeout: 40_000 }, async () => {
        const { report, collector } = await runInBrowser(variant);
        assert.deepEqual(report.problems, [], 'no page error, CSP violation or console output');
        assert.deepEqual(collector.problems, [], 'every request satisfied the collector schema');
        assert.equal(report.settled.status, 'ready');
        assert.match(report.settled.eventToken, /^ev_[0-9a-f]{32}$/);
        assert.ok(verifySealedToken(report.settled.sealedToken, collector.aeadKey));
        assert.equal(report.frames, 0, 'the probe frame is gone');
        assert.equal(report.fetchIsNative, true, 'fetch is untouched');
        assert.equal(report.canvasIsNative, true, 'canvas is untouched');

        const body = collector.bodiesTo('/_dm/v1/telemetry')[0]!;
        assert.match(body.challenge_response_hash, /^[0-9a-f]{64}$/, 'the shader compiled and the picture was read back');
        assert.equal(body.completeness, 'complete');
        assert.ok(body.telemetry.gpuRenderer.length > 0);
        assert.equal(body.telemetry.canvasWebglMismatch, false, 'an unmodified browser returns exact read-backs');
        assert.notEqual(body.telemetry.workerMismatch, true);
        assert.notEqual(body.telemetry.oopifViewportMismatch, true);
        assert.match(body.telemetry.intlTimezone, /^[A-Za-z_]+(\/[A-Za-z_+-]+)*$/);
        assert.ok(['x86_64', 'arm64'].includes(body.telemetry.wasmCpuArch));
        // The first identify() respects its deadline whatever the machine's speed.
        assert.ok(report.first.elapsedMs <= DEFAULT_MAX_WAIT_MS + DEADLINE_SLACK_MS);
      });
    }
  },
);

// =================================================================================
// Repository hygiene of everything this track ships
// =================================================================================

describe('shipped files', () => {
  it('carry no tracker ids, no draft markers and no addresses outside the documentation ranges', () => {
    const roots = ['packages/sdk-browser', 'packages/adapters', 'tests/sdk'].map((dir) => join(REPO_DIR, dir));
    const files: string[] = [];
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        const path = join(dir, name);
        if (statSync(path).isDirectory()) walk(path);
        else files.push(path);
      }
    };
    roots.forEach(walk);
    assert.ok(files.length >= 15, 'the walk found the sources');

    const trackerId = new RegExp(`\\b${'FD'}-\\d+`);
    const draftMarker = new RegExp(`\\b(?:${['TO' + 'DO', 'TB' + 'D', 'FIX' + 'ME', 'XX' + 'X'].join('|')})\\b`);
    // Dotted quads, except the tail of a longer number run and product versions ("Chrome/1.2.3.4").
    const ipv4 = /(?<![A-Za-z]\/|[\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])/g;
    const documentation = /^(?:192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/;
    // Loopback, the unspecified address and the broadcast address are not anyone's address.
    const neutral = new Set(['127.0.0.1', '0.0.0.0', '255.255.255.255']);
    for (const file of files) {
      const text = readFileSync(file, 'utf8');
      assert.doesNotMatch(text, trackerId, file);
      assert.doesNotMatch(text, draftMarker, file);
      for (const address of text.match(ipv4) ?? []) {
        const plausible = address.split('.').every((octet) => Number(octet) <= 255);
        // Version-like strings and deliberately invalid samples are not addresses.
        if (!plausible || /^(?:\d\.){3}\d$/.test(address) || /^0?1\.2\.3\./.test(address) || address.startsWith('256.') || address.startsWith('999.')) continue;
        assert.ok(documentation.test(address) || neutral.has(address), `${file}: ${address}`);
      }
    }
    assert.ok(existsSync(join(REPO_DIR, 'packages', 'adapters', 'src', 'index.ts')));
  });
});
