import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  DISPOSABLE_DOMAINS,
  SEALED_TOKEN_LENGTH,
  analyzeEmail,
  classifyHardwareTelemetry,
  computePreemptiveRefundEv,
  decideAction,
  deriveSiteAeadKey,
  evaluatePicassoAnswer,
  localeToRegion,
  mintSealedToken,
  normalizeCardholderHash,
  timezoneToCountry,
  verifySealedToken,
} from '../../packages/core/src/engine/index.ts';
import type {
  DecisionContext,
  DecisionContextInput,
  DoormanAction,
  DoormanVerdict,
  GraphEdgeExplanation,
  HardwareTaxonomyResult,
  HardwareTelemetryInput,
  PaymentRail,
  PreemptiveRefundEvInput,
  SealedTokenPayload,
} from '../../packages/core/src/engine/index.ts';

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

type IpInfo = NonNullable<DecisionContextInput['ipInfo']>;

const NOW = 1_796_990_000_000;
const DAY_MS = 86_400_000;

const chromeWindowsUa = (version: string): string =>
  `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${version} Safari/537.36`;
const edgeWindowsUa = (version: string): string => `${chromeWindowsUa(version)} Edg/${version}`;
const CHROME_MAC_UA =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36';
const SAFARI_MAC_UA =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15';
const IPHONE_UA =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Mobile/15E148 Safari/604.1';
const ANDROID_UA =
  'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Mobile Safari/537.36';
const CHROMEOS_UA =
  'Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36';
const LINUX_UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36';

const RTX_4070 = 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 (0x00002786) Direct3D11 vs_5_0 ps_5_0, D3D11)';
const APPLE_M3 = 'ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)';

function desktopTelemetry(overrides: Partial<HardwareTelemetryInput> = {}): HardwareTelemetryInput {
  return {
    userAgent: chromeWindowsUa('156.0.0.0'),
    platform: 'Win32',
    gpuVendor: 'Google Inc. (NVIDIA)',
    gpuRenderer: RTX_4070,
    deviceMemoryGb: 8,
    hardwareConcurrency: 16,
    screenWidth: 2560,
    screenHeight: 1440,
    devicePixelRatio: 1,
    colorDepth: 24,
    intlTimezone: 'America/Chicago',
    intlLocale: 'en-US',
    languages: ['en-US', 'en'],
    maxTouchPoints: 0,
    audioHash: 'audio_7f3a',
    fontVectorHash: 'fonts_c41d',
    fpuHash: 'fpu_02be',
    wasmCpuArch: 'x86_64',
    ...overrides,
  };
}

const CLEAN_DESKTOP = classifyHardwareTelemetry(desktopTelemetry());
const IPHONE = classifyHardwareTelemetry({
  userAgent: IPHONE_UA,
  platform: 'iPhone',
  gpuVendor: 'Apple Inc.',
  gpuRenderer: 'Apple GPU',
  maxTouchPoints: 5,
  intlTimezone: 'America/Chicago',
  intlLocale: 'en-US',
});
/** Antidetect profile: spoofed surfaces disagree with each other. */
const ANTIDETECT = classifyHardwareTelemetry(
  desktopTelemetry({ workerMismatch: true, oopifViewportMismatch: true, canvasWebglMismatch: true }),
);

function ipInfo(overrides: Partial<IpInfo> = {}): IpInfo {
  return {
    ip: '203.0.113.10',
    country: 'US',
    asn: 64500,
    isHosting: false,
    isVpn: false,
    isProxy: false,
    isTor: false,
    isRelay: false,
    isMobileCgnat: false,
    isCorroborationEligibleSubnet: true,
    ...overrides,
  };
}

const RESIDENTIAL_IP = ipInfo();
const DATACENTER_PROXY_IP = ipInfo({ ip: '198.51.100.23', country: 'DE', asn: 64501, isHosting: true, isProxy: true, isCorroborationEligibleSubnet: false });
const VPN_IP = ipInfo({ ip: '198.51.100.77', country: 'NL', asn: 64502, isVpn: true, isCorroborationEligibleSubnet: false });

/** A complete, clean session of an unverified customer on a residential connection. */
function ctx(overrides: Partial<DecisionContext> = {}): DecisionContext {
  return {
    siteId: '0b0e8f0a-2d0c-4b3e-9a51-6f2f6a8f6c11',
    action: 'checkout',
    mode: 'enforce',
    holdoutPct: 0,
    holdoutSeedKey: 'acct_1:promo',
    nowMs: NOW,
    sessionCompleteness: 'complete',
    cookieId: 'dm_ck_0123456789abcdef0123456789abcdef',
    picassoPassed: true,
    taxonomy: CLEAN_DESKTOP,
    ipInfo: RESIDENTIAL_IP,
    accountId: 'acct_1',
    accountCreatedAtMs: NOW - 30 * DAY_MS,
    pageOpenedAtMs: NOW - 200_000,
    rail: 'stripe',
    ...overrides,
  };
}

/** What a merchant backend sends when the collector script never ran. */
function noDataCtx(overrides: Partial<DecisionContext> = {}): DecisionContext {
  return ctx({ sessionCompleteness: 'no_data', cookieId: null, picassoPassed: null, taxonomy: null, pageOpenedAtMs: null, ...overrides });
}

function poisonEdge(strength: 'hard' | 'soft'): GraphEdgeExplanation {
  return {
    targetAccountId: 'acct_ring_7',
    entityType: strength === 'hard' ? 'psp_card_fingerprint' : 'fp_stable_hw',
    entityKeyPreview: strength === 'hard' ? 'fp_9c1e…' : 'dm_fphw_4b7a…',
    minHops: 1,
    pathStrength: strength,
    viaLinkTypes: [strength === 'hard' ? 'psp_card_fingerprint' : 'fp_stable_hw'],
    bindingSource: 'server_signed',
    hasPoison: true,
    poisonStrength: strength,
    poisonCategory: 'fraud_dispute',
  };
}

const PAYMENT_ACTIONS: DoormanAction[] = ['checkout', 'card_save', 'atu_enable', 'atu_charge', 'refund_request'];
const INCENTIVE_ACTIONS: DoormanAction[] = ['promo_apply', 'bonus_claim', 'trial_claim', 'credit_grant'];
const ALL_RAILS: PaymentRail[] = ['stripe', 'paddle', 'paypal', 'crypto', 'bank_transfer', 'other'];

const verdictOf = (overrides: Partial<DecisionContext>): DoormanVerdict => decideAction(ctx(overrides)).computedVerdict;

/** Lowest per-call time over several rounds, in microseconds: robust against a busy machine. */
function bestMicrosPerCall(rounds: number, iterations: number, fn: (i: number) => unknown): number {
  let best = Number.POSITIVE_INFINITY;
  let sink = 0;
  for (let round = 0; round < rounds; round++) {
    const start = process.hrtime.bigint();
    for (let i = 0; i < iterations; i++) {
      if (fn(i) !== undefined) sink++;
    }
    const micros = Number(process.hrtime.bigint() - start) / 1000 / iterations;
    if (micros < best) best = micros;
  }
  assert.ok(sink > 0);
  return best;
}

// ---------------------------------------------------------------------------
// Hardware taxonomy
// ---------------------------------------------------------------------------

describe('classifyHardwareTelemetry', () => {
  it('classifies software, virtual and remote renderers as high collision', () => {
    const renderers = [
      'ANGLE (Microsoft, Microsoft Basic Render Driver (0x0000008C) Direct3D11 vs_5_0 ps_5_0, D3D11)',
      'ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)',
      'Google SwiftShader',
      'llvmpipe (LLVM 15.0.7, 256 bits)',
      'Gallium 0.4 on softpipe',
      'ANGLE (VMware, VMware SVGA 3D (0x00000405) Direct3D11 vs_5_0 ps_5_0, D3D11)',
      'VirtualBox Graphics Adapter',
      'Parallels Display Adapter (WDDM)',
      'Red Hat VirtIO GPU DOD controller',
      'Mesa OffScreen',
    ];
    for (const gpuRenderer of renderers) {
      const result = classifyHardwareTelemetry(desktopTelemetry({ gpuRenderer, gpuVendor: 'Google Inc.' }));
      assert.equal(result.collisionTier, 'TIER_HIGH_COLLISION', gpuRenderer);
      assert.equal(result.isSoftwareOrVirtualGpu, true, gpuRenderer);
      assert.match(result.gpuClass, /^software:/, gpuRenderer);
    }
  });

  it('classifies Apple Silicon, iOS, Android and ChromeOS as high collision', () => {
    const m3 = classifyHardwareTelemetry(
      desktopTelemetry({ userAgent: CHROME_MAC_UA, platform: 'MacIntel', gpuVendor: 'Google Inc. (Apple)', gpuRenderer: APPLE_M3, wasmCpuArch: 'arm64' }),
    );
    assert.equal(m3.collisionTier, 'TIER_HIGH_COLLISION');
    assert.equal(m3.uaOs, 'macos');
    assert.equal(m3.isMobileOrStockApple, true);
    assert.equal(m3.gpuClass, 'apple:m3:macos');

    for (const chip of ['Apple M1', 'Apple M2 Pro', 'Apple M4 Max']) {
      const result = classifyHardwareTelemetry(
        desktopTelemetry({ userAgent: CHROME_MAC_UA, platform: 'MacIntel', gpuVendor: 'Apple', gpuRenderer: `ANGLE (Apple, ${chip}, OpenGL 4.1)` }),
      );
      assert.equal(result.collisionTier, 'TIER_HIGH_COLLISION', chip);
    }

    assert.equal(IPHONE.collisionTier, 'TIER_HIGH_COLLISION');
    assert.equal(IPHONE.uaOs, 'ios');
    assert.equal(IPHONE.isMobileOrStockApple, true);

    // iPadOS asks for desktop sites with a Macintosh user agent.
    const ipad = classifyHardwareTelemetry({ userAgent: SAFARI_MAC_UA, platform: 'MacIntel', gpuVendor: 'Apple Inc.', gpuRenderer: 'Apple GPU', maxTouchPoints: 5 });
    assert.equal(ipad.uaOs, 'ios');
    assert.equal(ipad.collisionTier, 'TIER_HIGH_COLLISION');

    const android = classifyHardwareTelemetry({ userAgent: ANDROID_UA, gpuVendor: 'Qualcomm', gpuRenderer: 'Adreno (TM) 740', maxTouchPoints: 5 });
    assert.equal(android.uaOs, 'android');
    assert.equal(android.collisionTier, 'TIER_HIGH_COLLISION');

    const chromeos = classifyHardwareTelemetry({ userAgent: CHROMEOS_UA, gpuVendor: 'Google Inc. (Intel)', gpuRenderer: 'ANGLE (Intel, Mesa Intel(R) UHD Graphics 600 (GLK 2), OpenGL ES 3.2)' });
    assert.equal(chromeos.uaOs, 'chromeos');
    assert.equal(chromeos.collisionTier, 'TIER_HIGH_COLLISION');
  });

  it('classifies privacy browsers as high collision even on a discrete GPU', () => {
    const brave = classifyHardwareTelemetry(desktopTelemetry({ braveDetected: true }));
    assert.equal(brave.privacyBrowserFamily, 'brave');
    assert.equal(brave.collisionTier, 'TIER_HIGH_COLLISION');

    const safari26 = classifyHardwareTelemetry(
      desktopTelemetry({ userAgent: SAFARI_MAC_UA, platform: 'MacIntel', gpuVendor: 'Apple Inc.', gpuRenderer: 'Apple GPU', safariAfpDetected: true }),
    );
    assert.equal(safari26.privacyBrowserFamily, 'safari_afp');
    assert.equal(safari26.collisionTier, 'TIER_HIGH_COLLISION');

    const firefoxRfp = classifyHardwareTelemetry(desktopTelemetry({ firefoxRfpDetected: true }));
    assert.equal(firefoxRfp.privacyBrowserFamily, 'firefox_rfp');
    assert.equal(firefoxRfp.collisionTier, 'TIER_HIGH_COLLISION');
  });

  it('classifies a specific desktop GPU in a standard browser as dedicated desktop', () => {
    assert.equal(CLEAN_DESKTOP.collisionTier, 'TIER_DEDICATED_DESKTOP');
    assert.equal(CLEAN_DESKTOP.privacyBrowserFamily, 'standard');
    assert.equal(CLEAN_DESKTOP.uaOs, 'windows');
    assert.equal(CLEAN_DESKTOP.gpuClass, 'nvidia:geforce-rtx-4070:windows');
    assert.equal(CLEAN_DESKTOP.isSoftwareOrVirtualGpu, false);
    assert.equal(CLEAN_DESKTOP.isMobileOrStockApple, false);

    const cases: Array<[string, string, string]> = [
      [LINUX_UA, 'ANGLE (AMD, AMD Radeon RX 6700 XT (radeonsi, navi22, LLVM 15.0.7, DRM 3.49, 6.2.0), OpenGL 4.6)', 'amd:radeon-rx-6700-xt:linux'],
      [chromeWindowsUa('156.0.0.0'), 'ANGLE (Intel, Intel(R) Arc(TM) A770 Graphics (0x000056A0) Direct3D11 vs_5_0 ps_5_0, D3D11)', 'intel:arc-a770-graphics:windows'],
      [chromeWindowsUa('156.0.0.0'), 'ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x000046A6) Direct3D11 vs_5_0 ps_5_0, D3D11)', 'intel:iris-xe-graphics:windows'],
      [CHROME_MAC_UA, 'ANGLE (ATI Technologies Inc., AMD Radeon Pro 5500M OpenGL Engine, OpenGL 4.1)', 'amd:radeon-pro-5500m:macos'],
    ];
    for (const [userAgent, gpuRenderer, gpuClass] of cases) {
      // The vendor string stays "Google Inc. (NVIDIA)": the renderer decides.
      const result = classifyHardwareTelemetry(desktopTelemetry({ userAgent, gpuRenderer }));
      assert.equal(result.collisionTier, 'TIER_DEDICATED_DESKTOP', gpuRenderer);
      assert.equal(result.gpuClass, gpuClass);
    }
  });

  it('returns UNKNOWN when the GPU is missing or only a coarse bucket', () => {
    assert.equal(classifyHardwareTelemetry({ userAgent: chromeWindowsUa('156.0.0.0') }).collisionTier, 'UNKNOWN');
    const bucketed = classifyHardwareTelemetry(
      desktopTelemetry({ gpuRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce GTX 980 Direct3D11 vs_5_0 ps_5_0), or similar' }),
    );
    assert.equal(bucketed.collisionTier, 'UNKNOWN');
  });

  it('keeps fpStableHw across browser upgrades while fpExact changes', () => {
    const v156 = classifyHardwareTelemetry(desktopTelemetry({ userAgent: chromeWindowsUa('156.0.0.0') }));
    const v157 = classifyHardwareTelemetry(desktopTelemetry({ userAgent: chromeWindowsUa('157.0.7421.93') }));
    const v158 = classifyHardwareTelemetry(desktopTelemetry({ userAgent: chromeWindowsUa('158.0.0.0') }));
    assert.match(v156.fpStableHw, /^dm_fphw_[0-9a-f]{24}$/);
    assert.match(v156.fpExact, /^dm_fpx_[0-9a-f]{24}$/);
    assert.equal(v156.fpStableHw, v157.fpStableHw);
    assert.equal(v156.fpStableHw, v158.fpStableHw);
    assert.notEqual(v156.fpExact, v158.fpExact);

    const edge156 = classifyHardwareTelemetry(desktopTelemetry({ userAgent: edgeWindowsUa('156.0.0.0') }));
    const edge158 = classifyHardwareTelemetry(desktopTelemetry({ userAgent: edgeWindowsUa('158.0.0.0') }));
    assert.equal(edge156.fpStableHw, edge158.fpStableHw);
  });

  it('is deterministic and sensitive to every hardware component', () => {
    assert.deepEqual(classifyHardwareTelemetry(desktopTelemetry()), classifyHardwareTelemetry(desktopTelemetry()));
    const base = CLEAN_DESKTOP.fpStableHw;
    const variants: Array<Partial<HardwareTelemetryInput>> = [
      { gpuRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4080 (0x00002704) Direct3D11 vs_5_0 ps_5_0, D3D11)' },
      { screenWidth: 3840, screenHeight: 2160 },
      { devicePixelRatio: 1.5 },
      { colorDepth: 30 },
      { hardwareConcurrency: 8 },
      { deviceMemoryGb: 4 },
      { intlTimezone: 'Europe/Berlin' },
      { intlLocale: 'de-DE' },
      { audioHash: 'audio_0000' },
      { fontVectorHash: 'fonts_0000' },
      { wasmCpuArch: 'arm64' },
      { userAgent: LINUX_UA },
    ];
    for (const variant of variants) {
      assert.notEqual(classifyHardwareTelemetry(desktopTelemetry(variant)).fpStableHw, base, JSON.stringify(variant));
    }
    // Integrity probes describe the session, not the hardware.
    assert.equal(classifyHardwareTelemetry(desktopTelemetry({ webdriver: true, cdpDetected: true })).fpStableHw, base);
    assert.equal(classifyHardwareTelemetry(desktopTelemetry({ webdriver: true })).fpExact, CLEAN_DESKTOP.fpExact);
  });

  it('carries the integrity probes and the device region', () => {
    const result = classifyHardwareTelemetry(desktopTelemetry({ webdriver: true, intlTimezone: 'Asia/Kolkata', intlLocale: 'en-IN' }));
    assert.equal(result.probes.webdriver, true);
    assert.equal(result.probes.cdpDetected, false);
    assert.equal(result.timezoneCountry, 'IN');
    assert.equal(result.localeRegion, 'IN');
  });

  it('maps timezones and locales to countries', () => {
    const zones: Array<[string, string | null]> = [
      ['Asia/Kolkata', 'IN'],
      ['Asia/Calcutta', 'IN'],
      ['Europe/Istanbul', 'TR'],
      ['America/Sao_Paulo', 'BR'],
      ['America/Argentina/Buenos_Aires', 'AR'],
      ['America/Indiana/Indianapolis', 'US'],
      ['Australia/Sydney', 'AU'],
      ['UTC', null],
      ['Etc/GMT+3', null],
    ];
    for (const [zone, country] of zones) assert.equal(timezoneToCountry(zone), country, zone);
    assert.equal(timezoneToCountry(undefined), null);
    assert.equal(localeToRegion('pt-BR'), 'BR');
    assert.equal(localeToRegion('zh-Hant-TW'), 'TW');
    assert.equal(localeToRegion('en'), null);
    assert.equal(localeToRegion(null), null);
  });
});

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

describe('analyzeEmail', () => {
  it('canonicalizes Gmail dots, plus tags and the googlemail alias', () => {
    const tagged = analyzeEmail('  U.S.E.R+promo@Gmail.com ');
    const plain = analyzeEmail('user@gmail.com');
    assert.equal(tagged.canonicalEmail, 'user@gmail.com');
    assert.equal(tagged.canonicalHash, plain.canonicalHash);
    assert.match(tagged.canonicalHash, /^[0-9a-f]{64}$/);
    assert.equal(tagged.rawDomain, 'gmail.com');

    const alias = analyzeEmail('u.ser+x@googlemail.com');
    assert.equal(alias.rawDomain, 'googlemail.com');
    assert.equal(alias.canonicalHash, plain.canonicalHash);
  });

  it('strips plus tags, but not dots, on other plus-addressing providers', () => {
    for (const domain of ['outlook.com', 'hotmail.com', 'live.com', 'icloud.com', 'proton.me', 'protonmail.com', 'fastmail.com', 'yahoo.com']) {
      assert.equal(analyzeEmail(`first.last+trial2@${domain}`).canonicalEmail, `first.last@${domain}`, domain);
    }
    // Unknown providers may treat the tag as part of a distinct mailbox.
    assert.equal(analyzeEmail('first.last+x@example.com').canonicalEmail, 'first.last+x@example.com');
  });

  it('flags disposable domains from a list of at least 250', () => {
    assert.ok(DISPOSABLE_DOMAINS.size >= 250, `only ${DISPOSABLE_DOMAINS.size} domains`);
    const burners = ['mailinator.com', 'catchmail.io', 'tempmail.com', 'guerrillamail.com', '10minutemail.com', 'yopmail.com', 'sharklasers.com', 'trashmail.com', 'getnada.com', 'maildrop.cc', 'dispostable.com'];
    for (const domain of burners) {
      const result = analyzeEmail(`someone@${domain}`);
      assert.equal(result.isDisposableDomain, true, domain);
      assert.equal(result.isPrivacyRelayDomain, false, domain);
    }
    assert.equal(analyzeEmail('someone@inbox.mailinator.com').isDisposableDomain, true);
    for (const domain of ['gmail.com', 'outlook.com', 'example.com', 'notmailinator.example']) {
      assert.equal(analyzeEmail(`someone@${domain}`).isDisposableDomain, false, domain);
    }
  });

  it('treats vendor privacy relays as legitimate, never as disposable', () => {
    for (const address of ['k7dq2x9w4n@privaterelay.appleid.com', 'quiet-otter-71@duck.com', 'a8f3k2m9x@mozmail.com']) {
      const result = analyzeEmail(address);
      assert.equal(result.isPrivacyRelayDomain, true, address);
      assert.equal(result.isDisposableDomain, false, address);
      assert.equal(result.isGeneratedPattern, false, address);
    }
  });

  it('detects generated local parts without flagging ordinary names', () => {
    for (const address of ['kieutue20054536@outlook.com', 'derrian9317051990@hotmail.com', 'x7k2m9qp4z@example.org', 'xkcdqwrtz@example.org']) {
      assert.equal(analyzeEmail(address).isGeneratedPattern, true, address);
    }
    for (const address of ['jane.doe@example.com', 'maria.gonzalez1987@yahoo.com', 'j.smith42@gmail.com', 'schwarzkopf@example.org', 'schmidts@example.org', '13800138000@example.net']) {
      assert.equal(analyzeEmail(address).isGeneratedPattern, false, address);
    }
  });

  it('never throws on malformed input', () => {
    for (const input of ['', 'no-at-sign', '@example.com', 'user@', '   ']) {
      const result = analyzeEmail(input);
      assert.equal(result.rawDomain, '');
      assert.equal(result.isDisposableDomain, false);
      assert.equal(result.isGeneratedPattern, false);
    }
  });
});

describe('normalizeCardholderHash', () => {
  it('ignores diacritics, punctuation, case, spacing, honorifics and token order', () => {
    const reference = normalizeCardholderHash('JOSE ONEIL');
    assert.match(reference, /^ch_[0-9a-f]{24}$/);
    for (const name of ["José  O'Neil", 'oneil, jose', 'Mr. Jose Oneil', '  JOSE\tONEIL  ']) {
      assert.equal(normalizeCardholderHash(name), reference, name);
    }
    assert.notEqual(normalizeCardholderHash('JOSE ONEILL'), reference);
    assert.equal(normalizeCardholderHash('Łukasz Müller'), normalizeCardholderHash('LUKASZ MULLER'));
  });

  it('returns an empty string for a blank name and separates salts', () => {
    assert.equal(normalizeCardholderHash(''), '');
    assert.equal(normalizeCardholderHash('  .,-  '), '');
    assert.notEqual(normalizeCardholderHash('Jose Oneil', 'site_a'), normalizeCardholderHash('Jose Oneil', 'site_b'));
    assert.equal(normalizeCardholderHash('Jose Oneil', 'site_a'), normalizeCardholderHash('ONEIL JOSE', 'site_a'));
  });
});

// ---------------------------------------------------------------------------
// Picasso
// ---------------------------------------------------------------------------

describe('evaluatePicassoAnswer', () => {
  const trusted = new Set(['h_good_1', 'h_good_2']);

  it('fails a missing response without recording it', () => {
    for (const responseHash of [null, undefined, '']) {
      assert.deepEqual(evaluatePicassoAnswer({ responseHash, trustedHashesForGpuAndChallenge: trusted, totalTrustedCountForPair: 2 }), {
        passed: false,
        shouldRecordObservation: false,
        reason: 'PICASSO_MISSING_RESPONSE',
      });
    }
  });

  it('never fails an unknown GPU during the learning phase', () => {
    assert.deepEqual(evaluatePicassoAnswer({ responseHash: 'h_new', trustedHashesForGpuAndChallenge: new Set(), totalTrustedCountForPair: 0 }), {
      passed: null,
      shouldRecordObservation: true,
    });
  });

  it('passes a trusted hash and fails an untrusted one', () => {
    assert.deepEqual(evaluatePicassoAnswer({ responseHash: 'h_good_2', trustedHashesForGpuAndChallenge: trusted, totalTrustedCountForPair: 2 }), {
      passed: true,
      shouldRecordObservation: true,
    });
    assert.deepEqual(evaluatePicassoAnswer({ responseHash: 'h_forged', trustedHashesForGpuAndChallenge: trusted, totalTrustedCountForPair: 2 }), {
      passed: false,
      shouldRecordObservation: true,
      reason: 'PICASSO_HASH_MISMATCH',
    });
  });
});

// ---------------------------------------------------------------------------
// Sealed token
// ---------------------------------------------------------------------------

describe('sealed token', () => {
  const key = deriveSiteAeadKey('dm_sk_test_0f6f1d0c5a6e4b7f');

  function payload(overrides: Partial<SealedTokenPayload> = {}): SealedTokenPayload {
    return {
      v: 1,
      siteId: '0b0e8f0a-2d0c-4b3e-9a51-6f2f6a8f6c11',
      sessionToken: 'ev_0123456789abcdef0123456789abcdef',
      cookieId: 'dm_ck_0123456789abcdef0123456789abcdef',
      fastAllow: true,
      envClean: true,
      graphClean: true,
      collisionTier: 'TIER_DEDICATED_DESKTOP',
      issuedAtMs: NOW,
      expMs: NOW + 120_000,
      ...overrides,
    };
  }

  it('derives a stable 32-byte key per secret', () => {
    assert.equal(key.length, 32);
    assert.deepEqual(deriveSiteAeadKey('dm_sk_test_0f6f1d0c5a6e4b7f'), key);
    assert.notDeepEqual(deriveSiteAeadKey('dm_sk_test_other'), key);
    assert.throws(() => deriveSiteAeadKey(''), TypeError);
  });

  it('always emits exactly 230 characters and round-trips every payload', () => {
    const payloads: SealedTokenPayload[] = [
      payload(),
      payload({ fastAllow: false, envClean: false, graphClean: false }),
      payload({ cookieId: null }),
      payload({ cookieId: '' }),
      payload({ cookieId: 'c' }),
      payload({ cookieId: 'x'.repeat(55) }),
      payload({ siteId: 's', sessionToken: 't', cookieId: null, collisionTier: 'UNKNOWN' }),
      payload({ collisionTier: 'TIER_HIGH_COLLISION', fastAllow: false }),
      payload({ sessionToken: 'ev_ünïcödé_λ', cookieId: 'dm_ck_✓' }),
      payload({ issuedAtMs: 0, expMs: NOW + 1 }),
    ];
    assert.equal(SEALED_TOKEN_LENGTH, 230);
    for (const p of payloads) {
      const token = mintSealedToken(p, key);
      assert.equal(token.length, 230, JSON.stringify(p));
      assert.match(token, /^[A-Za-z0-9_-]{230}$/);
      assert.deepEqual(verifySealedToken(token, key, NOW), p);
    }
  });

  it('never repeats a token for the same payload', () => {
    const tokens = new Set<string>();
    for (let i = 0; i < 2000; i++) tokens.add(mintSealedToken(payload(), key));
    assert.equal(tokens.size, 2000);
  });

  it('refuses to mint a payload that cannot fit the fixed size', () => {
    assert.throws(() => mintSealedToken(payload({ cookieId: 'x'.repeat(200) }), key), RangeError);
    assert.throws(() => mintSealedToken(payload({ expMs: NOW + 0.5 }), key), RangeError);
    assert.throws(() => mintSealedToken(payload(), key.subarray(0, 16)), RangeError);
  });

  it('rejects any tampering', () => {
    const token = mintSealedToken(payload({ fastAllow: false }), key);
    for (let position = 0; position < token.length; position++) {
      const replacement = token[position] === 'A' ? 'B' : 'A';
      const tampered = token.slice(0, position) + replacement + token.slice(position + 1);
      assert.equal(verifySealedToken(tampered, key, NOW), null, `position ${position}`);
    }
    assert.equal(verifySealedToken(token.slice(0, -1), key, NOW), null);
    assert.equal(verifySealedToken(`${token}A`, key, NOW), null);
    assert.equal(verifySealedToken('', key, NOW), null);
    assert.equal(verifySealedToken('!'.repeat(230), key, NOW), null);
    assert.equal(verifySealedToken(token, deriveSiteAeadKey('dm_sk_test_other'), NOW), null);
    assert.notEqual(verifySealedToken(token, key, NOW), null);
  });

  it('rejects an expired token', () => {
    const token = mintSealedToken(payload(), key);
    assert.notEqual(verifySealedToken(token, key, NOW + 119_999), null);
    assert.equal(verifySealedToken(token, key, NOW + 120_000), null);
    assert.equal(verifySealedToken(token, key, NOW + 600_000), null);
    // Default clock: a token that expired in the past is rejected, a live one accepted.
    assert.equal(verifySealedToken(mintSealedToken(payload({ issuedAtMs: 1000, expMs: 2000 }), key), key), null);
    const live = mintSealedToken(payload({ issuedAtMs: Date.now(), expMs: Date.now() + 120_000 }), key);
    assert.notEqual(verifySealedToken(live, key), null);
  });

  it('verifies in under 20 microseconds', (t) => {
    const tokens = [mintSealedToken(payload(), key), mintSealedToken(payload({ fastAllow: false, cookieId: null }), key)];
    for (let i = 0; i < 20_000; i++) verifySealedToken(tokens[i & 1]!, key, NOW);
    const micros = bestMicrosPerCall(7, 20_000, (i) => verifySealedToken(tokens[i & 1]!, key, NOW) ?? undefined);
    t.diagnostic(`verifySealedToken: ${micros.toFixed(2)} us per call`);
    assert.ok(micros < 20, `verify took ${micros.toFixed(2)} us`);
  });
});

// ---------------------------------------------------------------------------
// Decision engine: signal families
// ---------------------------------------------------------------------------

describe('decideAction: signal families', () => {
  it('allows a clean session with no families', () => {
    const result = decideAction(ctx());
    assert.equal(result.computedVerdict, 'ALLOW');
    assert.equal(result.returnedVerdict, 'ALLOW');
    assert.deepEqual(result.signalFamilies, []);
    assert.deepEqual(result.diagnostics, []);
    assert.equal(result.riskScore, 0);
    assert.equal(result.isShadow, false);
    assert.equal(result.isHoldout, false);
  });

  it('counts antidetect plus datacenter proxy as one ENV family: 3DS step-up, never a card ban', () => {
    for (const rail of ALL_RAILS) {
      const result = decideAction(ctx({ taxonomy: ANTIDETECT, ipInfo: DATACENTER_PROXY_IP, picassoPassed: false, tcpSynOs: 'Linux', cardCountry: 'US', rail }));
      assert.deepEqual(result.signalFamilies, ['ENV'], rail);
      assert.equal(result.computedVerdict, 'STEP_UP_3DS', rail);
      assert.notEqual(result.computedVerdict, 'NON_CARD_RAIL_ONLY');
      assert.notEqual(result.computedVerdict, 'BLOCK');
      assert.equal(result.railInstruction.allowCardTransactionCreate, true, rail);
    }
    const result = decideAction(ctx({ taxonomy: ANTIDETECT, ipInfo: DATACENTER_PROXY_IP }));
    for (const code of ['ENV_WORKER_MISMATCH', 'ENV_OOPIF_VIEWPORT_MISMATCH', 'ENV_CANVAS_WEBGL_MISMATCH', 'ENV_NETWORK_HOSTING', 'ENV_NETWORK_PROXY']) {
      assert.ok(result.reasonCodes.includes(code), code);
    }
    assert.ok(result.diagnostics.length >= 3);
    assert.ok(result.diagnostics.every((d) => d.severity === 'suspicious'));
  });

  it('reads the probes from ctx.telemetry when the taxonomy was rebuilt from storage', () => {
    const bare: HardwareTaxonomyResult = {
      collisionTier: 'TIER_DEDICATED_DESKTOP',
      privacyBrowserFamily: 'standard',
      gpuClass: 'nvidia:geforce-rtx-4070:windows',
      uaOs: 'windows',
      isSoftwareOrVirtualGpu: false,
      isMobileOrStockApple: false,
      fpExact: CLEAN_DESKTOP.fpExact,
      fpStableHw: CLEAN_DESKTOP.fpStableHw,
    };
    assert.deepEqual(decideAction(ctx({ taxonomy: bare })).signalFamilies, []);
    const result = decideAction(ctx({ taxonomy: bare, telemetry: desktopTelemetry({ webdriver: true }) }));
    assert.deepEqual(result.signalFamilies, ['ENV']);
    assert.ok(result.reasonCodes.includes('ENV_WEBDRIVER'));
  });

  it('does not punish an open DevTools session, but counts CDP next to automation', () => {
    const devtools = decideAction(ctx({ taxonomy: classifyHardwareTelemetry(desktopTelemetry({ cdpDetected: true })) }));
    assert.deepEqual(devtools.signalFamilies, []);
    assert.equal(devtools.computedVerdict, 'ALLOW');
    assert.deepEqual(devtools.diagnostics.map((d) => [d.probe, d.severity]), [['cdp_runtime', 'info']]);

    const automated = decideAction(ctx({ taxonomy: classifyHardwareTelemetry(desktopTelemetry({ cdpDetected: true, webdriver: true })) }));
    assert.deepEqual(automated.signalFamilies, ['ENV']);
    assert.ok(automated.reasonCodes.includes('ENV_CDP_AUTOMATION'));

    const headless = decideAction(
      ctx({ taxonomy: classifyHardwareTelemetry(desktopTelemetry({ cdpDetected: true, gpuRenderer: 'Google SwiftShader' })) }),
    );
    assert.ok(headless.reasonCodes.includes('ENV_CDP_AUTOMATION'));

    const noCadence = decideAction(
      ctx({ taxonomy: CLEAN_DESKTOP, telemetry: { cdpDetected: true, behavioralCadenceMissing: true } }),
    );
    assert.ok(noCadence.reasonCodes.includes('ENV_CDP_AUTOMATION'));
  });

  it('ignores canvas noise from privacy browsers', () => {
    const brave = decideAction(ctx({ taxonomy: classifyHardwareTelemetry(desktopTelemetry({ braveDetected: true, canvasWebglMismatch: true })) }));
    assert.deepEqual(brave.signalFamilies, []);
    assert.equal(brave.diagnostics[0]?.severity, 'info');

    const standard = decideAction(ctx({ taxonomy: classifyHardwareTelemetry(desktopTelemetry({ canvasWebglMismatch: true })) }));
    assert.deepEqual(standard.signalFamilies, ['ENV']);
  });

  it('compares the TCP SYN OS only on direct connections', () => {
    const mismatch = decideAction(ctx({ tcpSynOs: 'Linux' }));
    assert.deepEqual(mismatch.signalFamilies, ['ENV']);
    assert.deepEqual(mismatch.diagnostics, [{ probe: 'tcp_syn_os', expected: 'windows', received: 'Linux', severity: 'suspicious' }]);

    assert.deepEqual(decideAction(ctx({ tcpSynOs: 'Windows' })).signalFamilies, []);
    assert.deepEqual(decideAction(ctx({ tcpSynOs: 'unknown' })).signalFamilies, []);
    // An iPhone and a Mac share a kernel; so do Android and Linux.
    assert.deepEqual(decideAction(ctx({ taxonomy: IPHONE, tcpSynOs: 'Mac OS X' })).signalFamilies, []);
    for (const flag of ['isRelay', 'isMobileCgnat'] as const) {
      assert.deepEqual(decideAction(ctx({ tcpSynOs: 'Linux', ipInfo: ipInfo({ [flag]: true }) })).signalFamilies, [], flag);
    }
    // Behind a VPN the family fires for the network, not for the TCP stack.
    const vpn = decideAction(ctx({ tcpSynOs: 'Linux', ipInfo: VPN_IP }));
    assert.deepEqual(vpn.signalFamilies, ['ENV']);
    assert.ok(!vpn.reasonCodes.includes('ENV_TCP_OS_MISMATCH'));
  });

  it('fires ID on disposable domains, canonical collisions and generated addresses in a surge', () => {
    assert.deepEqual(decideAction(ctx({ emailInfo: analyzeEmail('a@mailinator.com') })).signalFamilies, ['ID']);
    assert.deepEqual(decideAction(ctx({ canonicalEmailCollisionWithOtherAccount: true })).signalFamilies, ['ID']);
    const generated = analyzeEmail('kieutue20054536@outlook.com');
    assert.deepEqual(decideAction(ctx({ emailInfo: generated, mxDomainSignupSurgeCount: 4 })).signalFamilies, []);
    assert.deepEqual(decideAction(ctx({ emailInfo: generated, mxDomainSignupSurgeCount: 5 })).signalFamilies, ['ID']);
    // Privacy relays are ordinary customers.
    assert.deepEqual(decideAction(ctx({ emailInfo: analyzeEmail('k7dq2x9w4n@privaterelay.appleid.com'), mxDomainSignupSurgeCount: 50 })).signalFamilies, []);
  });

  it('fires PAY on declines, cardholder anomalies, failed 3DS and card country', () => {
    assert.deepEqual(decideAction(ctx({ declines24hOnAccount: 2 })).signalFamilies, []);
    assert.deepEqual(decideAction(ctx({ declines24hOnAccount: 3 })).signalFamilies, ['PAY']);
    assert.deepEqual(decideAction(ctx({ distinctDeclinedCardholderHashes24h: 2 })).signalFamilies, ['PAY']);
    assert.deepEqual(decideAction(ctx({ cardholderMismatchAcrossAccounts: true })).signalFamilies, ['PAY']);
    assert.deepEqual(decideAction(ctx({ threeDsStatus: 'failed' })).signalFamilies, ['PAY']);
    assert.deepEqual(decideAction(ctx({ threeDsStatus: 'attempted' })).signalFamilies, []);

    assert.deepEqual(decideAction(ctx({ cardCountry: 'US' })).signalFamilies, []);
    assert.deepEqual(decideAction(ctx({ cardCountry: 'us' })).signalFamilies, []);
    assert.deepEqual(decideAction(ctx({ cardCountry: 'NG' })).signalFamilies, ['PAY']);
    // A traveller: the card matches the account's home country.
    assert.deepEqual(decideAction(ctx({ cardCountry: 'NG', historicalPrimaryCountry: 'NG' })).signalFamilies, []);
    // A verified account on a privacy relay or with a card it already used.
    assert.deepEqual(
      decideAction(ctx({ cardCountry: 'NG', historicalPrimaryCountry: 'US', accountVerifiedGood: true, ipInfo: ipInfo({ isRelay: true }) })).signalFamilies,
      [],
    );
    assert.deepEqual(decideAction(ctx({ cardCountry: 'NG', accountVerifiedGood: true, instrumentKnownToAccount: true })).signalFamilies, []);
    // A VPN exit country is ENV evidence and is not counted a second time as PAY.
    assert.deepEqual(decideAction(ctx({ cardCountry: 'US', ipInfo: VPN_IP })).signalFamilies, ['ENV']);
    assert.deepEqual(decideAction(ctx({ cardCountry: 'US', ipInfo: VPN_IP, historicalPrimaryCountry: 'NG' })).signalFamilies, ['ENV', 'PAY']);
  });

  it('fires PAY for unanchored prepaid, virtual and wallet instruments on incentives only', () => {
    assert.deepEqual(decideAction(ctx({ fundingType: 'prepaid' })).signalFamilies, []);
    assert.deepEqual(decideAction(ctx({ fundingType: 'prepaid', incentiveScope: 'first_purchase' })).signalFamilies, ['PAY']);
    assert.deepEqual(decideAction(ctx({ action: 'trial_claim', fundingType: 'virtual' })).signalFamilies, ['PAY']);
    assert.deepEqual(decideAction(ctx({ action: 'bonus_claim', fundingType: 'credit', walletType: 'apple_pay' })).signalFamilies, ['PAY']);
    assert.deepEqual(decideAction(ctx({ action: 'bonus_claim', fundingType: 'credit', walletType: 'none' })).signalFamilies, []);
    assert.deepEqual(decideAction(ctx({ action: 'trial_claim', fundingType: 'virtual', accountCleanLtvCents: 4900 })).signalFamilies, []);
  });

  it('fires GRAPH, BEHAVIOR and POISON on their triggers', () => {
    assert.deepEqual(decideAction(ctx({ softPoisonHits: [poisonEdge('soft')] })).signalFamilies, ['GRAPH']);
    assert.deepEqual(decideAction(ctx({ isQuarantinedHubDevice: true })).signalFamilies, ['GRAPH']);
    assert.deepEqual(decideAction(ctx({ isQuarantinedHubDevice: true, isStaffAllowlistedDevice: true })).signalFamilies, []);
    assert.deepEqual(decideAction(ctx({ boundAccountMismatchInSameSession: true })).signalFamilies, ['GRAPH']);
    // Past incentive claim votes only on incentive actions, never disabling full-price 100% card checkout.
    assert.deepEqual(decideAction(ctx({ action: 'checkout', priorIncentiveClaimOnGraph: true })).signalFamilies, []);
    assert.deepEqual(decideAction(ctx({ action: 'promo_apply', priorIncentiveClaimOnGraph: true })).signalFamilies, ['GRAPH']);

    assert.deepEqual(decideAction(ctx({ pageOpenedAtMs: NOW - 14_999 })).signalFamilies, ['BEHAVIOR']);
    assert.deepEqual(decideAction(ctx({ pageOpenedAtMs: NOW - 15_000 })).signalFamilies, []);
    assert.deepEqual(decideAction(ctx({ accountCreatedAtMs: NOW - 7_000 })).signalFamilies, ['BEHAVIOR']);
    assert.deepEqual(decideAction(ctx({ action: 'card_save', pageOpenedAtMs: NOW - 7_000 })).signalFamilies, ['BEHAVIOR']);
    assert.deepEqual(decideAction(ctx({ action: 'promo_apply', pageOpenedAtMs: NOW - 7_000 })).signalFamilies, ['BEHAVIOR']);
    // Timing applies to checkout, card save and promo only.
    assert.deepEqual(decideAction(ctx({ action: 'login', pageOpenedAtMs: NOW - 7_000 })).signalFamilies, []);
    assert.deepEqual(decideAction(ctx({ parallelCheckoutTabsCount1m: 3 })).signalFamilies, ['BEHAVIOR']);
    assert.deepEqual(decideAction(ctx({ sessionCompleteness: 'partial_downgrade' })).signalFamilies, ['BEHAVIOR']);

    assert.deepEqual(decideAction(ctx({ hardPoisonHits: [poisonEdge('hard')] })).signalFamilies, ['POISON']);
    assert.deepEqual(decideAction(ctx({ accountCardsFrozen: true })).signalFamilies, ['POISON']);
  });

  it('returns poison and graph edges as edge reasons without duplicates', () => {
    const hard = poisonEdge('hard');
    const soft = poisonEdge('soft');
    const other: GraphEdgeExplanation = { entityType: 'cookie', entityKeyPreview: 'dm_ck_01…', minHops: 1, pathStrength: 'hard', viaLinkTypes: ['cookie'], bindingSource: 'server_signed', hasPoison: false };
    const result = decideAction(ctx({ hardPoisonHits: [hard], softPoisonHits: [soft], edgeExplanations: [hard, other] }));
    assert.deepEqual(result.edgeReasons, [hard, soft, other]);
  });

  it('keeps the risk score diagnostic and bounded', () => {
    const result = decideAction(
      ctx({ taxonomy: ANTIDETECT, emailInfo: analyzeEmail('a@mailinator.com'), declines24hOnAccount: 3, softPoisonHits: [poisonEdge('soft')], parallelCheckoutTabsCount1m: 5, hardPoisonHits: [poisonEdge('hard')] }),
    );
    assert.deepEqual(result.signalFamilies, ['ENV', 'ID', 'PAY', 'GRAPH', 'BEHAVIOR', 'POISON']);
    assert.equal(result.riskScore, 100);
  });
});

// ---------------------------------------------------------------------------
// Decision engine: payments
// ---------------------------------------------------------------------------

describe('decideAction: checkout and card actions', () => {
  const WHALE = { accountVerifiedGood: true, accountCleanLtvCents: 2_400_000, cardCountry: 'US' } as const;

  it('allows a verified whale in an antidetect browser behind a proxy with a reissued card', () => {
    const result = decideAction(
      ctx({ ...WHALE, taxonomy: ANTIDETECT, ipInfo: DATACENTER_PROXY_IP, instrumentKnownToAccount: false, instrumentVerifiedGood: false, instrumentReissueContinuityMatch: true }),
    );
    assert.deepEqual(result.signalFamilies, ['ENV']);
    assert.equal(result.computedVerdict, 'ALLOW');
    assert.ok(result.reasonCodes.includes('VERIFIED_GOOD_OVERRIDE'));
    assert.equal(result.railInstruction.allowCardTransactionCreate, true);
    assert.equal(result.railInstruction.requireThreeDSecureAuthenticatedBeforeCapture, false);
  });

  it('accepts a manual VIP in place of a verified account, but still needs a trusted instrument', () => {
    assert.equal(verdictOf({ accountManualVip: true, instrumentVerifiedGood: true, ipInfo: VPN_IP }), 'ALLOW');
    assert.equal(verdictOf({ accountVerifiedGood: true, ipInfo: VPN_IP }), 'STEP_UP_3DS');
    assert.equal(verdictOf({ instrumentVerifiedGood: true, ipInfo: VPN_IP }), 'STEP_UP_3DS');
  });

  it('never moves a verified-good customer off the card rail on soft signals alone', () => {
    const result = decideAction(
      ctx({ ...WHALE, instrumentVerifiedGood: true, instrumentKnownToAccount: true, taxonomy: ANTIDETECT, ipInfo: DATACENTER_PROXY_IP, threeDsStatus: 'failed', declines24hOnAccount: 3, boundAccountMismatchInSameSession: true, pageOpenedAtMs: NOW - 5_000, emailInfo: analyzeEmail('a@mailinator.com') }),
    );
    assert.deepEqual(result.signalFamilies, ['ENV', 'ID', 'PAY', 'GRAPH', 'BEHAVIOR']);
    assert.equal(result.computedVerdict, 'ALLOW');
  });

  it('applies the tightened no_data checkout rule', () => {
    for (const sessionCompleteness of ['no_data', 'boot_only'] as const) {
      // Verified account, known verified card: allowed.
      assert.equal(decideAction(noDataCtx({ sessionCompleteness, ...WHALE, instrumentVerifiedGood: true, instrumentKnownToAccount: true })).computedVerdict, 'ALLOW');
      // Verified account, unknown new card: 3DS, even with reissue continuity.
      const newCard = decideAction(noDataCtx({ sessionCompleteness, ...WHALE, instrumentKnownToAccount: false }));
      assert.equal(newCard.computedVerdict, 'STEP_UP_3DS');
      assert.equal(newCard.railInstruction.requireThreeDSecureAuthenticatedBeforeCapture, true);
      const reissued = decideAction(noDataCtx({ sessionCompleteness, ...WHALE, instrumentKnownToAccount: false, instrumentReissueContinuityMatch: true }));
      assert.equal(reissued.computedVerdict, 'STEP_UP_3DS');
      assert.ok(reissued.reasonCodes.includes('NO_DATA_NEW_INSTRUMENT_STEP_UP'));
      // New customer: 3DS.
      assert.equal(decideAction(noDataCtx({ sessionCompleteness })).computedVerdict, 'STEP_UP_3DS');
    }
  });

  it('moves a risky no_data checkout on Paddle to a non-card rail', () => {
    assert.equal(decideAction(noDataCtx({ rail: 'paddle' })).computedVerdict, 'STEP_UP_3DS');
    assert.equal(decideAction(noDataCtx({ rail: 'paddle', emailInfo: analyzeEmail('a@mailinator.com') })).computedVerdict, 'NON_CARD_RAIL_ONLY');
    assert.equal(decideAction(noDataCtx({ rail: 'paddle', declines24hOnAccount: 3 })).computedVerdict, 'NON_CARD_RAIL_ONLY');
    assert.equal(decideAction(noDataCtx({ rail: 'stripe', emailInfo: analyzeEmail('a@mailinator.com') })).computedVerdict, 'STEP_UP_3DS');
  });

  it('blocks zero-amount card setup without telemetry, and runs background actions normally', () => {
    for (const action of ['card_save', 'atu_enable'] as const) {
      for (const sessionCompleteness of ['no_data', 'boot_only'] as const) {
        const result = decideAction(noDataCtx({ action, sessionCompleteness, ...WHALE, instrumentVerifiedGood: true }));
        assert.equal(result.computedVerdict, 'BLOCK', `${action} ${sessionCompleteness}`);
        assert.ok(result.reasonCodes.includes('NO_DATA_ZERO_DOLLAR_SETUP_BLOCK'));
        assert.equal(result.railInstruction.allowCardTransactionCreate, false);
      }
      assert.equal(verdictOf({ action }), 'ALLOW');
    }
    assert.equal(decideAction(noDataCtx({ action: 'atu_charge' })).computedVerdict, 'ALLOW');
    assert.equal(decideAction(noDataCtx({ action: 'refund_request' })).computedVerdict, 'ALLOW');
  });

  it('never softens a verdict when telemetry is missing', () => {
    const rank: Record<DoormanVerdict, number> = {
      ALLOW: 0, UPSELL_TEAM_SEATS: 1, DEGRADED_TRIAL: 1, STANDARD_PRICE_ONLY: 2, STEP_UP_VERIFY: 2, STEP_UP_MFA: 2,
      STEP_UP_3DS: 2, DENY_INCENTIVE: 3, NON_CARD_RAIL_ONLY: 4, HOLD_MANUAL_REVIEW: 5, BLOCK: 6,
    };
    const scenarios: Array<Partial<DecisionContext>> = [
      {},
      { ...WHALE },
      { ...WHALE, instrumentVerifiedGood: true, instrumentKnownToAccount: true },
      { declines24hOnAccount: 3 },
      { declines24hOnAccount: 3, ipInfo: VPN_IP },
      { emailInfo: analyzeEmail('a@mailinator.com'), rail: 'paddle' },
      { requestedPricingCountry: 'IN', ipInfo: ipInfo({ country: 'IN' }) },
      { accountCleanLtvCents: 9900 },
    ];
    const actions: DoormanAction[] = ['checkout', 'card_save', 'atu_enable', 'promo_apply', 'trial_claim', 'sms_otp_send', 'pricing_tier_check', 'sensitive_action'];
    for (const action of actions) {
      for (const scenario of scenarios) {
        const complete = decideAction(ctx({ action, ...scenario })).computedVerdict;
        for (const sessionCompleteness of ['no_data', 'boot_only'] as const) {
          const stripped = decideAction(noDataCtx({ action, sessionCompleteness, ...scenario })).computedVerdict;
          assert.ok(rank[stripped] >= rank[complete], `${action} ${JSON.stringify(scenario)}: ${complete} -> ${stripped}`);
        }
      }
    }
  });

  it('blocks severe card-testing brute force even on verified-good accounts', () => {
    assert.equal(verdictOf({ declines24hOnAccount: 8 }), 'BLOCK');
    assert.equal(verdictOf({ declines24hOnAccount: 4, distinctDeclinedCardholderHashes24h: 2 }), 'BLOCK');
    assert.equal(verdictOf({ declines24hOnAccount: 7, distinctDeclinedCardholderHashes24h: 1 }), 'STEP_UP_3DS');
    assert.equal(verdictOf({ ...WHALE, instrumentVerifiedGood: true, instrumentKnownToAccount: true, declines24hOnAccount: 8 }), 'BLOCK');
    for (const action of ['card_save', 'atu_enable', 'atu_charge'] as const) {
      assert.equal(verdictOf({ action, declines24hOnAccount: 9 }), 'BLOCK', action);
    }
    assert.equal(verdictOf({ action: 'refund_request', declines24hOnAccount: 9 }), 'HOLD_MANUAL_REVIEW');
  });

  it('routes confirmed poison by action and protects manual VIPs with a review', () => {
    for (const poison of [{ hardPoisonHits: [poisonEdge('hard')] }, { accountCardsFrozen: true }]) {
      const checkout = decideAction(ctx({ ...poison }));
      assert.equal(checkout.computedVerdict, 'NON_CARD_RAIL_ONLY');
      assert.equal(checkout.railInstruction.allowCardTransactionCreate, false);
      assert.equal(checkout.railInstruction.rerouteToRail, 'crypto_or_bank_transfer');
      for (const action of ['card_save', 'atu_enable', 'atu_charge'] as const) {
        assert.equal(verdictOf({ action, ...poison }), 'BLOCK', action);
      }
      assert.equal(verdictOf({ action: 'refund_request', ...poison }), 'HOLD_MANUAL_REVIEW');
      for (const action of PAYMENT_ACTIONS) {
        assert.equal(verdictOf({ action, ...poison, accountManualVip: true, instrumentVerifiedGood: true }), 'HOLD_MANUAL_REVIEW', action);
      }
      // Verified-good status does not survive confirmed poison.
      assert.equal(verdictOf({ ...poison, ...WHALE, instrumentVerifiedGood: true, instrumentKnownToAccount: true }), 'NON_CARD_RAIL_ONLY');
    }
  });

  it('enforces the iron checkout rule: two families, one of them PAY or GRAPH', () => {
    // ENV + PAY
    assert.equal(verdictOf({ ipInfo: VPN_IP, threeDsStatus: 'failed' }), 'NON_CARD_RAIL_ONLY');
    // ID + GRAPH
    assert.equal(verdictOf({ emailInfo: analyzeEmail('a@mailinator.com'), isQuarantinedHubDevice: true }), 'NON_CARD_RAIL_ONLY');
    // Same-session account switch alone is 1 family (GRAPH -> STEP_UP_3DS); paired with fast timing (BEHAVIOR) it hits 2 families -> NON_CARD_RAIL_ONLY.
    assert.equal(verdictOf({ boundAccountMismatchInSameSession: true }), 'STEP_UP_3DS');
    assert.equal(verdictOf({ boundAccountMismatchInSameSession: true, pageOpenedAtMs: NOW - 5_000 }), 'NON_CARD_RAIL_ONLY');
    // Two families without PAY or GRAPH stay on 3DS.
    const envBehavior = decideAction(ctx({ ipInfo: VPN_IP, pageOpenedAtMs: NOW - 5_000 }));
    assert.deepEqual(envBehavior.signalFamilies, ['ENV', 'BEHAVIOR']);
    assert.equal(envBehavior.computedVerdict, 'STEP_UP_3DS');
    assert.equal(verdictOf({ ipInfo: VPN_IP, emailInfo: analyzeEmail('a@mailinator.com') }), 'STEP_UP_3DS');
    // A single family of any kind is a 3DS step-up.
    assert.equal(verdictOf({ threeDsStatus: 'failed' }), 'STEP_UP_3DS');
    assert.equal(verdictOf({ isQuarantinedHubDevice: true }), 'STEP_UP_3DS');
    // Card setup has no alternative rail: the same condition blocks it.
    assert.equal(verdictOf({ action: 'card_save', ipInfo: VPN_IP, threeDsStatus: 'failed' }), 'BLOCK');
    assert.equal(verdictOf({ action: 'atu_charge', ipInfo: VPN_IP, threeDsStatus: 'failed' }), 'BLOCK');
    assert.equal(verdictOf({ action: 'card_save', ipInfo: VPN_IP }), 'STEP_UP_3DS');
    assert.equal(verdictOf({ action: 'refund_request', ipInfo: VPN_IP, threeDsStatus: 'failed' }), 'HOLD_MANUAL_REVIEW');
    assert.equal(verdictOf({ action: 'refund_request', ipInfo: VPN_IP }), 'ALLOW');
  });

  it('never bans a verified account on a soft poison match alone', () => {
    const soft = { softPoisonHits: [poisonEdge('soft')] };
    assert.equal(verdictOf({ ...soft }), 'STEP_UP_3DS');
    assert.equal(verdictOf({ ...soft, ipInfo: VPN_IP }), 'NON_CARD_RAIL_ONLY');
    // Verified account, new card: 3DS, never a card ban or a block.
    assert.equal(verdictOf({ ...soft, ipInfo: VPN_IP, accountVerifiedGood: true }), 'STEP_UP_3DS');
    assert.equal(verdictOf({ ...soft, ipInfo: VPN_IP, accountVerifiedGood: true, action: 'card_save' }), 'STEP_UP_3DS');
    assert.equal(verdictOf({ ...soft, accountVerifiedGood: true, instrumentReissueContinuityMatch: true }), 'STEP_UP_3DS');
    // Verified account, known verified card: unaffected.
    assert.equal(verdictOf({ ...soft, accountVerifiedGood: true, instrumentVerifiedGood: true, instrumentKnownToAccount: true }), 'ALLOW');
    // A real payment anomaly next to the soft match still counts.
    assert.equal(verdictOf({ ...soft, accountVerifiedGood: true, threeDsStatus: 'failed' }), 'NON_CARD_RAIL_ONLY');
  });

  it('requires 3DS for a new card on a quarantined hub device', () => {
    const hub = { isQuarantinedHubDevice: true };
    assert.equal(verdictOf({ ...hub, accountVerifiedGood: true, instrumentReissueContinuityMatch: true }), 'STEP_UP_3DS');
    assert.equal(verdictOf({ ...hub, accountVerifiedGood: true, instrumentVerifiedGood: true, instrumentKnownToAccount: true }), 'ALLOW');
    assert.equal(verdictOf({ ...hub, isStaffAllowlistedDevice: true, accountVerifiedGood: true, instrumentReissueContinuityMatch: true }), 'ALLOW');
  });
});

// ---------------------------------------------------------------------------
// Decision engine: rail execution, shadow, holdout, staff
// ---------------------------------------------------------------------------

describe('decideAction: rail instruction, shadow and holdout', () => {
  it('maps STEP_UP_3DS per rail', () => {
    const stripe = decideAction(ctx({ ipInfo: VPN_IP, rail: 'stripe' })).railInstruction;
    assert.equal(stripe.rail, 'stripe');
    assert.equal(stripe.allowCardTransactionCreate, true);
    assert.equal(stripe.requireThreeDSecureAuthenticatedBeforeCapture, true);
    assert.equal(stripe.rerouteToRail, undefined);
    assert.match(stripe.summary, /request_three_d_secure/);

    // One mild signal: Paddle proceeds with its own bank 3DS.
    const paddleMild = decideAction(ctx({ ipInfo: VPN_IP, rail: 'paddle' })).railInstruction;
    assert.equal(paddleMild.allowCardTransactionCreate, true);
    assert.equal(paddleMild.rerouteToRail, undefined);
    assert.match(paddleMild.summary, /Paddle/);

    // Two families: Paddle cannot enforce 3DS, so the transaction is rerouted.
    const paddleElevated = decideAction(ctx({ ipInfo: VPN_IP, pageOpenedAtMs: NOW - 5_000, rail: 'paddle' }));
    assert.equal(paddleElevated.computedVerdict, 'STEP_UP_3DS');
    assert.equal(paddleElevated.railInstruction.allowCardTransactionCreate, false);
    assert.equal(paddleElevated.railInstruction.rerouteToRail, 'stripe_3ds_manual_capture');

    const crypto = decideAction(ctx({ ipInfo: VPN_IP, rail: 'crypto' })).railInstruction;
    assert.equal(crypto.allowCardTransactionCreate, true);
    assert.equal(crypto.requireThreeDSecureAuthenticatedBeforeCapture, false);

    // No rail given: treated as an unknown processor.
    assert.equal(decideAction(ctx({ ipInfo: VPN_IP, rail: undefined })).railInstruction.rail, 'other');
  });

  it('maps the remaining verdicts', () => {
    const nonCard = decideAction(ctx({ ipInfo: VPN_IP, threeDsStatus: 'failed', rail: 'paddle' })).railInstruction;
    assert.deepEqual([nonCard.allowCardTransactionCreate, nonCard.rerouteToRail], [false, 'crypto_or_bank_transfer']);

    const deny = decideAction(ctx({ action: 'promo_apply', priorIncentiveClaimOnGraph: true })).railInstruction;
    assert.deepEqual([deny.allowCardTransactionCreate, deny.applyIncentive], [true, false]);

    const block = decideAction(ctx({ declines24hOnAccount: 10 })).railInstruction;
    assert.deepEqual([block.allowCardTransactionCreate, block.applyIncentive], [false, false]);

    const allow = decideAction(ctx()).railInstruction;
    assert.deepEqual([allow.allowCardTransactionCreate, allow.requireThreeDSecureAuthenticatedBeforeCapture, allow.applyIncentive], [true, false, true]);

    const standardPrice = decideAction(ctx({ action: 'pricing_tier_check', requestedPricingCountry: 'IN' })).railInstruction;
    assert.equal(standardPrice.applyIncentive, false);
  });

  it('computes but never enforces in shadow mode', () => {
    const result = decideAction(ctx({ mode: 'shadow', holdoutPct: 1, declines24hOnAccount: 10 }));
    assert.equal(result.computedVerdict, 'BLOCK');
    assert.equal(result.returnedVerdict, 'ALLOW');
    assert.equal(result.isShadow, true);
    assert.equal(result.isHoldout, false);
    assert.deepEqual(result.signalFamilies, ['PAY']);
    // The instruction is what the merchant executes, so it follows the returned verdict.
    assert.equal(result.railInstruction.allowCardTransactionCreate, true);
    assert.match(result.railInstruction.summary, /Shadow mode.*BLOCK/);

    const promo = decideAction(ctx({ mode: 'shadow', holdoutPct: 1, action: 'promo_apply', priorIncentiveClaimOnGraph: true }));
    assert.deepEqual([promo.computedVerdict, promo.returnedVerdict, promo.isShadow, promo.isHoldout], ['DENY_INCENTIVE', 'ALLOW', true, false]);
    assert.equal(promo.railInstruction.applyIncentive, true);
  });

  it('holds out soft incentive denials only', () => {
    for (const action of INCENTIVE_ACTIONS) {
      const held = decideAction(ctx({ action, holdoutPct: 1, priorIncentiveClaimOnGraph: true }));
      assert.deepEqual([held.computedVerdict, held.returnedVerdict, held.isHoldout, held.isShadow], ['DENY_INCENTIVE', 'ALLOW', true, false], action);
      assert.equal(held.railInstruction.applyIncentive, true);

      const enforced = decideAction(ctx({ action, holdoutPct: 0, priorIncentiveClaimOnGraph: true }));
      assert.deepEqual([enforced.returnedVerdict, enforced.isHoldout], ['DENY_INCENTIVE', false], action);

      // 0% holdout on poison, whatever the configured percentage.
      for (const poison of [{ hardPoisonHits: [poisonEdge('hard')] }, { accountCardsFrozen: true }]) {
        const poisoned = decideAction(ctx({ action, holdoutPct: 1, ...poison }));
        assert.deepEqual([poisoned.computedVerdict, poisoned.returnedVerdict, poisoned.isHoldout], ['DENY_INCENTIVE', 'DENY_INCENTIVE', false], action);
      }

      // Nothing to hold out when the computed verdict is already ALLOW.
      assert.equal(decideAction(ctx({ action, holdoutPct: 1 })).isHoldout, false);
    }
    // Payment and abuse gates are never held out.
    assert.equal(decideAction(ctx({ action: 'checkout', holdoutPct: 1, declines24hOnAccount: 10 })).returnedVerdict, 'BLOCK');
    assert.equal(decideAction(ctx({ action: 'paywall_meter', holdoutPct: 1, paywallMeterCount: 9 })).returnedVerdict, 'DENY_INCENTIVE');
    assert.equal(decideAction(ctx({ action: 'sms_otp_send', holdoutPct: 1, smsDeviceOtpCount1h: 9 })).returnedVerdict, 'BLOCK');
  });

  it('assigns the holdout deterministically and at the configured rate', () => {
    const base = { action: 'promo_apply', holdoutPct: 0.2, priorIncentiveClaimOnGraph: true } as const;
    let held = 0;
    const total = 20_000;
    for (let i = 0; i < total; i++) {
      const seeded = ctx({ ...base, holdoutSeedKey: `acct_${i}:welcome` });
      const first = decideAction(seeded);
      assert.equal(decideAction(seeded).isHoldout, first.isHoldout);
      if (first.isHoldout) held++;
    }
    const rate = held / total;
    assert.ok(rate > 0.18 && rate < 0.22, `holdout rate ${rate}`);
  });

  it('bypasses everything for a server-authenticated staff session', () => {
    for (const action of [...PAYMENT_ACTIONS, ...INCENTIVE_ACTIONS, 'login', 'sms_otp_send', 'signup'] as DoormanAction[]) {
      const result = decideAction(
        ctx({ action, sessionRole: 'staff', impersonatedBy: 'support_agent_12', hardPoisonHits: [poisonEdge('hard')], declines24hOnAccount: 20, taxonomy: ANTIDETECT, ipInfo: DATACENTER_PROXY_IP, sessionCompleteness: 'no_data', loginDistinctAccountsOnDevice1h: 40 }),
      );
      assert.equal(result.computedVerdict, 'ALLOW', action);
      assert.equal(result.returnedVerdict, 'ALLOW', action);
      assert.deepEqual(result.reasonCodes, ['STAFF_SESSION_BYPASS']);
      assert.deepEqual(result.signalFamilies, []);
      assert.deepEqual(result.edgeReasons, []);
    }
    // A customer session gets no such bypass.
    assert.equal(verdictOf({ sessionRole: 'customer', declines24hOnAccount: 20 }), 'BLOCK');
  });
});

// ---------------------------------------------------------------------------
// Decision engine: the eight revenue use cases
// ---------------------------------------------------------------------------

describe('decideAction: revenue use cases', () => {
  it('promo and bonus: denies the incentive, never the purchase', () => {
    for (const action of ['promo_apply', 'bonus_claim'] as const) {
      assert.equal(verdictOf({ action }), 'ALLOW', action);
      const denials: Array<Partial<DecisionContext>> = [
        { hardPoisonHits: [poisonEdge('hard')] },
        { accountCardsFrozen: true },
        { softPoisonHits: [poisonEdge('soft')] },
        { priorIncentiveClaimOnGraph: true },
        { incentiveClaimContention: true },
        { canonicalEmailCollisionWithOtherAccount: true },
        { emailInfo: analyzeEmail('a@yopmail.com') },
        { isQuarantinedHubDevice: true },
        { sessionCompleteness: 'boot_only' },
        { sessionCompleteness: 'no_data', taxonomy: null },
        { sessionCompleteness: 'partial_downgrade' },
      ];
      for (const denial of denials) {
        const result = decideAction(ctx({ action, ...denial }));
        assert.equal(result.computedVerdict, 'DENY_INCENTIVE', `${action} ${Object.keys(denial).join(',')}`);
        assert.equal(result.railInstruction.allowCardTransactionCreate, true);
        assert.equal(result.railInstruction.applyIncentive, false);
      }
      assert.equal(verdictOf({ action, isQuarantinedHubDevice: true, isStaffAllowlistedDevice: true }), 'ALLOW');
      // A deferred bonus is paid out after a successful payment, so it tolerates missing telemetry.
      assert.equal(verdictOf({ action, sessionCompleteness: 'boot_only', isDeferredBonus: true }), 'ALLOW');
      assert.equal(verdictOf({ action, priorIncentiveClaimOnGraph: true, isDeferredBonus: true }), 'DENY_INCENTIVE');
      // One soft family keeps the promo; two do not.
      assert.equal(verdictOf({ action, ipInfo: VPN_IP }), 'ALLOW');
      assert.equal(verdictOf({ action, taxonomy: ANTIDETECT, ipInfo: DATACENTER_PROXY_IP }), 'ALLOW');
      assert.equal(verdictOf({ action, ipInfo: VPN_IP, parallelCheckoutTabsCount1m: 4 }), 'DENY_INCENTIVE');
    }
  });

  it('promo and bonus: closes the unanchored high-collision loophole', () => {
    const unanchored = { action: 'promo_apply', taxonomy: IPHONE, cookieId: null } as const;
    assert.equal(verdictOf({ ...unanchored }), 'ALLOW');
    assert.equal(verdictOf({ ...unanchored, collisionBucketSurgeExceeded: true }), 'DENY_INCENTIVE');
    assert.equal(verdictOf({ ...unanchored, fundingType: 'prepaid', accountCleanLtvCents: 100 }), 'DENY_INCENTIVE');
    assert.equal(verdictOf({ ...unanchored, fundingType: 'virtual', accountCleanLtvCents: 100 }), 'DENY_INCENTIVE');
    // A second anchor (cookie or verified instrument) or a deferred bonus lifts it.
    assert.equal(verdictOf({ ...unanchored, collisionBucketSurgeExceeded: true, cookieId: 'dm_ck_abc' }), 'ALLOW');
    assert.equal(verdictOf({ ...unanchored, collisionBucketSurgeExceeded: true, instrumentVerifiedGood: true }), 'ALLOW');
    assert.equal(verdictOf({ ...unanchored, collisionBucketSurgeExceeded: true, isDeferredBonus: true }), 'ALLOW');
    // A dedicated desktop is not subject to the bucket budget.
    assert.equal(verdictOf({ action: 'promo_apply', cookieId: null, collisionBucketSurgeExceeded: true }), 'ALLOW');
  });

  it('trial and credit: one free tier per physical device', () => {
    for (const action of ['trial_claim', 'credit_grant'] as const) {
      assert.equal(verdictOf({ action }), 'ALLOW', action);
      for (const denial of [
        { hardPoisonHits: [poisonEdge('hard')] },
        { priorIncentiveClaimOnGraph: true },
        { incentiveClaimContention: true },
        { canonicalEmailCollisionWithOtherAccount: true },
        { emailInfo: analyzeEmail('a@guerrillamail.com') },
        { isQuarantinedHubDevice: true },
      ] as Array<Partial<DecisionContext>>) {
        assert.equal(verdictOf({ action, ...denial }), 'DENY_INCENTIVE', `${action} ${Object.keys(denial).join(',')}`);
      }
      assert.equal(verdictOf({ action, sessionCompleteness: 'boot_only' }), 'STEP_UP_VERIFY');
      assert.equal(verdictOf({ action, sessionCompleteness: 'no_data', taxonomy: null }), 'STEP_UP_VERIFY');
      assert.equal(verdictOf({ action, taxonomy: IPHONE, cookieId: null, collisionBucketSurgeExceeded: true }), 'STEP_UP_VERIFY');
      assert.equal(verdictOf({ action, taxonomy: IPHONE, cookieId: 'dm_ck_abc', collisionBucketSurgeExceeded: true }), 'ALLOW');
      // A VPN alone only degrades the trial; automation needs verification.
      const degraded = decideAction(ctx({ action, ipInfo: VPN_IP }));
      assert.equal(degraded.computedVerdict, 'DEGRADED_TRIAL');
      assert.equal(degraded.railInstruction.applyIncentive, true);
      assert.equal(verdictOf({ action, taxonomy: classifyHardwareTelemetry(desktopTelemetry({ webdriver: true })) }), 'STEP_UP_VERIFY');
      assert.equal(verdictOf({ action, ipInfo: VPN_IP, parallelCheckoutTabsCount1m: 3 }), 'STEP_UP_VERIFY');
    }
  });

  it('use case 4, regional pricing: standard price on any region mismatch', () => {
    const indianIp = ipInfo({ ip: '203.0.113.44', country: 'IN', asn: 64503 });
    const inIndia = classifyHardwareTelemetry(desktopTelemetry({ intlTimezone: 'Asia/Kolkata', intlLocale: 'en-US' }));
    const base = { action: 'pricing_tier_check', requestedPricingCountry: 'IN', ipInfo: indianIp, taxonomy: inIndia } as const;

    assert.equal(verdictOf({ ...base }), 'ALLOW');
    assert.equal(verdictOf({ ...base, historicalPrimaryCountry: 'IN', cardCountry: 'in' }), 'ALLOW');
    assert.equal(verdictOf({ action: 'pricing_tier_check' }), 'ALLOW');

    const mismatches: Array<[string, Partial<DecisionContext>]> = [
      ['PPP_TIMEZONE_REGION_MISMATCH', { taxonomy: CLEAN_DESKTOP }],
      ['PPP_ANONYMIZED_IP', { ipInfo: { ...indianIp, isVpn: true } }],
      ['PPP_ANONYMIZED_IP', { ipInfo: { ...indianIp, isProxy: true } }],
      ['PPP_ANONYMIZED_IP', { ipInfo: { ...indianIp, isHosting: true } }],
      ['PPP_ANONYMIZED_IP', { ipInfo: { ...indianIp, isTor: true } }],
      ['PPP_ANONYMIZED_IP', { ipInfo: { ...indianIp, isRelay: true } }],
      ['PPP_HISTORICAL_COUNTRY_MISMATCH', { historicalPrimaryCountry: 'US' }],
      ['PPP_CARD_COUNTRY_MISMATCH', { cardCountry: 'US' }],
    ];
    for (const [code, mismatch] of mismatches) {
      const result = decideAction(ctx({ ...base, ...mismatch }));
      assert.equal(result.computedVerdict, 'STANDARD_PRICE_ONLY', code);
      assert.ok(result.reasonCodes.includes(code), code);
    }

    // The same evidence through ctx.telemetry.
    const bare: HardwareTaxonomyResult = { ...CLEAN_DESKTOP };
    assert.equal(verdictOf({ ...base, taxonomy: bare, telemetry: { intlTimezone: 'America/New_York', intlLocale: 'en-US' } }), 'STANDARD_PRICE_ONLY');
    assert.equal(verdictOf({ ...base, taxonomy: bare, telemetry: { intlTimezone: 'Asia/Calcutta' } }), 'ALLOW');

    // Without telemetry the regional price needs the account history or the card to vouch for it.
    assert.equal(decideAction(noDataCtx({ ...base, taxonomy: null })).computedVerdict, 'STANDARD_PRICE_ONLY');
    assert.equal(decideAction(noDataCtx({ ...base, taxonomy: null, historicalPrimaryCountry: 'IN' })).computedVerdict, 'ALLOW');
  });

  it('use case 5, SMS pumping: blocks scripted and high-velocity OTP requests', () => {
    const base = { action: 'sms_otp_send', smsPhoneCountry: 'US' } as const;
    assert.equal(verdictOf({ ...base }), 'ALLOW');
    assert.equal(verdictOf({ ...base, smsDeviceOtpCount1h: 3, smsSubnetOtpCount1h: 9 }), 'ALLOW');

    const blocks: Array<Partial<DecisionContext>> = [
      { sessionCompleteness: 'no_data', taxonomy: null },
      { sessionCompleteness: 'boot_only' },
      { sessionCompleteness: 'partial_downgrade' },
      { picassoPassed: false },
      { smsDeviceOtpCount1h: 4 },
      { smsSubnetOtpCount1h: 10 },
    ];
    for (const block of blocks) {
      assert.equal(verdictOf({ ...base, ...block }), 'BLOCK', Object.keys(block).join(','));
    }

    // Premium destination that matches neither the IP nor the device timezone, behind a VPN.
    assert.equal(verdictOf({ ...base, smsPhoneCountry: 'LV', ipInfo: VPN_IP }), 'STEP_UP_VERIFY');
    // The same destination from a clean environment, or one that matches the device region, passes.
    assert.equal(verdictOf({ ...base, smsPhoneCountry: 'LV' }), 'ALLOW');
    assert.equal(verdictOf({ ...base, smsPhoneCountry: 'US', ipInfo: VPN_IP }), 'ALLOW');
    assert.equal(verdictOf({ ...base, smsPhoneCountry: 'NL', ipInfo: VPN_IP }), 'ALLOW');
  });

  it('use case 6, account takeover: MFA before the balance is drained', () => {
    for (const action of ['login', 'sensitive_action'] as const) {
      assert.equal(verdictOf({ action }), 'ALLOW', action);
      // Credential stuffing from one device.
      assert.equal(verdictOf({ action, loginDistinctAccountsOnDevice1h: 2 }), 'ALLOW');
      assert.equal(verdictOf({ action, loginDistinctAccountsOnDevice1h: 3 }), 'STEP_UP_MFA');
      assert.equal(verdictOf({ action, loginDistinctAccountsOnDevice1h: 6 }), 'BLOCK');
      assert.equal(verdictOf({ action, loginDistinctAccountsOnDevice1h: 30, isStaffAllowlistedDevice: true }), 'ALLOW');

      // Paid or verified account from a new device and an unusual network.
      const newDevice = { isNewDeviceForPaidAccount: true, isUnusualCountryOrAsnForAccount: true };
      assert.equal(verdictOf({ action, ...newDevice, accountCleanLtvCents: 4900 }), 'STEP_UP_MFA');
      assert.equal(verdictOf({ action, ...newDevice, accountVerifiedGood: true }), 'STEP_UP_MFA');
      assert.equal(verdictOf({ action, ...newDevice }), 'ALLOW');
      assert.equal(verdictOf({ action, isNewDeviceForPaidAccount: true, accountCleanLtvCents: 4900 }), 'ALLOW');

      // A quarantined hub device gets no immunity until an operator allowlists it.
      assert.equal(verdictOf({ action, isQuarantinedHubDevice: true, accountCleanLtvCents: 4900 }), 'STEP_UP_MFA');
      assert.equal(verdictOf({ action, isQuarantinedHubDevice: true, isStaffAllowlistedDevice: true, accountCleanLtvCents: 4900 }), 'ALLOW');
    }
    const strippedLogin = decideAction(noDataCtx({ action: 'login', accountCleanLtvCents: 4900 }));
    assert.equal(strippedLogin.computedVerdict, 'ALLOW');
    assert.ok(strippedLogin.reasonCodes.includes('UNVERIFIED_ENV'));
    assert.equal(decideAction(noDataCtx({ action: 'sensitive_action', accountCleanLtvCents: 4900 })).computedVerdict, 'STEP_UP_MFA');
  });

  it('use case 7, account sharing: upsell seats instead of banning', () => {
    const base = { action: 'session_heartbeat' } as const;
    // One owner: laptop, phone and home PC, at home and at work.
    assert.equal(verdictOf({ ...base, distinctPhysicalDevices7d: 3, concurrentDistantGeos7d: 2 }), 'ALLOW');
    assert.equal(verdictOf({ ...base, distinctPhysicalDevices7d: 4, concurrentDistantGeos7d: 2 }), 'ALLOW');
    assert.equal(verdictOf({ ...base, distinctPhysicalDevices7d: 8, concurrentDistantGeos7d: 1 }), 'ALLOW');
    // A group buy.
    const shared = decideAction(ctx({ ...base, distinctPhysicalDevices7d: 23, concurrentDistantGeos7d: 6 }));
    assert.equal(shared.computedVerdict, 'UPSELL_TEAM_SEATS');
    assert.equal(shared.railInstruction.allowCardTransactionCreate, true);
    assert.equal(verdictOf({ ...base, distinctPhysicalDevices7d: 9 }), 'UPSELL_TEAM_SEATS');
    assert.equal(verdictOf({ ...base, distinctPhysicalDevices7d: 2, concurrentDistantGeos7d: 3 }), 'UPSELL_TEAM_SEATS');
    // A team plan raises the device allowance.
    assert.equal(verdictOf({ ...base, distinctPhysicalDevices7d: 20, teamSeatLimit: 10 }), 'ALLOW');
    assert.equal(verdictOf({ ...base, distinctPhysicalDevices7d: 21, teamSeatLimit: 10 }), 'UPSELL_TEAM_SEATS');
  });

  it('use case 8, anonymous quota: paywall after the free limit', () => {
    const base = { action: 'paywall_meter' } as const;
    assert.equal(verdictOf({ ...base }), 'ALLOW');
    assert.equal(verdictOf({ ...base, paywallMeterCount: 3 }), 'ALLOW');
    assert.equal(verdictOf({ ...base, paywallMeterCount: 4 }), 'DENY_INCENTIVE');
    assert.equal(verdictOf({ ...base, paywallMeterCount: 10, paywallMeterLimit: 10 }), 'ALLOW');
    assert.equal(verdictOf({ ...base, paywallMeterCount: 11, paywallMeterLimit: 10 }), 'DENY_INCENTIVE');
  });

  it('signup: blocks bot floods, verifies disposable surges, allows the rest', () => {
    const base = { action: 'signup' } as const;
    const bot = classifyHardwareTelemetry(desktopTelemetry({ webdriver: true }));
    assert.equal(verdictOf({ ...base }), 'ALLOW');
    assert.equal(verdictOf({ ...base, taxonomy: bot, picassoPassed: false }), 'BLOCK');
    assert.equal(verdictOf({ ...base, taxonomy: bot, picassoPassed: true }), 'ALLOW');
    assert.equal(verdictOf({ ...base, picassoPassed: false }), 'ALLOW');
    const burner = analyzeEmail('a@tempmail.com');
    assert.equal(verdictOf({ ...base, emailInfo: burner, mxDomainSignupSurgeCount: 5 }), 'STEP_UP_VERIFY');
    assert.equal(verdictOf({ ...base, emailInfo: burner, mxDomainSignupSurgeCount: 1 }), 'ALLOW');
    const stripped = decideAction(noDataCtx({ ...base }));
    assert.equal(stripped.computedVerdict, 'ALLOW');
    assert.ok(stripped.reasonCodes.includes('UNVERIFIED_ENV'));
  });

  it('returns a complete result for every action', () => {
    const actions: DoormanAction[] = ['signup', 'login', 'sensitive_action', 'sms_otp_send', 'paywall_meter', 'pricing_tier_check', 'session_heartbeat', ...INCENTIVE_ACTIONS, ...PAYMENT_ACTIONS];
    assert.equal(new Set(actions).size, 16);
    for (const action of actions) {
      const result = decideAction(ctx({ action }));
      assert.equal(result.computedVerdict, 'ALLOW', action);
      assert.equal(result.railInstruction.rail, 'stripe');
      assert.ok(Array.isArray(result.reasonCodes) && Array.isArray(result.diagnostics) && Array.isArray(result.edgeReasons));
      // Pure: the same context yields the same result, and the context is not mutated.
      const input = ctx({ action, ipInfo: VPN_IP });
      const snapshot = structuredClone(input);
      assert.deepEqual(decideAction(input), decideAction(input));
      assert.deepEqual(input, snapshot);
    }
  });
});

// ---------------------------------------------------------------------------
// Preemptive refund expected value
// ---------------------------------------------------------------------------

describe('computePreemptiveRefundEv', () => {
  function input(overrides: Partial<PreemptiveRefundEvInput> = {}): PreemptiveRefundEvInput {
    return {
      amountCents: 1900,
      feeLossCents: 85,
      pDispute: 0.6,
      disputeFeeCents: 1500,
      ratioPenaltyCents: 2500,
      autoRefundMaxCents: 5000,
      linkStrength: 'hard',
      cardholderMismatch: true,
      siblingIsVerifiedWhale: false,
      ...overrides,
    };
  }

  it('auto-refunds a small payment on confirmed theft', () => {
    const result = computePreemptiveRefundEv(input());
    assert.equal(result.refundCostCents, 1985);
    assert.equal(result.keepExpectedLossCents, Math.round(0.6 * (1900 + 1500 + 2500)));
    assert.equal(result.recommendation, 'AUTO_PREEMPTIVE_REFUND');
    assert.equal(result.shouldQueue, true);
    assert.ok(result.rationale.length > 0);
  });

  it('sends a large payment on confirmed theft to review', () => {
    const result = computePreemptiveRefundEv(input({ amountCents: 45_000, feeLossCents: 1335 }));
    assert.equal(result.refundCostCents, 46_335);
    assert.equal(result.keepExpectedLossCents, Math.round(0.6 * (45_000 + 1500 + 2500)));
    assert.equal(result.recommendation, 'REVIEW_PREEMPTIVE_REFUND');
    assert.equal(result.shouldQueue, true);
    // Confirmed theft is queued even when the dispute probability makes keeping look cheaper.
    assert.equal(computePreemptiveRefundEv(input({ pDispute: 0.01 })).recommendation, 'AUTO_PREEMPTIVE_REFUND');
    assert.equal(computePreemptiveRefundEv(input({ amountCents: 5000 })).recommendation, 'AUTO_PREEMPTIVE_REFUND');
    assert.equal(computePreemptiveRefundEv(input({ amountCents: 5001 })).recommendation, 'REVIEW_PREEMPTIVE_REFUND');
  });

  it('applies the expected-value test to a hard link without a cardholder mismatch', () => {
    // 1985 < 0.6 * 5900 = 3540: refund.
    assert.equal(computePreemptiveRefundEv(input({ cardholderMismatch: false })).recommendation, 'AUTO_PREEMPTIVE_REFUND');
    // 1985 >= 0.1 * 5900 = 590: keep.
    const keep = computePreemptiveRefundEv(input({ cardholderMismatch: false, pDispute: 0.1 }));
    assert.deepEqual([keep.recommendation, keep.shouldQueue, keep.keepExpectedLossCents], ['SKIP', false, 590]);
    // 46335 >= 0.6 * 49000 = 29400: keep.
    assert.equal(computePreemptiveRefundEv(input({ cardholderMismatch: false, amountCents: 45_000, feeLossCents: 1335 })).recommendation, 'SKIP');
    // 46335 < 0.95 * 49000 = 46550: refund, but above the auto limit.
    assert.equal(
      computePreemptiveRefundEv(input({ cardholderMismatch: false, amountCents: 45_000, feeLossCents: 1335, pDispute: 0.95 })).recommendation,
      'REVIEW_PREEMPTIVE_REFUND',
    );
  });

  it('never auto-refunds a verified whale sibling', () => {
    const theft = computePreemptiveRefundEv(input({ siblingIsVerifiedWhale: true }));
    assert.deepEqual([theft.recommendation, theft.shouldQueue], ['REVIEW_PREEMPTIVE_REFUND', true]);
    const hardOnly = computePreemptiveRefundEv(input({ siblingIsVerifiedWhale: true, cardholderMismatch: false, pDispute: 1 }));
    assert.deepEqual([hardOnly.recommendation, hardOnly.shouldQueue], ['SKIP', false]);
    const soft = computePreemptiveRefundEv(input({ siblingIsVerifiedWhale: true, linkStrength: 'soft', pDispute: 1 }));
    assert.equal(soft.recommendation, 'SKIP');
  });

  it('never refunds on a soft link alone', () => {
    const result = computePreemptiveRefundEv(input({ linkStrength: 'soft', cardholderMismatch: false, pDispute: 1 }));
    assert.deepEqual([result.recommendation, result.shouldQueue], ['SKIP', false]);
    // A foreign cardholder name next to a soft link is offered to a human, never automated.
    assert.equal(computePreemptiveRefundEv(input({ linkStrength: 'soft' })).recommendation, 'REVIEW_PREEMPTIVE_REFUND');
    assert.equal(computePreemptiveRefundEv(input({ linkStrength: 'soft', pDispute: 0.1 })).recommendation, 'SKIP');
  });
});

// ---------------------------------------------------------------------------
// Latency budget
// ---------------------------------------------------------------------------

describe('decideAction latency', () => {
  it('averages under 30 microseconds over 50,000 evaluations', (t) => {
    const contexts: DecisionContext[] = [
      ctx(),
      ctx({ taxonomy: ANTIDETECT, ipInfo: DATACENTER_PROXY_IP, picassoPassed: false, tcpSynOs: 'Linux', cardCountry: 'US' }),
      ctx({ accountVerifiedGood: true, instrumentReissueContinuityMatch: true, taxonomy: ANTIDETECT, ipInfo: DATACENTER_PROXY_IP }),
      noDataCtx({ rail: 'paddle', emailInfo: analyzeEmail('kieutue20054536@mailinator.com'), declines24hOnAccount: 3 }),
      ctx({ action: 'promo_apply', holdoutPct: 0.2, priorIncentiveClaimOnGraph: true, softPoisonHits: [poisonEdge('soft')], edgeExplanations: [poisonEdge('soft')] }),
      ctx({ action: 'trial_claim', taxonomy: IPHONE, cookieId: null, collisionBucketSurgeExceeded: true, ipInfo: VPN_IP }),
      ctx({ action: 'pricing_tier_check', requestedPricingCountry: 'IN', telemetry: { intlTimezone: 'Asia/Kolkata', intlLocale: 'en-IN' }, cardCountry: 'US' }),
      ctx({ action: 'sms_otp_send', smsPhoneCountry: 'LV', ipInfo: VPN_IP }),
      ctx({ action: 'login', loginDistinctAccountsOnDevice1h: 4, isQuarantinedHubDevice: true }),
      ctx({ action: 'checkout', hardPoisonHits: [poisonEdge('hard')], boundAccountMismatchInSameSession: true, threeDsStatus: 'failed', mode: 'shadow' }),
      ctx({ action: 'session_heartbeat', distinctPhysicalDevices7d: 23 }),
      ctx({ action: 'card_save', sessionRole: 'staff' }),
    ];
    const count = contexts.length;
    for (let i = 0; i < 50_000; i++) decideAction(contexts[i % count]!);

    const micros = bestMicrosPerCall(5, 50_000, (i) => decideAction(contexts[i % count]!));
    t.diagnostic(`decideAction: ${micros.toFixed(3)} us per call`);
    assert.ok(micros < 30, `decideAction took ${micros.toFixed(3)} us per call`);
  });
});
