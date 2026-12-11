import { createHash } from 'node:crypto';
import { localeToRegion, timezoneToCountry } from './timezone-country.ts';
import type { CollisionTier, HardwareTaxonomyResult, HardwareTelemetryInput, PrivacyBrowserFamily } from './types.ts';

/**
 * Static hardware collision taxonomy.
 *
 * Devices are split by a fixed entropy table rather than by observed
 * popularity, so the classification cannot be trained or poisoned by traffic:
 *
 * - `TIER_HIGH_COLLISION`: millions of devices share the fingerprint (iOS,
 *   stock Android / ChromeOS, Apple Silicon Macs, software / virtual / remote
 *   renderers, privacy browsers). Never linkable by fingerprint alone.
 * - `TIER_DEDICATED_DESKTOP`: a specific desktop GPU on Windows / Linux /
 *   Intel Mac in a standard browser.
 * - `UNKNOWN`: not enough evidence either way; treated conservatively.
 */

/** Integrity probe results that travel with the classification. */
export interface TelemetryIntegrityProbes {
  webdriver: boolean;
  cdpDetected: boolean;
  automationGlobals: boolean;
  workerMismatch: boolean;
  oopifViewportMismatch: boolean;
  canvasWebglMismatch: boolean;
}

/**
 * Classification result. A structural superset of `HardwareTaxonomyResult`:
 * the extra fields carry what `decideAction` needs from the raw telemetry
 * (integrity probes, device region), so passing this object as
 * `DecisionContextInput.taxonomy` is enough to wire those rules.
 */
export interface HardwareTaxonomyDetail extends HardwareTaxonomyResult {
  probes: TelemetryIntegrityProbes;
  /** Country of `intlTimezone`, or `null` when unknown. */
  timezoneCountry: string | null;
  /** Region subtag of `intlLocale`, or `null` when absent. */
  localeRegion: string | null;
}

type UaOs = HardwareTaxonomyResult['uaOs'];
type GpuVendor = 'nvidia' | 'amd' | 'intel' | 'apple' | 'qualcomm' | 'arm' | 'imgtec' | 'software' | 'unknown';

const SOFTWARE_RENDERERS: ReadonlyArray<readonly [RegExp, string]> = [
  [/microsoft basic render|0x0000008c/i, 'basic-render'],
  [/swiftshader/i, 'swiftshader'],
  [/llvmpipe/i, 'llvmpipe'],
  [/softpipe/i, 'softpipe'],
  [/vmware|svga3d/i, 'vmware'],
  [/virtualbox|vbox/i, 'virtualbox'],
  [/parallels/i, 'parallels'],
  [/virtio|virgl/i, 'virtio'],
  [/mesa offscreen/i, 'mesa-offscreen'],
  [/remote display adapter|rdpudd|rdpdd/i, 'remote-display'],
  [/hyper-v/i, 'hyperv'],
  [/\bqxl\b/i, 'qxl'],
  [/citrix/i, 'citrix'],
  [/software rasterizer|software renderer/i, 'software'],
];

const VENDOR_NOISE = new Set(['nvidia', 'amd', 'ati', 'intel', 'apple', 'corporation', 'inc', 'technologies', 'mesa']);

function detectUaOs(userAgent: string, platform: string, maxTouchPoints: number): UaOs {
  const ua = userAgent.toLowerCase();
  if (/iphone|ipad|ipod/.test(ua)) return 'ios';
  if (ua.includes('android')) return 'android';
  if (ua.includes('cros')) return 'chromeos';
  if (ua.includes('windows')) return 'windows';
  // iPadOS requests desktop sites with a Macintosh user agent; touch gives it away.
  if (ua.includes('macintosh') || ua.includes('mac os x')) return maxTouchPoints > 1 ? 'ios' : 'macos';
  if (ua.includes('linux') || ua.includes('x11')) return 'linux';

  const p = platform.toLowerCase();
  if (/iphone|ipad|ipod/.test(p)) return 'ios';
  if (p.includes('android')) return 'android';
  if (p.startsWith('win')) return 'windows';
  if (p.startsWith('mac')) return maxTouchPoints > 1 ? 'ios' : 'macos';
  if (p.includes('linux')) return 'linux';
  return 'unknown';
}

function detectPrivacyFamily(input: HardwareTelemetryInput): PrivacyBrowserFamily {
  if (input.braveDetected === true) return 'brave';
  if (input.safariAfpDetected === true) return 'safari_afp';
  if (input.firefoxRfpDetected === true) return 'firefox_rfp';
  return 'standard';
}

function detectGpuVendor(haystack: string): GpuVendor {
  if (/nvidia|geforce|quadro/.test(haystack)) return 'nvidia';
  if (/\bamd\b|radeon|\bati\b/.test(haystack)) return 'amd';
  if (haystack.includes('intel')) return 'intel';
  if (haystack.includes('apple')) return 'apple';
  if (/qualcomm|adreno/.test(haystack)) return 'qualcomm';
  if (/\barm\b|mali/.test(haystack)) return 'arm';
  if (/powervr|imagination/.test(haystack)) return 'imgtec';
  return 'unknown';
}

interface ParsedRenderer {
  /** Normalized model slug without vendor words, driver and API suffixes. */
  model: string;
  /** PCI device id as lower-case hex, when the renderer string exposes one. */
  pciId: string | null;
  /** The browser reported a coarse "or similar" bucket instead of the real model. */
  bucketed: boolean;
}

function parseRenderer(rendererRaw: string): ParsedRenderer {
  let renderer = rendererRaw.trim();
  const bucketed = /or similar/i.test(renderer);
  // ANGLE (<vendor>, <renderer>, <driver / api>)
  const angle = /^ANGLE \((.*)\)/is.exec(renderer);
  if (angle) {
    const inner = angle[1]!;
    const first = inner.indexOf(',');
    const last = inner.lastIndexOf(',');
    if (first >= 0 && last > first) renderer = inner.slice(first + 1, last);
    else if (first >= 0) renderer = inner.slice(first + 1);
    else renderer = inner;
  }

  const pci = /\(0x([0-9a-f]{1,8})\)/i.exec(renderer);
  const pciId = pci ? Number.parseInt(pci[1]!, 16).toString(16).padStart(4, '0') : null;

  const model = renderer
    .toLowerCase()
    .replace(/angle metal renderer:/g, ' ')
    .replace(/\((?:r|tm|c)\)/g, ' ')
    .replace(/direct3d.*$/, ' ')
    .replace(/\bopengl.*$/, ' ')
    .replace(/\/pcie.*$/, ' ')
    .replace(/\([^()]*\)/g, ' ')
    .replace(/[^a-z0-9]+/g, ' ')
    .split(' ')
    .filter((token) => token !== '' && !VENDOR_NOISE.has(token))
    .join('-');

  return { model, pciId, bucketed };
}

function browserUaSkeleton(userAgent: string): string {
  // Every version number is dropped (browser, engine and OS build alike), so
  // the skeleton is identical across automatic browser updates.
  return userAgent
    .toLowerCase()
    .replace(/\d+(?:[._]\d+)*/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function num(value: number | undefined): string {
  return typeof value === 'number' && Number.isFinite(value) ? String(value) : '';
}

function text(value: string | undefined): string {
  return typeof value === 'string' ? value.trim() : '';
}

function digest(prefix: string, parts: readonly string[]): string {
  return prefix + createHash('sha256').update(parts.join('\u001f')).digest('hex').slice(0, 24);
}

export function classifyHardwareTelemetry(input: HardwareTelemetryInput): HardwareTaxonomyDetail {
  const userAgent = text(input.userAgent);
  const platform = text(input.platform);
  const gpuVendorRaw = text(input.gpuVendor);
  const gpuRendererRaw = text(input.gpuRenderer);
  const maxTouchPoints = input.maxTouchPoints ?? 0;

  const uaOs = detectUaOs(userAgent, platform, maxTouchPoints);
  const privacyBrowserFamily = detectPrivacyFamily(input);

  const gpuHaystack = `${gpuVendorRaw} ${gpuRendererRaw}`.toLowerCase();
  let softwareKind: string | null = null;
  for (const [pattern, kind] of SOFTWARE_RENDERERS) {
    if (pattern.test(gpuHaystack)) {
      softwareKind = kind;
      break;
    }
  }
  const isSoftwareOrVirtualGpu = softwareKind !== null;

  const parsed = parseRenderer(gpuRendererRaw);
  // The renderer names the chip; the vendor string is only a fallback (browsers
  // often report their own name or the first adapter of a hybrid laptop there).
  let vendor: GpuVendor = 'software';
  if (!isSoftwareOrVirtualGpu) {
    vendor = detectGpuVendor(gpuRendererRaw.toLowerCase());
    if (vendor === 'unknown') vendor = detectGpuVendor(gpuVendorRaw.toLowerCase());
  }
  const hasGpu = gpuRendererRaw !== '' || gpuVendorRaw !== '';

  // A named model, a PCI device id, or one of the Intel Arc / Iris families.
  const hasSpecificModel =
    !parsed.bucketed && (parsed.pciId !== null || /\d/.test(parsed.model) || /(?:^|-)(?:arc|iris)(?:-|$)/.test(parsed.model));
  const isDiscreteDesktopGpu =
    !isSoftwareOrVirtualGpu && (vendor === 'nvidia' || vendor === 'amd' || vendor === 'intel') && hasSpecificModel;

  // Apple Silicon: an Apple GPU (or an arm64 CPU) with no discrete PCI device.
  const isStockAppleMac =
    uaOs === 'macos' && !isDiscreteDesktopGpu && (vendor === 'apple' || input.wasmCpuArch === 'arm64');
  const isMobileOrStockApple = uaOs === 'ios' || uaOs === 'android' || isStockAppleMac;

  let collisionTier: CollisionTier;
  if (
    privacyBrowserFamily !== 'standard' ||
    isSoftwareOrVirtualGpu ||
    uaOs === 'ios' ||
    uaOs === 'android' ||
    uaOs === 'chromeos' ||
    isStockAppleMac
  ) {
    collisionTier = 'TIER_HIGH_COLLISION';
  } else if (isDiscreteDesktopGpu && (uaOs === 'windows' || uaOs === 'linux' || uaOs === 'macos')) {
    collisionTier = 'TIER_DEDICATED_DESKTOP';
  } else {
    collisionTier = 'UNKNOWN';
  }

  const gpuModel = isSoftwareOrVirtualGpu ? softwareKind! : parsed.model;
  // Rendering output depends on the driver stack as well as the chip, so the
  // class used to key render-challenge answers includes the OS family.
  const gpuClass = hasGpu ? `${vendor}:${gpuModel || 'generic'}:${uaOs}` : 'unknown';

  const screenA = input.screenWidth ?? 0;
  const screenB = input.screenHeight ?? 0;
  const screenKey =
    input.screenWidth === undefined && input.screenHeight === undefined
      ? ''
      : `${Math.max(screenA, screenB)}x${Math.min(screenA, screenB)}`;
  const dprKey =
    typeof input.devicePixelRatio === 'number' && Number.isFinite(input.devicePixelRatio)
      ? String(Math.round(input.devicePixelRatio * 100) / 100)
      : '';
  const timezone = text(input.intlTimezone);
  const locale = text(input.intlLocale).toLowerCase();
  const audioHash = text(input.audioHash);
  const fontVectorHash = text(input.fontVectorHash);
  const wasmCpuArch = input.wasmCpuArch ?? '';

  const fpExact = digest('dm_fpx_', [
    'x1',
    userAgent,
    platform,
    privacyBrowserFamily,
    gpuVendorRaw,
    gpuRendererRaw,
    num(input.deviceMemoryGb),
    num(input.hardwareConcurrency),
    num(input.screenWidth),
    num(input.screenHeight),
    num(input.devicePixelRatio),
    num(input.colorDepth),
    timezone,
    locale,
    (input.languages ?? []).join(','),
    num(input.maxTouchPoints),
    audioHash,
    fontVectorHash,
    text(input.fpuHash),
    wasmCpuArch,
  ]);

  const fpStableHw = digest('dm_fphw_', [
    'hw1',
    uaOs,
    browserUaSkeleton(userAgent),
    vendor,
    gpuModel,
    parsed.pciId ?? '',
    screenKey,
    dprKey,
    num(input.colorDepth),
    num(input.hardwareConcurrency),
    num(input.deviceMemoryGb),
    timezone,
    locale,
    audioHash,
    fontVectorHash,
    wasmCpuArch,
  ]);

  return {
    collisionTier,
    privacyBrowserFamily,
    gpuClass,
    uaOs,
    isSoftwareOrVirtualGpu,
    isMobileOrStockApple,
    fpExact,
    fpStableHw,
    probes: {
      webdriver: input.webdriver === true,
      cdpDetected: input.cdpDetected === true,
      automationGlobals: input.automationGlobals === true,
      workerMismatch: input.workerMismatch === true,
      oopifViewportMismatch: input.oopifViewportMismatch === true,
      canvasWebglMismatch: input.canvasWebglMismatch === true,
    },
    timezoneCountry: timezoneToCountry(input.intlTimezone),
    localeRegion: localeToRegion(input.intlLocale),
  };
}
