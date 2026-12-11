/**
 * Zero-copy reader for the DMIP v1 index.
 *
 * The file is mapped with mmap(2) through the optional native addon, so its
 * pages live in the kernel page cache (shared with the Go edge process) and
 * never enter the V8 heap. Without the addon the file is read into memory
 * instead; lookups behave identically.
 */
import fs from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import {
  DMIP_V4_RECORD_SIZE,
  DMIP_V6_RECORD_SIZE,
  FLAG_BOGON,
  FLAG_HOSTING,
  FLAG_MOBILE_CGNAT,
  FLAG_PROXY,
  FLAG_RELAY,
  FLAG_TOR,
  FLAG_VPN,
  NON_CORROBORATION_FLAGS,
  UNKNOWN_COUNTRY,
  parseDmipHeader,
  resolveIpIndexPath,
} from '#ip-intel/format';
import type { DmipHeader } from '#ip-intel/format';
import { parseIp } from '#ip-intel/ip';
import type { ParsedIp } from '#ip-intel/ip';

export interface IpLookupResult {
  /** The address exactly as it was passed to `lookup`. */
  ip: string;
  /** 4 also for IPv4-mapped IPv6 input (`::ffff:a.b.c.d`). */
  version: 4 | 6;
  /** Origin ASN, 0 when unknown. */
  asn: number;
  /** ISO 3166-1 alpha-2 country, `XX` when unknown. */
  country: string;
  /** Raw FLAG_* bitmask. */
  flags: number;
  isHosting: boolean;
  isVpn: boolean;
  isProxy: boolean;
  isTor: boolean;
  /** Privacy relay egress; never reported together with `isHosting` or `isVpn`. */
  isRelay: boolean;
  isMobileCgnat: boolean;
  isBogon: boolean;
  /** `v4:a.b.c.0/24` or `v6:xxxx:xxxx:xxxx::/48` (lowercase hex groups without leading zeros). */
  subnetKey: string;
  /** True only when no hosting / VPN / proxy / Tor / relay / CGNAT / bogon flag is set. */
  isCorroborationEligibleSubnet: boolean;
}

export interface IpIntelReaderOptions {
  /** Index path. Default: `DOORMAN_IP_INDEX_PATH` or the built-in path. */
  path?: string;
  /** Minimum time between two stat(2) checks in `reloadIfChanged`. Default 30 000 ms. */
  reloadCheckIntervalMs?: number;
  /** Use the native mmap addon when it is available. Default true. */
  preferMmap?: boolean;
  /** Verify the image CRC on every (re)load. Default true. */
  verifyCrc?: boolean;
}

type MmapFile = (path: string) => ArrayBuffer;

let nativeMmap: MmapFile | null | undefined;

/** Loads the optional native addon once; null when it has not been built. */
function loadNativeMmap(): MmapFile | null {
  if (nativeMmap === undefined) {
    try {
      const addonPath = fileURLToPath(new URL('../native/mmap_ip.node', import.meta.url));
      const addon = createRequire(import.meta.url)(addonPath) as { mmapFile?: MmapFile };
      nativeMmap = typeof addon.mmapFile === 'function' ? addon.mmapFile : null;
    } catch {
      nativeMmap = null;
    }
  }
  return nativeMmap;
}

/** True when the native mmap addon is built and loadable in this process. */
export function isNativeMmapAvailable(): boolean {
  return loadNativeMmap() !== null;
}

const countryCache: Array<string | undefined> = [];

function countryFromCode(code: number): string {
  let country = countryCache[code];
  if (country === undefined) {
    country = String.fromCharCode(code & 0xff, code >>> 8);
    countryCache[code] = country;
  }
  return country;
}

export class IpIntelReader {
  readonly path: string;
  /** True while the active image is an mmap(2) mapping rather than a heap copy. */
  usingMmap = false;
  /** Error of the most recent failed reload; the previous image keeps being served. */
  lastReloadError: Error | null = null;

  private readonly reloadCheckIntervalMs: number;
  private readonly preferMmap: boolean;
  private readonly verifyCrc: boolean;
  private readonly parsed: ParsedIp = { v4: 0, hi32: 0, lo32: 0 };

  private view!: DataView;
  private header!: DmipHeader;
  private lastCheckMs = 0;
  // Identity of the file behind the last load attempt (successful or not).
  private seenIno = -1;
  private seenMtimeMs = -1;
  private seenSize = -1;

  /** Opens the index at `options.path`; throws if it is missing or invalid. */
  constructor(options: IpIntelReaderOptions | string = {}) {
    const opts = typeof options === 'string' ? { path: options } : options;
    this.path = opts.path ?? resolveIpIndexPath();
    this.reloadCheckIntervalMs = opts.reloadCheckIntervalMs ?? 30_000;
    this.preferMmap = opts.preferMmap !== false;
    this.verifyCrc = opts.verifyCrc !== false;
    this.load();
    this.lastCheckMs = Date.now();
  }

  /** Unix time at which the active image was built. */
  get builtAtUnix(): number {
    return this.header.builtAtUnix;
  }

  get v4Count(): number {
    return this.header.v4Count;
  }

  get v6Count(): number {
    return this.header.v6Count;
  }

  /**
   * Re-opens the index if the file at `path` was replaced (different inode,
   * mtime or size). The file system is consulted at most once per
   * `reloadCheckIntervalMs`, so this is cheap enough to call on every request.
   * Returns true when a new image went live. A replacement that fails
   * validation is reported through `lastReloadError` and the previous image
   * stays active.
   */
  reloadIfChanged(): boolean {
    const now = Date.now();
    if (now - this.lastCheckMs < this.reloadCheckIntervalMs) return false;
    this.lastCheckMs = now;
    try {
      const stat = fs.statSync(this.path);
      if (stat.ino === this.seenIno && stat.mtimeMs === this.seenMtimeMs && stat.size === this.seenSize) {
        return false;
      }
      this.load();
      this.lastReloadError = null;
      return true;
    } catch (error) {
      this.lastReloadError = error instanceof Error ? error : new Error(String(error));
      return false;
    }
  }

  /** Looks up a textual IPv4 / IPv6 address. Returns null when `ip` is not a valid address. */
  lookup(ip: string): IpLookupResult | null {
    const parsed = this.parsed;
    const kind = parseIp(ip, parsed);
    if (kind === 0) return null;
    const view = this.view;
    let asn = 0;
    let countryCode = 0;
    let flags = 0;
    let subnetKey: string;

    if (kind === 4) {
      const addr = parsed.v4;
      const base = this.header.v4Offset;
      let lo = 0;
      let hi = this.header.v4Count;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (view.getUint32(base + mid * DMIP_V4_RECORD_SIZE, true) <= addr) lo = mid + 1;
        else hi = mid;
      }
      if (lo > 0) {
        const record = base + (lo - 1) * DMIP_V4_RECORD_SIZE;
        if (view.getUint32(record + 4, true) >= addr) {
          asn = view.getUint32(record + 8, true);
          countryCode = view.getUint16(record + 12, true);
          flags = view.getUint16(record + 14, true);
        }
      }
      subnetKey = `v4:${addr >>> 24}.${(addr >>> 16) & 255}.${(addr >>> 8) & 255}.0/24`;
    } else {
      // Records hold the upper 64 address bits little-endian: low word first.
      const addrHi = parsed.hi32;
      const addrLo = parsed.lo32;
      const base = this.header.v6Offset;
      let lo = 0;
      let hi = this.header.v6Count;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        const record = base + mid * DMIP_V6_RECORD_SIZE;
        const startHi = view.getUint32(record + 4, true);
        if (startHi < addrHi || (startHi === addrHi && view.getUint32(record, true) <= addrLo)) lo = mid + 1;
        else hi = mid;
      }
      if (lo > 0) {
        const record = base + (lo - 1) * DMIP_V6_RECORD_SIZE;
        const endHi = view.getUint32(record + 12, true);
        if (endHi > addrHi || (endHi === addrHi && view.getUint32(record + 8, true) >= addrLo)) {
          asn = view.getUint32(record + 16, true);
          countryCode = view.getUint16(record + 20, true);
          flags = view.getUint16(record + 22, true);
        }
      }
      subnetKey = `v6:${(addrHi >>> 16).toString(16)}:${(addrHi & 0xffff).toString(16)}:${(addrLo >>> 16).toString(16)}::/48`;
    }

    return {
      ip,
      version: kind,
      asn,
      country: countryCode === 0 ? UNKNOWN_COUNTRY : countryFromCode(countryCode),
      flags,
      isHosting: (flags & FLAG_HOSTING) !== 0,
      isVpn: (flags & FLAG_VPN) !== 0,
      isProxy: (flags & FLAG_PROXY) !== 0,
      isTor: (flags & FLAG_TOR) !== 0,
      isRelay: (flags & FLAG_RELAY) !== 0,
      isMobileCgnat: (flags & FLAG_MOBILE_CGNAT) !== 0,
      isBogon: (flags & FLAG_BOGON) !== 0,
      subnetKey,
      isCorroborationEligibleSubnet: (flags & NON_CORROBORATION_FLAGS) === 0,
    };
  }

  /** Maps (or reads) the file at `path`, validates it and makes it the active image. */
  private load(): void {
    // Stat before opening: if the file is replaced in between, the next check
    // sees a newer identity and reloads again instead of pinning a stale image.
    const stat = fs.statSync(this.path);
    this.seenIno = stat.ino;
    this.seenMtimeMs = stat.mtimeMs;
    this.seenSize = stat.size;

    let bytes: Uint8Array | null = null;
    let mapped = false;
    const mmapFile = this.preferMmap ? loadNativeMmap() : null;
    if (mmapFile !== null) {
      try {
        bytes = new Uint8Array(mmapFile(this.path));
        mapped = true;
      } catch {
        bytes = null;
      }
    }
    if (bytes === null) {
      const file = fs.readFileSync(this.path);
      bytes = new Uint8Array(file.buffer, file.byteOffset, file.byteLength);
    }
    const header = parseDmipHeader(bytes, { verifyCrc: this.verifyCrc });
    // Swap only after validation, so a bad replacement never becomes active.
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.header = header;
    this.usingMmap = mapped;
  }
}
