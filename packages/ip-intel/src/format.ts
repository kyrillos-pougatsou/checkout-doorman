/**
 * DMIP v1 on-disk layout (little-endian). The same immutable file is mapped
 * read-only by the Node reader (src/reader.ts) and the Go edge reader
 * (edge/ipintel/mmap_reader.go); any change here must be mirrored there.
 *
 * Header (64 bytes):
 *   0..3   magic "DMIP"
 *   4..7   version            uint32 = 1
 *   8..15  built_at_unix      uint64
 *   16..19 v4_count           uint32
 *   20..23 v4_offset          uint32 = 64
 *   24..27 v6_count           uint32
 *   28..31 v6_offset          uint32 = 64 + v4_count * 16
 *   32..35 crc32              uint32, CRC-32/IEEE of bytes [0, 32) followed by bytes [64, EOF)
 *   36..63 reserved zeros
 *
 * IPv4 record (16 bytes): start u32, end u32 (inclusive), asn u32, country 2 ASCII bytes, flags u16.
 * IPv6 record (24 bytes): start_hi64 u64, end_hi64 u64 (inclusive, upper 64 address bits),
 *                         asn u32, country 2 ASCII bytes, flags u16.
 */
import { crc32 } from 'node:zlib';

export const DMIP_MAGIC_BYTES: readonly number[] = [0x44, 0x4d, 0x49, 0x50];
export const DMIP_VERSION = 1;
export const DMIP_HEADER_SIZE = 64;
export const DMIP_V4_RECORD_SIZE = 16;
export const DMIP_V6_RECORD_SIZE = 24;
/** Byte length of the header prefix covered by the CRC (everything before the CRC field). */
export const DMIP_CRC_HEADER_PREFIX = 32;
export const DMIP_CRC_OFFSET = 32;

export const DEFAULT_IP_INDEX_PATH = '/var/lib/doorman/ip-intel/ip-intel.bin';

/** Cloud / VPS / datacenter / colocation ASN or CIDR. */
export const FLAG_HOSTING = 1 << 0;
/** Commercial VPN exit CIDR or ASN. */
export const FLAG_VPN = 1 << 1;
/** Open / anonymizing / public proxy exit CIDR. */
export const FLAG_PROXY = 1 << 2;
/** Tor exit node. */
export const FLAG_TOR = 1 << 3;
/**
 * Privacy relay egress (for example iCloud Private Relay). Relay users are
 * ordinary consumers whose TCP fingerprint legitimately differs from their
 * browser, so the compiler never combines this bit with FLAG_HOSTING or
 * FLAG_VPN: relay wins over both.
 */
export const FLAG_RELAY = 1 << 4;
/** RFC 6598 shared address space or a mobile carrier ASN: one address fronts thousands of subscribers. */
export const FLAG_MOBILE_CGNAT = 1 << 5;
/** Loopback / RFC 1918 / RFC 5737 / link-local / multicast / reserved space. */
export const FLAG_BOGON = 1 << 6;

/** Every flag that disqualifies a subnet from /24 (or /48) graph corroboration. */
export const NON_CORROBORATION_FLAGS =
  FLAG_HOSTING | FLAG_VPN | FLAG_PROXY | FLAG_TOR | FLAG_RELAY | FLAG_MOBILE_CGNAT | FLAG_BOGON;

export const UNKNOWN_COUNTRY = 'XX';

export interface DmipHeader {
  version: number;
  builtAtUnix: number;
  v4Count: number;
  v4Offset: number;
  v6Count: number;
  v6Offset: number;
  crc32: number;
}

/** Path of the active index: `DOORMAN_IP_INDEX_PATH` or the built-in default. */
export function resolveIpIndexPath(): string {
  return process.env.DOORMAN_IP_INDEX_PATH || DEFAULT_IP_INDEX_PATH;
}

/** CRC-32/IEEE over the header prefix [0, 32) and the record tables [64, EOF). */
export function computeDmipCrc32(bytes: Uint8Array): number {
  const head = crc32(bytes.subarray(0, DMIP_CRC_HEADER_PREFIX));
  return crc32(bytes.subarray(DMIP_HEADER_SIZE), head) >>> 0;
}

/**
 * Validates magic, version, table geometry and (optionally) the CRC of a DMIP
 * image. Throws a descriptive Error when the image must not be served.
 */
export function parseDmipHeader(bytes: Uint8Array, options: { verifyCrc?: boolean } = {}): DmipHeader {
  if (bytes.byteLength < DMIP_HEADER_SIZE) {
    throw new Error(`DMIP image too small: ${bytes.byteLength} bytes`);
  }
  for (let i = 0; i < DMIP_MAGIC_BYTES.length; i++) {
    if (bytes[i] !== DMIP_MAGIC_BYTES[i]) throw new Error('DMIP image has a bad magic number');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const version = view.getUint32(4, true);
  if (version !== DMIP_VERSION) throw new Error(`Unsupported DMIP version ${version}`);
  const builtAtUnix = view.getUint32(8, true) + view.getUint32(12, true) * 0x1_0000_0000;
  const v4Count = view.getUint32(16, true);
  const v4Offset = view.getUint32(20, true);
  const v6Count = view.getUint32(24, true);
  const v6Offset = view.getUint32(28, true);
  const storedCrc = view.getUint32(DMIP_CRC_OFFSET, true);
  if (v4Offset !== DMIP_HEADER_SIZE) throw new Error(`DMIP v4_offset must be 64, got ${v4Offset}`);
  if (v6Offset !== v4Offset + v4Count * DMIP_V4_RECORD_SIZE) {
    throw new Error('DMIP v6_offset does not follow the IPv4 table');
  }
  const expectedSize = v6Offset + v6Count * DMIP_V6_RECORD_SIZE;
  if (bytes.byteLength !== expectedSize) {
    throw new Error(`DMIP size mismatch: header implies ${expectedSize} bytes, image has ${bytes.byteLength}`);
  }
  if (options.verifyCrc !== false) {
    const actual = computeDmipCrc32(bytes);
    if (actual !== storedCrc) {
      throw new Error(`DMIP CRC mismatch: stored ${storedCrc.toString(16)}, computed ${actual.toString(16)}`);
    }
  }
  return { version, builtAtUnix, v4Count, v4Offset, v6Count, v6Offset, crc32: storedCrc };
}
