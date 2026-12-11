/**
 * Allocation-free textual IP parsing shared by the reader, the compiler and
 * the feed parsers. No regular expressions, no intermediate strings.
 */

export interface ParsedIp {
  /** IPv4 address as an unsigned 32-bit integer (valid when the parse result is 4). */
  v4: number;
  /** Bits 127..96 of an IPv6 address (valid when the parse result is 6). */
  hi32: number;
  /** Bits 95..64 of an IPv6 address (valid when the parse result is 6). */
  lo32: number;
}

export type IpRange =
  | { version: 4; start: number; end: number }
  | { version: 6; start: bigint; end: bigint };

const MAX_U32 = 0xffff_ffff;
const MAX_U64 = 0xffff_ffff_ffff_ffffn;

const groups = new Uint16Array(8);
const scratch: ParsedIp = { v4: 0, hi32: 0, lo32: 0 };

/**
 * Parses a strict dotted-quad (four decimal octets, no leading zeros) found in
 * `text[from, to)`. Returns the address as an unsigned 32-bit integer or -1.
 */
export function parseIpv4ToU32(text: string, from = 0, to = text.length): number {
  let value = 0;
  let octet = 0;
  let digits = 0;
  let dots = 0;
  for (let i = from; i < to; i++) {
    const c = text.charCodeAt(i);
    if (c >= 48 && c <= 57) {
      if (digits === 1 && octet === 0) return -1;
      octet = octet * 10 + (c - 48);
      if (++digits > 3 || octet > 255) return -1;
    } else if (c === 46) {
      if (digits === 0 || ++dots > 3) return -1;
      value = value * 256 + octet;
      octet = 0;
      digits = 0;
    } else {
      return -1;
    }
  }
  if (dots !== 3 || digits === 0) return -1;
  return value * 256 + octet;
}

/** Parses `text[from, to)` as an IPv6 address into the shared `groups` scratch. */
function parseIpv6Groups(text: string, from: number, to: number): boolean {
  let count = 0;
  let compressAt = -1;
  let i = from;
  if (to - from < 2) return false;
  if (text.charCodeAt(i) === 58) {
    if (text.charCodeAt(i + 1) !== 58) return false;
    compressAt = 0;
    i += 2;
  }
  while (i < to) {
    const groupStart = i;
    let value = 0;
    let digits = 0;
    while (i < to) {
      const c = text.charCodeAt(i);
      let digit: number;
      if (c >= 48 && c <= 57) digit = c - 48;
      else if (c >= 97 && c <= 102) digit = c - 87;
      else if (c >= 65 && c <= 70) digit = c - 55;
      else break;
      if (++digits > 4) return false;
      value = (value << 4) | digit;
      i++;
    }
    if (i < to && text.charCodeAt(i) === 46) {
      // Embedded dotted-quad tail, e.g. ::ffff:192.0.2.1
      if (count > 6) return false;
      const v4 = parseIpv4ToU32(text, groupStart, to);
      if (v4 < 0) return false;
      groups[count++] = v4 >>> 16;
      groups[count++] = v4 & 0xffff;
      break;
    }
    if (digits === 0 || count > 7) return false;
    groups[count++] = value;
    if (i === to) break;
    if (text.charCodeAt(i) !== 58) return false;
    if (++i === to) return false;
    if (text.charCodeAt(i) === 58) {
      if (compressAt >= 0) return false;
      compressAt = count;
      i++;
    }
  }
  if (compressAt < 0) return count === 8;
  if (count >= 8) return false;
  const tail = count - compressAt;
  for (let k = 1; k <= tail; k++) groups[8 - k] = groups[count - k];
  for (let k = compressAt; k < 8 - tail; k++) groups[k] = 0;
  return true;
}

/**
 * Parses a textual IP address without allocating.
 *
 * Returns 4 (result in `out.v4`; IPv4-mapped IPv6 such as `::ffff:a.b.c.d` is
 * unwrapped), 6 (upper 64 bits in `out.hi32` / `out.lo32`) or 0 when invalid.
 * A trailing zone identifier (`%eth0`) is ignored.
 */
export function parseIp(text: string, out: ParsedIp, from = 0, to = text.length): 0 | 4 | 6 {
  let colon = false;
  for (let i = from; i < to; i++) {
    const c = text.charCodeAt(i);
    if (c === 58) colon = true;
    else if (c === 37) {
      to = i;
      break;
    }
  }
  if (!colon) {
    const v4 = parseIpv4ToU32(text, from, to);
    if (v4 < 0) return 0;
    out.v4 = v4;
    return 4;
  }
  if (!parseIpv6Groups(text, from, to)) return 0;
  if ((groups[0] | groups[1] | groups[2] | groups[3] | groups[4]) === 0 && groups[5] === 0xffff) {
    out.v4 = ((groups[6] << 16) | groups[7]) >>> 0;
    return 4;
  }
  out.hi32 = ((groups[0] << 16) | groups[1]) >>> 0;
  out.lo32 = ((groups[2] << 16) | groups[3]) >>> 0;
  return 6;
}

/**
 * Expands a textual IPv6 address and returns its upper 64 bits (the /64
 * network part) as a bigint, or null when the text is not a valid IPv6
 * address. IPv4-mapped addresses yield 0n, their true upper 64 bits.
 */
export function expandIpv6ToHi64BigInt(text: string): bigint | null {
  let to = text.length;
  const zone = text.indexOf('%');
  if (zone >= 0) to = zone;
  if (text.indexOf(':') < 0 || !parseIpv6Groups(text, 0, to)) return null;
  return (
    (BigInt(groups[0]) << 48n) | (BigInt(groups[1]) << 32n) | (BigInt(groups[2]) << 16n) | BigInt(groups[3])
  );
}

function hi64(parsed: ParsedIp): bigint {
  return (BigInt(parsed.hi32) << 32n) | BigInt(parsed.lo32);
}

/**
 * Parses `a.b.c.d`, `a.b.c.d/len`, an IPv6 address or an IPv6 CIDR into an
 * inclusive range. IPv6 ranges are expressed in /64 units (upper 64 bits), so
 * prefixes longer than /64 widen to the enclosing /64. Returns null if invalid.
 */
export function parseCidrOrIp(text: string): IpRange | null {
  const slash = text.indexOf('/');
  const addrEnd = slash < 0 ? text.length : slash;
  const kind = parseIp(text, scratch, 0, addrEnd);
  if (kind === 0) return null;
  let prefix = -1;
  if (slash >= 0) {
    if (slash + 1 >= text.length || text.length - slash > 4) return null;
    prefix = 0;
    for (let i = slash + 1; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if (c < 48 || c > 57) return null;
      prefix = prefix * 10 + (c - 48);
    }
  }
  if (kind === 4) {
    const mapped = text.lastIndexOf(':', addrEnd - 1) >= 0;
    if (prefix < 0) prefix = 32;
    else if (mapped) prefix -= 96;
    if (prefix < 0 || prefix > 32) return null;
    const size = 2 ** (32 - prefix);
    const start = Math.floor(scratch.v4 / size) * size;
    return { version: 4, start, end: start + size - 1 };
  }
  if (prefix < 0) prefix = 128;
  if (prefix > 128) return null;
  const network = hi64(scratch);
  if (prefix >= 64) return { version: 6, start: network, end: network };
  const hostMask = MAX_U64 >> BigInt(prefix);
  const start = network & ~hostMask & MAX_U64;
  return { version: 6, start, end: start | hostMask };
}

/**
 * Parses an inclusive `first`..`last` address pair (both the same family).
 * IPv6 ranges are reduced to /64 units. Returns null if invalid or inverted.
 */
export function parseIpRange(first: string, last: string): IpRange | null {
  const firstKind = parseIp(first, scratch);
  if (firstKind === 0) return null;
  if (firstKind === 4) {
    const start = scratch.v4;
    if (parseIp(last, scratch) !== 4 || scratch.v4 < start) return null;
    return { version: 4, start, end: scratch.v4 };
  }
  const start = hi64(scratch);
  if (parseIp(last, scratch) !== 6) return null;
  const end = hi64(scratch);
  return end < start ? null : { version: 6, start, end };
}

/** Formats an unsigned 32-bit integer as a dotted quad. */
export function formatIpv4(value: number): string {
  return `${value >>> 24}.${(value >>> 16) & 255}.${(value >>> 8) & 255}.${value & 255}`;
}

export { MAX_U32, MAX_U64 };
