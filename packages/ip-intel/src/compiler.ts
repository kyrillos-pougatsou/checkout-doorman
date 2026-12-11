/**
 * Sweep-line interval compiler: turns arbitrary overlapping IPv4 / IPv6 ranges
 * into the strictly disjoint, sorted, coalesced tables of a DMIP v1 image.
 *
 * Pure and deterministic: the output depends only on the set of input ranges
 * (not their order) and on `builtAtUnix`.
 */
import {
  DMIP_CRC_OFFSET,
  DMIP_HEADER_SIZE,
  DMIP_MAGIC_BYTES,
  DMIP_V4_RECORD_SIZE,
  DMIP_V6_RECORD_SIZE,
  DMIP_VERSION,
  FLAG_BOGON,
  FLAG_HOSTING,
  FLAG_MOBILE_CGNAT,
  FLAG_RELAY,
  FLAG_VPN,
  computeDmipCrc32,
} from '#ip-intel/format';
import { MAX_U32, MAX_U64, parseCidrOrIp } from '#ip-intel/ip';

export interface IpRangeInput<T extends number | bigint> {
  /** First address of the range, inclusive. */
  start: T;
  /** Last address of the range, inclusive. */
  end: T;
  /** Origin ASN; 0 or omitted when the source does not know it. */
  asn?: number;
  /** ISO 3166-1 alpha-2 country; omitted, empty or `XX` when unknown. */
  country?: string;
  /** FLAG_* bitmask contributed by this range. */
  flags?: number;
  /** Higher priority wins the ASN / country choice before prefix width is considered. Default 0. */
  priority?: number;
}

/** IPv4 range over unsigned 32-bit addresses. */
export type V4RangeInput = IpRangeInput<number>;
/** IPv6 range over the upper 64 address bits (/64 granularity). */
export type V6RangeInput = IpRangeInput<bigint>;

export interface CompileInput {
  v4Ranges: readonly V4RangeInput[];
  v6Ranges: readonly V6RangeInput[];
  /** Build timestamp stored in the header. Defaults to 0 so compilation stays pure. */
  builtAtUnix?: number;
  /**
   * Inject the RFC reserved / private / shared ranges (default true). Production
   * builds always keep this on; tests turn it off to treat documentation
   * prefixes as ordinary public space.
   */
  includeReservedRanges?: boolean;
}

/** Disjoint, sorted, coalesced intervals in columnar form. */
export interface DisjointTable<A extends Uint32Array | BigUint64Array> {
  count: number;
  start: A;
  end: A;
  asn: Uint32Array;
  /** Two ASCII bytes packed little-endian (first letter in the low byte). */
  country: Uint16Array;
  flags: Uint16Array;
}

const UNKNOWN_COUNTRY_CODE = 0x5858; // 'XX'

/**
 * Relay egress addresses sit inside CDN networks and are routinely listed by
 * VPN / datacenter feeds as well. A relay user is an ordinary consumer, so a
 * segment flagged as relay never also reports hosting or VPN.
 */
const RELAY_MASKED_FLAGS = FLAG_HOSTING | FLAG_VPN;

const RESERVED_CIDRS: ReadonlyArray<readonly [cidr: string, flags: number]> = [
  ['0.0.0.0/8', FLAG_BOGON],
  ['10.0.0.0/8', FLAG_BOGON],
  ['100.64.0.0/10', FLAG_MOBILE_CGNAT],
  ['127.0.0.0/8', FLAG_BOGON],
  ['169.254.0.0/16', FLAG_BOGON],
  ['172.16.0.0/12', FLAG_BOGON],
  ['192.0.0.0/24', FLAG_BOGON],
  ['192.0.2.0/24', FLAG_BOGON],
  ['192.168.0.0/16', FLAG_BOGON],
  ['198.18.0.0/15', FLAG_BOGON],
  ['198.51.100.0/24', FLAG_BOGON],
  ['203.0.113.0/24', FLAG_BOGON],
  ['224.0.0.0/4', FLAG_BOGON],
  ['240.0.0.0/4', FLAG_BOGON],
  ['::1/128', FLAG_BOGON],
  ['2001:db8::/32', FLAG_BOGON],
  ['fc00::/7', FLAG_BOGON],
  ['fe80::/10', FLAG_BOGON],
  ['ff00::/8', FLAG_BOGON],
];

/** Reserved ranges that every production index carries, split by family. */
export function reservedRanges(): { v4: V4RangeInput[]; v6: V6RangeInput[] } {
  const v4: V4RangeInput[] = [];
  const v6: V6RangeInput[] = [];
  for (const [cidr, flags] of RESERVED_CIDRS) {
    const range = parseCidrOrIp(cidr);
    if (range === null) throw new Error(`Invalid reserved CIDR ${cidr}`);
    if (range.version === 4) v4.push({ start: range.start, end: range.end, flags });
    else v6.push({ start: range.start, end: range.end, flags });
  }
  return { v4, v6 };
}

/** Packs a two-letter country into its on-disk uint16; 0 when unknown. */
function encodeCountry(country: string | undefined): number {
  if (country === undefined || country.length !== 2) return 0;
  let a = country.charCodeAt(0);
  let b = country.charCodeAt(1);
  if (a >= 97 && a <= 122) a -= 32;
  if (b >= 97 && b <= 122) b -= 32;
  if (a < 65 || a > 90 || b < 65 || b > 90) return 0;
  const code = a | (b << 8);
  return code === UNKNOWN_COUNTRY_CODE ? 0 : code;
}

/** Reorders a packed country so that numeric order equals alphabetical order. */
function alphabetical(code: number): number {
  return ((code & 0xff) << 8) | (code >>> 8);
}

/** Range attributes in columnar form plus sweep coordinates. */
interface SweepColumns {
  n: number;
  /** Index of the first elementary segment covered. */
  startIdx: Uint32Array;
  /** Index one past the last elementary segment covered. */
  endIdx: Uint32Array;
  asn: Uint32Array;
  country: Uint16Array;
  flags: Uint16Array;
  /** Specificity rank: 0 is the range that wins ASN / country selection first. */
  rank: Uint32Array;
}

/** Runs of consecutive elementary segments sharing one (asn, country, flags). */
interface SweepRuns {
  count: number;
  firstSeg: Uint32Array;
  lastSeg: Uint32Array;
  asn: Uint32Array;
  country: Uint16Array;
  flags: Uint16Array;
}

/** Binary min-heap of uint32 keys with a fixed capacity. */
class MinHeap {
  private readonly keys: Uint32Array;
  size = 0;

  constructor(capacity: number) {
    this.keys = new Uint32Array(capacity);
  }

  peek(): number {
    return this.keys[0];
  }

  push(key: number): void {
    const keys = this.keys;
    let i = this.size++;
    while (i > 0) {
      const parent = (i - 1) >> 1;
      if (keys[parent] <= key) break;
      keys[i] = keys[parent];
      i = parent;
    }
    keys[i] = key;
  }

  pop(): void {
    const keys = this.keys;
    const last = keys[--this.size];
    const size = this.size;
    let i = 0;
    for (;;) {
      let child = 2 * i + 1;
      if (child >= size) break;
      if (child + 1 < size && keys[child + 1] < keys[child]) child++;
      if (keys[child] >= last) break;
      keys[i] = keys[child];
      i = child;
    }
    keys[i] = last;
  }
}

/** Stable counting sort of range indices by a coordinate key in [0, buckets). */
function orderBy(keys: Uint32Array, n: number, buckets: number): Uint32Array {
  const offsets = new Uint32Array(buckets + 1);
  for (let i = 0; i < n; i++) offsets[keys[i] + 1]++;
  for (let b = 0; b < buckets; b++) offsets[b + 1] += offsets[b];
  const order = new Uint32Array(n);
  for (let i = 0; i < n; i++) order[offsets[keys[i]]++] = i;
  return order;
}

/**
 * The sweep itself, over compressed coordinates. Segment `s` is the address
 * span between boundary `s` and boundary `s + 1`; a range covers segments
 * [startIdx, endIdx). At every segment the flags of all active ranges are
 * ORed and the ASN / country come from the best-ranked active range that
 * knows them. Privacy relay egress then takes precedence over the hosting and
 * VPN classes (see RELAY_MASKED_FLAGS). Consecutive segments with identical
 * attributes are coalesced.
 */
function sweep(cols: SweepColumns, segments: number): SweepRuns {
  const { n, startIdx, endIdx, asn, country, flags, rank } = cols;
  const byStart = orderBy(startIdx, n, segments + 1);
  const byEnd = orderBy(endIdx, n, segments + 1);
  const rankToRange = new Uint32Array(n);
  for (let i = 0; i < n; i++) rankToRange[rank[i]] = i;

  const asnHeap = new MinHeap(n);
  const countryHeap = new MinHeap(n);
  const bitCounts = new Int32Array(16);
  let activeFlags = 0;
  let active = 0;
  let nextStart = 0;
  let nextEnd = 0;

  const runs: SweepRuns = {
    count: 0,
    firstSeg: new Uint32Array(segments),
    lastSeg: new Uint32Array(segments),
    asn: new Uint32Array(segments),
    country: new Uint16Array(segments),
    flags: new Uint16Array(segments),
  };

  for (let seg = 0; seg < segments; seg++) {
    while (nextEnd < n && endIdx[byEnd[nextEnd]] === seg) {
      let bits = flags[byEnd[nextEnd++]];
      for (let bit = 0; bits !== 0; bit++, bits >>>= 1) {
        if ((bits & 1) !== 0 && --bitCounts[bit] === 0) activeFlags &= ~(1 << bit);
      }
      active--;
    }
    while (nextStart < n && startIdx[byStart[nextStart]] === seg) {
      const range = byStart[nextStart++];
      let bits = flags[range];
      for (let bit = 0; bits !== 0; bit++, bits >>>= 1) {
        if ((bits & 1) !== 0 && bitCounts[bit]++ === 0) activeFlags |= 1 << bit;
      }
      if (asn[range] !== 0) asnHeap.push(rank[range]);
      if (country[range] !== 0) countryHeap.push(rank[range]);
      active++;
    }
    if (active === 0) continue;
    while (asnHeap.size > 0 && endIdx[rankToRange[asnHeap.peek()]] <= seg) asnHeap.pop();
    while (countryHeap.size > 0 && endIdx[rankToRange[countryHeap.peek()]] <= seg) countryHeap.pop();
    const segAsn = asnHeap.size > 0 ? asn[rankToRange[asnHeap.peek()]] : 0;
    const segCountry = countryHeap.size > 0 ? country[rankToRange[countryHeap.peek()]] : 0;
    const segFlags = (activeFlags & FLAG_RELAY) !== 0 ? activeFlags & ~RELAY_MASKED_FLAGS : activeFlags;
    if (segAsn === 0 && segCountry === 0 && segFlags === 0) continue;

    const prev = runs.count - 1;
    if (
      prev >= 0 &&
      runs.lastSeg[prev] === seg - 1 &&
      runs.asn[prev] === segAsn &&
      runs.country[prev] === segCountry &&
      runs.flags[prev] === segFlags
    ) {
      runs.lastSeg[prev] = seg;
    } else {
      const at = runs.count++;
      runs.firstSeg[at] = seg;
      runs.lastSeg[at] = seg;
      runs.asn[at] = segAsn;
      runs.country[at] = segCountry;
      runs.flags[at] = segFlags;
    }
  }
  return runs;
}

/** First index in sorted `coords[0, m)` whose value is >= `value`. */
function lowerBound<T extends number | bigint>(coords: ArrayLike<T>, m: number, value: T): number {
  let lo = 0;
  let hi = m;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (coords[mid] < value) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** Removes duplicates from a sorted typed array in place and returns the new length. */
function dedupeSorted<T extends number | bigint>(sorted: { [index: number]: T; length: number }): number {
  let m = 0;
  for (let i = 0; i < sorted.length; i++) {
    if (m === 0 || sorted[i] !== sorted[m - 1]) sorted[m++] = sorted[i];
  }
  return m;
}

/**
 * Orders ranges from most to least specific: higher priority first, then the
 * narrower range, then value-based tie-breakers (later start, lower ASN,
 * alphabetically first country) so that the result does not depend on input
 * order.
 */
function rankBySpecificity<T extends number | bigint>(
  n: number,
  starts: ArrayLike<T>,
  ends: ArrayLike<T>,
  priority: Float64Array,
  asn: Uint32Array,
  country: Uint16Array,
): Uint32Array {
  const order = new Uint32Array(n);
  for (let i = 0; i < n; i++) order[i] = i;
  // Subtraction is well defined here: both operands of a pair are numbers, or both are bigints.
  const width = (i: number): number | bigint => (ends[i] as number) - (starts[i] as number);
  order.sort((a, b) => {
    if (priority[a] !== priority[b]) return priority[a] > priority[b] ? -1 : 1;
    const widthA = width(a);
    const widthB = width(b);
    if (widthA !== widthB) return widthA < widthB ? -1 : 1;
    if (starts[a] !== starts[b]) return starts[a] > starts[b] ? -1 : 1;
    if (asn[a] !== asn[b]) return asn[a] - asn[b];
    return alphabetical(country[a]) - alphabetical(country[b]);
  });
  const rank = new Uint32Array(n);
  for (let k = 0; k < n; k++) rank[order[k]] = k;
  return rank;
}

interface FamilyOps<T extends number | bigint, A extends Uint32Array | BigUint64Array> {
  label: string;
  max: T;
  /** Typed array able to hold every address of the family. */
  makeCoords(length: number): { [index: number]: T; length: number; sort(): unknown };
  makeOutput(length: number): A;
  successor(value: T): T;
  predecessor(value: T): T;
  isValid(value: T): boolean;
}

function decompose<T extends number | bigint, A extends Uint32Array | BigUint64Array>(
  input: readonly IpRangeInput<T>[],
  ops: FamilyOps<T, A>,
): DisjointTable<A> {
  // Drop ranges that carry no information; validate the rest.
  const ranges: IpRangeInput<T>[] = [];
  for (const range of input) {
    if (!ops.isValid(range.start) || !ops.isValid(range.end) || range.start > range.end) {
      throw new RangeError(`Invalid ${ops.label} range ${String(range.start)}..${String(range.end)}`);
    }
    const asn = range.asn ?? 0;
    const flags = range.flags ?? 0;
    if (!Number.isInteger(asn) || asn < 0 || asn > MAX_U32) throw new RangeError(`Invalid ASN ${asn}`);
    if (!Number.isInteger(flags) || flags < 0 || flags > 0xffff) throw new RangeError(`Invalid flags ${flags}`);
    if (asn !== 0 || flags !== 0 || encodeCountry(range.country) !== 0) ranges.push(range);
  }
  const n = ranges.length;

  // Boundaries: every range start and every (end + 1) that still fits the family.
  const coords = ops.makeCoords(2 * n);
  for (let i = 0; i < n; i++) {
    const { start, end } = ranges[i];
    coords[2 * i] = start;
    coords[2 * i + 1] = end === ops.max ? start : ops.successor(end);
  }
  coords.sort();
  const segments = dedupeSorted(coords);

  const cols: SweepColumns = {
    n,
    startIdx: new Uint32Array(n),
    endIdx: new Uint32Array(n),
    asn: new Uint32Array(n),
    country: new Uint16Array(n),
    flags: new Uint16Array(n),
    rank: new Uint32Array(0),
  };
  const starts = ops.makeCoords(n);
  const ends = ops.makeCoords(n);
  const priority = new Float64Array(n);
  for (let i = 0; i < n; i++) {
    const range = ranges[i];
    starts[i] = range.start;
    ends[i] = range.end;
    priority[i] = range.priority ?? 0;
    cols.startIdx[i] = lowerBound(coords, segments, range.start);
    cols.endIdx[i] = range.end === ops.max ? segments : lowerBound(coords, segments, ops.successor(range.end));
    cols.asn[i] = range.asn ?? 0;
    cols.country[i] = encodeCountry(range.country);
    cols.flags[i] = range.flags ?? 0;
  }
  cols.rank = rankBySpecificity(n, starts, ends, priority, cols.asn, cols.country);

  const runs = sweep(cols, segments);
  const table: DisjointTable<A> = {
    count: runs.count,
    start: ops.makeOutput(runs.count),
    end: ops.makeOutput(runs.count),
    asn: runs.asn.subarray(0, runs.count),
    country: runs.country.subarray(0, runs.count),
    flags: runs.flags.subarray(0, runs.count),
  };
  for (let i = 0; i < runs.count; i++) {
    const last = runs.lastSeg[i];
    table.start[i] = coords[runs.firstSeg[i]];
    table.end[i] = last + 1 < segments ? ops.predecessor(coords[last + 1]) : ops.max;
  }
  return table;
}

const V4_OPS: FamilyOps<number, Uint32Array> = {
  label: 'IPv4',
  max: MAX_U32,
  makeCoords: (length) => new Float64Array(length),
  makeOutput: (length) => new Uint32Array(length),
  successor: (value) => value + 1,
  predecessor: (value) => value - 1,
  isValid: (value) => Number.isInteger(value) && value >= 0 && value <= MAX_U32,
};

const V6_OPS: FamilyOps<bigint, BigUint64Array> = {
  label: 'IPv6',
  max: MAX_U64,
  makeCoords: (length) => new BigUint64Array(length),
  makeOutput: (length) => new BigUint64Array(length),
  successor: (value) => value + 1n,
  predecessor: (value) => value - 1n,
  isValid: (value) => typeof value === 'bigint' && value >= 0n && value <= MAX_U64,
};

/** Decomposes overlapping IPv4 ranges into disjoint sorted coalesced intervals. */
export function decomposeV4Ranges(ranges: readonly V4RangeInput[]): DisjointTable<Uint32Array> {
  return decompose(ranges, V4_OPS);
}

/** Decomposes overlapping IPv6 (/64 unit) ranges into disjoint sorted coalesced intervals. */
export function decomposeV6Ranges(ranges: readonly V6RangeInput[]): DisjointTable<BigUint64Array> {
  return decompose(ranges, V6_OPS);
}

/** Compiles overlapping ranges into a complete DMIP v1 image. */
export function compileDisjointIpIndex(input: CompileInput): Buffer {
  let v4Ranges = input.v4Ranges;
  let v6Ranges = input.v6Ranges;
  if (input.includeReservedRanges !== false) {
    const reserved = reservedRanges();
    v4Ranges = [...v4Ranges, ...reserved.v4];
    v6Ranges = [...v6Ranges, ...reserved.v6];
  }
  const builtAtUnix = input.builtAtUnix ?? 0;
  if (!Number.isSafeInteger(builtAtUnix) || builtAtUnix < 0) {
    throw new RangeError(`Invalid builtAtUnix ${builtAtUnix}`);
  }
  const v4 = decomposeV4Ranges(v4Ranges);
  const v6 = decomposeV6Ranges(v6Ranges);

  const v6Offset = DMIP_HEADER_SIZE + v4.count * DMIP_V4_RECORD_SIZE;
  const image = Buffer.alloc(v6Offset + v6.count * DMIP_V6_RECORD_SIZE);
  const view = new DataView(image.buffer, image.byteOffset, image.byteLength);
  image.set(DMIP_MAGIC_BYTES, 0);
  view.setUint32(4, DMIP_VERSION, true);
  view.setBigUint64(8, BigInt(builtAtUnix), true);
  view.setUint32(16, v4.count, true);
  view.setUint32(20, DMIP_HEADER_SIZE, true);
  view.setUint32(24, v6.count, true);
  view.setUint32(28, v6Offset, true);

  let offset = DMIP_HEADER_SIZE;
  for (let i = 0; i < v4.count; i++, offset += DMIP_V4_RECORD_SIZE) {
    view.setUint32(offset, v4.start[i], true);
    view.setUint32(offset + 4, v4.end[i], true);
    view.setUint32(offset + 8, v4.asn[i], true);
    view.setUint16(offset + 12, v4.country[i] || UNKNOWN_COUNTRY_CODE, true);
    view.setUint16(offset + 14, v4.flags[i], true);
  }
  for (let i = 0; i < v6.count; i++, offset += DMIP_V6_RECORD_SIZE) {
    view.setBigUint64(offset, v6.start[i], true);
    view.setBigUint64(offset + 8, v6.end[i], true);
    view.setUint32(offset + 16, v6.asn[i], true);
    view.setUint16(offset + 20, v6.country[i] || UNKNOWN_COUNTRY_CODE, true);
    view.setUint16(offset + 22, v6.flags[i], true);
  }
  view.setUint32(DMIP_CRC_OFFSET, computeDmipCrc32(image), true);
  return image;
}
