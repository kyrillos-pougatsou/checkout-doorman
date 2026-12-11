/**
 * Pure text parsers for the public feeds consumed by the index builder. Each
 * parser appends ranges to a sink and returns the number of rows it accepted;
 * malformed rows are skipped so a partially damaged feed still contributes.
 */
import type { V4RangeInput, V6RangeInput } from '#ip-intel/compiler';
import { FLAG_HOSTING, FLAG_RELAY } from '#ip-intel/format';
import { parseCidrOrIp, parseIpRange } from '#ip-intel/ip';
import type { IpRange } from '#ip-intel/ip';

export interface RangeSink {
  v4: V4RangeInput[];
  v6: V6RangeInput[];
}

export interface RangeAttributes {
  asn?: number;
  country?: string;
  flags?: number;
  priority?: number;
}

/** Priority of relay egress rows: their per-range country beats the ASN registry country. */
export const RELAY_COUNTRY_PRIORITY = 10;

export function createRangeSink(): RangeSink {
  return { v4: [], v6: [] };
}

function forEachLine(text: string, visit: (line: string) => void): void {
  let pos = 0;
  while (pos < text.length) {
    let newline = text.indexOf('\n', pos);
    if (newline < 0) newline = text.length;
    let end = newline;
    if (end > pos && text.charCodeAt(end - 1) === 13) end--;
    if (end > pos) visit(text.slice(pos, end));
    pos = newline + 1;
  }
}

function pushRange(sink: RangeSink, range: IpRange | null, attrs: RangeAttributes): boolean {
  if (range === null) return false;
  if (range.version === 4) sink.v4.push({ start: range.start, end: range.end, ...attrs });
  else sink.v6.push({ start: range.start, end: range.end, ...attrs });
  return true;
}

function parseAsn(text: string | undefined): number {
  if (text === undefined || text.length === 0 || text.length > 10) return -1;
  let value = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 48 || c > 57) return -1;
    value = value * 10 + (c - 48);
  }
  return value <= 0xffff_ffff ? value : -1;
}

/** Keeps one shared string per country code instead of one per feed row. */
function makeInterner(): (value: string) => string {
  const seen = new Map<string, string>();
  return (value) => {
    let kept = seen.get(value);
    if (kept === undefined) {
      kept = String(value);
      seen.set(value, kept);
    }
    return kept;
  };
}

/**
 * `range_start <TAB> range_end <TAB> asn <TAB> country <TAB> description`.
 * Unrouted rows (ASN 0) are skipped. `classify` maps an ASN to extra flags.
 */
export function parseIp2AsnTsv(text: string, sink: RangeSink, classify: (asn: number) => number): number {
  const intern = makeInterner();
  let accepted = 0;
  forEachLine(text, (line) => {
    const cols = line.split('\t', 4);
    const asn = parseAsn(cols[2]);
    if (cols.length < 4 || asn <= 0) return;
    const attrs = { asn, country: intern(cols[3]), flags: classify(asn) };
    if (pushRange(sink, parseIpRange(cols[0], cols[1]), attrs)) accepted++;
  });
  return accepted;
}

/** `range_start,range_end,asn[,organisation]` (organisation may contain commas). */
export function parseAsnRangeCsv(text: string, sink: RangeSink, classify: (asn: number) => number): number {
  let accepted = 0;
  forEachLine(text, (line) => {
    const cols = line.split(',', 3);
    const asn = parseAsn(cols[2]);
    if (asn <= 0) return;
    if (pushRange(sink, parseIpRange(cols[0], cols[1]), { asn, flags: classify(asn) })) accepted++;
  });
  return accepted;
}

/** `range_start,range_end,country`. */
export function parseCountryRangeCsv(text: string, sink: RangeSink): number {
  const intern = makeInterner();
  let accepted = 0;
  forEachLine(text, (line) => {
    const cols = line.split(',', 3);
    if (cols.length < 3 || cols[2].length !== 2) return;
    if (pushRange(sink, parseIpRange(cols[0], cols[1]), { country: intern(cols[2]) })) accepted++;
  });
  return accepted;
}

/** One CIDR or bare address per line; blank lines and `#` comments are ignored. */
export function parseCidrList(text: string, sink: RangeSink, flags: number): number {
  let accepted = 0;
  forEachLine(text, (raw) => {
    const line = raw.trim();
    if (line.length === 0 || line.charCodeAt(0) === 35) return;
    if (pushRange(sink, parseCidrOrIp(line), { flags })) accepted++;
  });
  return accepted;
}

/** `range_start,range_end,name,url` datacenter ranges. */
export function parseDatacenterRangeCsv(text: string, sink: RangeSink): number {
  let accepted = 0;
  forEachLine(text, (line) => {
    const cols = line.split(',', 2);
    if (cols.length < 2) return;
    if (pushRange(sink, parseIpRange(cols[0], cols[1]), { flags: FLAG_HOSTING })) accepted++;
  });
  return accepted;
}

/** `cidr,country,region,city,` privacy relay egress ranges. */
export function parseRelayEgressCsv(text: string, sink: RangeSink): number {
  const intern = makeInterner();
  let accepted = 0;
  forEachLine(text, (line) => {
    const cols = line.split(',', 2);
    const attrs: RangeAttributes = { flags: FLAG_RELAY, priority: RELAY_COUNTRY_PRIORITY };
    if (cols.length > 1 && cols[1].length === 2) attrs.country = intern(cols[1]);
    if (pushRange(sink, parseCidrOrIp(cols[0]), attrs)) accepted++;
  });
  return accepted;
}
