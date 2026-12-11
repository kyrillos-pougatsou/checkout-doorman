/**
 * Index builder: downloads the public feeds (with a last-good cache and
 * graceful degradation), compiles them into a DMIP v1 image and atomically
 * replaces the active index so mmap readers hot-swap on their next check.
 */
import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { gunzipSync } from 'node:zlib';
import { compileDisjointIpIndex } from '#ip-intel/compiler';
import { curatedAsnFlags } from '#ip-intel/curated-asns';
import {
  createRangeSink,
  parseAsnRangeCsv,
  parseCidrList,
  parseCountryRangeCsv,
  parseDatacenterRangeCsv,
  parseIp2AsnTsv,
  parseRelayEgressCsv,
} from '#ip-intel/feeds';
import type { RangeSink } from '#ip-intel/feeds';
import { FLAG_HOSTING, FLAG_TOR, FLAG_VPN, parseDmipHeader, resolveIpIndexPath } from '#ip-intel/format';
import type { DmipHeader } from '#ip-intel/format';

interface Feed {
  id: string;
  url: string;
  parse(text: string, sink: RangeSink): number;
}

const withCuratedFlags = (parser: typeof parseIp2AsnTsv): Feed['parse'] => (text, sink) =>
  parser(text, sink, curatedAsnFlags);

const LOCATION_DB = 'https://cdn.jsdelivr.net/npm/@ip-location-db';
const VPN_LISTS = 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output';

/** Address -> ASN + country. Each family falls back to the alternate source pair. */
const ASN_FEEDS: ReadonlyArray<{ primary: Feed; fallback: readonly Feed[] }> = [
  {
    primary: { id: 'ip2asn-v4.tsv.gz', url: 'https://iptoasn.com/data/ip2asn-v4.tsv.gz', parse: withCuratedFlags(parseIp2AsnTsv) },
    fallback: [
      { id: 'asn-ipv4.csv', url: `${LOCATION_DB}/asn/asn-ipv4.csv`, parse: withCuratedFlags(parseAsnRangeCsv) },
      { id: 'geo-whois-asn-country-ipv4.csv', url: `${LOCATION_DB}/geo-whois-asn-country/geo-whois-asn-country-ipv4.csv`, parse: parseCountryRangeCsv },
    ],
  },
  {
    primary: { id: 'ip2asn-v6.tsv.gz', url: 'https://iptoasn.com/data/ip2asn-v6.tsv.gz', parse: withCuratedFlags(parseIp2AsnTsv) },
    fallback: [
      { id: 'asn-ipv6.csv', url: `${LOCATION_DB}/asn/asn-ipv6.csv`, parse: withCuratedFlags(parseAsnRangeCsv) },
      { id: 'geo-whois-asn-country-ipv6.csv', url: `${LOCATION_DB}/geo-whois-asn-country/geo-whois-asn-country-ipv6.csv`, parse: parseCountryRangeCsv },
    ],
  },
];

const FLAG_FEEDS: readonly Feed[] = [
  { id: 'datacenter-ipv4.txt', url: `${VPN_LISTS}/datacenter/ipv4.txt`, parse: (text, sink) => parseCidrList(text, sink, FLAG_HOSTING) },
  { id: 'vpn-ipv4.txt', url: `${VPN_LISTS}/vpn/ipv4.txt`, parse: (text, sink) => parseCidrList(text, sink, FLAG_VPN) },
  { id: 'datacenters.csv', url: 'https://raw.githubusercontent.com/client9/ipcat/master/datacenters.csv', parse: parseDatacenterRangeCsv },
  { id: 'tor-exits.txt', url: 'https://check.torproject.org/torbulkexitlist', parse: (text, sink) => parseCidrList(text, sink, FLAG_TOR) },
  { id: 'relay-egress.csv', url: 'https://mask-api.icloud.com/egress-ip-ranges.csv', parse: parseRelayEgressCsv },
];

const USER_AGENT = 'ip-intel-updater/1.0';
const MAX_FEED_BYTES = 256 * 1024 * 1024;
const DOWNLOAD_ATTEMPTS = 2;
const DAY_MS = 86_400_000;

export interface BuildOptions {
  /** Destination of the compiled index. Default: `DOORMAN_IP_INDEX_PATH` or the built-in path. */
  outputPath?: string;
  /** Directory holding the last good copy of every feed. Default: `<output dir>/feed-cache`. */
  cacheDir?: string;
  /** Never touch the network; build from cached feeds and the built-in ranges only. */
  offline?: boolean;
  /** Fail instead of degrading when any feed cannot be downloaded. */
  requireNetwork?: boolean;
  /** Replace the active index even if the new one is drastically smaller. */
  force?: boolean;
  /** Per-attempt download timeout. Default 90 s. */
  timeoutMs?: number;
  /** Cached feeds older than this are ignored. Default 14 days. */
  maxCacheAgeMs?: number;
  log?: (message: string) => void;
  warn?: (message: string) => void;
}

export interface BuildReport {
  outputPath: string;
  bytes: number;
  header: DmipHeader;
  /** Feeds that contributed ranges, with their origin. */
  sources: Array<{ id: string; origin: 'network' | 'cache'; rows: number }>;
  /** Feeds that could not be downloaded during this run. */
  networkFailures: string[];
  /** Feeds that contributed nothing at all. */
  missing: string[];
}

/** Writes `data` next to `outputPath`, fsyncs it and renames it over the target. */
export function writeFileAtomic(outputPath: string, data: Uint8Array, mode = 0o644): void {
  const dir = path.dirname(outputPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${outputPath}.tmp.${process.pid}`;
  let fd: number | undefined;
  try {
    fd = fs.openSync(tmpPath, 'w', mode);
    let written = 0;
    while (written < data.byteLength) written += fs.writeSync(fd, data, written, data.byteLength - written);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(tmpPath, outputPath);
  } catch (error) {
    if (fd !== undefined) fs.closeSync(fd);
    fs.rmSync(tmpPath, { force: true });
    throw error;
  }
  // Persist the rename itself; some filesystems refuse to fsync a directory.
  try {
    const dirFd = fs.openSync(dir, 'r');
    try {
      fs.fsyncSync(dirFd);
    } finally {
      fs.closeSync(dirFd);
    }
  } catch {
    /* durability of the directory entry is best effort */
  }
}

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

async function download(feed: Feed, timeoutMs: number): Promise<Buffer> {
  let lastError: unknown;
  for (let attempt = 1; attempt <= DOWNLOAD_ATTEMPTS; attempt++) {
    try {
      const response = await fetch(feed.url, {
        headers: { 'user-agent': USER_AGENT, accept: '*/*' },
        redirect: 'follow',
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      if (Number(response.headers.get('content-length') ?? 0) > MAX_FEED_BYTES) throw new Error('feed too large');
      const body = Buffer.from(await response.arrayBuffer());
      if (body.byteLength > MAX_FEED_BYTES) throw new Error('feed too large');
      return body;
    } catch (error) {
      lastError = error;
      if (attempt < DOWNLOAD_ATTEMPTS) await new Promise((resolve) => setTimeout(resolve, 2000));
    }
  }
  throw lastError;
}

function decodeFeed(bytes: Buffer): string {
  const gzip = bytes.byteLength > 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
  return (gzip ? gunzipSync(bytes, { maxOutputLength: MAX_FEED_BYTES }) : bytes).toString('utf8');
}

function appendAll<T>(target: T[], source: readonly T[]): void {
  for (let i = 0; i < source.length; i++) target.push(source[i]);
}

/** Builds the index and atomically installs it. Throws when the build must not be installed. */
export async function buildIpIndex(options: BuildOptions = {}): Promise<BuildReport> {
  const outputPath = path.resolve(options.outputPath ?? resolveIpIndexPath());
  const cacheDir = path.resolve(options.cacheDir ?? path.join(path.dirname(outputPath), 'feed-cache'));
  const offline = options.offline === true;
  const timeoutMs = options.timeoutMs ?? 90_000;
  const maxCacheAgeMs = options.maxCacheAgeMs ?? 14 * DAY_MS;
  const log = options.log ?? ((message) => console.log(`[ip-intel] ${message}`));
  const warn = options.warn ?? ((message) => console.warn(`[ip-intel] WARNING: ${message}`));
  if (offline && options.requireNetwork) throw new Error('--offline and --require-network are mutually exclusive');

  const sink = createRangeSink();
  const report: Pick<BuildReport, 'sources' | 'networkFailures' | 'missing'> = {
    sources: [],
    networkFailures: [],
    missing: [],
  };

  const readCache = (feed: Feed): Buffer | null => {
    const file = path.join(cacheDir, feed.id);
    try {
      const age = Date.now() - fs.statSync(file).mtimeMs;
      if (age > maxCacheAgeMs) {
        warn(`${feed.id}: cached copy is ${(age / DAY_MS).toFixed(1)} days old, ignoring it`);
        return null;
      }
      return fs.readFileSync(file);
    } catch {
      return null;
    }
  };

  /** Tries the network, then the last good cached copy. Returns true if the feed contributed rows. */
  const ingest = async (feed: Feed): Promise<boolean> => {
    for (const origin of ['network', 'cache'] as const) {
      let bytes: Buffer | null = null;
      if (origin === 'cache') bytes = readCache(feed);
      else if (!offline) {
        try {
          bytes = await download(feed, timeoutMs);
        } catch (error) {
          warn(`${feed.id}: download failed (${describeError(error)})`);
          report.networkFailures.push(feed.id);
        }
      }
      if (bytes === null) continue;
      const staged = createRangeSink();
      let rows = 0;
      try {
        rows = feed.parse(decodeFeed(bytes), staged);
      } catch (error) {
        warn(`${feed.id}: unreadable ${origin} copy (${describeError(error)})`);
      }
      if (rows === 0) {
        warn(`${feed.id}: ${origin} copy has no usable rows`);
        if (origin === 'network') report.networkFailures.push(feed.id);
        continue;
      }
      if (origin === 'network') {
        try {
          writeFileAtomic(path.join(cacheDir, feed.id), bytes);
        } catch (error) {
          warn(`${feed.id}: could not update the feed cache (${describeError(error)})`);
        }
      }
      appendAll(sink.v4, staged.v4);
      appendAll(sink.v6, staged.v6);
      report.sources.push({ id: feed.id, origin, rows });
      log(`${feed.id}: ${rows} rows from ${origin}`);
      return true;
    }
    return false;
  };

  if (offline) log('offline mode: using cached feeds and built-in ranges only');
  for (const { primary, fallback } of ASN_FEEDS) {
    if (await ingest(primary)) continue;
    warn(`${primary.id}: unavailable, trying the fallback source`);
    let recovered = false;
    for (const feed of fallback) {
      if (await ingest(feed)) recovered = true;
      else report.missing.push(feed.id);
    }
    if (!recovered) report.missing.push(primary.id);
  }
  for (const feed of FLAG_FEEDS) {
    if (!(await ingest(feed))) report.missing.push(feed.id);
  }
  if (report.missing.length > 0) warn(`continuing without: ${report.missing.join(', ')}`);
  if (options.requireNetwork && report.networkFailures.length > 0) {
    throw new Error(`--require-network: could not download ${report.networkFailures.join(', ')}`);
  }

  log(`compiling ${sink.v4.length} IPv4 and ${sink.v6.length} IPv6 input ranges`);
  const image = compileDisjointIpIndex({
    v4Ranges: sink.v4,
    v6Ranges: sink.v6,
    builtAtUnix: Math.floor(Date.now() / 1000),
  });
  const header = parseDmipHeader(image);

  // A degraded run must never silently replace a healthy index.
  if (!options.force) {
    let previous: DmipHeader | null = null;
    try {
      previous = parseDmipHeader(fs.readFileSync(outputPath), { verifyCrc: false });
    } catch {
      previous = null;
    }
    if (previous !== null && header.v4Count + header.v6Count < (previous.v4Count + previous.v6Count) / 2) {
      throw new Error(
        `new index has ${header.v4Count + header.v6Count} records, the active one has ` +
          `${previous.v4Count + previous.v6Count}; keeping the active index (pass --force to replace it)`,
      );
    }
  }

  writeFileAtomic(outputPath, image);
  log(
    `wrote ${outputPath}: ${header.v4Count} IPv4 + ${header.v6Count} IPv6 intervals, ` +
      `${(image.byteLength / 1048576).toFixed(1)} MiB`,
  );
  return { outputPath, bytes: image.byteLength, header, ...report };
}

const USAGE = `Usage: node packages/ip-intel/scripts/build-ip-index.mjs [options]

  --output <path>      Index destination (default: $DOORMAN_IP_INDEX_PATH or the built-in path)
  --cache-dir <dir>    Last-good feed cache (default: <output dir>/feed-cache)
  --offline            Do not use the network; build from cached feeds and built-in ranges
  --require-network    Fail if any feed cannot be downloaded
  --force              Replace the active index even if the new one is much smaller
  --timeout-ms <n>     Per-attempt download timeout (default 90000)
  --help               Show this help`;

/** Command-line entry point. Returns the process exit code. */
export async function runCli(argv: readonly string[]): Promise<number> {
  let values;
  try {
    ({ values } = parseArgs({
      args: [...argv],
      options: {
        output: { type: 'string' },
        'cache-dir': { type: 'string' },
        offline: { type: 'boolean', default: false },
        'require-network': { type: 'boolean', default: false },
        force: { type: 'boolean', default: false },
        'timeout-ms': { type: 'string' },
        help: { type: 'boolean', default: false },
      },
    }));
  } catch (error) {
    console.error(`${describeError(error)}\n\n${USAGE}`);
    return 2;
  }
  if (values.help) {
    console.log(USAGE);
    return 0;
  }
  const timeoutMs = values['timeout-ms'] === undefined ? undefined : Number(values['timeout-ms']);
  if (timeoutMs !== undefined && !(timeoutMs > 0)) {
    console.error(`Invalid --timeout-ms value\n\n${USAGE}`);
    return 2;
  }
  try {
    await buildIpIndex({
      outputPath: values.output,
      cacheDir: values['cache-dir'],
      offline: values.offline,
      requireNetwork: values['require-network'],
      force: values.force,
      timeoutMs,
    });
    return 0;
  } catch (error) {
    console.error(`[ip-intel] ERROR: ${describeError(error)}`);
    return 1;
  }
}
