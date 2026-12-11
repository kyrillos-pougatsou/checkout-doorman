import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  parseAsnRangeCsv,
  parseCidrList,
  parseCountryRangeCsv,
  parseDatacenterRangeCsv,
  parseIp2AsnTsv,
  parseRelayEgressCsv,
  createRangeSink,
} from '#ip-intel/feeds';
import {
  DMIP_HEADER_SIZE,
  DMIP_V4_RECORD_SIZE,
  DMIP_V6_RECORD_SIZE,
  FLAG_BOGON,
  FLAG_HOSTING,
  FLAG_MOBILE_CGNAT,
  FLAG_PROXY,
  FLAG_RELAY,
  FLAG_TOR,
  FLAG_VPN,
  IpIntelReader,
  buildIpIndex,
  compileDisjointIpIndex,
  curatedAsnFlags,
  decomposeV4Ranges,
  decomposeV6Ranges,
  expandIpv6ToHi64BigInt,
  formatIpv4,
  isNativeMmapAvailable,
  parseCidrOrIp,
  parseDmipHeader,
  parseIp,
  parseIpv4ToU32,
  writeFileAtomic,
} from '#ip-intel/index';
import type { IpRange, V4RangeInput, V6RangeInput } from '#ip-intel/index';

const packageDir = fileURLToPath(new URL('..', import.meta.url));
const goldenPath = fileURLToPath(new URL('../../../edge/ipintel/testdata/golden-v1.dmip', import.meta.url));

// Build the native addon before the first reader is created: the addon is
// resolved once per process. The script exits 0 when no compiler is present.
execFileSync(process.execPath, [path.join(packageDir, 'scripts', 'build-native.mjs')], { stdio: 'pipe' });

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ip-intel-test-'));
after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

function v4(cidr: string, attrs: Omit<V4RangeInput, 'start' | 'end'> = {}): V4RangeInput {
  const range = parseCidrOrIp(cidr) as IpRange;
  assert.equal(range.version, 4, cidr);
  return { start: range.start as number, end: range.end as number, ...attrs };
}

function v6(cidr: string, attrs: Omit<V6RangeInput, 'start' | 'end'> = {}): V6RangeInput {
  const range = parseCidrOrIp(cidr) as IpRange;
  assert.equal(range.version, 6, cidr);
  return { start: range.start as bigint, end: range.end as bigint, ...attrs };
}

function openImage(name: string, image: Uint8Array, options: { preferMmap?: boolean } = {}): IpIntelReader {
  const file = path.join(tmpDir, name);
  writeFileAtomic(file, image);
  return new IpIntelReader({ path: file, reloadCheckIntervalMs: 0, ...options });
}

/**
 * Overlap scenario shared with the Go reader test through the golden fixture.
 * Reserved-range injection is off so that documentation prefixes behave like
 * ordinary public space; ASNs come from the RFC 5398 documentation range.
 */
const SCENARIO_BUILT_AT = 1_767_225_600;
const SCENARIO_V4: V4RangeInput[] = [
  // Clean residential network with one open proxy inside it; 192.0.2.128/25 stays uncovered.
  v4('192.0.2.0/25', { asn: 64503, country: 'FR' }),
  v4('192.0.2.100/32', { flags: FLAG_PROXY }),
  // Wide ISP range, a narrower VPN CIDR, a single Tor exit and a hosting sub-allocation.
  v4('198.51.100.0/24', { asn: 64500, country: 'DE' }),
  v4('198.51.100.32/27', { flags: FLAG_VPN }),
  v4('198.51.100.42/32', { flags: FLAG_TOR }),
  v4('198.51.100.128/25', { asn: 64501, country: 'NL', flags: FLAG_HOSTING }),
  // CDN network listed by a VPN feed, carrying a privacy relay egress block, next to a mobile carrier.
  v4('203.0.113.0/25', { asn: 64502, country: 'US', flags: FLAG_HOSTING }),
  v4('203.0.113.0/25', { flags: FLAG_VPN }),
  v4('203.0.113.64/26', { country: 'GB', flags: FLAG_RELAY, priority: 10 }),
  v4('203.0.113.128/25', { asn: 64504, country: 'IN', flags: FLAG_MOBILE_CGNAT }),
  // RFC 6598 shared address space.
  v4('100.64.0.0/10', { flags: FLAG_MOBILE_CGNAT }),
];
const SCENARIO_V6: V6RangeInput[] = [
  // 2001:db8:8000::/33 stays uncovered apart from the two /48s below.
  v6('2001:db8::/33', { asn: 64505, country: 'JP' }),
  v6('2001:db8:abcd::/48', { asn: 64506, country: 'SG', flags: FLAG_HOSTING }),
  v6('2001:db8:abcd:1234::/64', { country: 'AU', flags: FLAG_RELAY, priority: 10 }),
  v6('2001:db8:ffff::/48', { flags: FLAG_VPN }),
];

function compileScenario(): Buffer {
  return compileDisjointIpIndex({
    v4Ranges: SCENARIO_V4,
    v6Ranges: SCENARIO_V6,
    builtAtUnix: SCENARIO_BUILT_AT,
    includeReservedRanges: false,
  });
}

function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test('native mmap addon is built and used on Linux', { skip: process.platform !== 'linux' }, () => {
  assert.equal(isNativeMmapAvailable(), true, 'npm run build:native must produce native/mmap_ip.node');
  const reader = openImage('mmap-check.bin', compileScenario());
  assert.equal(reader.usingMmap, true);
  assert.equal(reader.lookup('198.51.100.42')?.isTor, true);
});

test('IPv4 and IPv6 text parsing', () => {
  assert.equal(parseIpv4ToU32('192.0.2.1'), 0xc0000201);
  assert.equal(formatIpv4(0xc0000201), '192.0.2.1');
  for (const bad of ['', '192.0.2', '192.0.2.1.5', '192.0.2.256', '192.0.02.1', '192.0.2.', '.192.0.2.1', '192.0.2.1 ', 'a.b.c.d']) {
    assert.equal(parseIpv4ToU32(bad), -1, bad);
  }

  assert.equal(expandIpv6ToHi64BigInt('2001:db8:abcd:1234::1'), 0x20010db8abcd1234n);
  assert.equal(expandIpv6ToHi64BigInt('2001:DB8::'), 0x20010db800000000n);
  assert.equal(expandIpv6ToHi64BigInt('2001:db8:0:0:1:2:3:4'), 0x20010db800000000n);
  assert.equal(expandIpv6ToHi64BigInt('::'), 0n);
  assert.equal(expandIpv6ToHi64BigInt('::1'), 0n);
  assert.equal(expandIpv6ToHi64BigInt('fe80::1%eth0'), 0xfe80000000000000n);
  assert.equal(expandIpv6ToHi64BigInt('2001:db8:1:2:3:4:5::'), 0x20010db800010002n);
  assert.equal(expandIpv6ToHi64BigInt('::ffff:198.51.100.42'), 0n);
  for (const bad of ['', ':', ':::', '2001:db8', '2001:db8:::1', '2001:db8::1::2', '1:2:3:4:5:6:7:8:9', '1:2:3:4:5:6:7:8::', '2001:db8::12345', '2001:db8::g', '192.0.2.1', '2001:db8::1:', '::ffff:192.0.2.999']) {
    assert.equal(expandIpv6ToHi64BigInt(bad), null, bad);
  }

  const out = { v4: 0, hi32: 0, lo32: 0 };
  assert.equal(parseIp('198.51.100.42', out), 4);
  assert.equal(out.v4, 0xc633642a);
  assert.equal(parseIp('::ffff:198.51.100.42', out), 4);
  assert.equal(out.v4, 0xc633642a);
  assert.equal(parseIp('::FFFF:c633:642a', out), 4);
  assert.equal(out.v4, 0xc633642a);
  assert.equal(parseIp('2001:db8:abcd:1234::1', out), 6);
  assert.deepEqual([out.hi32, out.lo32], [0x20010db8, 0xabcd1234]);
  assert.equal(parseIp('not-an-ip', out), 0);

  assert.deepEqual(parseCidrOrIp('198.51.100.37/27'), { version: 4, start: 0xc6336420, end: 0xc633643f });
  assert.deepEqual(parseCidrOrIp('203.0.113.7'), { version: 4, start: 0xcb007107, end: 0xcb007107 });
  assert.deepEqual(parseCidrOrIp('::ffff:192.0.2.0/120'), { version: 4, start: 0xc0000200, end: 0xc00002ff });
  assert.deepEqual(parseCidrOrIp('2001:db8::/32'), { version: 6, start: 0x20010db800000000n, end: 0x20010db8ffffffffn });
  assert.deepEqual(parseCidrOrIp('2001:db8:1:2::/64'), { version: 6, start: 0x20010db800010002n, end: 0x20010db800010002n });
  assert.deepEqual(parseCidrOrIp('2001:db8:1:2::9/128'), { version: 6, start: 0x20010db800010002n, end: 0x20010db800010002n });
  assert.deepEqual(parseCidrOrIp('fc00::/7'), { version: 6, start: 0xfc00000000000000n, end: 0xfdffffffffffffffn });
  for (const bad of ['198.51.100.0/33', '198.51.100.0/', '198.51.100.0/x', '2001:db8::/129', '::ffff:192.0.2.0/64', 'nonsense/8']) {
    assert.equal(parseCidrOrIp(bad), null, bad);
  }
});

test('sweep-line compilation of overlapping ranges', () => {
  const image = compileScenario();
  const reader = openImage('scenario.bin', image);
  assert.equal(reader.builtAtUnix, SCENARIO_BUILT_AT);
  const look = (ip: string) => {
    const result = reader.lookup(ip);
    assert.ok(result, ip);
    return result;
  };

  // Wide ISP range: no flags, corroboration eligible.
  assert.deepEqual(look('198.51.100.7'), {
    ip: '198.51.100.7',
    version: 4,
    asn: 64500,
    country: 'DE',
    flags: 0,
    isHosting: false,
    isVpn: false,
    isProxy: false,
    isTor: false,
    isRelay: false,
    isMobileCgnat: false,
    isBogon: false,
    subnetKey: 'v4:198.51.100.0/24',
    isCorroborationEligibleSubnet: true,
  });

  // Narrower VPN CIDR: flags are ORed in, ASN / country still come from the ISP range.
  const vpn = look('198.51.100.33');
  assert.deepEqual([vpn.asn, vpn.country, vpn.flags], [64500, 'DE', FLAG_VPN]);
  assert.equal(look('198.51.100.31').flags, 0);
  assert.equal(look('198.51.100.64').flags, 0);

  // Single /32 Tor exit inside the VPN CIDR, also reachable as IPv4-mapped IPv6.
  const tor = look('198.51.100.42');
  assert.deepEqual([tor.asn, tor.country, tor.flags], [64500, 'DE', FLAG_VPN | FLAG_TOR]);
  assert.equal(look('198.51.100.41').flags, FLAG_VPN);
  assert.equal(look('198.51.100.43').flags, FLAG_VPN);
  const mapped = look('::ffff:198.51.100.42');
  assert.deepEqual(
    [mapped.version, mapped.asn, mapped.isTor, mapped.isVpn, mapped.subnetKey],
    [4, 64500, true, true, 'v4:198.51.100.0/24'],
  );

  // The narrowest range that knows an ASN / country wins.
  const hosting = look('198.51.100.200');
  assert.deepEqual([hosting.asn, hosting.country, hosting.flags], [64501, 'NL', FLAG_HOSTING]);

  // Privacy relay: higher-priority country, ASN from the enclosing network,
  // and never reported as VPN / hosting even though both feeds list the block.
  const cdn = look('203.0.113.10');
  assert.deepEqual([cdn.asn, cdn.country, cdn.flags], [64502, 'US', FLAG_HOSTING | FLAG_VPN]);
  const relay = look('203.0.113.70');
  assert.deepEqual([relay.asn, relay.country, relay.flags], [64502, 'GB', FLAG_RELAY]);
  assert.deepEqual([relay.isRelay, relay.isVpn, relay.isHosting], [true, false, false]);

  // RFC 6598 CGNAT and a mobile carrier ASN.
  const cgnat = look('100.64.12.34');
  assert.deepEqual([cgnat.asn, cgnat.country, cgnat.flags, cgnat.isMobileCgnat], [0, 'XX', FLAG_MOBILE_CGNAT, true]);
  assert.equal(cgnat.subnetKey, 'v4:100.64.12.0/24');
  assert.equal(look('100.127.255.255').isMobileCgnat, true);
  const mobile = look('203.0.113.130');
  assert.deepEqual([mobile.asn, mobile.country, mobile.flags], [64504, 'IN', FLAG_MOBILE_CGNAT]);

  // IPv6 at /64 granularity.
  const relay6 = look('2001:db8:abcd:1234::1');
  assert.deepEqual([relay6.version, relay6.asn, relay6.country, relay6.flags], [6, 64506, 'AU', FLAG_RELAY]);
  assert.equal(relay6.subnetKey, 'v6:2001:db8:abcd::/48');
  const hosting6 = look('2001:db8:abcd:1235::1');
  assert.deepEqual([hosting6.asn, hosting6.country, hosting6.flags], [64506, 'SG', FLAG_HOSTING]);
  const clean6 = look('2001:db8:1:2:3:4:5:6');
  assert.deepEqual([clean6.asn, clean6.country, clean6.flags], [64505, 'JP', 0]);
  assert.equal(clean6.subnetKey, 'v6:2001:db8:1::/48');
  // A flag-only range outside any known network: flags without ASN or country.
  const vpn6 = look('2001:db8:ffff:0:aaaa::');
  assert.deepEqual([vpn6.asn, vpn6.country, vpn6.flags], [0, 'XX', FLAG_VPN]);

  // Addresses outside every range, and invalid input.
  const unknown = look('192.0.2.200');
  assert.deepEqual([unknown.asn, unknown.country, unknown.flags, unknown.isCorroborationEligibleSubnet], [0, 'XX', 0, true]);
  const unknown6 = look('2001:db8:8000::1');
  assert.deepEqual([unknown6.asn, unknown6.country, unknown6.flags], [0, 'XX', 0]);
  assert.equal(look('2001:db8:abcc:ffff::1').asn, 0);
  assert.equal(reader.lookup('198.51.100.300'), null);
  assert.equal(reader.lookup(''), null);

  // Structure: strictly increasing disjoint intervals, coalesced where attributes match.
  const header = parseDmipHeader(image);
  const view = new DataView(image.buffer, image.byteOffset, image.byteLength);
  assert.deepEqual([header.v4Offset, header.v6Offset], [DMIP_HEADER_SIZE, DMIP_HEADER_SIZE + header.v4Count * DMIP_V4_RECORD_SIZE]);
  assert.equal(header.v6Offset % 8, 0);
  let prevEnd = -1;
  let prevAttrs = '';
  for (let i = 0; i < header.v4Count; i++) {
    const at = header.v4Offset + i * DMIP_V4_RECORD_SIZE;
    const start = view.getUint32(at, true);
    const end = view.getUint32(at + 4, true);
    const attrs = `${view.getUint32(at + 8, true)}/${view.getUint16(at + 12, true)}/${view.getUint16(at + 14, true)}`;
    assert.ok(start <= end && prevEnd < start, `IPv4 record ${i} overlaps or is unsorted`);
    if (prevEnd + 1 === start) assert.notEqual(attrs, prevAttrs, `IPv4 record ${i} was not coalesced`);
    prevEnd = end;
    prevAttrs = attrs;
  }
  let prevEnd6 = -1n;
  for (let i = 0; i < header.v6Count; i++) {
    const at = header.v6Offset + i * DMIP_V6_RECORD_SIZE;
    const start = view.getBigUint64(at, true);
    const end = view.getBigUint64(at + 8, true);
    assert.ok(start <= end && prevEnd6 < start, `IPv6 record ${i} overlaps or is unsorted`);
    prevEnd6 = end;
  }
  // 192.0.2.0-99 | .100 | .101-127 and so on: exact interval counts for the scenario.
  assert.deepEqual([header.v4Count, header.v6Count], [13, 5]);
});

test('compiled image matches the golden fixture shared with the Go reader', () => {
  const image = compileScenario();
  if (process.env.UPDATE_GOLDEN === '1') {
    fs.mkdirSync(path.dirname(goldenPath), { recursive: true });
    fs.writeFileSync(goldenPath, image);
  }
  assert.ok(image.equals(fs.readFileSync(goldenPath)), 'run the tests with UPDATE_GOLDEN=1 after an intentional format change');
});

test('isCorroborationEligibleSubnet is true only for clean subnets', () => {
  const reader = openImage('eligibility.bin', compileScenario());
  const cases: Array<[ip: string, flag: keyof NonNullable<ReturnType<IpIntelReader['lookup']>> | null]> = [
    ['192.0.2.10', null], // clean residential
    ['198.51.100.7', null], // clean ISP range
    ['2001:db8:1::1', null], // clean IPv6
    ['198.51.100.200', 'isHosting'],
    ['198.51.100.33', 'isVpn'],
    ['192.0.2.100', 'isProxy'],
    ['198.51.100.42', 'isTor'],
    ['203.0.113.70', 'isRelay'],
    ['2001:db8:abcd:1234::1', 'isRelay'],
    ['100.64.12.34', 'isMobileCgnat'],
    ['203.0.113.130', 'isMobileCgnat'],
  ];
  for (const [ip, flag] of cases) {
    const result = reader.lookup(ip);
    assert.ok(result, ip);
    assert.equal(result.isCorroborationEligibleSubnet, flag === null, ip);
    if (flag !== null) assert.equal(result[flag], true, `${ip} ${flag}`);
  }

  // Each flag on its own disqualifies the subnet.
  const flags = [FLAG_HOSTING, FLAG_VPN, FLAG_PROXY, FLAG_TOR, FLAG_RELAY, FLAG_MOBILE_CGNAT, FLAG_BOGON];
  const single = openImage(
    'single-flags.bin',
    compileDisjointIpIndex({
      v4Ranges: flags.map((flag, i) => v4(`198.51.100.${i}/32`, { flags: flag })),
      v6Ranges: [],
      includeReservedRanges: false,
    }),
  );
  flags.forEach((flag, i) => {
    const result = single.lookup(`198.51.100.${i}`);
    assert.deepEqual([result?.flags, result?.isCorroborationEligibleSubnet], [flag, false]);
  });
  assert.equal(single.lookup('198.51.100.7')?.isCorroborationEligibleSubnet, true);
});

test('reserved, private and CGNAT ranges are always injected by default', () => {
  const reader = openImage(
    'reserved.bin',
    compileDisjointIpIndex({
      v4Ranges: [v4('198.51.100.0/24', { asn: 64500, country: 'DE' }), v4('198.51.100.32/27', { flags: FLAG_VPN })],
      v6Ranges: [v6('2001:db8:abcd::/48', { asn: 64506, country: 'SG' })],
    }),
  );
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.10.10', '192.0.2.1', '203.0.113.9', '::1', 'fc00::1', 'fd12:3456::1', 'fe80::1', '2001:db8:ffff::1']) {
    const result = reader.lookup(ip);
    assert.deepEqual([result?.flags, result?.isBogon, result?.isCorroborationEligibleSubnet], [FLAG_BOGON, true, false], ip);
  }
  const cgnat = reader.lookup('100.64.12.34');
  assert.deepEqual([cgnat?.flags, cgnat?.isMobileCgnat, cgnat?.isCorroborationEligibleSubnet], [FLAG_MOBILE_CGNAT, true, false]);
  // Feed data overlapping reserved space keeps its attributes and gains the bogon flag.
  const overlap = reader.lookup('::ffff:198.51.100.42');
  assert.deepEqual([overlap?.asn, overlap?.country, overlap?.flags], [64500, 'DE', FLAG_VPN | FLAG_BOGON]);
  const overlap6 = reader.lookup('2001:db8:abcd:1234::1');
  assert.deepEqual([overlap6?.asn, overlap6?.country, overlap6?.flags], [64506, 'SG', FLAG_BOGON]);
});

test('decomposition handles the ends of the address space', () => {
  const t4 = decomposeV4Ranges([
    { start: 0, end: 0xffffffff, flags: FLAG_HOSTING },
    { start: 0xffffffff, end: 0xffffffff, flags: FLAG_TOR },
    { start: 0, end: 0, asn: 64496 },
  ]);
  assert.deepEqual(
    Array.from({ length: t4.count }, (_, i) => [t4.start[i], t4.end[i], t4.asn[i], t4.flags[i]]),
    [
      [0, 0, 64496, FLAG_HOSTING],
      [1, 0xfffffffe, 0, FLAG_HOSTING],
      [0xffffffff, 0xffffffff, 0, FLAG_HOSTING | FLAG_TOR],
    ],
  );
  const max = 0xffffffffffffffffn;
  const t6 = decomposeV6Ranges([
    { start: 0n, end: max, flags: FLAG_BOGON },
    { start: max, end: max, flags: FLAG_VPN },
  ]);
  assert.deepEqual(
    Array.from({ length: t6.count }, (_, i) => [t6.start[i], t6.end[i], t6.flags[i]]),
    [
      [0n, max - 1n, FLAG_BOGON],
      [max, max, FLAG_BOGON | FLAG_VPN],
    ],
  );
  // Adjacent and overlapping ranges with identical attributes collapse into one interval.
  const merged = decomposeV4Ranges([v4('198.51.100.0/25', { flags: FLAG_VPN }), v4('198.51.100.128/25', { flags: FLAG_VPN }), v4('198.51.100.64/26', { flags: FLAG_VPN })]);
  assert.deepEqual([merged.count, merged.start[0], merged.end[0]], [1, 0xc6336400, 0xc63364ff]);
  // Ranges that carry no information produce no intervals.
  assert.equal(decomposeV4Ranges([v4('198.51.100.0/24'), v4('192.0.2.0/24', { country: 'XX' })]).count, 0);
  assert.throws(() => decomposeV4Ranges([{ start: 10, end: 5, flags: 1 }]), RangeError);
  assert.throws(() => decomposeV4Ranges([{ start: 0, end: 2 ** 32, flags: 1 }]), RangeError);
  assert.throws(() => decomposeV6Ranges([{ start: 0n, end: max + 1n, flags: 1 }]), RangeError);
});

test('sweep-line output equals a per-address oracle on random overlapping ranges', () => {
  const countries = [undefined, 'DE', 'US', 'XX', 'jp'];
  const relayMask = (flags: number) => ((flags & FLAG_RELAY) !== 0 ? flags & ~(FLAG_HOSTING | FLAG_VPN) : flags);
  const moreSpecific = <T extends number | bigint>(a: IpRangeLike<T>, b: IpRangeLike<T>) => {
    if (a.priority !== b.priority) return a.priority > b.priority;
    const widthA = Number(a.end) - Number(a.start);
    const widthB = Number(b.end) - Number(b.start);
    if (widthA !== widthB) return widthA < widthB;
    if (a.start !== b.start) return a.start > b.start;
    if (a.asn !== b.asn) return a.asn < b.asn;
    return a.country < b.country;
  };
  interface IpRangeLike<T> { start: T; end: T; asn: number; country: string; flags: number; priority: number }
  const normalizeCountry = (country: string | undefined) => (country === undefined || country === 'XX' ? '' : country.toUpperCase());
  const packCountry = (code: number) => (code === 0 ? '' : String.fromCharCode(code & 0xff, code >>> 8));

  for (let round = 0; round < 40; round++) {
    const random = mulberry32(1000 + round);
    const span = 96 + Math.floor(random() * 160);
    const count = 1 + Math.floor(random() * 60);
    const offsets = Array.from({ length: count }, () => {
      const start = Math.floor(random() * span);
      const end = Math.min(span - 1, start + Math.floor(random() * random() * span));
      return {
        start,
        end,
        asn: random() < 0.5 ? 0 : 64496 + Math.floor(random() * 4),
        country: countries[Math.floor(random() * countries.length)],
        flags: random() < 0.3 ? 0 : Math.floor(random() * 128),
        priority: random() < 0.8 ? 0 : 5,
      };
    });

    for (const family of [4, 6] as const) {
      // IPv4 inside 100.64.0.0/10, IPv6 /64 units inside 2001:db8::/32.
      const base4 = 0x64400000 + round * 4096;
      const base6 = 0x20010db800000000n + BigInt(round) * 65536n;
      const table =
        family === 4
          ? decomposeV4Ranges(offsets.map((r) => ({ ...r, start: base4 + r.start, end: base4 + r.end })))
          : decomposeV6Ranges(offsets.map((r) => ({ ...r, start: base6 + BigInt(r.start), end: base6 + BigInt(r.end) })));
      const starts = Array.from(table.start as ArrayLike<number | bigint>, (value) => Number(BigInt(value) - (family === 4 ? BigInt(base4) : base6)));
      const ends = Array.from(table.end as ArrayLike<number | bigint>, (value) => Number(BigInt(value) - (family === 4 ? BigInt(base4) : base6)));

      let record = 0;
      for (let i = 0; i < table.count; i++) {
        assert.ok(starts[i] <= ends[i] && (i === 0 || ends[i - 1] < starts[i]), 'disjoint and sorted');
        if (i > 0 && ends[i - 1] + 1 === starts[i]) {
          assert.ok(
            table.asn[i] !== table.asn[i - 1] || table.country[i] !== table.country[i - 1] || table.flags[i] !== table.flags[i - 1],
            'adjacent intervals with identical attributes must be coalesced',
          );
        }
      }
      for (let addr = 0; addr < span; addr++) {
        const active = offsets
          .filter((r) => r.start <= addr && addr <= r.end)
          .map((r) => ({ ...r, country: normalizeCountry(r.country) }));
        let flags = 0;
        let bestAsn: IpRangeLike<number> | null = null;
        let bestCountry: IpRangeLike<number> | null = null;
        for (const r of active) {
          flags |= r.flags;
          if (r.asn !== 0 && (bestAsn === null || moreSpecific(r, bestAsn))) bestAsn = r;
          if (r.country !== '' && (bestCountry === null || moreSpecific(r, bestCountry))) bestCountry = r;
        }
        const expected = [bestAsn?.asn ?? 0, bestCountry?.country ?? '', relayMask(flags)];
        while (record < table.count && ends[record] < addr) record++;
        const hit = record < table.count && starts[record] <= addr;
        const actual = hit ? [table.asn[record], packCountry(table.country[record]), table.flags[record]] : [0, '', 0];
        assert.deepEqual(actual, expected, `round ${round} family ${family} offset ${addr}`);
      }
    }
  }
});

test('compilation is deterministic and independent of input order', () => {
  const random = mulberry32(7);
  const shuffle = <T>(items: readonly T[]): T[] => {
    const copy = [...items];
    for (let i = copy.length - 1; i > 0; i--) {
      const j = Math.floor(random() * (i + 1));
      [copy[i], copy[j]] = [copy[j], copy[i]];
    }
    return copy;
  };
  const reference = compileScenario();
  assert.ok(reference.equals(compileScenario()));
  for (let i = 0; i < 5; i++) {
    const shuffled = compileDisjointIpIndex({
      v4Ranges: shuffle(SCENARIO_V4),
      v6Ranges: shuffle(SCENARIO_V6),
      builtAtUnix: SCENARIO_BUILT_AT,
      includeReservedRanges: false,
    });
    assert.ok(reference.equals(shuffled));
  }
});

test('image validation rejects corrupt or truncated files', () => {
  const image = compileScenario();
  assert.equal(parseDmipHeader(image).version, 1);
  const flipped = Buffer.from(image);
  flipped[flipped.length - 1] ^= 0x01;
  assert.throws(() => parseDmipHeader(flipped), /CRC mismatch/);
  const header = Buffer.from(image);
  header.writeUInt32LE(1, 8);
  assert.throws(() => parseDmipHeader(header), /CRC mismatch/);
  assert.throws(() => parseDmipHeader(image.subarray(0, image.length - 8)), /size mismatch/);
  assert.throws(() => parseDmipHeader(image.subarray(0, 40)), /too small/);
  const magic = Buffer.from(image);
  magic[0] = 0x58;
  assert.throws(() => parseDmipHeader(magic), /magic/);
  const version = Buffer.from(image);
  version.writeUInt32LE(2, 4);
  assert.throws(() => parseDmipHeader(version), /version/);
  assert.throws(() => new IpIntelReader({ path: path.join(tmpDir, 'missing.bin') }));
});

test('atomic hot-reload through rename(2)', () => {
  const file = path.join(tmpDir, 'hot-reload.bin');
  const first = compileDisjointIpIndex({ v4Ranges: [v4('198.51.100.0/24', { asn: 64500, country: 'DE' })], v6Ranges: [], builtAtUnix: 1000 });
  const second = compileDisjointIpIndex({
    v4Ranges: [v4('198.51.100.0/24', { asn: 64501, country: 'NL', flags: FLAG_HOSTING })],
    v6Ranges: [v6('2001:db8:abcd::/48', { asn: 64506, country: 'SG' })],
    builtAtUnix: 2000,
  });
  writeFileAtomic(file, first);

  const reader = new IpIntelReader({ path: file, reloadCheckIntervalMs: 0 });
  const throttled = new IpIntelReader(file); // default: at most one stat every 30 s
  assert.equal(reader.reloadIfChanged(), false, 'unchanged file must not reload');
  assert.deepEqual([reader.builtAtUnix, reader.lookup('198.51.100.42')?.asn], [1000, 64500]);

  // Same sequence as the updater: write a sibling .tmp file, then rename it over the active index.
  const tmp = `${file}.tmp.${process.pid}`;
  fs.writeFileSync(tmp, second);
  fs.renameSync(tmp, file);

  // Until it reloads, a reader keeps serving the image it mapped before the rename.
  assert.equal(reader.lookup('198.51.100.42')?.asn, 64500);
  assert.equal(reader.reloadIfChanged(), true);
  assert.deepEqual([reader.builtAtUnix, reader.v6Count > 0], [2000, true]);
  const swapped = reader.lookup('198.51.100.42');
  assert.deepEqual([swapped?.asn, swapped?.country, swapped?.isHosting], [64501, 'NL', true]);
  assert.equal(reader.lookup('2001:db8:abcd:1234::1')?.asn, 64506);
  assert.equal(reader.reloadIfChanged(), false);
  if (process.platform === 'linux') assert.equal(reader.usingMmap, true);

  assert.equal(throttled.reloadIfChanged(), false, 'checks are rate limited to one per 30 s');
  assert.equal(throttled.lookup('198.51.100.42')?.asn, 64500);

  // A corrupt replacement is rejected and the active image keeps serving.
  const corrupt = Buffer.from(first);
  corrupt[corrupt.length - 3] ^= 0xff;
  fs.writeFileSync(tmp, corrupt);
  fs.renameSync(tmp, file);
  assert.equal(reader.reloadIfChanged(), false);
  assert.match(String(reader.lastReloadError), /CRC mismatch/);
  assert.equal(reader.lookup('198.51.100.42')?.asn, 64501);

  // A later good file recovers.
  fs.writeFileSync(tmp, first);
  fs.renameSync(tmp, file);
  assert.equal(reader.reloadIfChanged(), true);
  assert.deepEqual([reader.lastReloadError, reader.lookup('198.51.100.42')?.asn], [null, 64500]);
});

test('fs.readFileSync fallback behaves like the mmap path', () => {
  const image = compileScenario();
  const mapped = openImage('fallback-a.bin', image);
  const copied = openImage('fallback-b.bin', image, { preferMmap: false });
  assert.equal(copied.usingMmap, false);
  for (const ip of ['198.51.100.42', '203.0.113.70', '100.64.12.34', '2001:db8:abcd:1234::1', '192.0.2.200']) {
    assert.deepEqual(copied.lookup(ip), mapped.lookup(ip), ip);
  }
});

test('feed parsers', () => {
  const sink = createRangeSink();
  const tsv = [
    '198.51.100.0\t198.51.100.255\t24940\tDE\tEXAMPLE-HOSTING',
    '203.0.113.0\t203.0.113.255\t0\tNone\tNot routed',
    '192.0.2.0\t192.0.2.255\t64503\tFR\tEXAMPLE-ISP',
    '2001:db8::\t2001:db8:0:ffff:ffff:ffff:ffff:ffff\t21928\tUS\tEXAMPLE-MOBILE',
    'garbage line',
    '',
  ].join('\n');
  assert.equal(parseIp2AsnTsv(tsv, sink, curatedAsnFlags), 3);
  assert.deepEqual(sink.v4, [
    { start: 0xc6336400, end: 0xc63364ff, asn: 24940, country: 'DE', flags: FLAG_HOSTING },
    { start: 0xc0000200, end: 0xc00002ff, asn: 64503, country: 'FR', flags: 0 },
  ]);
  assert.deepEqual(sink.v6, [
    { start: 0x20010db800000000n, end: 0x20010db80000ffffn, asn: 21928, country: 'US', flags: FLAG_MOBILE_CGNAT },
  ]);
  assert.equal(curatedAsnFlags(9009), FLAG_HOSTING | FLAG_VPN);
  assert.equal(curatedAsnFlags(64500), 0);

  const asnCsv = createRangeSink();
  assert.equal(parseAsnRangeCsv('198.51.100.0,198.51.100.255,39351,"Example, Inc."\r\nbad,row\n', asnCsv, curatedAsnFlags), 1);
  assert.deepEqual(asnCsv.v4, [{ start: 0xc6336400, end: 0xc63364ff, asn: 39351, flags: FLAG_VPN }]);

  const countryCsv = createRangeSink();
  assert.equal(parseCountryRangeCsv('198.51.100.0,198.51.100.255,DE\n2001:db8::,2001:db8::ffff:ffff:ffff:ffff,JP\n1,2,3\n', countryCsv), 2);
  assert.deepEqual(countryCsv.v4, [{ start: 0xc6336400, end: 0xc63364ff, country: 'DE' }]);
  assert.deepEqual(countryCsv.v6, [{ start: 0x20010db800000000n, end: 0x20010db800000000n, country: 'JP' }]);

  const cidrs = createRangeSink();
  assert.equal(parseCidrList('# exits\n198.51.100.42\n\n 203.0.113.0/26 \n2001:db8:abcd::/48\nnot-a-cidr\n', cidrs, FLAG_TOR), 3);
  assert.deepEqual(cidrs.v4, [
    { start: 0xc633642a, end: 0xc633642a, flags: FLAG_TOR },
    { start: 0xcb007100, end: 0xcb00713f, flags: FLAG_TOR },
  ]);
  assert.equal(cidrs.v6.length, 1);

  const datacenters = createRangeSink();
  assert.equal(parseDatacenterRangeCsv('192.0.2.0,192.0.2.127,Example Cloud,https://cloud.example/\nx,y,z\n', datacenters), 1);
  assert.deepEqual(datacenters.v4, [{ start: 0xc0000200, end: 0xc000027f, flags: FLAG_HOSTING }]);

  const relay = createRangeSink();
  assert.equal(parseRelayEgressCsv('203.0.113.64/26,GB,GB-EN,London,\n2001:db8:abcd:1234::/64,AU,AU-NSW,Sydney,\n203.0.113.8/31,,,,\n', relay), 3);
  assert.deepEqual(relay.v4, [
    { start: 0xcb007140, end: 0xcb00717f, flags: FLAG_RELAY, priority: 10, country: 'GB' },
    { start: 0xcb007108, end: 0xcb007109, flags: FLAG_RELAY, priority: 10 },
  ]);
  assert.deepEqual(relay.v6, [{ start: 0x20010db8abcd1234n, end: 0x20010db8abcd1234n, flags: FLAG_RELAY, priority: 10, country: 'AU' }]);
});

test('offline index build: cached feeds, curated ASNs, atomic install and shrink guard', async () => {
  const dir = path.join(tmpDir, 'build');
  const outputPath = path.join(dir, 'ip-intel.bin');
  const cacheDir = path.join(dir, 'feed-cache');
  const warnings: string[] = [];
  const quiet = { log: () => {}, warn: (message: string) => warnings.push(message) };

  // No cache at all: the build still succeeds with the built-in reserved ranges.
  const bare = await buildIpIndex({ outputPath, cacheDir, offline: true, ...quiet });
  assert.deepEqual([bare.sources.length, bare.networkFailures.length, bare.missing.length > 0], [0, 0, true]);
  assert.ok(warnings.some((message) => message.startsWith('continuing without')));
  const bareReader = new IpIntelReader(outputPath);
  assert.equal(bareReader.lookup('100.64.12.34')?.isMobileCgnat, true);
  assert.ok(Math.abs(bareReader.builtAtUnix - Date.now() / 1000) < 300);

  // Cached copies of the feeds are picked up without touching the network.
  fs.mkdirSync(cacheDir, { recursive: true });
  const asnRows = Array.from({ length: 64 }, (_, i) => `198.51.100.${i * 4}\t198.51.100.${i * 4 + 3}\t${i % 2 === 0 ? 24940 : 64500 + i}\tDE\tEXAMPLE`);
  fs.writeFileSync(path.join(cacheDir, 'ip2asn-v4.tsv.gz'), asnRows.join('\n'));
  fs.writeFileSync(path.join(cacheDir, 'tor-exits.txt'), '198.51.100.6\n');
  fs.writeFileSync(path.join(cacheDir, 'relay-egress.csv'), '2001:db8:abcd:1234::/64,AU,AU-NSW,Sydney,\n');
  const cached = await buildIpIndex({ outputPath, cacheDir, offline: true, ...quiet });
  assert.deepEqual(cached.sources.map((source) => [source.id, source.origin, source.rows]), [
    ['ip2asn-v4.tsv.gz', 'cache', 64],
    ['tor-exits.txt', 'cache', 1],
    ['relay-egress.csv', 'cache', 1],
  ]);
  assert.deepEqual(fs.readdirSync(dir).sort(), ['feed-cache', 'ip-intel.bin'], 'no temporary files left behind');
  const reader = new IpIntelReader(outputPath);
  const curated = reader.lookup('198.51.100.1');
  assert.deepEqual([curated?.asn, curated?.country, curated?.flags], [24940, 'DE', FLAG_HOSTING | FLAG_BOGON]);
  assert.deepEqual([reader.lookup('198.51.100.6')?.asn, reader.lookup('198.51.100.6')?.isTor], [64501, true]);
  assert.deepEqual([reader.lookup('2001:db8:abcd:1234::1')?.country, reader.lookup('2001:db8:abcd:1234::1')?.isRelay], ['AU', true]);

  // A degraded rebuild must not replace a much larger active index.
  fs.rmSync(cacheDir, { recursive: true });
  const before = fs.readFileSync(outputPath);
  await assert.rejects(buildIpIndex({ outputPath, cacheDir, offline: true, ...quiet }), /keeping the active index/);
  assert.ok(before.equals(fs.readFileSync(outputPath)));
  await buildIpIndex({ outputPath, cacheDir, offline: true, force: true, ...quiet });
  assert.ok(fs.statSync(outputPath).size < before.length);

  await assert.rejects(buildIpIndex({ outputPath, cacheDir, offline: true, requireNetwork: true, ...quiet }), /mutually exclusive/);
});

test('npm run ip:update launcher runs offline', () => {
  const outputPath = path.join(tmpDir, 'cli', 'ip-intel.bin');
  const launcher = path.join(packageDir, 'scripts', 'build-ip-index.mjs');
  // Clear inherited flags so the launcher is exercised exactly as `node build-ip-index.mjs`.
  const env = { ...process.env, NODE_OPTIONS: '', DOORMAN_IP_INDEX_PATH: outputPath };
  const run = spawnSync(process.execPath, [launcher, '--offline'], { encoding: 'utf8', env });
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /wrote .*ip-intel\.bin/);
  assert.equal(new IpIntelReader(outputPath).lookup('192.168.1.1')?.isBogon, true);
  const bad = spawnSync(process.execPath, [launcher, '--no-such-option'], { encoding: 'utf8', env });
  assert.equal(bad.status, 2);
});

test('200,000-lookup microbenchmark averages under 2 µs on a production-sized table', (t) => {
  // ~400k IPv4 intervals inside 100.64.0.0/10 and ~100k IPv6 intervals inside
  // 2001:db8::/32; alternating attributes keep neighbours from coalescing.
  const v4Ranges: V4RangeInput[] = [];
  for (let i = 0; i < 400_000; i++) {
    const start = 0x64400000 + i * 10;
    v4Ranges.push({ start, end: start + 7, asn: 64496 + (i % 16), country: i % 2 === 0 ? 'DE' : 'US', flags: i % 5 === 0 ? FLAG_HOSTING : 0 });
  }
  const v6Ranges: V6RangeInput[] = [];
  for (let i = 0; i < 100_000; i++) {
    const start = 0x20010db800000000n + BigInt(i) * 40_000n;
    v6Ranges.push({ start, end: start + 30_000n, asn: 64496 + (i % 16), country: i % 2 === 0 ? 'JP' : 'SG', flags: i % 7 === 0 ? FLAG_VPN : 0 });
  }
  const image = compileDisjointIpIndex({ v4Ranges, v6Ranges, includeReservedRanges: false });
  const reader = openImage('benchmark.bin', image);
  assert.deepEqual([reader.v4Count, reader.v6Count], [400_000, 100_000]);

  const random = mulberry32(42);
  const ips: string[] = [];
  for (let i = 0; i < 200_000; i++) {
    if (i % 4 === 3) {
      const unit = Math.floor(random() * 4_000_000_000);
      ips.push(`2001:db8:${(unit >>> 16).toString(16)}:${(unit & 0xffff).toString(16)}::${(i & 0xffff).toString(16)}`);
    } else {
      ips.push(formatIpv4(0x64400000 + Math.floor(random() * 4_000_000)));
    }
  }

  let hits = 0;
  for (let i = 0; i < 50_000; i++) if (reader.lookup(ips[i])!.asn !== 0) hits++; // warm-up
  let best = Infinity;
  for (let round = 0; round < 3; round++) {
    hits = 0;
    const started = process.hrtime.bigint();
    for (let i = 0; i < ips.length; i++) if (reader.lookup(ips[i])!.asn !== 0) hits++;
    const averageNs = Number(process.hrtime.bigint() - started) / ips.length;
    t.diagnostic(`round ${round + 1}: ${averageNs.toFixed(0)} ns per lookup (${ips.length} lookups, mmap=${reader.usingMmap})`);
    best = Math.min(best, averageNs);
  }
  // The best round is the least disturbed by scheduling noise on a shared machine.
  t.diagnostic(`best average: ${best.toFixed(0)} ns per lookup`);
  assert.ok(best < 2000, `average lookup took ${best.toFixed(0)} ns`);
  assert.ok(hits > 100_000 && hits < ips.length, 'benchmark must exercise both hits and misses');
});
