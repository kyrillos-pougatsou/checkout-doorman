# ip-intel

Offline IP intelligence for the decision path: one immutable binary file,
memory-mapped read-only by the Node core and the Go edge, answering
"ASN, country and risk class of this address" in well under a microsecond with
no network call and no per-lookup allocation of table data.

| Piece | Location |
| --- | --- |
| File format and flags | `src/format.ts` |
| Sweep-line interval compiler | `src/compiler.ts` |
| Curated ASN classes | `src/curated-asns.ts` |
| Feed parsers and updater | `src/feeds.ts`, `src/builder.ts`, `scripts/build-ip-index.mjs` |
| Native `mmap(2)` addon | `native/mmap_ip.c`, `scripts/build-native.mjs` |
| Node reader | `src/reader.ts` |
| Go reader | `edge/ipintel/mmap_reader.go` |

## Commands

```sh
npm run build:native   # compile native/mmap_ip.node (optional; falls back to fs.readFileSync)
npm run ip:update      # download feeds, compile, atomically install the index
npm run test:ip        # compiler, reader, hot-reload, updater and benchmark tests
(cd edge && go test ./ipintel)
```

`ip:update` options: `--output <path>`, `--cache-dir <dir>`, `--offline`,
`--require-network`, `--force`, `--timeout-ms <n>`.

The index path is `DOORMAN_IP_INDEX_PATH`, defaulting to
`/var/lib/doorman/ip-intel/ip-intel.bin`. The updater, the Node reader and the
Go reader (`ipintel.ResolvePath`) must all be given the same value.

## Usage

```ts
import { IpIntelReader } from '#ip-intel/index';

const ipIntel = new IpIntelReader();          // maps the index once at start-up

function onRequest(clientIp: string) {
  ipIntel.reloadIfChanged();                  // one stat(2) per 30 s at most
  const info = ipIntel.lookup(clientIp);      // null for an invalid address
  if (info?.isCorroborationEligibleSubnet) { /* info.subnetKey may be used for graph corroboration */ }
}
```

```go
intel, err := ipintel.OpenHot(ipintel.ResolvePath())
// call intel.ReloadIfChanged() from a ticker; lookups are lock-free
res := intel.LookupIP(addr)
```

## DMIP v1 format

Little-endian. A 64-byte header is followed by the IPv4 table and the IPv6
table; both hold disjoint intervals sorted by start address.

| Header bytes | Field |
| --- | --- |
| 0..3 | magic `DMIP` |
| 4..7 | `version` uint32 = 1 |
| 8..15 | `built_at_unix` uint64 |
| 16..19 | `v4_count` uint32 |
| 20..23 | `v4_offset` uint32 = 64 |
| 24..27 | `v6_count` uint32 |
| 28..31 | `v6_offset` uint32 = 64 + `v4_count` * 16 |
| 32..35 | `crc32` uint32: CRC-32/IEEE of bytes [0, 32) followed by bytes [64, EOF) |
| 36..63 | reserved, zero |

- IPv4 record, 16 bytes: `start` u32, `end` u32 (inclusive), `asn` u32,
  `country` 2 ASCII bytes (`XX` unknown), `flags` u16.
- IPv6 record, 24 bytes: `start_hi64` u64, `end_hi64` u64 (inclusive, upper 64
  address bits, so /64 granularity), `asn` u32, `country` 2 ASCII bytes,
  `flags` u16.

| Flag | Bit | Meaning |
| --- | --- | --- |
| `FLAG_HOSTING` | `0x0001` | cloud / VPS / datacenter / colocation |
| `FLAG_VPN` | `0x0002` | commercial VPN exit |
| `FLAG_PROXY` | `0x0004` | open / anonymizing / public proxy exit |
| `FLAG_TOR` | `0x0008` | Tor exit node |
| `FLAG_RELAY` | `0x0010` | privacy relay egress |
| `FLAG_MOBILE_CGNAT` | `0x0020` | RFC 6598 space or mobile carrier ASN |
| `FLAG_BOGON` | `0x0040` | loopback / private / documentation / link-local / multicast / reserved |

## Compilation rules

Inputs are arbitrary overlapping ranges `(start, end, asn, country, flags,
priority)`. For every elementary segment between two range boundaries:

1. `flags` is the bitwise OR of all ranges covering the segment.
2. `asn` and `country` are taken, independently, from the most specific
   covering range that knows them: highest `priority` first, then the
   narrowest range. A flag-only range (a Tor exit, a VPN CIDR) therefore
   never erases the ASN or country of the network around it.
3. A segment flagged as relay drops the hosting and VPN bits. Relay egress
   blocks live inside CDN networks and are also listed by VPN feeds, yet
   their users are ordinary consumers.
4. Adjacent segments with identical `(asn, country, flags)` are merged;
   segments with no information are omitted.

Reserved, private and shared ranges (RFC 1918, RFC 5737, RFC 6598 as
`FLAG_MOBILE_CGNAT`, loopback, link-local, multicast, IPv6 ULA and
documentation space) are always injected. The output depends only on the set
of input ranges, never on their order.

## Updater behaviour

- Every feed is tried over the network (two attempts, per-attempt timeout) and
  falls back to its last good copy in the feed cache (ignored once older than
  14 days). The address-to-ASN source falls back to an alternate source pair
  per address family. A feed that is still unavailable is logged and skipped;
  `--require-network` turns any failed download into a non-zero exit instead.
- The image is written to `<output>.tmp.<pid>`, fsynced and renamed over the
  active file, so readers see either the old or the new image, never a mix.
- A build that would shrink the active index by more than half is refused
  unless `--force` is given, so an outage cannot silently replace a healthy
  index with a degraded one.

## Hot reload and memory

Readers keep their mapping of the old inode until they reload, and the
updater never modifies a file in place, so a lookup can never observe a
partially written index. The Node addon maps the file `PROT_READ, MAP_SHARED`
and exposes it as an external `ArrayBuffer`: the pages belong to the kernel
page cache, are shared with the Go process, and do not count against the V8
heap. The mapping is read-only; the buffer is never handed out of the reader.

Sources are run directly by Node's TypeScript type stripping; internal imports
use the `#ip-intel/*` subpath alias defined in this package's `package.json`.
