//go:build unix

package ipintel

import (
	"encoding/binary"
	"hash/crc32"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type rec4 struct {
	start, end string
	asn        uint32
	country    string
	flags      Flags
}

type rec6 struct {
	start, end uint64
	asn        uint32
	country    string
	flags      Flags
}

func u32(t testing.TB, ip string) uint32 {
	t.Helper()
	b := netip.MustParseAddr(ip).As4()
	return binary.BigEndian.Uint32(b[:])
}

// buildImage serializes sorted, disjoint records into a DMIP v1 image.
func buildImage(t testing.TB, builtAt uint64, v4 []rec4, v6 []rec6) []byte {
	t.Helper()
	le := binary.LittleEndian
	v6Offset := headerSize + len(v4)*v4RecordSize
	img := make([]byte, v6Offset+len(v6)*v6RecordSize)
	copy(img, "DMIP")
	le.PutUint32(img[4:], formatVersion)
	le.PutUint64(img[8:], builtAt)
	le.PutUint32(img[16:], uint32(len(v4)))
	le.PutUint32(img[20:], headerSize)
	le.PutUint32(img[24:], uint32(len(v6)))
	le.PutUint32(img[28:], uint32(v6Offset))
	for i, r := range v4 {
		rec := img[headerSize+i*v4RecordSize:]
		le.PutUint32(rec[0:], u32(t, r.start))
		le.PutUint32(rec[4:], u32(t, r.end))
		le.PutUint32(rec[8:], r.asn)
		copy(rec[12:14], r.country)
		le.PutUint16(rec[14:], uint16(r.flags))
	}
	for i, r := range v6 {
		rec := img[v6Offset+i*v6RecordSize:]
		le.PutUint64(rec[0:], r.start)
		le.PutUint64(rec[8:], r.end)
		le.PutUint32(rec[16:], r.asn)
		copy(rec[20:22], r.country)
		le.PutUint16(rec[22:], uint16(r.flags))
	}
	sealImage(img)
	return img
}

func sealImage(img []byte) {
	sum := crc32.Update(crc32.ChecksumIEEE(img[:crcHeaderPrefix]), crc32.IEEETable, img[headerSize:])
	binary.LittleEndian.PutUint32(img[crcOffset:], sum)
}

// install writes img beside path and renames it into place, like the updater.
func install(t testing.TB, path string, img []byte) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, img, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

type want struct {
	ip      string
	found   bool
	asn     uint32
	country string
	flags   Flags
}

func check(t *testing.T, lookup func(netip.Addr) Result, cases []want) {
	t.Helper()
	for _, c := range cases {
		got := lookup(netip.MustParseAddr(c.ip))
		if got.Found != c.found || got.ASN != c.asn || got.CountryCode() != c.country || got.Flags != c.flags {
			t.Errorf("%s: got found=%v asn=%d country=%s flags=%#x, want found=%v asn=%d country=%s flags=%#x",
				c.ip, got.Found, got.ASN, got.CountryCode(), got.Flags, c.found, c.asn, c.country, c.flags)
		}
	}
}

// The golden image is compiled by the Node sweep-line compiler from the
// overlap scenario in packages/ip-intel/test/ip-intel.test.ts; the Node test
// suite asserts that the compiler still produces these exact bytes.
func TestGoldenImageFromNodeCompiler(t *testing.T) {
	r, err := Open(filepath.Join("testdata", "golden-v1.dmip"))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if !r.mapped {
		t.Fatal("image is not memory-mapped")
	}
	if v4, v6 := r.Len(); v4 != 13 || v6 != 5 {
		t.Fatalf("Len() = %d, %d; want 13, 5", v4, v6)
	}
	if got := r.BuiltAt().Unix(); got != 1767225600 {
		t.Fatalf("BuiltAt() = %d", got)
	}
	check(t, r.LookupIP, []want{
		// IPv4: wide ISP range, narrower VPN CIDR, single Tor exit, hosting sub-allocation.
		{"198.51.100.7", true, 64500, "DE", 0},
		{"198.51.100.31", true, 64500, "DE", 0},
		{"198.51.100.33", true, 64500, "DE", FlagVPN},
		{"198.51.100.41", true, 64500, "DE", FlagVPN},
		{"198.51.100.42", true, 64500, "DE", FlagVPN | FlagTor},
		{"198.51.100.43", true, 64500, "DE", FlagVPN},
		{"198.51.100.64", true, 64500, "DE", 0},
		{"198.51.100.200", true, 64501, "NL", FlagHosting},
		// Clean residential range with one open proxy.
		{"192.0.2.10", true, 64503, "FR", 0},
		{"192.0.2.100", true, 64503, "FR", FlagProxy},
		{"192.0.2.127", true, 64503, "FR", 0},
		// CDN range, privacy relay egress (never VPN / hosting), mobile carrier.
		{"203.0.113.10", true, 64502, "US", FlagHosting | FlagVPN},
		{"203.0.113.70", true, 64502, "GB", FlagRelay},
		{"203.0.113.130", true, 64504, "IN", FlagMobileCGNAT},
		// RFC 6598 shared address space.
		{"100.64.12.34", true, 0, "XX", FlagMobileCGNAT},
		{"100.127.255.255", true, 0, "XX", FlagMobileCGNAT},
		// IPv4-mapped IPv6 resolves through the IPv4 table.
		{"::ffff:198.51.100.42", true, 64500, "DE", FlagVPN | FlagTor},
		// IPv6 at /64 granularity.
		{"2001:db8:abcd:1234::1", true, 64506, "AU", FlagRelay},
		{"2001:db8:abcd:1234:ffff:ffff:ffff:ffff", true, 64506, "AU", FlagRelay},
		{"2001:db8:abcd:1235::1", true, 64506, "SG", FlagHosting},
		{"2001:db8:1:2:3:4:5:6", true, 64505, "JP", 0},
		{"2001:db8:7fff:ffff::1", true, 64505, "JP", 0},
		{"2001:db8:ffff:0:aaaa::", true, 0, "XX", FlagVPN},
		// Outside every interval.
		{"192.0.2.128", false, 0, "XX", 0},
		{"192.0.2.200", false, 0, "XX", 0},
		{"2001:db8:8000::1", false, 0, "XX", 0},
		{"2001:db8:abcc:ffff::1", false, 0, "XX", 0},
	})

	eligible := map[string]bool{
		"192.0.2.10": true, "198.51.100.7": true, "2001:db8:1::1": true, "192.0.2.200": true,
		"198.51.100.200": false, "198.51.100.33": false, "192.0.2.100": false, "198.51.100.42": false,
		"203.0.113.70": false, "100.64.12.34": false, "203.0.113.130": false, "2001:db8:abcd:1234::1": false,
	}
	for ip, wantEligible := range eligible {
		if got := r.LookupIP(netip.MustParseAddr(ip)).CorroborationEligible(); got != wantEligible {
			t.Errorf("%s: CorroborationEligible() = %v, want %v", ip, got, wantEligible)
		}
	}
	relay := r.LookupIP(netip.MustParseAddr("203.0.113.70"))
	if !relay.Has(FlagRelay) || relay.Has(FlagVPN) || relay.Has(FlagHosting) {
		t.Errorf("relay egress must not be reported as VPN or hosting: flags=%#x", relay.Flags)
	}
	if got := r.LookupIP(netip.Addr{}); got.Found || got.CountryCode() != "XX" {
		t.Errorf("zero Addr: %+v", got)
	}
}

func testRecords() ([]rec4, []rec6) {
	v4 := []rec4{
		{"100.64.16.0", "100.64.31.255", 0, "XX", FlagMobileCGNAT},
		{"192.0.2.0", "192.0.2.127", 64496, "US", 0},
		{"192.0.2.128", "192.0.2.128", 64496, "US", FlagTor},
		{"198.51.100.0", "198.51.100.255", 64497, "DE", FlagHosting},
		{"203.0.113.16", "203.0.113.31", 64498, "GB", FlagRelay},
	}
	v6 := []rec6{
		{0x20010db800010000, 0x20010db80001ffff, 64499, "JP", 0},
		{0x20010db8abcd1234, 0x20010db8abcd1234, 64500, "AU", FlagVPN},
		{0x20010db8ffff0000, 0x20010db8ffffffff, 0, "XX", FlagBogon},
	}
	return v4, v6
}

func TestLookupIPv4AndIPv6FromMappedFile(t *testing.T) {
	v4, v6 := testRecords()
	img := buildImage(t, 1700000000, v4, v6)
	path := filepath.Join(t.TempDir(), "ip-intel.bin")
	install(t, path, img)

	mapped, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer mapped.Close()
	inMemory, err := NewFromBytes(img)
	if err != nil {
		t.Fatal(err)
	}
	cases := []want{
		{"100.64.15.255", false, 0, "XX", 0},
		{"100.64.16.0", true, 0, "XX", FlagMobileCGNAT},
		{"100.64.20.34", true, 0, "XX", FlagMobileCGNAT},
		{"100.64.31.255", true, 0, "XX", FlagMobileCGNAT},
		{"100.64.32.0", false, 0, "XX", 0},
		{"192.0.2.0", true, 64496, "US", 0},
		{"192.0.2.127", true, 64496, "US", 0},
		{"192.0.2.128", true, 64496, "US", FlagTor},
		{"192.0.2.129", false, 0, "XX", 0},
		{"198.51.100.42", true, 64497, "DE", FlagHosting},
		{"::ffff:198.51.100.42", true, 64497, "DE", FlagHosting},
		{"203.0.113.15", false, 0, "XX", 0},
		{"203.0.113.16", true, 64498, "GB", FlagRelay},
		{"203.0.113.31", true, 64498, "GB", FlagRelay},
		{"203.0.113.32", false, 0, "XX", 0},
		{"2001:db8:0:ffff:ffff:ffff:ffff:ffff", false, 0, "XX", 0},
		{"2001:db8:1::", true, 64499, "JP", 0},
		{"2001:db8:1:ffff:ffff:ffff:ffff:ffff", true, 64499, "JP", 0},
		{"2001:db8:2::", false, 0, "XX", 0},
		{"2001:db8:abcd:1233:ffff:ffff:ffff:ffff", false, 0, "XX", 0},
		{"2001:db8:abcd:1234::1", true, 64500, "AU", FlagVPN},
		{"2001:db8:abcd:1235::", false, 0, "XX", 0},
		{"2001:db8:ffff:8000::1", true, 0, "XX", FlagBogon},
		{"2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", true, 0, "XX", FlagBogon},
	}
	check(t, mapped.LookupIP, cases)
	check(t, inMemory.LookupIP, cases)
	if got := mapped.BuiltAt().Unix(); got != 1700000000 {
		t.Errorf("BuiltAt() = %d", got)
	}

	empty, err := NewFromBytes(buildImage(t, 0, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	check(t, empty.LookupIP, []want{{"192.0.2.1", false, 0, "XX", 0}, {"2001:db8::1", false, 0, "XX", 0}})
}

func TestRejectsInvalidImages(t *testing.T) {
	v4, v6 := testRecords()
	good := buildImage(t, 1, v4, v6)
	mutate := func(edit func(img []byte) []byte) []byte {
		return edit(append([]byte(nil), good...))
	}
	cases := []struct {
		name, want string
		img        []byte
	}{
		{"short", "too small", good[:40]},
		{"magic", "bad magic", mutate(func(b []byte) []byte { b[0] = 'X'; return b })},
		{"version", "unsupported format version", mutate(func(b []byte) []byte { b[4] = 2; return b })},
		{"truncated", "size mismatch", good[:len(good)-v6RecordSize]},
		{"offsets", "inconsistent table offsets", mutate(func(b []byte) []byte { b[20] = 72; return b })},
		{"payload bit flip", "CRC mismatch", mutate(func(b []byte) []byte { b[len(b)-1] ^= 1; return b })},
		{"header bit flip", "CRC mismatch", mutate(func(b []byte) []byte { b[9] ^= 1; return b })},
	}
	for _, c := range cases {
		if _, err := NewFromBytes(c.img); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error = %v, want it to mention %q", c.name, err, c.want)
		}
	}
	dir := t.TempDir()
	if _, err := Open(filepath.Join(dir, "missing.bin")); err == nil {
		t.Error("Open of a missing file must fail")
	}
	bad := filepath.Join(dir, "bad.bin")
	install(t, bad, cases[5].img)
	if _, err := Open(bad); err == nil || !strings.Contains(err.Error(), "CRC mismatch") {
		t.Errorf("Open of a corrupt file: error = %v", err)
	}
}

func TestHotReloadAfterAtomicRename(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ip-intel.bin")
	first := buildImage(t, 1000, []rec4{{"198.51.100.0", "198.51.100.255", 64497, "DE", 0}}, nil)
	second := buildImage(t, 2000, []rec4{{"198.51.100.0", "198.51.100.255", 64498, "NL", FlagHosting}}, nil)
	addr := netip.MustParseAddr("198.51.100.42")
	install(t, path, first)

	h, err := OpenHot(path)
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := h.ReloadIfChanged(); changed || err != nil {
		t.Fatalf("unchanged file: changed=%v err=%v", changed, err)
	}
	old := h.Reader()

	install(t, path, second)
	if got := h.LookupIP(addr); got.ASN != 64497 {
		t.Fatalf("before reload: asn=%d, want the image mapped before the rename", got.ASN)
	}
	if changed, err := h.ReloadIfChanged(); !changed || err != nil {
		t.Fatalf("replaced file: changed=%v err=%v", changed, err)
	}
	if got := h.LookupIP(addr); got.ASN != 64498 || got.CountryCode() != "NL" || !got.Has(FlagHosting) {
		t.Fatalf("after reload: %+v", got)
	}
	if got := h.Reader().BuiltAt().Unix(); got != 2000 {
		t.Fatalf("BuiltAt() = %d", got)
	}
	// A Reader obtained before the swap keeps its own consistent image.
	if got := old.LookupIP(addr); got.ASN != 64497 {
		t.Fatalf("old reader: asn=%d", got.ASN)
	}

	// A corrupt replacement is reported once and never goes live.
	corrupt := append([]byte(nil), first...)
	corrupt[len(corrupt)-1] ^= 0xff
	install(t, path, corrupt)
	if changed, err := h.ReloadIfChanged(); changed || err == nil {
		t.Fatalf("corrupt file: changed=%v err=%v", changed, err)
	}
	if changed, err := h.ReloadIfChanged(); changed || err != nil {
		t.Fatalf("corrupt file, second check: changed=%v err=%v", changed, err)
	}
	if got := h.LookupIP(addr); got.ASN != 64498 {
		t.Fatalf("after corrupt replacement: asn=%d", got.ASN)
	}

	install(t, path, first)
	if changed, err := h.ReloadIfChanged(); !changed || err != nil {
		t.Fatalf("recovery: changed=%v err=%v", changed, err)
	}
	if got := h.LookupIP(addr); got.ASN != 64497 {
		t.Fatalf("after recovery: asn=%d", got.ASN)
	}

	// Replaced images are unmapped by the collector; lookups stay valid throughout.
	old = nil
	for i := 0; i < 3; i++ {
		runtime.GC()
	}
	if got := h.LookupIP(addr); got.ASN != 64497 {
		t.Fatalf("after GC: asn=%d", got.ASN)
	}
}

func TestResolvePath(t *testing.T) {
	t.Setenv(PathEnv, "")
	if got := ResolvePath(); got != DefaultPath {
		t.Errorf("ResolvePath() = %q", got)
	}
	t.Setenv(PathEnv, "/tmp/custom.bin")
	if got := ResolvePath(); got != "/tmp/custom.bin" {
		t.Errorf("ResolvePath() = %q", got)
	}
}

// benchReader maps a production-sized synthetic table: 400k IPv4 intervals
// inside 100.64.0.0/10 and 100k IPv6 intervals inside 2001:db8::/32.
func benchReader(tb testing.TB) (*Reader, []netip.Addr, []netip.Addr) {
	tb.Helper()
	const n4, n6 = 400_000, 100_000
	le := binary.LittleEndian
	v6Offset := headerSize + n4*v4RecordSize
	img := make([]byte, v6Offset+n6*v6RecordSize)
	copy(img, "DMIP")
	le.PutUint32(img[4:], formatVersion)
	le.PutUint32(img[16:], n4)
	le.PutUint32(img[20:], headerSize)
	le.PutUint32(img[24:], n6)
	le.PutUint32(img[28:], uint32(v6Offset))
	for i := 0; i < n4; i++ {
		rec := img[headerSize+i*v4RecordSize:]
		start := uint32(0x64400000 + i*10)
		le.PutUint32(rec[0:], start)
		le.PutUint32(rec[4:], start+7)
		le.PutUint32(rec[8:], uint32(64496+i%16))
		copy(rec[12:14], "DE")
	}
	for i := 0; i < n6; i++ {
		rec := img[v6Offset+i*v6RecordSize:]
		start := uint64(0x20010db800000000) + uint64(i)*40_000
		le.PutUint64(rec[0:], start)
		le.PutUint64(rec[8:], start+30_000)
		le.PutUint32(rec[16:], uint32(64496+i%16))
		copy(rec[20:22], "JP")
	}
	sealImage(img)
	path := filepath.Join(tb.TempDir(), "bench.bin")
	install(tb, path, img)
	r, err := Open(path)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { r.Close() })

	state := uint64(42)
	next := func() uint64 { // splitmix64
		state += 0x9e3779b97f4a7c15
		z := state
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		return z ^ (z >> 31)
	}
	addrs4 := make([]netip.Addr, 1<<16)
	addrs6 := make([]netip.Addr, 1<<16)
	for i := range addrs4 {
		var b4 [4]byte
		binary.BigEndian.PutUint32(b4[:], uint32(0x64400000+next()%4_000_000))
		addrs4[i] = netip.AddrFrom4(b4)
		var b16 [16]byte
		binary.BigEndian.PutUint64(b16[:8], 0x20010db800000000+next()%4_000_000_000)
		binary.BigEndian.PutUint64(b16[8:], next())
		addrs6[i] = netip.AddrFrom16(b16)
	}
	return r, addrs4, addrs6
}

func TestLookupDoesNotAllocate(t *testing.T) {
	r, addrs4, addrs6 := benchReader(t)
	hits := 0
	allocs := testing.AllocsPerRun(1000, func() {
		for i := 0; i < 64; i++ {
			if r.LookupIP(addrs4[i]).Found {
				hits++
			}
			if r.LookupIP(addrs6[i]).Found {
				hits++
			}
		}
	})
	if allocs != 0 {
		t.Errorf("LookupIP allocates: %v allocations per run", allocs)
	}
	if hits == 0 {
		t.Error("benchmark addresses never hit the table")
	}
}

// The edge budget is 300 ns per lookup, measured on uniformly random
// addresses over a production-sized table (the worst case for CPU caches).
// The best of three runs is compared so that a busy machine does not fail the
// build; skipped with -short because the race detector distorts timings.
func TestLookupLatencyBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("timing assertion skipped in -short mode")
	}
	r, addrs4, addrs6 := benchReader(t)
	for name, addrs := range map[string][]netip.Addr{"IPv4": addrs4, "IPv6": addrs6} {
		best := int64(1 << 62)
		for run := 0; run < 3; run++ {
			res := testing.Benchmark(func(b *testing.B) {
				for i := 0; i < b.N; i++ {
					r.LookupIP(addrs[i&(len(addrs)-1)])
				}
			})
			best = min(best, res.NsPerOp())
		}
		t.Logf("%s: %d ns per lookup", name, best)
		if best >= 300 {
			t.Errorf("%s lookup took %d ns, budget is 300 ns", name, best)
		}
	}
}

func BenchmarkLookupIPv4(b *testing.B) {
	r, addrs, _ := benchReader(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.LookupIP(addrs[i&(len(addrs)-1)])
	}
}

func BenchmarkLookupIPv6(b *testing.B) {
	r, _, addrs := benchReader(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.LookupIP(addrs[i&(len(addrs)-1)])
	}
}
