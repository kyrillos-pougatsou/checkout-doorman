package tcpsyn

import (
	"encoding/binary"
	"net/netip"
	"regexp"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/bpf"
)

const testPort = 443

// TCP option encodings.
var (
	oMSS1460 = []byte{2, 4, 0x05, 0xb4}
	oMSS1440 = []byte{2, 4, 0x05, 0xa0}
	oNOP     = []byte{1}
	oEOL     = []byte{0}
	oSACK    = []byte{4, 2}
	oTS      = []byte{8, 10, 0, 0, 0, 1, 0, 0, 0, 0}
)

func oWS(shift byte) []byte { return []byte{3, 3, shift} }

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	for len(out)%4 != 0 {
		out = append(out, 0) // header padding
	}
	return out
}

type synSpec struct {
	src     netip.AddrPort
	dstPort uint16
	ttl     uint8
	window  uint16
	flags   byte // TCP flags, default SYN
	options []byte
	df      bool
	ipOpts  int    // extra IPv4 header bytes
	frag    uint16 // IPv4 flags and fragment offset bits to OR in
}

func (s synSpec) tcp() []byte {
	flags := s.flags
	if flags == 0 {
		flags = 0x02
	}
	tcp := make([]byte, 20, 20+len(s.options))
	binary.BigEndian.PutUint16(tcp[0:], s.src.Port())
	binary.BigEndian.PutUint16(tcp[2:], s.dstPort)
	tcp[12] = byte((20 + len(s.options)) / 4 << 4)
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:], s.window)
	return append(tcp, s.options...)
}

func (s synSpec) packet() []byte {
	tcp := s.tcp()
	if s.src.Addr().Is4() {
		ihl := 20 + s.ipOpts
		ip := make([]byte, ihl)
		ip[0] = 0x40 | byte(ihl/4)
		binary.BigEndian.PutUint16(ip[2:], uint16(ihl+len(tcp)))
		frag := s.frag
		if s.df {
			frag |= 0x4000
		}
		binary.BigEndian.PutUint16(ip[6:], frag)
		ip[8] = s.ttl
		ip[9] = 6
		a := s.src.Addr().As4()
		copy(ip[12:], a[:])
		copy(ip[16:], []byte{203, 0, 113, 10})
		return append(ip, tcp...)
	}
	ip := make([]byte, 40)
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:], uint16(len(tcp)))
	ip[6] = 6
	ip[7] = s.ttl
	a := s.src.Addr().As16()
	copy(ip[8:], a[:])
	copy(ip[24:], netip.MustParseAddr("2001:db8::10").AsSlice())
	return append(ip, tcp...)
}

func client(addr string, port uint16) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr(addr), port)
}

// Typical SYNs of the three families, as seen a few hops away.
func windowsSYN() synSpec {
	return synSpec{src: client("198.51.100.7", 50123), dstPort: testPort, ttl: 117, window: 64240, df: true,
		options: cat(oMSS1460, oNOP, oWS(8), oNOP, oNOP, oSACK)}
}

func macSYN() synSpec {
	return synSpec{src: client("198.51.100.8", 50124), dstPort: testPort, ttl: 54, window: 65535, df: true,
		options: cat(oMSS1460, oNOP, oWS(6), oNOP, oNOP, oTS, oSACK, oEOL)}
}

func linuxSYN() synSpec {
	return synSpec{src: client("198.51.100.9", 50125), dstPort: testPort, ttl: 52, window: 64240, df: true,
		options: cat(oMSS1460, oSACK, oTS, oNOP, oWS(7))}
}

var fingerprintShape = regexp.MustCompile(`^dm_tcpsyn_(64|128|255)_\d{1,5}_\d{1,5}_[0-9a-f]{8}$`)

func TestParseAndClassify(t *testing.T) {
	cases := []struct {
		name    string
		spec    synSpec
		os      string
		initTTL uint8
		wscale  int8
		sack    bool
		ts      bool
		eol     bool
		prefix  string
	}{
		{"windows", windowsSYN(), OSWindows, 128, 8, true, false, false, "dm_tcpsyn_128_64240_1460_"},
		{"macos", macSYN(), OSMacIOS, 64, 6, true, true, true, "dm_tcpsyn_64_65535_1460_"},
		{"linux", linuxSYN(), OSLinuxAndroid, 64, 7, true, true, false, "dm_tcpsyn_64_64240_1460_"},
	}
	hashes := map[string]string{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src, info, ok := Parse(tc.spec.packet(), testPort)
			if !ok {
				t.Fatal("SYN not recognized")
			}
			if src != tc.spec.src {
				t.Fatalf("src = %v, want %v", src, tc.spec.src)
			}
			if info.TTL != tc.spec.ttl || info.InitTTL != tc.initTTL || info.Window != tc.spec.window ||
				info.MSS != 1460 || info.WScale != tc.wscale || info.SackOK != tc.sack ||
				info.TSOK != tc.ts || info.EOL != tc.eol || !info.DF {
				t.Fatalf("unexpected fields: %+v", info)
			}
			if info.OS() != tc.os {
				t.Fatalf("OS = %q, want %q", info.OS(), tc.os)
			}
			fp := info.Fingerprint()
			if !fingerprintShape.MatchString(fp) || fp[:len(tc.prefix)] != tc.prefix {
				t.Fatalf("fingerprint = %q, want prefix %q", fp, tc.prefix)
			}
			if got, want := info.HeaderValue(), tc.os+"|"+fp; got != want {
				t.Fatalf("header value = %q, want %q", got, want)
			}
			hashes[tc.name] = fp[len(fp)-8:]
		})
	}
	if hashes["windows"] == hashes["macos"] || hashes["macos"] == hashes["linux"] || hashes["windows"] == hashes["linux"] {
		t.Fatalf("option layouts must hash differently: %v", hashes)
	}
}

func TestFingerprintIgnoresHopCount(t *testing.T) {
	near, far := linuxSYN(), linuxSYN()
	near.ttl, far.ttl = 63, 41
	_, a, _ := Parse(near.packet(), testPort)
	_, b, _ := Parse(far.packet(), testPort)
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatalf("%q != %q", a.Fingerprint(), b.Fingerprint())
	}
}

func TestClassifyEdgeCases(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*synSpec)
		base   func() synSpec
		want   string
	}{
		{"windows with window 65535", func(s *synSpec) { s.window = 65535 }, windowsSYN, OSWindows},
		{"linux layout behind TTL 128 is not windows", func(s *synSpec) { s.ttl = 120 }, linuxSYN, OSUnknown},
		{"android without timestamps", func(s *synSpec) {
			s.options = cat(oMSS1440, oNOP, oNOP, oSACK, oNOP, oWS(9))
		}, linuxSYN, OSLinuxAndroid},
		{"bare SYN of a scanner", func(s *synSpec) { s.options = nil; s.window = 1024 }, linuxSYN, OSUnknown},
		{"bare SYN with TTL 128", func(s *synSpec) { s.options = nil }, windowsSYN, OSUnknown},
		{"TTL 255 network gear", func(s *synSpec) { s.ttl = 250 }, linuxSYN, OSUnknown},
		{"window scale 6 without EOL is not apple", func(s *synSpec) {
			s.options = cat(oMSS1460, oSACK, oTS, oNOP, oWS(6))
		}, linuxSYN, OSLinuxAndroid},
	}
	for _, tc := range cases {
		spec := tc.base()
		tc.mutate(&spec)
		_, info, ok := Parse(spec.packet(), testPort)
		if !ok {
			t.Fatalf("%s: SYN not recognized", tc.name)
		}
		if info.OS() != tc.want {
			t.Errorf("%s: OS = %q, want %q", tc.name, info.OS(), tc.want)
		}
	}
}

func TestParseIPv6(t *testing.T) {
	spec := macSYN()
	spec.src = client("2001:db8::1234", 40000)
	src, info, ok := Parse(spec.packet(), testPort)
	if !ok || src != spec.src || info.OS() != OSMacIOS || !info.DF {
		t.Fatalf("ok=%v src=%v info=%+v", ok, src, info)
	}
	// IPv4-mapped sources are reported in their IPv4 form, the form the
	// listener sees for the same connection.
	spec.src = client("::ffff:198.51.100.20", 40001)
	src, _, ok = Parse(spec.packet(), testPort)
	if !ok || src != client("198.51.100.20", 40001) {
		t.Fatalf("ok=%v src=%v", ok, src)
	}
}

// packetCases are shared by the parser and the kernel filter: both must
// agree on what is a SYN worth recording.
func packetCases() map[string]struct {
	pkt  []byte
	want bool
} {
	mod := func(base synSpec, f func(*synSpec)) []byte {
		f(&base)
		return base.packet()
	}
	v6 := macSYN()
	v6.src = client("2001:db8::1234", 40000)
	udp := windowsSYN().packet()
	udp[9] = 17
	v6udp := v6.packet()
	v6udp[6] = 17
	return map[string]struct {
		pkt  []byte
		want bool
	}{
		"windows syn":         {windowsSYN().packet(), true},
		"mac syn":             {macSYN().packet(), true},
		"linux syn":           {linuxSYN().packet(), true},
		"ipv6 syn":            {v6.packet(), true},
		"syn with ip options": {mod(linuxSYN(), func(s *synSpec) { s.ipOpts = 8 }), true},
		"syn with ecn":        {mod(linuxSYN(), func(s *synSpec) { s.flags = 0xc2 }), true},
		"syn-ack":             {mod(linuxSYN(), func(s *synSpec) { s.flags = 0x12 }), false},
		"ack":                 {mod(linuxSYN(), func(s *synSpec) { s.flags = 0x10 }), false},
		"other port":          {mod(linuxSYN(), func(s *synSpec) { s.dstPort = 8443 }), false},
		"ipv6 other port":     {mod(v6, func(s *synSpec) { s.dstPort = 80 }), false},
		"ipv6 syn-ack":        {mod(v6, func(s *synSpec) { s.flags = 0x12 }), false},
		"later fragment":      {mod(linuxSYN(), func(s *synSpec) { s.frag = 0x0010 }), false},
		"more fragments":      {mod(linuxSYN(), func(s *synSpec) { s.frag = 0x2000 }), false},
		"udp":                 {udp, false},
		"ipv6 udp":            {v6udp, false},
		"arp-like garbage":    {make([]byte, 64), false},
	}
}

func TestParseRejects(t *testing.T) {
	for name, tc := range packetCases() {
		if _, _, ok := Parse(tc.pkt, testPort); ok != tc.want {
			t.Errorf("%s: Parse ok = %v, want %v", name, ok, tc.want)
		}
	}
	// SYN combined with RST or FIN is never a connection attempt; the kernel
	// filter lets these through and the parser drops them.
	for _, flags := range []byte{0x06, 0x03} {
		spec := linuxSYN()
		spec.flags = flags
		if _, _, ok := Parse(spec.packet(), testPort); ok {
			t.Errorf("flags %#x accepted", flags)
		}
	}
}

func TestParseSurvivesGarbage(t *testing.T) {
	for _, base := range [][]byte{windowsSYN().packet(), macSYN().packet()} {
		for cut := 0; cut <= len(base); cut++ {
			Parse(base[:cut], testPort)
		}
		for i := range base {
			mutated := append([]byte(nil), base...)
			mutated[i] ^= 0xff
			Parse(mutated, testPort)
		}
	}
	// An option whose length runs past the header.
	spec := linuxSYN()
	spec.options = []byte{2, 4, 5, 0xb4, 8, 200, 0, 0}
	if _, info, ok := Parse(spec.packet(), testPort); !ok || info.MSS != 1460 || info.TSOK {
		t.Fatalf("ok=%v info=%+v", ok, info)
	}
}

func TestKernelFilterMatchesParser(t *testing.T) {
	vm, err := bpf.NewVM(filterProgram(testPort, 128))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range packetCases() {
		n, err := vm.Run(tc.pkt)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if (n > 0) != tc.want {
			t.Errorf("%s: filter accepted=%v, want %v", name, n > 0, tc.want)
		}
		if n > 128 {
			t.Errorf("%s: snap length %d", name, n)
		}
	}
	raw, err := Filter(testPort, 128)
	if err != nil || len(raw) == 0 {
		t.Fatalf("Filter: %d instructions, err %v", len(raw), err)
	}
	// A filter for another port must not match.
	other, _ := bpf.NewVM(filterProgram(8443, 128))
	if n, _ := other.Run(windowsSYN().packet()); n != 0 {
		t.Fatal("filter for port 8443 accepted a SYN to 443")
	}
}

func TestStore(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UnixNano()
	s := NewStore()
	s.now = func() int64 { return now }

	a, b := client("198.51.100.7", 50123), client("198.51.100.7", 50124)
	_, win, _ := Parse(windowsSYN().packet(), testPort)
	_, lin, _ := Parse(linuxSYN().packet(), testPort)

	if _, ok := s.Lookup(a); ok {
		t.Fatal("empty store returned an entry")
	}
	s.Put(a, win)
	s.Put(b, lin)
	if got, ok := s.Lookup(a); !ok || got != win {
		t.Fatalf("a: ok=%v %+v", ok, got)
	}
	if got, ok := s.Lookup(b); !ok || got != lin {
		t.Fatalf("b: ok=%v %+v", ok, got)
	}

	// A reused source port returns the newest SYN.
	s.Put(a, lin)
	if got, _ := s.Lookup(a); got != lin {
		t.Fatalf("stale entry returned: %+v", got)
	}

	now += int64(EntryTTL) + 1
	if _, ok := s.Lookup(a); ok {
		t.Fatal("expired entry returned")
	}
	if puts, hits := s.Stats(); puts != 3 || hits != 3 {
		t.Fatalf("stats = %d puts, %d hits", puts, hits)
	}
}

func TestStoreIsBounded(t *testing.T) {
	s := NewStore()
	_, info, _ := Parse(linuxSYN().packet(), testPort)
	// A SYN flood from spoofed sources overwrites old slots and nothing else.
	for i := 0; i < 20*storeShards*storeRingSize; i++ {
		ip := netip.AddrFrom4([4]byte{198, 51, 100, byte(i >> 16)})
		s.Put(netip.AddrPortFrom(ip, uint16(i)), info)
	}
	last := client("198.51.100.200", 4242)
	s.Put(last, info)
	if _, ok := s.Lookup(last); !ok {
		t.Fatal("the most recent SYN must survive a flood")
	}
}

func TestStoreConcurrent(t *testing.T) {
	s := NewStore()
	_, info, _ := Parse(macSYN().packet(), testPort)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				key := client("203.0.113.10", uint16(g*2000+i))
				s.Put(key, info)
				if got, ok := s.Lookup(key); ok && got != info {
					t.Errorf("corrupted entry: %+v", got)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func BenchmarkStoreLookup(b *testing.B) {
	s := NewStore()
	_, info, _ := Parse(linuxSYN().packet(), testPort)
	keys := make([]netip.AddrPort, 4096)
	for i := range keys {
		keys[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), uint16(1024+i))
		s.Put(keys[i], info)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s.Lookup(keys[i%len(keys)])
	}
}
