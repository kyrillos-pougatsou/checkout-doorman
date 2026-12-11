package fingerprint

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"regexp"
	"testing"
	"time"
)

// helloSpec describes a ClientHello to synthesize.
type helloSpec struct {
	legacyVersion uint16
	ciphers       []uint16
	// extensions in wire order; bodies are generated per type.
	extensions []uint16
	sni        string
	alpn       []string
	versions   []uint16
	sigAlgs    []uint16
	noExtBlock bool
}

func u16(v uint16) []byte { return []byte{byte(v >> 8), byte(v)} }

func vec8(b []byte) []byte  { return append([]byte{byte(len(b))}, b...) }
func vec16(b []byte) []byte { return append(u16(uint16(len(b))), b...) }

func (s helloSpec) message() []byte {
	var body bytes.Buffer
	body.Write(u16(s.legacyVersion))
	body.Write(bytes.Repeat([]byte{0xab}, 32))
	body.Write(vec8(bytes.Repeat([]byte{0xcd}, 32)))
	var suites []byte
	for _, c := range s.ciphers {
		suites = append(suites, u16(c)...)
	}
	body.Write(vec16(suites))
	body.Write(vec8([]byte{0}))

	if !s.noExtBlock {
		var exts []byte
		for _, id := range s.extensions {
			var data []byte
			switch id {
			case extServerName:
				entry := append([]byte{0}, vec16([]byte(s.sni))...)
				data = vec16(entry)
			case extALPN:
				var list []byte
				for _, p := range s.alpn {
					list = append(list, vec8([]byte(p))...)
				}
				data = vec16(list)
			case extSupportedVersions:
				var list []byte
				for _, v := range s.versions {
					list = append(list, u16(v)...)
				}
				data = vec8(list)
			case extSignatureAlgs:
				var list []byte
				for _, a := range s.sigAlgs {
					list = append(list, u16(a)...)
				}
				data = vec16(list)
			default:
				data = []byte{0x00}
			}
			exts = append(exts, u16(id)...)
			exts = append(exts, vec16(data)...)
		}
		body.Write(vec16(exts))
	}

	msg := []byte{handshakeClientHello, byte(body.Len() >> 16), byte(body.Len() >> 8), byte(body.Len())}
	return append(msg, body.Bytes()...)
}

// records frames a handshake message as TLS records of at most chunk bytes.
func records(msg []byte, chunk int) []byte {
	var out []byte
	for len(msg) > 0 {
		n := min(chunk, len(msg))
		out = append(out, recordTypeHandshake, 0x03, 0x01)
		out = append(out, u16(uint16(n))...)
		out = append(out, msg[:n]...)
		msg = msg[n:]
	}
	return out
}

// referenceHello is the ClientHello of the published JA4 example
// "t13d1516h2_8daaf6152771_e5627efa2ab1", with GREASE values added where a
// Chromium client sends them.
func referenceHello() helloSpec {
	return helloSpec{
		legacyVersion: 0x0303,
		ciphers: []uint16{0x3a3a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
			0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		extensions: []uint16{0x8a8a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d,
			0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015, 0xfafa},
		sni:      "Shop.Example.COM",
		alpn:     []string{"h2", "http/1.1"},
		versions: []uint16{0x7a7a, 0x0304, 0x0303},
		sigAlgs:  []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
	}
}

func TestJA4ReferenceVector(t *testing.T) {
	hello, err := ParseClientHello(referenceHello().message())
	if err != nil {
		t.Fatal(err)
	}
	if want := "t13d1516h2_8daaf6152771_e5627efa2ab1"; hello.JA4 != want {
		t.Fatalf("JA4 = %q, want %q", hello.JA4, want)
	}
	if hello.SNI != "shop.example.com" {
		t.Fatalf("SNI = %q, want lower-cased shop.example.com", hello.SNI)
	}
}

func TestJA4IgnoresGREASEAndOrder(t *testing.T) {
	base, _ := ParseClientHello(referenceHello().message())

	// Extension order is randomized by browsers; cipher order is not, but
	// both lists are sorted before hashing. Only signature algorithms keep
	// their wire order.
	shuffled := referenceHello()
	shuffled.ciphers = []uint16{0x0035, 0x002f, 0x009d, 0x009c, 0xc014, 0xc013, 0xcca8, 0xcca9,
		0xc030, 0xc02c, 0xc02f, 0xc02b, 0x1303, 0x1302, 0x1301}
	shuffled.extensions = []uint16{0x0015, 0x000a, 0x000b, 0xff01, 0x002b, 0x0012, 0x0023, 0x0005,
		0x000d, 0x002d, 0x0017, 0x4469, 0x0010, 0x0033, 0x0000, 0x001b}
	got, err := ParseClientHello(shuffled.message())
	if err != nil {
		t.Fatal(err)
	}
	if got.JA4 != base.JA4 {
		t.Fatalf("JA4 changed with GREASE/order: %q vs %q", got.JA4, base.JA4)
	}

	reordered := referenceHello()
	reordered.sigAlgs = []uint16{0x0804, 0x0403, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}
	got, _ = ParseClientHello(reordered.message())
	if got.JA4 == base.JA4 {
		t.Fatal("signature algorithm order must change the fingerprint")
	}
	if got.JA4[:23] != base.JA4[:23] {
		t.Fatalf("only the last part may change: %q vs %q", got.JA4, base.JA4)
	}
}

func TestJA4Variants(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*helloSpec)
		prefix string
		suffix string
	}{
		{"no SNI", func(s *helloSpec) {
			s.extensions = remove(s.extensions, extServerName)
		}, "t13i1515h2_", ""},
		{"no ALPN", func(s *helloSpec) {
			s.extensions = remove(s.extensions, extALPN)
		}, "t13d151500_", ""},
		{"http/1.1 first", func(s *helloSpec) { s.alpn = []string{"http/1.1"} }, "t13d1516h1_", ""},
		{"non-alphanumeric ALPN", func(s *helloSpec) { s.alpn = []string{"\xab\xcd"} }, "t13d1516ad_", ""},
		{"TLS 1.2 without supported_versions", func(s *helloSpec) {
			s.extensions = remove(s.extensions, extSupportedVersions)
		}, "t12d1515h2_", ""},
		{"TLS 1.2 offered as highest", func(s *helloSpec) { s.versions = []uint16{0x0303, 0x0302} }, "t12d1516h2_", ""},
		{"no signature algorithms", func(s *helloSpec) {
			s.extensions = remove(s.extensions, extSignatureAlgs)
		}, "t13d1515h2_8daaf6152771_", ""},
		{"no extensions at all", func(s *helloSpec) {
			s.noExtBlock = true
			s.legacyVersion = 0x0301
		}, "t10i150000_8daaf6152771_", "_000000000000"},
		{"no cipher suites", func(s *helloSpec) { s.ciphers = []uint16{0x0a0a} }, "t13d0016h2_000000000000_", ""},
	}
	shape := regexp.MustCompile(`^t(13|12|11|10|s3|s2|00)[di]\d{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := referenceHello()
			tc.mutate(&spec)
			hello, err := ParseClientHello(spec.message())
			if err != nil {
				t.Fatal(err)
			}
			if !shape.MatchString(hello.JA4) {
				t.Fatalf("JA4 %q does not have the JA4 shape", hello.JA4)
			}
			if got := hello.JA4[:len(tc.prefix)]; got != tc.prefix {
				t.Fatalf("JA4 = %q, want prefix %q", hello.JA4, tc.prefix)
			}
			if tc.suffix != "" && hello.JA4[len(hello.JA4)-len(tc.suffix):] != tc.suffix {
				t.Fatalf("JA4 = %q, want suffix %q", hello.JA4, tc.suffix)
			}
		})
	}
}

func remove(list []uint16, id uint16) []uint16 {
	var out []uint16
	for _, v := range list {
		if v != id {
			out = append(out, v)
		}
	}
	return out
}

func TestJA4CountsSaturate(t *testing.T) {
	spec := referenceHello()
	spec.ciphers = nil
	for i := 0; i < 150; i++ {
		spec.ciphers = append(spec.ciphers, uint16(0x1000+i))
	}
	hello, err := ParseClientHello(spec.message())
	if err != nil {
		t.Fatal(err)
	}
	if hello.JA4[4:6] != "99" {
		t.Fatalf("cipher count = %q, want 99", hello.JA4[4:6])
	}
}

func TestParseClientHelloRejectsMalformed(t *testing.T) {
	msg := referenceHello().message()
	// Every truncation must fail cleanly, never panic.
	for n := 0; n < len(msg); n++ {
		if _, err := ParseClientHello(msg[:n]); !errors.Is(err, ErrMalformedClientHello) {
			t.Fatalf("truncated to %d bytes: err = %v", n, err)
		}
	}
	// A body cut short while the header still claims the full length.
	for n := 5; n < len(msg); n += 7 {
		cut := append([]byte(nil), msg[:n]...)
		cut[1], cut[2], cut[3] = byte((n-4)>>16), byte((n-4)>>8), byte(n-4)
		// Must not panic; an error is expected unless the cut happens to
		// fall exactly after the compression methods.
		_, _ = ParseClientHello(cut)
	}
	// Flipping any single byte must not panic either.
	for i := range msg {
		mutated := append([]byte(nil), msg...)
		mutated[i] ^= 0xff
		_, _ = ParseClientHello(mutated)
	}
	if _, err := ParseClientHello([]byte{0x02, 0, 0, 0}); err == nil {
		t.Fatal("a ServerHello must be rejected")
	}
}

func TestHandshakeFromRecords(t *testing.T) {
	msg := referenceHello().message()

	t.Run("single record, fed byte by byte", func(t *testing.T) {
		stream := append(records(msg, len(msg)), 0xde, 0xad) // trailing bytes are not ours
		var got []byte
		for have := 0; ; {
			m, need, err := HandshakeFromRecords(stream[:have], nil, 16<<10)
			if err != nil {
				t.Fatal(err)
			}
			if need == 0 {
				got = m
				break
			}
			if need <= have || need > len(stream) {
				t.Fatalf("have %d bytes, asked for %d", have, need)
			}
			have++
		}
		if !bytes.Equal(got, msg) {
			t.Fatal("message differs from the original")
		}
	})

	t.Run("split across records", func(t *testing.T) {
		stream := records(msg, 100)
		got, need, err := HandshakeFromRecords(stream, nil, 16<<10)
		if err != nil || need != 0 {
			t.Fatalf("need=%d err=%v", need, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatal("reassembled message differs from the original")
		}
		hello, err := ParseClientHello(got)
		if err != nil || hello.JA4 != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
			t.Fatalf("JA4 = %q, err = %v", hello.JA4, err)
		}
		// Short of the last record more bytes are requested.
		if _, need, err := HandshakeFromRecords(stream[:len(stream)-1], nil, 16<<10); err != nil || need != len(stream) {
			t.Fatalf("need=%d err=%v, want need=%d", need, err, len(stream))
		}
	})

	t.Run("rejects what is not a ClientHello", func(t *testing.T) {
		for name, stream := range map[string][]byte{
			"plain HTTP":         []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
			"application data":   {0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5},
			"server hello":       {0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0, 0, 1, 0},
			"empty record":       {0x16, 0x03, 0x01, 0x00, 0x00, 0x01},
			"oversized record":   {0x16, 0x03, 0x01, 0xff, 0xff, 0x01},
			"alert after record": append(records(msg, 100)[:105], 0x15, 0x03, 0x03, 0x00, 0x02, 1, 0),
		} {
			if _, _, err := HandshakeFromRecords(stream, nil, 16<<10); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	})

	t.Run("enforces the byte limit", func(t *testing.T) {
		big := make([]byte, 4+9000)
		big[0] = handshakeClientHello
		binary.BigEndian.PutUint16(big[2:], 9000)
		if _, _, err := HandshakeFromRecords(records(big, 4000), nil, 8<<10); err == nil {
			t.Fatal("a ClientHello above the limit must be rejected")
		}
	})
}

// captureClientHello runs a real crypto/tls client far enough to obtain the
// ClientHello it sends.
func captureClientHello(t testing.TB, cfg *tls.Config) []byte {
	t.Helper()
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()
	go func() { _ = tls.Client(clientSide, cfg).Handshake() }()

	_ = serverSide.SetReadDeadline(time.Now().Add(5 * time.Second))
	var stream []byte
	buf := make([]byte, 4096)
	for {
		msg, need, err := HandshakeFromRecords(stream, nil, 16<<10)
		if err != nil {
			t.Fatal(err)
		}
		if need == 0 {
			return append([]byte(nil), msg...)
		}
		n, err := serverSide.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		stream = append(stream, buf[:n]...)
	}
}

func TestJA4OfRealClient(t *testing.T) {
	msg := captureClientHello(t, &tls.Config{
		ServerName: "edge.example.com",
		NextProtos: []string{"h2", "http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	hello, err := ParseClientHello(msg)
	if err != nil {
		t.Fatal(err)
	}
	if hello.SNI != "edge.example.com" {
		t.Fatalf("SNI = %q", hello.SNI)
	}
	if !regexp.MustCompile(`^t13d\d{4}h2_[0-9a-f]{12}_[0-9a-f]{12}$`).MatchString(hello.JA4) {
		t.Fatalf("JA4 = %q", hello.JA4)
	}

	// A client limited to TLS 1.2 and HTTP/1.1 must look different.
	old := captureClientHello(t, &tls.Config{
		ServerName: "edge.example.com",
		NextProtos: []string{"http/1.1"},
		MaxVersion: tls.VersionTLS12,
	})
	oldHello, err := ParseClientHello(old)
	if err != nil {
		t.Fatal(err)
	}
	if oldHello.JA4[:4] != "t12d" || oldHello.JA4[8:10] != "h1" || oldHello.JA4 == hello.JA4 {
		t.Fatalf("TLS 1.2 client JA4 = %q (TLS 1.3 client: %q)", oldHello.JA4, hello.JA4)
	}
}

func TestParseClientHelloCost(t *testing.T) {
	msg := captureClientHello(t, &tls.Config{ServerName: "edge.example.com", NextProtos: []string{"h2", "http/1.1"}})
	if allocs := testing.AllocsPerRun(200, func() { _, _ = ParseClientHello(msg) }); allocs > 2 {
		t.Fatalf("ParseClientHello allocates %.0f times, want at most 2 (the two result strings)", allocs)
	}
	if raceEnabled || testing.Short() {
		t.Skip("timing is only meaningful without the race detector")
	}
	const rounds = 5000
	start := time.Now()
	for i := 0; i < rounds; i++ {
		_, _ = ParseClientHello(msg)
	}
	per := time.Since(start) / rounds
	t.Logf("ParseClientHello: %v per ClientHello of %d bytes", per, len(msg))
	if per > 20*time.Microsecond {
		t.Fatalf("ParseClientHello takes %v, budget is 20µs", per)
	}
}

func BenchmarkParseClientHello(b *testing.B) {
	msg := captureClientHello(b, &tls.Config{ServerName: "edge.example.com", NextProtos: []string{"h2", "http/1.1"}})
	b.ReportAllocs()
	b.SetBytes(int64(len(msg)))
	for i := 0; i < b.N; i++ {
		if _, err := ParseClientHello(msg); err != nil {
			b.Fatal(err)
		}
	}
}
