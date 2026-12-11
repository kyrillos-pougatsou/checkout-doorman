package fingerprint

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"regexp"
	"testing"

	"golang.org/x/net/http2/hpack"
)

func h2Frame(typ, flags byte, stream uint32, payload []byte) []byte {
	out := []byte{byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload)), typ, flags}
	out = binary.BigEndian.AppendUint32(out, stream)
	return append(out, payload...)
}

func h2Settings(pairs ...uint32) []byte {
	var payload []byte
	for i := 0; i+1 < len(pairs); i += 2 {
		payload = binary.BigEndian.AppendUint16(payload, uint16(pairs[i]))
		payload = binary.BigEndian.AppendUint32(payload, pairs[i+1])
	}
	return h2Frame(h2FrameSettings, 0, 0, payload)
}

func h2WindowUpdate(stream, increment uint32) []byte {
	return h2Frame(h2FrameWindowUpdate, 0, stream, binary.BigEndian.AppendUint32(nil, increment))
}

func h2HeaderBlock(t testing.TB, fields ...string) []byte {
	t.Helper()
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for i := 0; i+1 < len(fields); i += 2 {
		if err := enc.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]}); err != nil {
			t.Fatal(err)
		}
	}
	return block.Bytes()
}

// chromeOpening is what a Chromium browser sends first on a connection.
func chromeOpening(t testing.TB) []byte {
	block := h2HeaderBlock(t,
		":method", "GET", ":authority", "shop.example.com", ":scheme", "https", ":path", "/",
		"user-agent", "test", "accept", "*/*")
	var out []byte
	out = append(out, h2ClientPreface...)
	out = append(out, h2Settings(1, 65536, 2, 0, 4, 6291456, 6, 262144)...)
	out = append(out, h2WindowUpdate(0, 15663105)...)
	out = append(out, h2Frame(h2FrameHeaders, h2FlagEndHeaders|0x1, 1, block)...)
	return out
}

func fingerprintOf(t testing.TB, stream []byte) (H2, bool) {
	t.Helper()
	var p H2Parser
	p.Feed(stream)
	return p.Result()
}

func TestH2Fingerprint(t *testing.T) {
	fp, ok := fingerprintOf(t, chromeOpening(t))
	if !ok {
		t.Fatal("no fingerprint")
	}
	const canonical = "1:65536;2:0;4:6291456;6:262144|15663105|m,a,s,p"
	if fp.Canonical != canonical {
		t.Fatalf("canonical = %q, want %q", fp.Canonical, canonical)
	}
	sum := sha256.Sum256([]byte(canonical))
	if want := "dm_h2_" + hex.EncodeToString(sum[:])[:12]; fp.Fingerprint != want {
		t.Fatalf("fingerprint = %q, want %q", fp.Fingerprint, want)
	}
	if !regexp.MustCompile(`^dm_h2_[0-9a-f]{12}$`).MatchString(fp.Fingerprint) {
		t.Fatalf("fingerprint %q has the wrong shape", fp.Fingerprint)
	}
}

func TestH2FingerprintIsChunkingIndependent(t *testing.T) {
	stream := chromeOpening(t)
	want, _ := fingerprintOf(t, stream)
	for _, size := range []int{1, 2, 7, 9, 24, 33, 1000} {
		var p H2Parser
		done := false
		for off := 0; off < len(stream); off += size {
			done = p.Feed(stream[off:min(off+size, len(stream))])
		}
		got, ok := p.Result()
		if !done || !ok || got != want {
			t.Fatalf("chunks of %d: done=%v ok=%v %+v, want %+v", size, done, ok, got, want)
		}
	}
	// Bytes after the first request change nothing.
	var p H2Parser
	p.Feed(stream)
	p.Feed(h2Settings(1, 1))
	if got, _ := p.Result(); got != want {
		t.Fatalf("later frames changed the fingerprint: %+v", got)
	}
}

func TestH2FingerprintDistinguishesClients(t *testing.T) {
	chrome, _ := fingerprintOf(t, chromeOpening(t))

	build := func(settings []byte, window uint32, fields ...string) H2 {
		var s []byte
		s = append(s, h2ClientPreface...)
		s = append(s, settings...)
		if window != 0 {
			s = append(s, h2WindowUpdate(0, window)...)
		}
		s = append(s, h2Frame(h2FrameHeaders, h2FlagEndHeaders, 1, h2HeaderBlock(t, fields...))...)
		fp, ok := fingerprintOf(t, s)
		if !ok {
			t.Fatal("no fingerprint")
		}
		return fp
	}

	firefox := build(h2Settings(1, 65536, 2, 0, 4, 131072, 5, 16384), 12517377,
		":method", "GET", ":path", "/", ":authority", "shop.example.com", ":scheme", "https")
	if firefox.Canonical != "1:65536;2:0;4:131072;5:16384|12517377|m,p,a,s" {
		t.Fatalf("canonical = %q", firefox.Canonical)
	}
	// Same frames as Chromium, different pseudo-header order.
	reordered := build(h2Settings(1, 65536, 2, 0, 4, 6291456, 6, 262144), 15663105,
		":method", "GET", ":scheme", "https", ":path", "/", ":authority", "shop.example.com")
	// Same as Chromium without a connection window update.
	noWindow := build(h2Settings(1, 65536, 2, 0, 4, 6291456, 6, 262144), 0,
		":method", "GET", ":authority", "shop.example.com", ":scheme", "https", ":path", "/")
	if noWindow.Canonical != "1:65536;2:0;4:6291456;6:262144|0|m,a,s,p" {
		t.Fatalf("canonical = %q", noWindow.Canonical)
	}
	// Same settings in a different order.
	swapped := build(h2Settings(2, 0, 1, 65536, 4, 6291456, 6, 262144), 15663105,
		":method", "GET", ":authority", "shop.example.com", ":scheme", "https", ":path", "/")

	seen := map[string]string{chrome.Fingerprint: "chrome"}
	for name, fp := range map[string]H2{"firefox": firefox, "reordered": reordered, "noWindow": noWindow, "swapped": swapped} {
		if other, dup := seen[fp.Fingerprint]; dup {
			t.Fatalf("%s and %s share fingerprint %s", name, other, fp.Fingerprint)
		}
		seen[fp.Fingerprint] = name
	}
}

func TestH2ParserFrameHandling(t *testing.T) {
	block := h2HeaderBlock(t, ":method", "POST", ":scheme", "https", ":path", "/x", ":authority", "a.example")

	t.Run("padded HEADERS with priority, split into CONTINUATION", func(t *testing.T) {
		first := []byte{3}                        // pad length
		first = append(first, 0x80, 0, 0, 0, 255) // exclusive dependency, weight
		first = append(first, block[:5]...)       // start of the block
		first = append(first, 0, 0, 0)            // padding
		var s []byte
		s = append(s, h2ClientPreface...)
		s = append(s, h2Settings(3, 100)...)
		s = append(s, h2Frame(h2FrameSettings, h2FlagAck, 0, nil)...)
		s = append(s, h2Frame(0x2, 0, 3, []byte{0, 0, 0, 0, 16})...) // PRIORITY
		s = append(s, h2WindowUpdate(1, 999)...)                     // stream-level: ignored
		s = append(s, h2Frame(h2FrameHeaders, h2FlagPadded|h2FlagPriority, 1, first)...)
		s = append(s, h2Frame(h2FrameContinuation, 0, 1, block[5:9])...)
		s = append(s, h2Frame(h2FrameContinuation, h2FlagEndHeaders, 1, block[9:])...)
		fp, ok := fingerprintOf(t, s)
		if !ok || fp.Canonical != "3:100|0|m,s,p,a" {
			t.Fatalf("ok=%v canonical=%q", ok, fp.Canonical)
		}
	})

	t.Run("only the first SETTINGS and WINDOW_UPDATE count", func(t *testing.T) {
		var s []byte
		s = append(s, h2ClientPreface...)
		s = append(s, h2Settings(4, 1000)...)
		s = append(s, h2Settings(4, 2000)...)
		s = append(s, h2WindowUpdate(0, 5)...)
		s = append(s, h2WindowUpdate(0, 6)...)
		s = append(s, h2Frame(h2FrameHeaders, h2FlagEndHeaders, 1, block)...)
		if fp, _ := fingerprintOf(t, s); fp.Canonical != "4:1000|5|m,s,p,a" {
			t.Fatalf("canonical = %q", fp.Canonical)
		}
	})

	t.Run("not HTTP/2", func(t *testing.T) {
		var p H2Parser
		if !p.Feed([]byte("GET / HTTP/1.1\r\nHost: a.example\r\n\r\n")) {
			t.Fatal("parser must give up on a wrong preface")
		}
		if _, ok := p.Result(); ok {
			t.Fatal("a fingerprint was produced for a non-HTTP/2 stream")
		}
	})

	t.Run("gives up on an endless opening", func(t *testing.T) {
		var p H2Parser
		p.Feed([]byte(h2ClientPreface))
		p.Feed(h2Settings(1, 4096))
		for i := 0; i < 100 && !p.Done(); i++ {
			p.Feed(h2Frame(0x6, 0, 0, make([]byte, 8))) // PING
		}
		if !p.Done() {
			t.Fatal("parser kept buffering")
		}
		if fp, ok := p.Result(); !ok || fp.Canonical != "1:4096|0|" {
			t.Fatalf("ok=%v canonical=%q", ok, fp.Canonical)
		}
	})

	t.Run("oversized frame", func(t *testing.T) {
		var p H2Parser
		p.Feed([]byte(h2ClientPreface))
		if !p.Feed([]byte{0xff, 0xff, 0xff, h2FrameHeaders, 0, 0, 0, 0, 1}) {
			t.Fatal("a frame beyond the byte limit must stop the parser")
		}
	})
}

func TestH2ParserSurvivesGarbage(t *testing.T) {
	stream := chromeOpening(t)
	for cut := 0; cut <= len(stream); cut++ {
		var p H2Parser
		p.Feed(stream[:cut])
		_, _ = p.Result()
	}
	for i := len(h2ClientPreface); i < len(stream); i++ {
		mutated := append([]byte(nil), stream...)
		mutated[i] ^= 0xff
		var p H2Parser
		p.Feed(mutated)
		_, _ = p.Result()
	}
}
