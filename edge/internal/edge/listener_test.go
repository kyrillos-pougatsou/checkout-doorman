package edge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"checkoutdoorman.com/edge/internal/fingerprint"
	"checkoutdoorman.com/edge/internal/tcpsyn"
)

type tlsEdge struct {
	addr  string
	pool  *x509.CertPool
	core  *fakeUpstream
	syn   *tcpsyn.Store
	edge  *Edge
	peeks *PeekListener
}

// startTLS serves an edge with a fixed certificate on a loopback port, the
// way production does: ClientHello peek, TLS, HTTP/2 observation.
func startTLS(t testing.TB) *tlsEdge {
	t.Helper()
	core := newFakeUpstream(t, "core")
	e := newTestEdge(t, testConfig(core, nil))
	cert, pool := selfSigned(t, "edge.checkoutdoorman.com", "api.checkoutdoorman.com", "id.shop.example")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	syn := tcpsyn.NewStore()
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = e.ServeTLS(ctx, ln, cfg, syn)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return &tlsEdge{addr: ln.Addr().String(), pool: pool, core: core, syn: syn, edge: e}
}

// recordingConn keeps what the client wrote first: its ClientHello.
type recordingConn struct {
	net.Conn
	mu    sync.Mutex
	first []byte
	// refragment, when set, rewrites the first write into several records.
	refragment int
	wrote      bool
}

func (c *recordingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	first := !c.wrote
	c.wrote = true
	if first {
		c.first = append([]byte(nil), p...)
	}
	c.mu.Unlock()
	if first && c.refragment > 0 && len(p) > 5 && p[0] == 0x16 {
		// Same handshake bytes, split over records of refragment bytes each.
		payload := p[5:]
		var out []byte
		for len(payload) > 0 {
			n := min(c.refragment, len(payload))
			out = append(out, 0x16, p[1], p[2], byte(n>>8), byte(n))
			out = append(out, payload[:n]...)
			payload = payload[n:]
		}
		if _, err := c.Conn.Write(out); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (c *recordingConn) clientHello(t testing.TB) fingerprint.ClientHello {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	msg, need, err := fingerprint.HandshakeFromRecords(c.first, nil, 16<<10)
	if err != nil || need != 0 {
		t.Fatalf("client's first write is not a ClientHello: need=%d err=%v", need, err)
	}
	hello, err := fingerprint.ParseClientHello(msg)
	if err != nil {
		t.Fatal(err)
	}
	return hello
}

// client returns an HTTP client for the edge and the connection recorder of
// the (single) connection it opens.
func (te *tlsEdge) client(t testing.TB, serverName string, http2 bool, refragment int, local *net.TCPAddr) (*http.Client, func() *recordingConn) {
	t.Helper()
	var mu sync.Mutex
	var rec *recordingConn
	protos := []string{"http/1.1"}
	if http2 {
		protos = []string{"h2", "http/1.1"}
	}
	tr := &http.Transport{
		ForceAttemptHTTP2: http2,
		TLSClientConfig:   &tls.Config{RootCAs: te.pool, ServerName: serverName, NextProtos: protos},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			if local != nil {
				d.LocalAddr = local
			}
			c, err := d.DialContext(ctx, network, te.addr)
			if err != nil {
				return nil, err
			}
			mu.Lock()
			defer mu.Unlock()
			rec = &recordingConn{Conn: c, refragment: refragment}
			return rec, nil
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}, func() *recordingConn {
		mu.Lock()
		defer mu.Unlock()
		return rec
	}
}

var (
	ja4Shape = regexp.MustCompile(`^t1[23]d\d{4}h[12]_[0-9a-f]{12}_[0-9a-f]{12}$`)
	h2Shape  = regexp.MustCompile(`^dm_h2_[0-9a-f]{12}$`)
)

func TestTLSFingerprintsReachUpstream(t *testing.T) {
	te := startTLS(t)

	t.Run("HTTP/2", func(t *testing.T) {
		client, conn := te.client(t, "edge.checkoutdoorman.com", true, 0, nil)
		var first seen
		for i := 0; i < 3; i++ {
			req, _ := http.NewRequest(http.MethodPost, "https://edge.checkoutdoorman.com/_dm/v1/session",
				strings.NewReader(`{"site_key":"dm_pk_test_0001"}`))
			req.Header.Set("X-Doorman-JA4", "spoofed")
			req.Header.Set("X-Doorman-H2", "spoofed")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.ProtoMajor != 2 {
				t.Fatalf("negotiated %s, want HTTP/2", resp.Proto)
			}
			if resp.Header.Get("Strict-Transport-Security") == "" {
				t.Error("no HSTS header over TLS")
			}
			got := decodeSeen(t, resp)
			if got.Body != `{"site_key":"dm_pk_test_0001"}` {
				t.Fatalf("body = %q", got.Body)
			}
			ja4, h2 := got.Header.Get("X-Doorman-JA4"), got.Header.Get("X-Doorman-H2")
			if !ja4Shape.MatchString(ja4) || ja4[8:10] != "h2" {
				t.Fatalf("X-Doorman-JA4 = %q", ja4)
			}
			if !h2Shape.MatchString(h2) {
				t.Fatalf("X-Doorman-H2 = %q", h2)
			}
			// The fingerprint is there for the very first request and stays
			// the same for the life of the connection.
			if i == 0 {
				first = got
			} else if ja4 != first.Header.Get("X-Doorman-JA4") || h2 != first.Header.Get("X-Doorman-H2") {
				t.Fatalf("fingerprints changed between requests of one connection")
			}
			if got.Header.Get("X-Doorman-Socket-IP") != "127.0.0.1" || got.Header.Get("X-Doorman-Edge-Internal") != testSecret {
				t.Fatalf("edge headers missing: %v", got.Header)
			}
		}
		// What the upstream was told is the fingerprint of the bytes this
		// client really sent.
		want := conn().clientHello(t)
		if got := first.Header.Get("X-Doorman-JA4"); got != want.JA4 {
			t.Fatalf("X-Doorman-JA4 = %q, the client's ClientHello hashes to %q", got, want.JA4)
		}
		if want.SNI != "edge.checkoutdoorman.com" {
			t.Fatalf("SNI = %q", want.SNI)
		}
	})

	t.Run("HTTP/1.1", func(t *testing.T) {
		client, conn := te.client(t, "api.checkoutdoorman.com", false, 0, nil)
		req, _ := http.NewRequest(http.MethodGet, "https://api.checkoutdoorman.com/v1/decisions/1", nil)
		req.Header.Set("Authorization", "Bearer dm_sk_live_a1b2c3d4e5f6a7b8c9d0e1f2")
		req.Header.Set("X-Doorman-H2", "dm_h2_spoofed00000")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.ProtoMajor != 1 {
			t.Fatalf("negotiated %s, want HTTP/1.1", resp.Proto)
		}
		got := decodeSeen(t, resp)
		if ja4 := got.Header.Get("X-Doorman-JA4"); ja4 != conn().clientHello(t).JA4 || ja4[8:10] != "h1" {
			t.Fatalf("X-Doorman-JA4 = %q", ja4)
		}
		if v := got.Header.Values("X-Doorman-H2"); len(v) != 0 {
			t.Fatalf("X-Doorman-H2 = %q on an HTTP/1.1 connection", v)
		}
	})

	t.Run("two HTTP/2 connections of one client agree", func(t *testing.T) {
		var seenH2 []string
		for i := 0; i < 2; i++ {
			client, _ := te.client(t, "edge.checkoutdoorman.com", true, 0, nil)
			resp, err := client.Get("https://edge.checkoutdoorman.com/_dm/v1/ping")
			if err != nil {
				t.Fatal(err)
			}
			seenH2 = append(seenH2, decodeSeen(t, resp).Header.Get("X-Doorman-H2"))
		}
		if seenH2[0] != seenH2[1] || !h2Shape.MatchString(seenH2[0]) {
			t.Fatalf("X-Doorman-H2 differs across connections: %q", seenH2)
		}
	})

	t.Run("ClientHello split across records", func(t *testing.T) {
		client, conn := te.client(t, "id.shop.example", true, 97, nil)
		resp, err := client.Get("https://id.shop.example/_dm/v1/ping")
		if err != nil {
			t.Fatalf("handshake with a fragmented ClientHello failed: %v", err)
		}
		got := decodeSeen(t, resp)
		if ja4 := got.Header.Get("X-Doorman-JA4"); ja4 != conn().clientHello(t).JA4 {
			t.Fatalf("X-Doorman-JA4 = %q, want %q", ja4, conn().clientHello(t).JA4)
		}
	})

	t.Run("TCP SYN fingerprint of the connection", func(t *testing.T) {
		// Reserve a source port, tell the store what its SYN looked like,
		// then connect from exactly that port.
		probe, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		local := probe.Addr().(*net.TCPAddr)
		probe.Close()
		info := tcpsyn.Info{TTL: 117, InitTTL: 128, Window: 64240, MSS: 1460, WScale: 8, SackOK: true, DF: true,
			Opts: [16]uint8{2, 1, 3, 1, 1, 4}, OptsLen: 6}
		te.syn.Put(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(local.Port)), info)

		client, _ := te.client(t, "edge.checkoutdoorman.com", true, 0, local)
		req, _ := http.NewRequest(http.MethodGet, "https://edge.checkoutdoorman.com/_dm/v1/ping", nil)
		req.Header.Set("X-Doorman-TCP-OS", "macos_ios|dm_tcpsyn_64_65535_1460_00000000")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got := decodeSeen(t, resp).Header.Values("X-Doorman-TCP-OS")
		if len(got) != 1 || got[0] != info.HeaderValue() || !strings.HasPrefix(got[0], "windows|dm_tcpsyn_128_64240_1460_") {
			t.Fatalf("X-Doorman-TCP-OS = %q, want %q", got, info.HeaderValue())
		}

		// A connection whose SYN was not captured reports nothing.
		other, _ := te.client(t, "edge.checkoutdoorman.com", true, 0, nil)
		resp, err = other.Get("https://edge.checkoutdoorman.com/_dm/v1/ping")
		if err != nil {
			t.Fatal(err)
		}
		if v := decodeSeen(t, resp).Header.Values("X-Doorman-TCP-OS"); len(v) != 0 {
			t.Fatalf("X-Doorman-TCP-OS = %q without a captured SYN", v)
		}
	})
}

func TestPeekRejectsNonTLS(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := NewPeekListener(inner, nil)
	defer l.Close()
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	expectClosed := func(name string, payload []byte, within time.Duration) {
		t.Helper()
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if len(payload) > 0 {
			if _, err := c.Write(payload); err != nil {
				t.Fatal(err)
			}
		}
		_ = c.SetReadDeadline(time.Now().Add(within))
		if _, err := c.Read(make([]byte, 1)); err != io.EOF && !isReset(err) {
			t.Fatalf("%s: connection was not closed by the edge: %v", name, err)
		}
	}

	expectClosed("plain HTTP", []byte("GET / HTTP/1.1\r\nHost: edge.checkoutdoorman.com\r\n\r\n"), 2*time.Second)
	expectClosed("SSH banner", []byte("SSH-2.0-OpenSSH_9.6\r\n"), 2*time.Second)
	expectClosed("TLS alert", []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}, 2*time.Second)
	expectClosed("record larger than the limit", []byte{0x16, 0x03, 0x01, 0x45, 0x00, 0x01, 0x00, 0x44, 0xfc}, 2*time.Second)
	if got := l.Rejected.Load(); got != 4 {
		t.Fatalf("Rejected = %d, want 4", got)
	}

	if !testing.Short() {
		// A client that connects and says nothing is dropped at the deadline.
		start := time.Now()
		expectClosed("silent client", nil, peekTimeout+2*time.Second)
		if waited := time.Since(start); waited < peekTimeout-200*time.Millisecond || waited > peekTimeout+time.Second {
			t.Fatalf("silent client was dropped after %v, want about %v", waited, peekTimeout)
		}
		// So is one that starts a ClientHello and stalls.
		expectClosed("stalled ClientHello", []byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00}, peekTimeout+2*time.Second)
	}

	select {
	case c := <-accepted:
		c.Close()
		t.Fatal("a non-TLS connection was handed to the TLS stack")
	default:
	}
}

func isReset(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "reset") || strings.Contains(err.Error(), "broken pipe"))
}

// The bytes consumed while peeking are replayed exactly: whatever the client
// sent arrives on the wrapped connection, in order, with nothing lost.
func TestPeekReplaysExactBytes(t *testing.T) {
	client := captureHello(t, "edge.checkoutdoorman.com")
	for _, trailing := range []int{0, 1, 300, 5000} {
		inner, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l := NewPeekListener(inner, nil)

		sent := append(append([]byte(nil), client...), make([]byte, trailing)...)
		for i := len(client); i < len(sent); i++ {
			sent[i] = byte(i)
		}
		go func() {
			c, err := net.Dial("tcp", inner.Addr().String())
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = c.Write(sent)
		}()

		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		meta := metaOfConn(c)
		if meta == nil || meta.SNI != "edge.checkoutdoorman.com" || !ja4Shape.MatchString(meta.JA4) || meta.RemoteIP != "127.0.0.1" {
			t.Fatalf("meta = %+v", meta)
		}
		got, err := io.ReadAll(c)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(sent) {
			t.Fatalf("%d trailing bytes: replayed %d bytes, sent %d", trailing, len(got), len(sent))
		}
		c.Close()
		l.Close()
	}
}

// captureHello returns the raw records of a real client's ClientHello.
func captureHello(t testing.TB, serverName string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		_ = tls.Client(a, &tls.Config{ServerName: serverName, NextProtos: []string{"h2", "http/1.1"}}).Handshake()
	}()
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	var stream []byte
	buf := make([]byte, 4096)
	for {
		_, need, err := fingerprint.HandshakeFromRecords(stream, nil, 16<<10)
		if err != nil {
			t.Fatal(err)
		}
		if need == 0 {
			return stream
		}
		n, err := b.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		stream = append(stream, buf[:n]...)
	}
}

func TestPeekCost(t *testing.T) {
	if raceEnabled || testing.Short() {
		t.Skip("timing is only meaningful without the race detector")
	}
	// The work done per connection besides the socket read: locate the
	// handshake in the records, parse it, look up the SYN.
	stream := captureHello(t, "edge.checkoutdoorman.com")
	store := tcpsyn.NewStore()
	peer := netip.MustParseAddrPort("203.0.113.10:40000")
	store.Put(peer, tcpsyn.Info{InitTTL: 64, MSS: 1460})
	const rounds = 5000
	start := time.Now()
	for i := 0; i < rounds; i++ {
		msg, _, err := fingerprint.HandshakeFromRecords(stream, nil, peekMaxBytes)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fingerprint.ParseClientHello(msg); err != nil {
			t.Fatal(err)
		}
		if info, ok := store.Lookup(peer); !ok || info.HeaderValue() == "" {
			t.Fatal("no SYN")
		}
	}
	per := time.Since(start) / rounds
	t.Logf("ClientHello to (SNI, JA4, TCP fingerprint): %v per connection", per)
	if per > 20*time.Microsecond {
		t.Fatalf("takes %v, budget is 20µs", per)
	}
}

// A client that reconnects must keep its JA4: session resumption would add a
// pre-shared-key extension to the ClientHello of a TLS 1.3 client.
func TestJA4IsStableAcrossReconnects(t *testing.T) {
	te := startTLS(t)
	cache := tls.NewLRUClientSessionCache(8)
	var seenJA4 []string
	for i := 0; i < 3; i++ {
		tr := &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{RootCAs: te.pool, ServerName: "edge.checkoutdoorman.com",
				ClientSessionCache: cache},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, te.addr)
			},
		}
		resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get("https://edge.checkoutdoorman.com/_dm/v1/ping")
		if err != nil {
			t.Fatal(err)
		}
		if resp.TLS == nil || resp.TLS.DidResume {
			t.Fatalf("connection %d resumed a session", i)
		}
		seenJA4 = append(seenJA4, decodeSeen(t, resp).Header.Get("X-Doorman-JA4"))
		tr.CloseIdleConnections()
	}
	if seenJA4[0] != seenJA4[1] || seenJA4[1] != seenJA4[2] || !ja4Shape.MatchString(seenJA4[0]) {
		t.Fatalf("JA4 changed across reconnects: %q", seenJA4)
	}
}
