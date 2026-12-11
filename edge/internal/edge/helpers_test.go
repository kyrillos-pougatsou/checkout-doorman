package edge

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testSecret = "edge-secret-for-tests"

// seen is one request as the upstream received it.
type seen struct {
	Method string
	Path   string
	Host   string
	Header http.Header
	Body   string
}

// fakeUpstream stands in for the Core API (or the MCP server) on a Unix
// socket. It records what it receives and echoes it back as JSON.
type fakeUpstream struct {
	name   string
	socket string
	srv    *http.Server

	mu       sync.Mutex
	requests []seen
	conns    atomic.Int64
	// delay, when set, slows down the paths it returns a duration for.
	delay func(path string) time.Duration
	// handle, when set, answers instead of the echo.
	handle func(w http.ResponseWriter, r *http.Request) bool
}

func newFakeUpstream(t testing.TB, name string) *fakeUpstream {
	t.Helper()
	dir, err := os.MkdirTemp("", "dm-edge-")
	if err != nil {
		t.Fatal(err)
	}
	u := &fakeUpstream{name: name, socket: filepath.Join(dir, name+".sock")}
	ln, err := net.Listen("unix", u.socket)
	if err != nil {
		t.Fatal(err)
	}
	u.srv = &http.Server{
		Handler: http.HandlerFunc(u.serve),
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				u.conns.Add(1)
			}
		},
	}
	go u.srv.Serve(ln)
	t.Cleanup(func() {
		u.srv.Close()
		os.RemoveAll(dir)
	})
	return u
}

func (u *fakeUpstream) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	rec := seen{Method: r.Method, Path: r.URL.RequestURI(), Host: r.Host, Header: r.Header.Clone(), Body: string(body)}
	u.mu.Lock()
	u.requests = append(u.requests, rec)
	delay, handle := u.delay, u.handle
	u.mu.Unlock()
	if delay != nil {
		if d := delay(r.URL.Path); d > 0 {
			time.Sleep(d)
		}
	}
	if handle != nil && handle(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Upstream", u.name)
	_ = json.NewEncoder(w).Encode(rec)
}

func (u *fakeUpstream) count(path string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := 0
	for _, r := range u.requests {
		if path == "" || r.Path == path {
			n++
		}
	}
	return n
}

func (u *fakeUpstream) last(t testing.TB) seen {
	t.Helper()
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.requests) == 0 {
		t.Fatalf("upstream %s received nothing", u.name)
	}
	return u.requests[len(u.requests)-1]
}

// testConfig is a configuration whose upstreams are the given fakes.
func testConfig(core, mcp *fakeUpstream) Config {
	cfg := Config{
		BaseDomains:    splitDomains(DefaultBaseDomains),
		ExtraDomains:   []string{"status.example.net"},
		CoreUnixSocket: core.socket,
		EdgeSecret:     testSecret,
		SDKPath:        "/nonexistent/sdk.js",
		Limits:         DefaultLimits(),
	}
	if mcp != nil {
		cfg.MCPAddr = mcp.socket
	} else {
		cfg.MCPAddr = "127.0.0.1:1"
	}
	return cfg
}

func newTestEdge(t testing.TB, cfg Config) *Edge {
	t.Helper()
	e, err := New(cfg, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.CloseIdle)
	return e
}

// startPlain serves e in development mode and returns its base URL.
func startPlain(t testing.TB, e *Edge) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = e.ServePlain(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return "http://" + ln.Addr().String()
}

// docIP returns the i-th address (i < 762) of the three IPv4 documentation
// networks.
func docIP(i int) string {
	nets := [3][3]byte{{192, 0, 2}, {198, 51, 100}, {203, 0, 113}}
	n := nets[i/254%3]
	return netip.AddrFrom4([4]byte{n[0], n[1], n[2], byte(i%254 + 1)}).String()
}

// withClient returns a request context that looks like a connection from ip.
func withClient(ip string) context.Context {
	addr := netip.MustParseAddr(ip)
	return WithMeta(context.Background(), &ConnMeta{
		Remote:   netip.AddrPortFrom(addr, 40000),
		RemoteIP: addr.String(),
	})
}

// selfSigned returns a certificate for the given names and a pool trusting it.
func selfSigned(t testing.TB, names ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     names,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

func decodeSeen(t testing.TB, resp *http.Response) seen {
	t.Helper()
	defer resp.Body.Close()
	var s seen
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		t.Fatalf("status %d: response is not the upstream echo: %v", resp.StatusCode, err)
	}
	return s
}
