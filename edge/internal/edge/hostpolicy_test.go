package edge

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type verifierStub struct {
	calls   atomic.Int64
	answers map[string]bool
	err     error
	block   chan struct{}
}

func (v *verifierStub) verify(ctx context.Context, host string) (bool, error) {
	v.calls.Add(1)
	if v.block != nil {
		<-v.block
	}
	if v.err != nil {
		return false, v.err
	}
	return v.answers[host], nil
}

func newTestPolicy(v *verifierStub) (*HostPolicy, *time.Time) {
	now := time.Unix(1_700_000_000, 0)
	p := NewHostPolicy(splitDomains(DefaultBaseDomains+",pay.example.org"), v.verify)
	p.now = func() time.Time { return now }
	p.lookups.now = func() int64 { return now.UnixNano() }
	return p, &now
}

func TestHostPolicyStaticDomains(t *testing.T) {
	v := &verifierStub{}
	p, _ := newTestPolicy(v)
	ctx := context.Background()
	for _, host := range []string{
		"checkoutdoorman.com", "www.checkoutdoorman.com", "edge.checkoutdoorman.com", "api.checkoutdoorman.com",
		"app.checkoutdoorman.com", "mcp.checkoutdoorman.com", "pay.example.org",
		"EDGE.CheckoutDoorman.com", "edge.checkoutdoorman.com.", "edge.checkoutdoorman.com:443",
	} {
		if err := p.Allow(ctx, host); err != nil {
			t.Errorf("%s: %v", host, err)
		}
	}
	if v.calls.Load() != 0 {
		t.Fatalf("built-in domains caused %d control-plane lookups", v.calls.Load())
	}
}

func TestHostPolicyCachesAnswers(t *testing.T) {
	v := &verifierStub{answers: map[string]bool{"id.shop.example": true}}
	p, now := newTestPolicy(v)
	ctx := context.Background()

	for i := 0; i < 50; i++ {
		if err := p.Allow(ctx, "id.shop.example"); err != nil {
			t.Fatal(err)
		}
		if err := p.Allow(ctx, "scanner.example"); !errors.Is(err, ErrHostNotAllowed) {
			t.Fatalf("unknown host: %v", err)
		}
	}
	if v.calls.Load() != 2 {
		t.Fatalf("%d lookups for two hosts, want 2", v.calls.Load())
	}
	if !p.Known("id.shop.example") || p.Known("scanner.example") {
		t.Fatal("Known disagrees with the cache")
	}

	// The negative answer expires after a minute, the positive one after five.
	*now = now.Add(61 * time.Second)
	_ = p.Allow(ctx, "id.shop.example")
	_ = p.Allow(ctx, "scanner.example")
	if v.calls.Load() != 3 {
		t.Fatalf("%d lookups after 61s, want 3 (negative entry re-checked)", v.calls.Load())
	}
	*now = now.Add(4 * time.Minute)
	_ = p.Allow(ctx, "id.shop.example")
	if v.calls.Load() != 4 {
		t.Fatalf("%d lookups after 5m, want 4 (positive entry re-checked)", v.calls.Load())
	}

	// A merchant removes the domain: it stops being served on the next check.
	v.answers["id.shop.example"] = false
	*now = now.Add(6 * time.Minute)
	if err := p.Allow(ctx, "id.shop.example"); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("removed domain: %v", err)
	}
	if p.Known("id.shop.example") {
		t.Fatal("removed domain is still known")
	}
}

func TestHostPolicyNeverAsksForInvalidNames(t *testing.T) {
	v := &verifierStub{}
	p, _ := newTestPolicy(v)
	for _, host := range []string{
		"", "localhost", "203.0.113.10", "[2001:db8::1]", "2001:db8::1", "-bad.example", "bad-.example",
		"under_score.example", "a..example", "exa mple.com", "*.example.com", "пример.example",
		strings.Repeat("a", 64) + ".example", strings.Repeat("a.", 130) + "example",
		"example.com/../../etc/passwd", "a.b\x00.example",
	} {
		if err := p.Allow(context.Background(), host); !errors.Is(err, ErrHostNotAllowed) {
			t.Errorf("%q: %v", host, err)
		}
	}
	if v.calls.Load() != 0 {
		t.Fatalf("invalid names caused %d lookups", v.calls.Load())
	}
}

func TestHostPolicyUpstreamFailure(t *testing.T) {
	v := &verifierStub{err: errors.New("connection refused")}
	p, now := newTestPolicy(v)
	ctx := context.Background()

	if err := p.Allow(ctx, "id.shop.example"); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("a failed lookup must deny: %v", err)
	}
	_ = p.Allow(ctx, "id.shop.example")
	if v.calls.Load() != 1 {
		t.Fatalf("%d lookups while the failure is cached, want 1", v.calls.Load())
	}
	// The failure is forgotten much sooner than a real "no".
	v.err = nil
	v.answers = map[string]bool{"id.shop.example": true}
	*now = now.Add(11 * time.Second)
	if err := p.Allow(ctx, "id.shop.example"); err != nil {
		t.Fatalf("after the upstream recovered: %v", err)
	}
}

func TestHostPolicyBoundsLookups(t *testing.T) {
	v := &verifierStub{}
	p, now := newTestPolicy(v)
	ctx := context.Background()

	// A scanner walking through names: only a burst reaches the control plane.
	for i := 0; i < 5000; i++ {
		_ = p.Allow(ctx, "h"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+".scan"+strings.Repeat("y", i/26%50)+".example")
	}
	burst := v.calls.Load()
	if burst == 0 || burst > 40 {
		t.Fatalf("%d lookups reached the control plane, want 1..40", burst)
	}
	// Names refused for lack of budget are not cached as denied: a real
	// merchant domain caught in the scan works as soon as there is budget.
	v.answers = map[string]bool{"id.shop.example": true}
	if err := p.Allow(ctx, "id.shop.example"); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("expected the budget to be exhausted: %v", err)
	}
	*now = now.Add(time.Second)
	if err := p.Allow(ctx, "id.shop.example"); err != nil {
		t.Fatalf("after the burst: %v", err)
	}
}

func TestHostPolicyCoalescesConcurrentLookups(t *testing.T) {
	v := &verifierStub{answers: map[string]bool{"id.shop.example": true}, block: make(chan struct{})}
	p, _ := newTestPolicy(v)
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- p.Allow(context.Background(), "id.shop.example")
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for v.calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	close(v.block)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if v.calls.Load() != 1 {
		t.Fatalf("%d lookups for one name, want 1", v.calls.Load())
	}
}

func TestHostPolicyCacheIsBounded(t *testing.T) {
	v := &verifierStub{answers: map[string]bool{"id.shop.example": true}}
	p, _ := newTestPolicy(v)
	p.lookupsRate = Rate{PerSecond: 1e9, Burst: 1e9}
	ctx := context.Background()
	_ = p.Allow(ctx, "id.shop.example")
	for i := 0; i < maxHostCache+500; i++ {
		_ = p.Allow(ctx, "n"+strings.Repeat("0", 1)+itoa(i)+".scan.example")
	}
	p.mu.Lock()
	size := len(p.cache)
	p.mu.Unlock()
	if size > maxHostCache {
		t.Fatalf("cache holds %d entries, cap is %d", size, maxHostCache)
	}
	if !p.Known("id.shop.example") {
		t.Fatal("eviction dropped a positive entry while negative ones were available")
	}
}

func itoa(i int) string {
	const digits = "0123456789"
	if i == 0 {
		return "0"
	}
	var out []byte
	for ; i > 0; i /= 10 {
		out = append([]byte{digits[i%10]}, out...)
	}
	return string(out)
}

// The verifier against a Core API that answers the way the contract says.
func TestCoreCNAMEVerifier(t *testing.T) {
	core := newFakeUpstream(t, "core")
	core.handle = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/internal/verify-cname" {
			return false
		}
		if r.Header.Get("X-Doorman-Edge-Internal") != testSecret {
			w.WriteHeader(http.StatusForbidden)
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("domain") {
		case "id.shop.example":
			_, _ = w.Write([]byte(`{"allowed":true}`))
		case "declined.example":
			_, _ = w.Write([]byte(`{"allowed":false}`))
		case "teapot.example":
			w.WriteHeader(http.StatusTeapot)
			_, _ = w.Write([]byte(`{"allowed":true}`))
		case "garbage.example":
			_, _ = w.Write([]byte(`<html>ok</html>`))
		case "truthy.example":
			_, _ = w.Write([]byte(`{"allowed":"true"}`))
		case "broken.example":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found"}}`))
		}
		return true
	}
	e := newTestEdge(t, testConfig(core, nil))
	ctx := context.Background()

	if err := e.Policy().Allow(ctx, "id.shop.example"); err != nil {
		t.Fatalf("registered domain: %v", err)
	}
	for _, host := range []string{"unknown.example", "declined.example", "teapot.example", "garbage.example", "truthy.example", "broken.example"} {
		if err := e.Policy().Allow(ctx, host); !errors.Is(err, ErrHostNotAllowed) {
			t.Errorf("%s: %v", host, err)
		}
	}
	got := core.last(t)
	if got.Method != http.MethodGet || !strings.HasPrefix(got.Path, "/internal/verify-cname?domain=") {
		t.Fatalf("lookup was %s %s", got.Method, got.Path)
	}

	// Core API down: deny, do not hang.
	core.srv.Close()
	e.CloseIdle()
	start := time.Now()
	if err := e.Policy().Allow(ctx, "later.example"); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("with the upstream down: %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("denying took %v", time.Since(start))
	}
}

// Unknown server names are refused during the handshake without a
// certificate order and without touching the certificate cache.
func TestACMERefusesUnknownHosts(t *testing.T) {
	core := newFakeUpstream(t, "core")
	core.handle = func(w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(http.StatusNotFound)
		return true
	}
	directoryHits := atomic.Int64{}
	directory := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directoryHits.Add(1)
		// Not a status the ACME client retries.
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer directory.Close()

	cfg := testConfig(core, nil)
	cfg.ACMECacheDir = t.TempDir()
	cfg.ACMEDirectoryURL = directory.URL
	e := newTestEdge(t, cfg)
	tlsConfig, manager, err := e.TLSConfig()
	if err != nil || manager == nil {
		t.Fatalf("TLSConfig: manager=%v err=%v", manager, err)
	}
	if got := strings.Join(tlsConfig.NextProtos, ","); got != "h2,http/1.1,acme-tls/1" {
		t.Fatalf("NextProtos = %s", got)
	}
	if tlsConfig.MinVersion != tls.VersionTLS12 {
		t.Fatal("TLS 1.2 must be the minimum")
	}

	for _, name := range []string{"scanner.example", "203.0.113.10", "", "localhost"} {
		_, err := tlsConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: name})
		if !errors.Is(err, ErrHostNotAllowed) {
			t.Errorf("SNI %q: %v", name, err)
		}
	}
	if directoryHits.Load() != 0 {
		t.Fatalf("the certificate authority was contacted %d times for unknown hosts", directoryHits.Load())
	}
	if entries, _ := os.ReadDir(cfg.ACMECacheDir); len(entries) != 0 {
		t.Fatalf("the certificate cache was touched: %d entries", len(entries))
	}
	if n := core.count(""); n != 1 {
		t.Fatalf("%d control-plane lookups, want 1 (only scanner.example is a valid name)", n)
	}

	// An allowed name gets past the policy and reaches the authority.
	hello := &tls.ClientHelloInfo{
		ServerName:        "edge.checkoutdoorman.com",
		SupportedVersions: []uint16{tls.VersionTLS13},
		CipherSuites:      []uint16{tls.TLS_AES_128_GCM_SHA256},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		SupportedCurves:   []tls.CurveID{tls.X25519},
	}
	if _, err := tlsConfig.GetCertificate(hello); err == nil || errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("allowed name: %v", err)
	}
	if directoryHits.Load() == 0 {
		t.Fatal("an allowed name did not start a certificate order")
	}
}
