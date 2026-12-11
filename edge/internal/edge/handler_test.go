package edge

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// do sends a request through the handler as if it came from ip.
func do(e *Edge, ip, method, url string, body string, header ...string) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, url, rd).WithContext(withClient(ip))
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Add(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func TestSpoofedHeadersAreStripped(t *testing.T) {
	core := newFakeUpstream(t, "core")
	e := newTestEdge(t, testConfig(core, nil))
	base := startPlain(t, e)

	// A real client connection, so the socket address is the genuine one.
	req, _ := http.NewRequest(http.MethodPost, base+"/_dm/v1/session", strings.NewReader(`{"site_key":"dm_pk_test_0001"}`))
	req.Host = "edge.checkoutdoorman.com"
	req.Header.Set("Content-Type", "application/json")
	for name, value := range map[string]string{
		"X-Doorman-Edge-Internal": "guessed-secret",
		"x-doorman-socket-ip":     "198.51.100.99",
		"X-Doorman-Client-IP":     "198.51.100.99",
		"X-Doorman-JA4":           "t13d1516h2_spoofed00000_spoofed00000",
		"X-Doorman-H2":            "dm_h2_spoofed00000",
		"X-Doorman-TCP-OS":        "windows|dm_tcpsyn_128_64240_1460_deadbeef",
		"X-Doorman-Timestamp":     "1700000000",
		"X-Doorman-Future-Signal": "anything",
		"X-Forwarded-For":         "198.51.100.99",
		"X-Real-IP":               "198.51.100.99",
		"Forwarded":               "for=198.51.100.99",
		"X-Custom":                "kept",
	} {
		req.Header.Set(name, value)
	}
	// A second value must not survive next to the injected one either.
	req.Header.Add("X-Doorman-Edge-Internal", testSecret+"-second")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got := decodeSeen(t, resp)
	h := got.Header

	if v := h.Values("X-Doorman-Edge-Internal"); len(v) != 1 || v[0] != testSecret {
		t.Fatalf("X-Doorman-Edge-Internal = %q, want exactly the edge secret", v)
	}
	if v := h.Values("X-Doorman-Socket-IP"); len(v) != 1 || v[0] != "127.0.0.1" {
		t.Fatalf("X-Doorman-Socket-IP = %q, want the connection address", v)
	}
	// Without a signature a client address claim is worthless; the upstream
	// gets the connection address instead.
	if v := h.Values("X-Doorman-Client-IP"); len(v) != 1 || v[0] != "127.0.0.1" {
		t.Fatalf("X-Doorman-Client-IP = %q, want the connection address", v)
	}
	// Plain HTTP: nothing was fingerprinted, so nothing may be reported.
	for _, name := range []string{"X-Doorman-JA4", "X-Doorman-H2", "X-Doorman-TCP-OS", "X-Doorman-Future-Signal"} {
		if v := h.Values(name); len(v) != 0 {
			t.Errorf("%s = %q reached the upstream", name, v)
		}
	}
	if v := h.Get("X-Forwarded-For"); v != "127.0.0.1" {
		t.Errorf("X-Forwarded-For = %q, want only the connection address", v)
	}
	if v := h.Get("Forwarded"); v != "" {
		t.Errorf("Forwarded = %q reached the upstream", v)
	}
	if h.Get("X-Custom") != "kept" || h.Get("Content-Type") != "application/json" {
		t.Error("ordinary headers were lost")
	}
	if got.Host != "edge.checkoutdoorman.com" || got.Path != "/_dm/v1/session" || got.Body != `{"site_key":"dm_pk_test_0001"}` {
		t.Fatalf("request was altered: host=%q path=%q body=%q", got.Host, got.Path, got.Body)
	}
	for name := range h {
		if strings.Contains(strings.ToLower(name), "198.51.100.99") {
			t.Fatalf("unexpected header %q", name)
		}
		for _, v := range h[name] {
			if strings.Contains(v, "198.51.100.99") {
				t.Errorf("spoofed address survived in %s: %q", name, v)
			}
		}
	}
}

func TestSignedProxyHeadersPassThrough(t *testing.T) {
	core := newFakeUpstream(t, "core")
	e := newTestEdge(t, testConfig(core, nil))

	rec := do(e, "203.0.113.10", http.MethodPost, "https://id.shop.example/_dm/v1/session", `{"site_key":"dm_pk_test_0001"}`,
		"X-Doorman-Client-IP", "198.51.100.77",
		"X-Doorman-Timestamp", "1700000000",
		"X-Doorman-Proxy-Sig", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"X-Doorman-Edge-Internal", "guessed-secret",
		"X-Doorman-Socket-IP", "198.51.100.77",
	)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	h := core.last(t).Header
	// The signed triple is the merchant proxy's statement; only the upstream
	// holds the site secret that can verify it.
	if h.Get("X-Doorman-Client-IP") != "198.51.100.77" || h.Get("X-Doorman-Timestamp") != "1700000000" ||
		!strings.HasPrefix(h.Get("X-Doorman-Proxy-Sig"), "0123456789abcdef") {
		t.Fatalf("signed proxy headers were altered: %v", h)
	}
	// What the edge itself observed always travels next to it.
	if v := h.Values("X-Doorman-Socket-IP"); len(v) != 1 || v[0] != "203.0.113.10" {
		t.Fatalf("X-Doorman-Socket-IP = %q", v)
	}
	if v := h.Values("X-Doorman-Edge-Internal"); len(v) != 1 || v[0] != testSecret {
		t.Fatalf("X-Doorman-Edge-Internal = %q", v)
	}
}

func TestFingerprintHeadersComeFromTheConnection(t *testing.T) {
	core := newFakeUpstream(t, "core")
	e := newTestEdge(t, testConfig(core, nil))

	meta := MetaFromContext(withClient("203.0.113.10"))
	meta.JA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	meta.TCPOS = "macos_ios|dm_tcpsyn_64_65535_1460_0a1b2c3d"
	h2 := "dm_h2_0123456789ab"
	meta.h2.Store(&h2)

	req := httptest.NewRequest(http.MethodGet, "https://api.checkoutdoorman.com/v1/decisions/1", nil).
		WithContext(WithMeta(req0().Context(), meta))
	req.Header.Set("Authorization", "Bearer dm_sk_live_a1b2c3d4e5f6a7b8c9d0e1f2")
	req.Header.Set("X-Doorman-JA4", "spoofed")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	h := core.last(t).Header
	for name, want := range map[string]string{
		"X-Doorman-JA4":       meta.JA4,
		"X-Doorman-H2":        h2,
		"X-Doorman-TCP-OS":    meta.TCPOS,
		"X-Doorman-Socket-IP": "203.0.113.10",
		"X-Doorman-Client-IP": "203.0.113.10",
		"Authorization":       "Bearer dm_sk_live_a1b2c3d4e5f6a7b8c9d0e1f2",
	} {
		if v := h.Values(name); len(v) != 1 || v[0] != want {
			t.Errorf("%s = %q, want %q", name, v, want)
		}
	}
}

func req0() *http.Request { return httptest.NewRequest(http.MethodGet, "/", nil) }

func TestNoSecretConfigured(t *testing.T) {
	core := newFakeUpstream(t, "core")
	cfg := testConfig(core, nil)
	cfg.EdgeSecret = ""
	e := newTestEdge(t, cfg)
	do(e, "203.0.113.10", http.MethodGet, "https://edge.checkoutdoorman.com/_dm/v1/ping", "",
		"X-Doorman-Edge-Internal", "guessed-secret")
	if v := core.last(t).Header.Values("X-Doorman-Edge-Internal"); len(v) != 0 {
		t.Fatalf("client-sent X-Doorman-Edge-Internal reached the upstream: %q", v)
	}
}

func TestRouting(t *testing.T) {
	core := newFakeUpstream(t, "core")
	mcp := newFakeUpstream(t, "mcp")
	e := newTestEdge(t, testConfig(core, mcp))
	bearer := []string{"Authorization", "Bearer dm_sk_live_a1b2c3d4e5f6a7b8c9d0e1f2"}

	cases := []struct {
		name     string
		method   string
		url      string
		upstream string // "" when the edge answers itself
		status   int
		lane     *lane
	}{
		{"decide on the api host", "POST", "https://api.checkoutdoorman.com/v1/decide", "core", 200, e.decide},
		{"decide by path on a merchant host", "POST", "https://id.shop.example/v1/decide", "core", 200, e.decide},
		{"api host, any path", "GET", "https://api.checkoutdoorman.com/healthz", "core", 200, e.decide},
		{"collector on the edge host", "POST", "https://edge.checkoutdoorman.com/_dm/v1/session", "core", 200, e.collect},
		{"collector on a merchant host", "POST", "https://id.shop.example/_dm/v1/telemetry", "core", 200, e.collect},
		{"collector path on the api host", "POST", "https://api.checkoutdoorman.com/_dm/v1/session", "core", 200, e.collect},
		{"anything else is public traffic", "GET", "https://app.checkoutdoorman.com/dashboard", "core", 200, e.collect},
		{"mcp host", "POST", "https://mcp.checkoutdoorman.com/mcp", "mcp", 200, e.mcp},
		{"mcp host, even /v1", "GET", "https://mcp.checkoutdoorman.com/v1/tools", "mcp", 200, e.mcp},
		{"edge health", "GET", "https://edge.checkoutdoorman.com/_edge/healthz", "", 200, nil},
		{"internal routes are closed", "GET", "https://api.checkoutdoorman.com/internal/verify-cname?domain=a.example", "", 404, nil},
		{"internal root", "GET", "https://edge.checkoutdoorman.com/internal", "", 404, nil},
		{"dot segments", "GET", "https://edge.checkoutdoorman.com/v1/../internal/verify-cname", "", 400, nil},
		{"dot segments into another lane", "GET", "https://edge.checkoutdoorman.com/v1/../_dm/v1/session", "", 400, nil},
		{"double slash", "GET", "https://edge.checkoutdoorman.com//internal/verify-cname", "", 400, nil},
		{"backslash", "GET", `https://edge.checkoutdoorman.com/v1\..\internal`, "", 400, nil},
		{"www goes to the apex", "GET", "https://www.checkoutdoorman.com/pricing?x=1", "", 301, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			coreBefore, mcpBefore := core.count(""), mcp.count("")
			rec := do(e, "203.0.113.10", tc.method, tc.url, "", bearer...)
			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d (%s)", rec.Code, tc.status, rec.Body.String())
			}
			if got := rec.Header().Get("X-Upstream"); got != tc.upstream {
				t.Fatalf("answered by %q, want %q", got, tc.upstream)
			}
			if tc.upstream == "" && (core.count("") != coreBefore || mcp.count("") != mcpBefore) {
				t.Fatal("an upstream was contacted")
			}
		})
	}

	if loc := do(e, "203.0.113.10", "GET", "https://www.checkoutdoorman.com/pricing?x=1", "").Header().Get("Location"); loc != "https://checkoutdoorman.com/pricing?x=1" {
		t.Fatalf("Location = %q", loc)
	}
	// Each lane talks to its upstream over its own connections.
	if e.decide.transport == e.collect.transport || e.decide.transport == e.mcp.transport || e.collect.transport == e.mcp.transport {
		t.Fatal("lanes share a transport")
	}
	if e.decide.transport.MaxIdleConnsPerHost != 64 || e.collect.transport.MaxIdleConnsPerHost != 32 {
		t.Fatalf("idle pools: decide=%d collect=%d", e.decide.transport.MaxIdleConnsPerHost, e.collect.transport.MaxIdleConnsPerHost)
	}
}

func TestUpstreamDown(t *testing.T) {
	core := newFakeUpstream(t, "core")
	cfg := testConfig(core, nil)
	e := newTestEdge(t, cfg)
	core.srv.Close()

	rec := do(e, "203.0.113.10", "POST", "https://api.checkoutdoorman.com/v1/decide", `{"a":1}`,
		"Authorization", "Bearer dm_sk_live_a1b2c3d4e5f6a7b8c9d0e1f2")
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"upstream_unavailable"`) {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), core.socket) {
		t.Fatal("the error leaks the upstream address")
	}
}

func TestCoreTCPFallback(t *testing.T) {
	// The Core API listening on TCP only, as in local development.
	tcp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream", "core-tcp")
		w.Header().Set("X-Saw-Secret", r.Header.Get("X-Doorman-Edge-Internal"))
	}))
	defer tcp.Close()

	cfg := testConfig(newFakeUpstream(t, "unused"), nil)
	cfg.CoreUnixSocket = "/nonexistent/core.sock"
	cfg.CoreAddr = strings.TrimPrefix(tcp.URL, "http://")
	e := newTestEdge(t, cfg)

	rec := do(e, "203.0.113.10", "GET", "https://edge.checkoutdoorman.com/_dm/v1/ping", "")
	if rec.Code != 200 || rec.Header().Get("X-Upstream") != "core-tcp" {
		t.Fatalf("status %d via %q", rec.Code, rec.Header().Get("X-Upstream"))
	}
	// Over TCP the secret is what makes the Core API trust the edge.
	if rec.Header().Get("X-Saw-Secret") != testSecret {
		t.Fatal("the edge secret was not presented over TCP")
	}
}

func TestBodyLimits(t *testing.T) {
	core := newFakeUpstream(t, "core")
	e := newTestEdge(t, testConfig(core, nil))
	base := startPlain(t, e)

	post := func(path string, size int) int {
		body := `{"site_key":"dm_pk_test_0001","pad":"` + strings.Repeat("x", size) + `"}`
		req, _ := http.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer dm_sk_live_a1b2c3d4e5f6a7b8c9d0e1f2")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	if got := post("/_dm/v1/telemetry", 100<<10); got != 200 {
		t.Fatalf("100 KiB collector body: status %d", got)
	}
	if got := core.last(t); len(got.Body) < 100<<10 || !strings.HasPrefix(got.Body, `{"site_key":"dm_pk_test_0001"`) {
		t.Fatalf("body arrived damaged: %d bytes", len(got.Body))
	}
	if got := post("/_dm/v1/telemetry", 300<<10); got != http.StatusRequestEntityTooLarge {
		t.Fatalf("300 KiB collector body: status %d, want 413", got)
	}
	// The server API takes large imports.
	if got := post("/v1/import/historical-payments", 300<<10); got != 200 {
		t.Fatalf("300 KiB server API body: status %d", got)
	}
}

func TestSiteKeyExtraction(t *testing.T) {
	core := newFakeUpstream(t, "core")
	e := newTestEdge(t, testConfig(core, nil))

	cases := []struct {
		name, method, url, body, want string
	}{
		{"json body", "POST", "https://edge.checkoutdoorman.com/_dm/v1/session", `{"site_key":"dm_pk_live_AAAA1111"}`, "dm_pk_live_AAAA1111"},
		{"json body with spacing", "POST", "https://edge.checkoutdoorman.com/_dm/v1/session", "{\n  \"session_token\": \"t\",\n  \"site_key\" : \"dm_pk_live_BBBB2222\"}", "dm_pk_live_BBBB2222"},
		{"query", "POST", "https://edge.checkoutdoorman.com/_dm/v1/telemetry?v=2&site_key=dm_pk_live_CCCC3333", `{}`, "dm_pk_live_CCCC3333"},
		{"query wins over body", "POST", "https://edge.checkoutdoorman.com/_dm/v1/telemetry?site_key=dm_pk_live_CCCC3333", `{"site_key":"dm_pk_live_AAAA1111"}`, "dm_pk_live_CCCC3333"},
		{"known host without key", "GET", "https://edge.checkoutdoorman.com/_dm/v1/ping", "", "host:edge.checkoutdoorman.com"},
		{"unknown host without key", "GET", "https://made-up.example/_dm/v1/ping", "", "host:unknown"},
		{"invalid key in body", "POST", "https://made-up.example/_dm/v1/session", `{"site_key":"x y"}`, "host:unknown"},
		{"escaped key in body", "POST", "https://made-up.example/_dm/v1/session", `{"site_key":"dm_pk_\"quoted"}`, "host:unknown"},
		{"key is not a string", "POST", "https://made-up.example/_dm/v1/session", `{"site_key":12345678}`, "host:unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rd io.Reader
			if tc.body != "" {
				rd = strings.NewReader(tc.body)
			}
			req := httptest.NewRequest(tc.method, tc.url, rd)
			got, err := e.siteKey(req, normalizeHost(req.Host))
			if err != nil || got != tc.want {
				t.Fatalf("siteKey = %q, %v; want %q", got, err, tc.want)
			}
			// Looking at the body must not consume it.
			if tc.body != "" {
				rest, _ := io.ReadAll(req.Body)
				if string(rest) != tc.body {
					t.Fatalf("body after the scan = %q", rest)
				}
			}
		})
	}

	// A key beyond the scanned prefix falls back to the host; the body still
	// arrives complete.
	long := `{"pad":"` + strings.Repeat("p", 2*siteKeyScanBytes) + `","site_key":"dm_pk_live_DDDD4444"}`
	rec := do(e, "203.0.113.10", "POST", "https://edge.checkoutdoorman.com/_dm/v1/telemetry", long)
	if rec.Code != 200 || core.last(t).Body != long {
		t.Fatalf("status %d, upstream body %d bytes of %d", rec.Code, len(core.last(t).Body), len(long))
	}
}
