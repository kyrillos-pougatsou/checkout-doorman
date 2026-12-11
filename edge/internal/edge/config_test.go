package edge

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func env(pairs ...string) func(string) string {
	m := map[string]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		m[pairs[i]] = pairs[i+1]
	}
	return func(name string) string { return m[name] }
}

func TestConfigDefaults(t *testing.T) {
	cfg, err := ConfigFromEnv(env())
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.BaseDomains, ","); got != "checkoutdoorman.com,www.checkoutdoorman.com,edge.checkoutdoorman.com,api.checkoutdoorman.com,app.checkoutdoorman.com,mcp.checkoutdoorman.com" {
		t.Fatalf("base domains = %s", got)
	}
	want := map[string]string{
		"https listen": ":443", "http listen": ":80", "acme cache": "/var/lib/doorman/acme-cache",
		"core socket": "/run/doorman/core.sock", "core addr": "127.0.0.1:3100", "mcp addr": "127.0.0.1:3200",
		"sdk": "/opt/checkout-doorman/dist/sdk/sdk.js", "ip index": "/var/lib/doorman/ip-intel/ip-intel.bin",
	}
	got := map[string]string{
		"https listen": cfg.HTTPSListen, "http listen": cfg.HTTPListen, "acme cache": cfg.ACMECacheDir,
		"core socket": cfg.CoreUnixSocket, "core addr": cfg.CoreAddr, "mcp addr": cfg.MCPAddr,
		"sdk": cfg.SDKPath, "ip index": cfg.IPIndexPath,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	l := cfg.Limits
	if l.Decide != (Rate{120, 240}) || l.Site != (Rate{200, 400}) || l.IP != (Rate{30, 60}) || l.CGNATMultiplier != 3 {
		t.Fatalf("limits = %+v", l)
	}
	if !cfg.TCPSyn || cfg.DevHTTPListen != "" || len(cfg.ExtraDomains) != 0 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestConfigOverrides(t *testing.T) {
	cfg, err := ConfigFromEnv(env(
		"DOORMAN_BASE_DOMAINS", " Example.ORG , www.example.org,api.example.org. ",
		"DOORMAN_EXTRA_DOMAINS", "status.example.net",
		"DOORMAN_CORE_UNIX_SOCKET", "off",
		"DOORMAN_CORE_ADDR", "127.0.0.1:4100",
		"DOORMAN_MCP_ADDR", "/run/doorman/mcp.sock",
		"DOORMAN_HTTP_LISTEN", "off",
		"DOORMAN_TCP_SYN", "off",
		"DOORMAN_RL_DECIDE_RPS", "50", "DOORMAN_RL_DECIDE_BURST", "75",
		"DOORMAN_RL_IP_RPS", "5",
		"DOORMAN_COLLECT_MAX_INFLIGHT", "64",
		"DOORMAN_IP_INDEX_PATH", "/tmp/ip.bin",
	))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.StaticDomains(), ","); got != "example.org,www.example.org,api.example.org,status.example.net" {
		t.Fatalf("domains = %s", got)
	}
	if cfg.CoreUnixSocket != "" || cfg.CoreAddr != "127.0.0.1:4100" || cfg.HTTPListen != "" || cfg.TCPSyn {
		t.Fatalf("overrides not applied: %+v", cfg)
	}
	l := cfg.Limits
	if l.Decide != (Rate{50, 75}) || l.DecideGuard != (Rate{500, 750}) || l.IP != (Rate{5, 60}) || l.CollectInFlight != 64 {
		t.Fatalf("limits = %+v", l)
	}

	// The configured domains decide the roles, not hard-coded names.
	e, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := e.apiHosts["api.example.org"]; !ok || e.redirects["www.example.org"] != "example.org" {
		t.Fatalf("roles: api=%v redirects=%v", e.apiHosts, e.redirects)
	}
}

func TestConfigRejectsNonsense(t *testing.T) {
	for name, getenv := range map[string]func(string) string{
		"negative rate":        env("DOORMAN_RL_SITE_RPS", "-1"),
		"rate is not a number": env("DOORMAN_RL_IP_BURST", "lots"),
		"cert without key":     env("DOORMAN_TLS_CERT_FILE", "/etc/doorman/tls.crt"),
	} {
		if _, err := ConfigFromEnv(getenv); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// An empty variable means "not set": the default applies.
	if cfg, err := ConfigFromEnv(env("DOORMAN_CORE_ADDR", " ")); err != nil || cfg.CoreAddr != DefaultCoreAddr {
		t.Fatalf("CoreAddr = %q, err = %v", cfg.CoreAddr, err)
	}
	// Built in code, a configuration without any upstream is refused.
	if _, err := New(Config{BaseDomains: []string{"example.org"}}, nil); err == nil {
		t.Fatal("a configuration without an upstream was accepted")
	}
}

func TestPlainHTTPRedirects(t *testing.T) {
	e := newTestEdge(t, testConfig(newFakeUpstream(t, "core"), nil))
	h := e.RedirectHandler()
	for _, tc := range []struct {
		host, target, want string
		status             int
	}{
		{"www.checkoutdoorman.com", "/", "https://checkoutdoorman.com/", 301},
		{"www.checkoutdoorman.com", "/pricing?plan=pro", "https://checkoutdoorman.com/pricing?plan=pro", 301},
		{"WWW.CheckoutDoorman.com:80", "/", "https://checkoutdoorman.com/", 301},
		{"checkoutdoorman.com", "/docs", "https://checkoutdoorman.com/docs", 301},
		{"edge.checkoutdoorman.com", "/_dm/v1/sdk.js", "https://edge.checkoutdoorman.com/_dm/v1/sdk.js", 301},
		{"id.shop.example", "/a?b=c", "https://id.shop.example/a?b=c", 301},
		// The redirect never leaves the requested host.
		{"edge.checkoutdoorman.com", "//evil.example/x", "https://edge.checkoutdoorman.com//evil.example/x", 301},
		{"203.0.113.10", "/", "", 400},
		{"bad host", "/", "", 400},
		{"", "/", "", 400},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://placeholder"+tc.target, nil)
		req.Host = tc.host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.status || rec.Header().Get("Location") != tc.want {
			t.Errorf("%s%s: status %d Location %q, want %d %q", tc.host, tc.target, rec.Code, rec.Header().Get("Location"), tc.status, tc.want)
		}
	}
}
