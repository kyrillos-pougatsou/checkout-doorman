package edge

import (
	"fmt"
	"strconv"
	"strings"

	"checkoutdoorman.com/edge/ipintel"
)

// Defaults of the environment configuration.
const (
	DefaultBaseDomains = "checkoutdoorman.com,www.checkoutdoorman.com,edge.checkoutdoorman.com," +
		"api.checkoutdoorman.com,app.checkoutdoorman.com,mcp.checkoutdoorman.com"
	DefaultHTTPSListen    = ":443"
	DefaultHTTPListen     = ":80"
	DefaultACMECacheDir   = "/var/lib/doorman/acme-cache"
	DefaultCoreUnixSocket = "/run/doorman/core.sock"
	DefaultCoreAddr       = "127.0.0.1:3100"
	DefaultMCPAddr        = "127.0.0.1:3200"
	DefaultSDKPath        = "/opt/checkout-doorman/dist/sdk/sdk.js"
)

// Limits holds every rate and concurrency limit of the edge.
type Limits struct {
	// Lane A, the server API.
	Decide      Rate // per API key
	DecideAnon  Rate // per client address, requests without an API key
	DecideGuard Rate // per client address, across all keys it presents
	// Lane B, the browser collector.
	Site            Rate // per site
	IP              Rate // per client address
	CGNATMultiplier float64
	// MCP endpoint.
	MCP Rate // per client address

	// Requests in flight towards the upstream, per lane.
	DecideInFlight  int
	CollectInFlight int
	MCPInFlight     int
}

// DefaultLimits returns the limits used when the environment sets none.
func DefaultLimits() Limits {
	return Limits{
		Decide:          Rate{PerSecond: 120, Burst: 240},
		DecideAnon:      Rate{PerSecond: 20, Burst: 40},
		DecideGuard:     Rate{PerSecond: 1200, Burst: 2400},
		Site:            Rate{PerSecond: 200, Burst: 400},
		IP:              Rate{PerSecond: 30, Burst: 60},
		CGNATMultiplier: 3,
		MCP:             Rate{PerSecond: 30, Burst: 60},
		DecideInFlight:  1024,
		CollectInFlight: 256,
		MCPInFlight:     256,
	}
}

// Config is the complete configuration of the edge.
type Config struct {
	// HTTPSListen and HTTPListen are the public TLS and plain addresses.
	HTTPSListen string
	HTTPListen  string
	// DevHTTPListen, when set, serves the proxy over plain HTTP on that
	// address only; no TLS, no ACME. Meant for local integration tests.
	DevHTTPListen string

	BaseDomains  []string
	ExtraDomains []string

	ACMECacheDir     string
	ACMEEmail        string
	ACMEDirectoryURL string
	// TLSCertFile and TLSKeyFile select a fixed certificate instead of ACME.
	TLSCertFile string
	TLSKeyFile  string

	CoreUnixSocket string
	CoreAddr       string
	MCPAddr        string
	EdgeSecret     string

	SDKPath     string
	IPIndexPath string

	// TCPSyn enables passive SYN capture on the TLS port.
	TCPSyn bool

	Limits Limits
}

// ConfigFromEnv reads the configuration from environment variables through
// getenv (os.Getenv in production).
//
//	DOORMAN_HTTPS_LISTEN       TLS listener, default ":443"
//	DOORMAN_HTTP_LISTEN        ACME HTTP-01 and redirect listener, default ":80"; "off" disables it
//	DOORMAN_BASE_DOMAINS       built-in domains, comma separated
//	DOORMAN_EXTRA_DOMAINS      additional always-allowed domains
//	DOORMAN_ACME_CACHE_DIR     certificate cache, default /var/lib/doorman/acme-cache
//	DOORMAN_ACME_EMAIL         contact address registered with the certificate authority
//	DOORMAN_ACME_DIRECTORY_URL alternative ACME directory, e.g. a staging endpoint
//	DOORMAN_TLS_CERT_FILE      fixed certificate (with DOORMAN_TLS_KEY_FILE) instead of ACME
//	DOORMAN_CORE_UNIX_SOCKET   Core API socket, default /run/doorman/core.sock
//	DOORMAN_CORE_ADDR          Core API TCP fallback, default 127.0.0.1:3100
//	DOORMAN_MCP_ADDR           MCP upstream, host:port or a socket path, default 127.0.0.1:3200
//	DOORMAN_EDGE_SECRET        shared secret sent upstream in X-Doorman-Edge-Internal
//	DOORMAN_SDK_JS_PATH        browser SDK bundle, default /opt/checkout-doorman/dist/sdk/sdk.js
//	DOORMAN_IP_INDEX_PATH      offline IP index used to widen limits for carrier NAT
//	DOORMAN_TCP_SYN            "off" disables passive SYN capture
//	DOORMAN_RL_DECIDE_RPS / _BURST      per API key, default 120 / 240
//	DOORMAN_RL_SITE_RPS / _BURST        per site, default 200 / 400
//	DOORMAN_RL_IP_RPS / _BURST          per client address, default 30 / 60
//	DOORMAN_RL_CGNAT_MULTIPLIER         widening for carrier NAT addresses, default 3
//	DOORMAN_DECIDE_MAX_INFLIGHT / DOORMAN_COLLECT_MAX_INFLIGHT  default 1024 / 256
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	str := func(name, fallback string) string {
		if v := strings.TrimSpace(getenv(name)); v != "" {
			return v
		}
		return fallback
	}
	cfg := Config{
		HTTPSListen:      str("DOORMAN_HTTPS_LISTEN", DefaultHTTPSListen),
		HTTPListen:       str("DOORMAN_HTTP_LISTEN", DefaultHTTPListen),
		BaseDomains:      splitDomains(str("DOORMAN_BASE_DOMAINS", DefaultBaseDomains)),
		ExtraDomains:     splitDomains(getenv("DOORMAN_EXTRA_DOMAINS")),
		ACMECacheDir:     str("DOORMAN_ACME_CACHE_DIR", DefaultACMECacheDir),
		ACMEEmail:        str("DOORMAN_ACME_EMAIL", ""),
		ACMEDirectoryURL: str("DOORMAN_ACME_DIRECTORY_URL", ""),
		TLSCertFile:      str("DOORMAN_TLS_CERT_FILE", ""),
		TLSKeyFile:       str("DOORMAN_TLS_KEY_FILE", ""),
		CoreUnixSocket:   str("DOORMAN_CORE_UNIX_SOCKET", DefaultCoreUnixSocket),
		CoreAddr:         str("DOORMAN_CORE_ADDR", DefaultCoreAddr),
		MCPAddr:          str("DOORMAN_MCP_ADDR", DefaultMCPAddr),
		EdgeSecret:       getenv("DOORMAN_EDGE_SECRET"),
		SDKPath:          str("DOORMAN_SDK_JS_PATH", DefaultSDKPath),
		IPIndexPath:      str(ipintel.PathEnv, ipintel.DefaultPath),
		TCPSyn:           !isOff(getenv("DOORMAN_TCP_SYN")),
		Limits:           DefaultLimits(),
	}
	if isOff(cfg.HTTPListen) {
		cfg.HTTPListen = ""
	}
	if isOff(cfg.CoreUnixSocket) {
		cfg.CoreUnixSocket = ""
	}

	var firstErr error
	num := func(name string, dst *float64) {
		v := strings.TrimSpace(getenv(name))
		if v == "" {
			return
		}
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f <= 0 || f > 1e9 {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s must be a positive number, got %q", name, v)
			}
			return
		}
		*dst = f
	}
	count := func(name string, dst *int) {
		f := float64(*dst)
		num(name, &f)
		*dst = int(f)
	}
	l := &cfg.Limits
	num("DOORMAN_RL_DECIDE_RPS", &l.Decide.PerSecond)
	num("DOORMAN_RL_DECIDE_BURST", &l.Decide.Burst)
	num("DOORMAN_RL_SITE_RPS", &l.Site.PerSecond)
	num("DOORMAN_RL_SITE_BURST", &l.Site.Burst)
	num("DOORMAN_RL_IP_RPS", &l.IP.PerSecond)
	num("DOORMAN_RL_IP_BURST", &l.IP.Burst)
	num("DOORMAN_RL_CGNAT_MULTIPLIER", &l.CGNATMultiplier)
	count("DOORMAN_DECIDE_MAX_INFLIGHT", &l.DecideInFlight)
	count("DOORMAN_COLLECT_MAX_INFLIGHT", &l.CollectInFlight)
	// One address may present several keys; keep its ceiling well above a
	// single key's limit.
	l.DecideGuard = l.Decide.Scale(10)
	if firstErr != nil {
		return cfg, firstErr
	}
	return cfg, cfg.Validate()
}

// Validate reports configuration that cannot work.
func (c Config) Validate() error {
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return fmt.Errorf("DOORMAN_TLS_CERT_FILE and DOORMAN_TLS_KEY_FILE must be set together")
	}
	if c.CoreUnixSocket == "" && c.CoreAddr == "" {
		return fmt.Errorf("one of DOORMAN_CORE_UNIX_SOCKET and DOORMAN_CORE_ADDR is required")
	}
	if c.DevHTTPListen == "" && len(c.BaseDomains)+len(c.ExtraDomains) == 0 {
		return fmt.Errorf("DOORMAN_BASE_DOMAINS must list at least one domain")
	}
	return nil
}

// StaticDomains returns the always-allowed domains.
func (c Config) StaticDomains() []string {
	return append(append([]string(nil), c.BaseDomains...), c.ExtraDomains...)
}

func splitDomains(list string) []string {
	var out []string
	for _, item := range strings.Split(list, ",") {
		if d := normalizeHost(item); d != "" {
			out = append(out, d)
		}
	}
	return out
}

func isOff(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "off", "false", "0", "no", "none", "disabled":
		return true
	}
	return false
}
