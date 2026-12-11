package edge

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"checkoutdoorman.com/edge/ipintel"
)

const (
	// upstreamHost is a placeholder authority for upstream URLs; where a
	// request really goes is decided by the dialer of its lane.
	upstreamHost = "doorman-upstream"

	sdkPath    = "/_dm/v1/sdk.js"
	healthPath = "/_edge/healthz"

	// The key that identifies an API key's bucket covers the public display
	// prefix and part of the secret, so the bucket of a key cannot be
	// addressed, and drained, by someone who only knows its display prefix.
	bearerPrefixLen = 32

	siteKeyScanBytes = 1024

	collectMaxBody = 256 << 10
	decideMaxBody  = 16 << 20
	mcpMaxBody     = 4 << 20
)

// Request headers of the X-Doorman-* namespace, in canonical form.
var (
	headerEdgeInternal = http.CanonicalHeaderKey("X-Doorman-Edge-Internal")
	headerClientIP     = http.CanonicalHeaderKey("X-Doorman-Client-IP")
	headerSocketIP     = http.CanonicalHeaderKey("X-Doorman-Socket-IP")
	headerJA4          = http.CanonicalHeaderKey("X-Doorman-JA4")
	headerH2           = http.CanonicalHeaderKey("X-Doorman-H2")
	headerTCPOS        = http.CanonicalHeaderKey("X-Doorman-TCP-OS")
	headerTimestamp    = http.CanonicalHeaderKey("X-Doorman-Timestamp")
	headerProxySig     = http.CanonicalHeaderKey("X-Doorman-Proxy-Sig")
	headerProxyToken   = http.CanonicalHeaderKey("X-Doorman-Proxy-Token")
	headerSiteKey      = http.CanonicalHeaderKey("X-Doorman-Site-Key")
)

// lane is one isolated path to an upstream: its own connection pool, its own
// concurrency cap and (in Edge) its own rate-limit buckets.
type lane struct {
	name        string
	transport   *http.Transport
	proxy       *httputil.ReverseProxy
	inflight    inflight
	maxBody     int64
	bodyTimeout time.Duration // 0: uploads are not time-limited
}

// Edge is the public HTTP handler: it routes each request to its lane,
// applies that lane's limits, hardens the headers and proxies upstream.
type Edge struct {
	cfg    Config
	logf   func(format string, args ...any)
	hasher keyHasher
	policy *HostPolicy
	sdk    *SDKAsset

	ipIntel atomic.Pointer[ipintel.HotReader]

	redirects map[string]string // host -> canonical host
	apiHosts  map[string]struct{}
	mcpHosts  map[string]struct{}

	decide  *lane // lane A: server API
	collect *lane // lane B: browser collector
	mcp     *lane
	control *http.Transport // CNAME verification, apart from all lanes

	decideKeys   *Limiter
	decideAnon   *Limiter
	decideGuard  *Limiter
	collectSites *Limiter
	collectIPs   *Limiter
	mcpIPs       *Limiter

	secretHeader []string
	lastErrLog   atomic.Int64
}

// New builds the handler and its upstream pools. It opens no listeners.
func New(cfg Config, logf func(format string, args ...any)) (*Edge, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	e := &Edge{
		cfg:       cfg,
		logf:      logf,
		hasher:    newKeyHasher(),
		sdk:       NewSDKAsset(cfg.SDKPath),
		redirects: map[string]string{},
		apiHosts:  map[string]struct{}{},
		mcpHosts:  map[string]struct{}{},
		// Bucket counts are bounded per limiter; a bucket takes well under
		// 100 bytes and is forgotten a few seconds after its key goes quiet.
		decideKeys:   NewLimiter(1 << 16),
		decideAnon:   NewLimiter(1 << 16),
		decideGuard:  NewLimiter(1 << 17),
		collectSites: NewLimiter(1 << 16),
		collectIPs:   NewLimiter(1 << 18),
		mcpIPs:       NewLimiter(1 << 14),
	}
	if cfg.EdgeSecret != "" {
		e.secretHeader = []string{cfg.EdgeSecret}
	}

	static := cfg.StaticDomains()
	known := make(map[string]struct{}, len(static))
	for _, d := range static {
		known[d] = struct{}{}
	}
	for _, d := range static {
		label, rest, _ := strings.Cut(d, ".")
		switch label {
		case "api":
			e.apiHosts[d] = struct{}{}
		case "mcp":
			e.mcpHosts[d] = struct{}{}
		case "www":
			if _, ok := known[rest]; ok {
				e.redirects[d] = rest
			}
		}
	}

	core := upstream{unixSocket: cfg.CoreUnixSocket, tcpAddr: cfg.CoreAddr}
	mcp := upstream{tcpAddr: cfg.MCPAddr}
	if strings.HasPrefix(cfg.MCPAddr, "/") {
		mcp = upstream{unixSocket: cfg.MCPAddr}
	} else if p, ok := strings.CutPrefix(cfg.MCPAddr, "unix:"); ok {
		mcp = upstream{unixSocket: p}
	}

	l := cfg.Limits
	e.decide = e.newLane("decide", core, 64, l.DecideInFlight, decideMaxBody, 30*time.Second, 30*time.Second)
	e.collect = e.newLane("collect", core, 32, l.CollectInFlight, collectMaxBody, 30*time.Second, 30*time.Second)
	// MCP sessions stream for a long time in both directions.
	e.mcp = e.newLane("mcp", mcp, 16, l.MCPInFlight, mcpMaxBody, 0, 0)

	e.control = newTransport(core, 2, 5*time.Second)
	verifier := NewCoreCNAMEVerifier(&http.Client{Transport: e.control, Timeout: hostVerifyTimeout}, cfg.EdgeSecret)
	e.policy = NewHostPolicy(static, verifier)
	return e, nil
}

// upstream is a local service reachable over a Unix socket, a TCP address,
// or both (the socket is tried first).
type upstream struct {
	unixSocket string
	tcpAddr    string
}

func (u upstream) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	d := net.Dialer{Timeout: 2 * time.Second, KeepAlive: 30 * time.Second}
	if u.unixSocket != "" {
		c, err := d.DialContext(ctx, "unix", u.unixSocket)
		if err == nil || u.tcpAddr == "" {
			return c, err
		}
	}
	return d.DialContext(ctx, "tcp", u.tcpAddr)
}

func newTransport(up upstream, idleConns int, headerTimeout time.Duration) *http.Transport {
	return &http.Transport{
		DialContext:         up.dial,
		MaxIdleConns:        idleConns,
		MaxIdleConnsPerHost: idleConns,
		// Shorter than the keep-alive timeout of the upstream HTTP servers
		// (5 s at the lowest), so a request is never written to a connection
		// the upstream is closing; a request with a body cannot be retried.
		IdleConnTimeout:       4 * time.Second,
		ResponseHeaderTimeout: headerTimeout,
		DisableCompression:    true,
		WriteBufferSize:       16 << 10,
		ReadBufferSize:        16 << 10,
	}
}

func (e *Edge) newLane(name string, up upstream, idleConns, maxInFlight int, maxBody int64, bodyTimeout, headerTimeout time.Duration) *lane {
	ln := &lane{name: name, maxBody: maxBody, bodyTimeout: bodyTimeout}
	ln.inflight.max = int64(maxInFlight)
	ln.transport = newTransport(up, idleConns, headerTimeout)
	ln.proxy = &httputil.ReverseProxy{
		Rewrite:      e.rewrite,
		Transport:    ln.transport,
		BufferPool:   copyBuffers{},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) { e.proxyError(ln, w, r, err) },
	}
	return ln
}

type copyBuffers struct{}

var copyBufferPool = sync.Pool{New: func() any {
	b := make([]byte, 32<<10)
	return &b
}}

func (copyBuffers) Get() []byte  { return *copyBufferPool.Get().(*[]byte) }
func (copyBuffers) Put(b []byte) { copyBufferPool.Put(&b) }

// CloseIdle closes the idle upstream connections of every lane.
func (e *Edge) CloseIdle() {
	for _, t := range []*http.Transport{e.decide.transport, e.collect.transport, e.mcp.transport, e.control} {
		t.CloseIdleConnections()
	}
}

// Policy returns the host policy used for certificates.
func (e *Edge) Policy() *HostPolicy { return e.policy }

// SDK returns the in-memory browser SDK asset.
func (e *Edge) SDK() *SDKAsset { return e.sdk }

// ServeHTTP routes a request:
//
//	GET /_dm/v1/sdk.js                answered from memory
//	mcp.<base domain>                 MCP upstream
//	/_dm/*                            lane B (collector)
//	/v1/* or api.<base domain>        lane A (server API)
//	anything else                     lane B
func (e *Edge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := normalizeHost(r.Host)
	if target, ok := e.redirects[host]; ok {
		http.Redirect(w, r, "https://"+target+r.URL.RequestURI(), http.StatusMovedPermanently)
		return
	}
	if r.TLS != nil {
		w.Header()["Strict-Transport-Security"] = hstsValue
	}

	p := r.URL.Path
	if p == sdkPath {
		e.sdk.ServeHTTP(w, r)
		return
	}
	if p == healthPath {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
		return
	}
	// Lanes are chosen by path prefix; a path that only reaches a prefix
	// after normalisation ("/v1/../_dm/...") must not pick its own lane.
	if !isCleanPath(p) {
		writeError(w, http.StatusBadRequest, "bad_path", "the request path is not normalized")
		return
	}
	// Control-plane routes of the upstream are never reachable from outside.
	if p == "/internal" || strings.HasPrefix(p, "/internal/") {
		writeError(w, http.StatusNotFound, "not_found", "no such route")
		return
	}

	meta := MetaFromContext(r.Context())
	ip := clientAddr(meta, r)
	_, isMCP := e.mcpHosts[host]
	_, isAPI := e.apiHosts[host]
	switch {
	case isMCP:
		e.serveMCP(w, r, ip)
	case strings.HasPrefix(p, "/_dm/"):
		e.serveCollect(w, r, ip, host)
	case isAPI || strings.HasPrefix(p, "/v1/"):
		e.serveDecide(w, r, ip)
	default:
		e.serveCollect(w, r, ip, host)
	}
}

var hstsValue = []string{"max-age=31536000"}

func isCleanPath(p string) bool {
	if p == "" || p[0] != '/' || strings.IndexByte(p, '\\') >= 0 {
		return false
	}
	clean := path.Clean(p)
	return clean == p || clean+"/" == p
}

func clientAddr(meta *ConnMeta, r *http.Request) netip.Addr {
	if meta != nil && meta.Remote.IsValid() {
		return meta.Remote.Addr()
	}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr().Unmap().WithZone("")
	}
	return netip.Addr{}
}

// serveDecide is lane A. Each API key has its own bucket; requests without
// one share a small per-address bucket; and one address cannot exceed a
// ceiling by presenting many made-up keys.
func (e *Edge) serveDecide(w http.ResponseWriter, r *http.Request, ip netip.Addr) {
	l := &e.cfg.Limits
	addrKey := e.hasher.addr(ip)
	if !e.decideGuard.Allow(addrKey, l.DecideGuard) {
		writeRateLimited(w)
		return
	}
	if token := bearerPrefix(r); token != "" {
		if !e.decideKeys.Allow(e.hasher.text(token), l.Decide) {
			writeRateLimited(w)
			return
		}
	} else if !e.decideAnon.Allow(addrKey, l.DecideAnon) {
		writeRateLimited(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, e.decide.maxBody)
	e.forward(e.decide, w, r)
}

// serveCollect is lane B: a bucket per client address, wider for carrier NAT
// where one address fronts many subscribers, then a bucket per site.
func (e *Edge) serveCollect(w http.ResponseWriter, r *http.Request, ip netip.Addr, host string) {
	l := &e.cfg.Limits
	ipRate := l.IP
	if l.CGNATMultiplier > 1 && e.isCGNAT(ip) {
		ipRate = ipRate.Scale(l.CGNATMultiplier)
	}
	if !e.collectIPs.Allow(e.hasher.addr(ip), ipRate) {
		writeRateLimited(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, e.collect.maxBody)
	site, err := e.siteKey(r, host)
	if err != nil {
		writeBodyError(w, err)
		return
	}
	if !e.collectSites.Allow(e.hasher.text(site), l.Site) {
		writeRateLimited(w)
		return
	}
	e.forward(e.collect, w, r)
}

func (e *Edge) serveMCP(w http.ResponseWriter, r *http.Request, ip netip.Addr) {
	if !e.mcpIPs.Allow(e.hasher.addr(ip), e.cfg.Limits.MCP) {
		writeRateLimited(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, e.mcp.maxBody)
	e.forward(e.mcp, w, r)
}

func (e *Edge) forward(ln *lane, w http.ResponseWriter, r *http.Request) {
	if !ln.inflight.acquire() {
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, "overloaded", "too many requests in flight, retry shortly")
		return
	}
	defer ln.inflight.release()
	if ln.bodyTimeout > 0 && r.ContentLength != 0 {
		// Bounds how long a client may take to upload its request body. On
		// HTTP/1.x the deadline covers the connection, and so the whole
		// exchange; it equals the upstream response timeout.
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(ln.bodyTimeout))
	}
	ln.proxy.ServeHTTP(w, r)
}

func (e *Edge) isCGNAT(ip netip.Addr) bool {
	reader := e.ipIntel.Load()
	if reader == nil || !ip.IsValid() {
		return false
	}
	return reader.LookupIP(ip).Has(ipintel.FlagMobileCGNAT)
}

// bearerPrefix returns the leading part of the bearer token, or "".
func bearerPrefix(r *http.Request) string {
	v := r.Header.Get("Authorization")
	if len(v) < 8 || !strings.EqualFold(v[:7], "bearer ") {
		return ""
	}
	token := strings.TrimSpace(v[7:])
	if len(token) > bearerPrefixLen {
		token = token[:bearerPrefixLen]
	}
	return token
}

// siteKey names the per-site bucket of a collector request: the public site
// key when the request carries one (site_key query parameter or the start of
// a JSON body), otherwise the host when it is one the edge serves.
// Requests that identify neither share one bucket.
func (e *Edge) siteKey(r *http.Request, host string) (string, error) {
	if key := queryValue(r.URL.RawQuery, "site_key"); validSiteKey(key) {
		return key, nil
	}
	if key := r.Header.Get(headerSiteKey); validSiteKey(key) {
		return key, nil
	}
	if r.Method == http.MethodPost && r.ContentLength != 0 && r.Body != nil {
		n := int64(siteKeyScanBytes)
		if r.ContentLength > 0 && r.ContentLength < n {
			n = r.ContentLength
		}
		prefix := make([]byte, n)
		read, err := io.ReadFull(r.Body, prefix)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return "", err
		}
		prefix = prefix[:read]
		r.Body = &prefixedBody{prefix: prefix, rest: r.Body}
		if key := scanSiteKey(prefix); key != "" {
			return key, nil
		}
	}
	if e.policy.Known(host) {
		return "host:" + host, nil
	}
	return "host:unknown", nil
}

// prefixedBody replays the scanned start of a request body before the rest.
type prefixedBody struct {
	prefix []byte
	rest   io.ReadCloser
}

func (b *prefixedBody) Read(p []byte) (int, error) {
	if len(b.prefix) > 0 {
		n := copy(p, b.prefix)
		b.prefix = b.prefix[n:]
		return n, nil
	}
	return b.rest.Read(p)
}

func (b *prefixedBody) Close() error { return b.rest.Close() }

func validSiteKey(key string) bool {
	if len(key) < 8 || len(key) > 128 {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// queryValue returns the raw value of the first name=value pair, without
// building the whole query map.
func queryValue(rawQuery, name string) string {
	for len(rawQuery) > 0 {
		var pair string
		if i := strings.IndexByte(rawQuery, '&'); i >= 0 {
			pair, rawQuery = rawQuery[:i], rawQuery[i+1:]
		} else {
			pair, rawQuery = rawQuery, ""
		}
		if k, v, ok := strings.Cut(pair, "="); ok && k == name {
			return v
		}
	}
	return ""
}

// scanSiteKey finds "site_key":"<value>" in the start of a JSON document.
func scanSiteKey(body []byte) string {
	const needle = `"site_key"`
	s := string(body)
	i := strings.Index(s, needle)
	if i < 0 {
		return ""
	}
	s = strings.TrimLeft(s[i+len(needle):], " \t\r\n")
	if len(s) == 0 || s[0] != ':' {
		return ""
	}
	s = strings.TrimLeft(s[1:], " \t\r\n")
	if len(s) == 0 || s[0] != '"' {
		return ""
	}
	s = s[1:]
	end := strings.IndexByte(s, '"')
	if end < 0 || !validSiteKey(s[:end]) {
		return ""
	}
	return s[:end]
}

// rewrite prepares the upstream request. No X-Doorman-* header sent by the
// client survives except the three that make up a first-party proxy
// signature, which only the upstream can verify.
func (e *Edge) rewrite(pr *httputil.ProxyRequest) {
	out := pr.Out
	out.URL.Scheme = "http"
	out.URL.Host = upstreamHost
	out.Host = pr.In.Host

	h := out.Header
	for name := range h {
		if !isDoormanHeader(name) {
			continue
		}
		switch name {
		case headerClientIP, headerTimestamp, headerProxySig, headerProxyToken, headerSiteKey:
		default:
			delete(h, name)
		}
	}

	// Not ours, but widely trusted by HTTP servers as "the client address".
	delete(h, "X-Real-Ip")

	meta := MetaFromContext(pr.In.Context())
	socketIP := ""
	if meta != nil && meta.RemoteIP != "" {
		socketIP = meta.RemoteIP
	} else if ip := clientAddr(meta, pr.In); ip.IsValid() {
		socketIP = ip.String()
	}
	if socketIP != "" {
		h[headerSocketIP] = []string{socketIP}
	}
	// A client address claim is only meaningful together with a signature or static proxy token.
	// Without one the claim is replaced by the address of the connection, so
	// an unsigned header can never stand in for it.
	if len(h[headerProxySig]) == 0 && len(h[headerProxyToken]) == 0 {
		if socketIP != "" {
			h[headerClientIP] = []string{socketIP}
		} else {
			delete(h, headerClientIP)
		}
	}
	if e.secretHeader != nil {
		h[headerEdgeInternal] = e.secretHeader
	}
	if meta != nil {
		if meta.JA4 != "" {
			h[headerJA4] = []string{meta.JA4}
		}
		if fp := meta.H2(); fp != "" {
			h[headerH2] = []string{fp}
		}
		if meta.TCPOS != "" {
			h[headerTCPOS] = []string{meta.TCPOS}
		}
	}
	pr.SetXForwarded()
}

func isDoormanHeader(name string) bool {
	const prefix = "X-Doorman-"
	return len(name) >= len(prefix) && strings.EqualFold(name[:len(prefix)], prefix)
}

func (e *Edge) proxyError(ln *lane, w http.ResponseWriter, r *http.Request, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "the request body is too large")
		return
	}
	if r.Context().Err() == nil {
		// At most one line per second: an upstream outage must not turn
		// into a log flood.
		now := time.Now().UnixNano()
		if last := e.lastErrLog.Load(); now-last > int64(time.Second) && e.lastErrLog.CompareAndSwap(last, now) {
			e.logf("edge: %s upstream error: %v", ln.name, err)
		}
	}
	writeError(w, http.StatusBadGateway, "upstream_unavailable", "the service is temporarily unavailable")
}

func writeBodyError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "the request body is too large")
		return
	}
	writeError(w, http.StatusBadRequest, "bad_request", "the request body could not be read")
}

func writeRateLimited(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests, slow down")
}

// writeError answers in the error format of the Core API.
func writeError(w http.ResponseWriter, status int, code, message string) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"error":{"code":"`+code+`","message":"`+message+`"}}`)
}
