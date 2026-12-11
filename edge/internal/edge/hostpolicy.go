package edge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	hostAllowTTL = 5 * time.Minute
	hostDenyTTL  = time.Minute
	// hostErrorTTL is how long a failed lookup (upstream down or too slow)
	// keeps a host denied. It is short so a restart of the upstream does not
	// lock a legitimate merchant domain out for a full minute.
	hostErrorTTL = 10 * time.Second
	// maxHostCache bounds the cache against scanners that walk through
	// made-up server names.
	maxHostCache      = 50_000
	hostVerifyTimeout = 2 * time.Second
)

// ErrHostNotAllowed is returned for a server name the edge does not serve.
var ErrHostNotAllowed = errors.New("edge: host is not allowed")

// CNAMEVerifier asks the control plane whether a merchant domain is
// registered. It returns false, nil for a definite "no".
type CNAMEVerifier func(ctx context.Context, host string) (bool, error)

// HostPolicy decides for which server names the edge obtains and presents
// certificates: the built-in and operator-configured domains, plus merchant
// CNAME domains confirmed by the control plane.
//
// Every answer is cached in memory, positive for five minutes and negative
// for one, and unknown names are checked at a bounded rate. A scanner
// connecting with random names therefore costs neither certificate orders
// nor more than a trickle of control-plane requests.
type HostPolicy struct {
	static map[string]struct{}
	verify CNAMEVerifier
	now    func() time.Time

	// lookups limits control-plane requests for names that are not cached.
	lookups     *Limiter
	lookupsRate Rate

	mu      sync.Mutex
	cache   map[string]hostVerdict
	pending map[string]*hostCall
}

type hostVerdict struct {
	allowed bool
	until   time.Time
}

type hostCall struct {
	done    chan struct{}
	allowed bool
}

// NewHostPolicy builds a policy for the given always-allowed domains. verify
// may be nil, in which case only those domains are served.
func NewHostPolicy(staticDomains []string, verify CNAMEVerifier) *HostPolicy {
	p := &HostPolicy{
		static:      make(map[string]struct{}, len(staticDomains)),
		verify:      verify,
		now:         time.Now,
		lookups:     NewLimiter(64),
		lookupsRate: Rate{PerSecond: 20, Burst: 40},
		cache:       make(map[string]hostVerdict),
		pending:     make(map[string]*hostCall),
	}
	for _, d := range staticDomains {
		if d = normalizeHost(d); d != "" {
			p.static[d] = struct{}{}
		}
	}
	return p
}

// IsStatic reports whether host is one of the always-allowed domains.
func (p *HostPolicy) IsStatic(host string) bool {
	_, ok := p.static[host]
	return ok
}

// Known reports whether host is served according to what is already in
// memory: an always-allowed domain or a merchant domain with a fresh positive
// answer. It never asks the control plane.
func (p *HostPolicy) Known(host string) bool {
	if _, ok := p.static[host]; ok {
		return true
	}
	p.mu.Lock()
	v, ok := p.cache[host]
	p.mu.Unlock()
	return ok && v.allowed && p.now().Before(v.until)
}

// Allow returns nil when the edge may serve host. Its signature matches
// autocert.HostPolicy.
func (p *HostPolicy) Allow(ctx context.Context, host string) error {
	host = normalizeHost(host)
	if host == "" {
		return ErrHostNotAllowed
	}
	if _, ok := p.static[host]; ok {
		return nil
	}
	if p.verify == nil || !validDomainName(host) {
		return ErrHostNotAllowed
	}

	now := p.now()
	p.mu.Lock()
	if v, ok := p.cache[host]; ok && now.Before(v.until) {
		p.mu.Unlock()
		return verdictError(v.allowed)
	}
	if call, ok := p.pending[host]; ok {
		p.mu.Unlock()
		select {
		case <-call.done:
			return verdictError(call.allowed)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if !p.lookups.Allow(0, p.lookupsRate) {
		// Too many unknown names at once. Refuse without caching, so the
		// name is checked properly once the burst is over.
		p.mu.Unlock()
		return ErrHostNotAllowed
	}
	call := &hostCall{done: make(chan struct{})}
	p.pending[host] = call
	p.mu.Unlock()

	// The lookup is detached from the caller: its result is shared with
	// every connection waiting for the same name.
	lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), hostVerifyTimeout)
	allowed, err := p.verify(lookupCtx, host)
	cancel()

	ttl := hostDenyTTL
	switch {
	case err != nil:
		allowed, ttl = false, hostErrorTTL
	case allowed:
		ttl = hostAllowTTL
	}

	p.mu.Lock()
	if len(p.cache) >= maxHostCache {
		p.evictLocked()
	}
	p.cache[host] = hostVerdict{allowed: allowed, until: p.now().Add(ttl)}
	delete(p.pending, host)
	p.mu.Unlock()
	call.allowed = allowed
	close(call.done)
	return verdictError(allowed)
}

func verdictError(allowed bool) error {
	if allowed {
		return nil
	}
	return ErrHostNotAllowed
}

// evictLocked makes room in a full cache: expired entries go first, then the
// negative ones, which are the cheapest to recompute.
func (p *HostPolicy) evictLocked() {
	now := p.now()
	for host, v := range p.cache {
		if !now.Before(v.until) {
			delete(p.cache, host)
		}
	}
	if len(p.cache) < maxHostCache {
		return
	}
	for host, v := range p.cache {
		if !v.allowed {
			delete(p.cache, host)
		}
	}
	if len(p.cache) >= maxHostCache {
		clear(p.cache)
	}
}

// normalizeHost lower-cases a host name and removes a port and the trailing
// dot. It returns "" for input that cannot be a host.
func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" || len(host) > 261 {
		return ""
	}
	if host[0] == '[' {
		// IPv6 literal, with or without port.
		if end := strings.IndexByte(host, ']'); end > 0 {
			return strings.ToLower(host[1:end])
		}
		return ""
	}
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		if strings.IndexByte(host, ':') != i {
			return strings.ToLower(host) // bare IPv6 literal
		}
		host = host[:i]
	}
	host = strings.TrimSuffix(host, ".")
	return strings.ToLower(host)
}

// validDomainName accepts fully qualified DNS names made of letter-digit-
// hyphen labels: the only names a public certificate authority issues for.
func validDomainName(host string) bool {
	if len(host) < 4 || len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// NewCoreCNAMEVerifier returns a CNAMEVerifier backed by the Core API:
// GET /internal/verify-cname?domain=<host>. A domain is allowed only when
// the answer is 200 with a JSON body {"allowed": true}; a 404, any other
// status and {"allowed": false} are a definite "no".
func NewCoreCNAMEVerifier(client *http.Client, edgeSecret string) CNAMEVerifier {
	return func(ctx context.Context, host string) (bool, error) {
		target := "http://" + upstreamHost + "/internal/verify-cname?domain=" + url.QueryEscape(host)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return false, err
		}
		req.Header.Set("Accept", "application/json")
		if edgeSecret != "" {
			req.Header.Set(headerEdgeInternal, edgeSecret)
		}
		resp, err := client.Do(req)
		if err != nil {
			return false, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		if err != nil {
			return false, err
		}
		if resp.StatusCode >= 500 {
			return false, fmt.Errorf("edge: verify-cname answered %d", resp.StatusCode)
		}
		if resp.StatusCode != http.StatusOK {
			return false, nil
		}
		var answer struct {
			Allowed bool `json:"allowed"`
		}
		if err := json.Unmarshal(body, &answer); err != nil {
			return false, nil
		}
		return answer.Allowed, nil
	}
}
