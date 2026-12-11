package edge

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"checkoutdoorman.com/edge/ipintel"
)

const testBearer = "Bearer dm_sk_live_a1b2c3d4e5f6a7b8c9d0e1f2"

func percentile(d []time.Duration, p float64) time.Duration {
	sorted := append([]time.Duration(nil), d...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	return sorted[int(float64(len(sorted)-1)*p)]
}

// Flooding the public collector must not cost the server API a single
// request, nor add noticeable latency to it.
func TestCollectorFloodDoesNotTouchDecide(t *testing.T) {
	core := newFakeUpstream(t, "core")
	// The collector is the expensive route: every request that gets through
	// holds an upstream connection for a while.
	core.delay = func(path string) time.Duration {
		if strings.HasPrefix(path, "/_dm/") {
			return 20 * time.Millisecond
		}
		return 0
	}
	e := newTestEdge(t, testConfig(core, nil))
	base := startPlain(t, e)

	const (
		floodMin     = 1000
		floodWorkers = 48
		decideCalls  = 300
	)
	var (
		floodSent    atomic.Int64
		floodOK      atomic.Int64
		floodLimited atomic.Int64
		floodOther   atomic.Int64
		stop         = make(chan struct{})
		wg           sync.WaitGroup
	)
	floodClient := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: floodWorkers}, Timeout: 10 * time.Second}
	defer floodClient.CloseIdleConnections()
	floodStart := time.Now()
	for w := 0; w < floodWorkers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					if floodSent.Load() >= floodMin {
						return
					}
				default:
				}
				// Many sites, one very loud client.
				body := fmt.Sprintf(`{"site_key":"dm_pk_flood_%04d","n":%d}`, (w*31+i)%20, i)
				resp, err := floodClient.Post(base+"/_dm/v1/session", "application/json", strings.NewReader(body))
				floodSent.Add(1)
				if err != nil {
					floodOther.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				switch resp.StatusCode {
				case http.StatusOK:
					floodOK.Add(1)
				case http.StatusTooManyRequests:
					floodLimited.Add(1)
				default:
					floodOther.Add(1)
				}
			}
		}(w)
	}

	// While the flood runs: the same decide call, alternately straight to
	// the Core API socket and through the edge.
	direct := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", core.socket)
		},
	}, Timeout: 10 * time.Second}
	viaEdge := &http.Client{Transport: &http.Transport{}, Timeout: 10 * time.Second}
	defer direct.CloseIdleConnections()
	defer viaEdge.CloseIdleConnections()

	call := func(c *http.Client, url string) (int, time.Duration) {
		req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(`{"event":"checkout","session_token":"st_1"}`))
		req.Header.Set("Authorization", testBearer)
		req.Header.Set("Content-Type", "application/json")
		start := time.Now()
		resp, err := c.Do(req)
		if err != nil {
			return 0, time.Since(start)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode, time.Since(start)
	}
	// Warm both paths so connection setup is not part of the comparison.
	call(direct, "http://core/v1/decide")
	call(viaEdge, base+"/v1/decide")

	// Give the flood a head start: the decide calls run against a collector
	// lane that is already saturated.
	for floodSent.Load() < 200 {
		time.Sleep(time.Millisecond)
	}
	var directTimes, edgeTimes []time.Duration
	dropped := 0
	for i := 0; i < decideCalls || floodSent.Load() < floodMin; i++ {
		_, d := call(direct, "http://core/v1/decide")
		status, viaD := call(viaEdge, base+"/v1/decide")
		if status != http.StatusOK {
			dropped++
		}
		directTimes = append(directTimes, d)
		edgeTimes = append(edgeTimes, viaD)
		time.Sleep(2 * time.Millisecond) // a steady, realistic server-to-server rate
	}
	close(stop)
	wg.Wait()
	floodElapsedSec := time.Since(floodStart).Seconds()

	sent, ok, limited, other := floodSent.Load(), floodOK.Load(), floodLimited.Load(), floodOther.Load()
	t.Logf("collector flood: %d sent, %d passed, %d rate-limited, %d other", sent, ok, limited, other)
	t.Logf("decide during the flood: %d calls, %d dropped", len(edgeTimes), dropped)

	if dropped != 0 {
		t.Fatalf("%d of %d /v1/decide calls were dropped during the collector flood, want 0", dropped, len(edgeTimes))
	}
	if sent < floodMin {
		t.Fatalf("flood sent only %d requests", sent)
	}
	if other != 0 {
		t.Fatalf("%d flood requests ended with neither 200 nor 429", other)
	}
	// One address: the per-address bucket (burst 60, 30 per second) is all
	// that gets through, the rest is refused at the edge.
	if maxOK := int64(60 + 30*(floodElapsedSec+1.5)); ok > maxOK || ok < 60 {
		t.Fatalf("%d flood requests reached the upstream in %.2fs, want between 60 and %d", ok, floodElapsedSec, maxOK)
	}
	if limited < sent/2 {
		t.Fatalf("only %d of %d flood requests were rate-limited", limited, sent)
	}
	if got := int64(core.count("/_dm/v1/session")); got != ok {
		t.Fatalf("the upstream saw %d collector requests, the clients saw %d succeed", got, ok)
	}

	// The lanes share nothing: not one decide bucket was touched by the flood.
	if _, lim := e.decideKeys.Counts(); lim != 0 {
		t.Fatalf("the API key bucket refused %d requests", lim)
	}
	if _, lim := e.decideGuard.Counts(); lim != 0 {
		t.Fatalf("the decide address guard refused %d requests", lim)
	}
	if allowed, _ := e.decideKeys.Counts(); allowed != uint64(len(edgeTimes)+1) {
		t.Fatalf("decide bucket served %d requests, want %d", allowed, len(edgeTimes)+1)
	}
	if _, lim := e.collectIPs.Counts(); lim != uint64(limited) {
		t.Fatalf("collector address bucket refused %d, clients saw %d", lim, limited)
	}
	if e.decide.inflight.shed.Load() != 0 {
		t.Fatal("decide requests were shed")
	}

	overhead := percentile(edgeTimes, 0.5) - percentile(directTimes, 0.5)
	t.Logf("decide latency p50: direct %v, via edge %v (proxy overhead %v); p95 via edge %v",
		percentile(directTimes, 0.5), percentile(edgeTimes, 0.5), overhead, percentile(edgeTimes, 0.95))
	if raceEnabled || testing.Short() {
		return // timing is only meaningful without the race detector
	}
	budget := time.Millisecond
	if runtime.NumCPU() <= 2 {
		// On a 2-vCPU VM the 48 in-process flood client goroutines share the same two cores.
		budget = 4 * time.Millisecond
	}
	if overhead > budget {
		t.Fatalf("proxy overhead on /v1/decide during the flood is %v, budget is %v", overhead, budget)
	}
}

// A site that is flooded from many addresses exhausts its own bucket and
// nobody else's.
func TestPerSiteIsolation(t *testing.T) {
	core := newFakeUpstream(t, "core")
	e := newTestEdge(t, testConfig(core, nil))

	// Frozen clocks: no refill, exact numbers.
	now := time.Now().UnixNano()
	for _, l := range []*Limiter{e.collectIPs, e.collectSites, e.decideKeys, e.decideAnon, e.decideGuard} {
		l.now = func() int64 { return now }
	}

	post := func(ip, site string) int {
		return do(e, ip, http.MethodPost, "https://edge.checkoutdoorman.com/_dm/v1/session", `{"site_key":"`+site+`"}`).Code
	}
	passed, limited := 0, 0
	for i := 0; i < 700; i++ {
		// 700 different addresses, each well within its own limit.
		switch post(docIP(i), "dm_pk_site_BBBB") {
		case 200:
			passed++
		case 429:
			limited++
		}
	}
	if passed != 400 || limited != 300 {
		t.Fatalf("flooded site: %d passed, %d limited; want the burst of 400 and 300 refused", passed, limited)
	}
	if got := core.count("/_dm/v1/session"); got != 400 {
		t.Fatalf("upstream saw %d requests of the flooded site", got)
	}

	// Another site, even from an address that took part in the flood.
	for i := 0; i < 50; i++ {
		if code := post(docIP(0), "dm_pk_site_AAAA"); code != 200 {
			t.Fatalf("site A request %d: status %d", i, code)
		}
	}
	// The server API of any site, including the flooded one.
	for i := 0; i < 200; i++ {
		rec := do(e, "203.0.113.10", http.MethodPost, "https://api.checkoutdoorman.com/v1/decide", `{}`, "Authorization", testBearer)
		if rec.Code != 200 {
			t.Fatalf("decide call %d: status %d", i, rec.Code)
		}
	}
	// A hosted site without a key in the request is bucketed by its host.
	for i := 0; i < 400; i++ {
		if code := do(e, docIP(i), http.MethodGet, "https://status.example.net/_dm/v1/ping", "").Code; code != 200 {
			t.Fatalf("host-keyed request %d: status %d", i, code)
		}
	}
	if code := do(e, docIP(500), http.MethodGet, "https://status.example.net/_dm/v1/ping", "").Code; code != 429 {
		t.Fatalf("host-keyed bucket did not fill: status %d", code)
	}
}

func TestDecideLimits(t *testing.T) {
	core := newFakeUpstream(t, "core")
	e := newTestEdge(t, testConfig(core, nil))
	now := time.Now().UnixNano()
	for _, l := range []*Limiter{e.decideKeys, e.decideAnon, e.decideGuard} {
		l.now = func() int64 { return now }
	}
	decide := func(ip, auth string) int {
		var h []string
		if auth != "" {
			h = []string{"Authorization", auth}
		}
		return do(e, ip, http.MethodPost, "https://api.checkoutdoorman.com/v1/decide", `{}`, h...).Code
	}
	count := func(n int, f func(i int) int) (ok int) {
		for i := 0; i < n; i++ {
			if f(i) == 200 {
				ok++
			}
		}
		return ok
	}

	// One key: burst of 240, from whichever address it is used.
	if ok := count(500, func(i int) int { return decide(fmt.Sprintf("203.0.113.%d", i%200+1), testBearer) }); ok != 240 {
		t.Fatalf("key A: %d allowed, want 240", ok)
	}
	// Another key is unaffected, even from the same address.
	if code := decide("203.0.113.1", "Bearer dm_sk_live_zzzzzzzzzzzzzzzzzzzzzzzz"); code != 200 {
		t.Fatalf("key B: status %d", code)
	}
	// Knowing only the public display prefix of key A does not reach its bucket.
	if code := decide("203.0.113.1", "Bearer dm_sk_live_a1b2c3d4XXXXXXXXXXXXXXXX"); code != 200 {
		t.Fatalf("a key sharing the display prefix was limited with key A: status %d", code)
	}
	// "bearer" in any case, same bucket.
	if code := decide("203.0.113.1", "bearer dm_sk_live_a1b2c3d4e5f6a7b8c9d0e1f2"); code != 429 {
		t.Fatalf("lower-case scheme escaped the bucket: status %d", code)
	}

	// Without a key: a small bucket per address.
	if ok := count(100, func(int) int { return decide("198.51.100.5", "") }); ok != 40 {
		t.Fatalf("anonymous: %d allowed, want 40", ok)
	}
	if code := decide("198.51.100.6", ""); code != 200 {
		t.Fatalf("another anonymous address: status %d", code)
	}

	// Made-up keys do not buy unlimited requests: the address ceiling holds.
	if ok := count(5000, func(i int) int {
		return decide("198.51.100.9", fmt.Sprintf("Bearer dm_sk_live_%08d_0000000000000000", i))
	}); ok != 2400 {
		t.Fatalf("rotating keys from one address: %d allowed, want the ceiling of 2400", ok)
	}

	rec := do(e, "198.51.100.9", http.MethodPost, "https://api.checkoutdoorman.com/v1/decide", `{}`, "Authorization", testBearer)
	if rec.Code != 429 || rec.Header().Get("Retry-After") != "1" || !strings.Contains(rec.Body.String(), `"rate_limited"`) {
		t.Fatalf("429 response: status %d, Retry-After %q, body %s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
}

// A slow upstream fills the collector lane; the lane sheds instead of
// queueing, and the server API keeps its own slots.
func TestInFlightCapIsPerLane(t *testing.T) {
	core := newFakeUpstream(t, "core")
	release := make(chan struct{})
	entered := make(chan struct{}, 64)
	core.handle = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/_dm/") {
			entered <- struct{}{}
			<-release
		}
		return false
	}
	cfg := testConfig(core, nil)
	cfg.Limits.CollectInFlight = 8
	e := newTestEdge(t, cfg)

	var wg sync.WaitGroup
	codes := make(chan int, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes <- do(e, docIP(i), http.MethodPost, "https://edge.checkoutdoorman.com/_dm/v1/session", `{"site_key":"dm_pk_site_AAAA"}`).Code
		}(i)
	}
	for i := 0; i < 8; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("collector requests did not reach the upstream")
		}
	}

	// The lane is full: the next collector request is refused at once.
	start := time.Now()
	rec := do(e, docIP(100), http.MethodPost, "https://edge.checkoutdoorman.com/_dm/v1/session", `{"site_key":"dm_pk_site_AAAA"}`)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"overloaded"`) || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	if time.Since(start) > time.Second {
		t.Fatal("a full lane must shed immediately, not queue")
	}
	// The server API is unaffected.
	for i := 0; i < 20; i++ {
		if code := do(e, "203.0.113.10", http.MethodPost, "https://api.checkoutdoorman.com/v1/decide", `{}`, "Authorization", testBearer).Code; code != 200 {
			t.Fatalf("decide call %d while the collector lane is full: status %d", i, code)
		}
	}

	close(release)
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != 200 {
			t.Fatalf("a held collector request ended with %d", code)
		}
	}
	if e.collect.inflight.cur.Load() != 0 || e.collect.inflight.shed.Load() != 1 {
		t.Fatalf("in flight %d, shed %d", e.collect.inflight.cur.Load(), e.collect.inflight.shed.Load())
	}
	if code := do(e, docIP(100), http.MethodPost, "https://edge.checkoutdoorman.com/_dm/v1/session", `{"site_key":"dm_pk_site_AAAA"}`).Code; code != 200 {
		t.Fatalf("after the lane drained: status %d", code)
	}
}

// Carrier NAT addresses front thousands of subscribers and get a wider
// per-address bucket; everything else keeps the default.
func TestCGNATGetsWiderAddressBucket(t *testing.T) {
	core := newFakeUpstream(t, "core")
	e := newTestEdge(t, testConfig(core, nil))
	reader, err := ipintel.OpenHot(filepath.Join("..", "..", "ipintel", "testdata", "golden-v1.dmip"))
	if err != nil {
		t.Fatal(err)
	}
	e.ipIntel.Store(reader)
	now := time.Now().UnixNano()
	e.collectIPs.now = func() int64 { return now }
	e.collectSites.now = func() int64 { return now }

	burst := func(ip string) (ok int) {
		for i := 0; i < 400; i++ {
			// A different site each time, so only the address bucket matters.
			url := fmt.Sprintf("https://edge.checkoutdoorman.com/_dm/v1/ping?site_key=dm_pk_site_%04d", i)
			if do(e, ip, http.MethodGet, url, "").Code == 200 {
				ok++
			}
		}
		return ok
	}
	if got := burst("198.51.100.44"); got != 60 {
		t.Fatalf("ordinary address: burst of %d, want 60", got)
	}
	// The test index marks this documentation address as a mobile carrier.
	if got := burst("203.0.113.130"); got != 180 {
		t.Fatalf("carrier NAT address: burst of %d, want 180", got)
	}

	// Without the index the edge still works, with the default bucket.
	e.ipIntel.Store(nil)
	e.collectIPs.Sweep()
	now += int64(time.Minute)
	if got := burst("203.0.113.130"); got != 60 {
		t.Fatalf("without the index: burst of %d, want 60", got)
	}
}
