package edge

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct{ now atomic.Int64 }

func (c *fakeClock) advance(d time.Duration) { c.now.Add(int64(d)) }

func newTestLimiter(maxBuckets int) (*Limiter, *fakeClock) {
	clock := &fakeClock{}
	clock.now.Store(time.Unix(1_700_000_000, 0).UnixNano())
	l := NewLimiter(maxBuckets)
	l.now = clock.now.Load
	return l, clock
}

func drain(l *Limiter, key uint64, r Rate, attempts int) (allowed int) {
	for i := 0; i < attempts; i++ {
		if l.Allow(key, r) {
			allowed++
		}
	}
	return allowed
}

func TestLimiterBurstAndRefill(t *testing.T) {
	l, clock := newTestLimiter(0)
	rate := Rate{PerSecond: 120, Burst: 240}

	if got := drain(l, 1, rate, 1000); got != 240 {
		t.Fatalf("burst allowed %d, want 240", got)
	}
	clock.advance(100 * time.Millisecond)
	if got := drain(l, 1, rate, 1000); got != 12 {
		t.Fatalf("after 100ms allowed %d, want 12", got)
	}
	// Refill never exceeds the burst, however long the key was idle.
	clock.advance(time.Hour)
	if got := drain(l, 1, rate, 1000); got != 240 {
		t.Fatalf("after a long pause allowed %d, want 240", got)
	}
	allowed, limited := l.Counts()
	if allowed != 240+12+240 || limited != 3000-allowed {
		t.Fatalf("counts = %d allowed, %d limited", allowed, limited)
	}
}

func TestLimiterKeysAreIndependent(t *testing.T) {
	l, _ := newTestLimiter(0)
	rate := Rate{PerSecond: 30, Burst: 60}
	drain(l, 7, rate, 10_000)
	if l.Allow(7, rate) {
		t.Fatal("drained key still allowed")
	}
	for key := uint64(100); key < 200; key++ {
		if !l.Allow(key, rate) {
			t.Fatalf("key %d was affected by the flood on key 7", key)
		}
	}
}

func TestLimiterSustainedRate(t *testing.T) {
	l, clock := newTestLimiter(0)
	rate := Rate{PerSecond: 200, Burst: 400}
	allowed := 0
	// 10 seconds of 5000 requests per second.
	for tick := 0; tick < 10_000; tick++ {
		clock.advance(time.Millisecond)
		allowed += drain(l, 9, rate, 5)
	}
	if want := 400 + 200*10; allowed < want-5 || allowed > want+5 {
		t.Fatalf("allowed %d over 10s, want about %d", allowed, want)
	}
}

func TestLimiterEvictsOnlyRefilledBuckets(t *testing.T) {
	l, clock := newTestLimiter(0)
	rate := Rate{PerSecond: 10, Burst: 20}
	drain(l, 1, rate, 100) // empty: needs 2s to refill
	l.Allow(2, rate)       // one token short: needs 100ms

	clock.advance(500 * time.Millisecond)
	l.Sweep()
	if l.Len() != 1 {
		t.Fatalf("%d buckets left, want 1 (the drained one)", l.Len())
	}
	// Forgetting the bucket of key 2 changed nothing: it is full again.
	if got := drain(l, 2, rate, 100); got != 20 {
		t.Fatalf("key 2 allowed %d, want 20", got)
	}
	// Key 1 is still being limited: 5 tokens came back in 500ms.
	if got := drain(l, 1, rate, 100); got != 5 {
		t.Fatalf("key 1 allowed %d, want 5", got)
	}
	clock.advance(time.Minute)
	l.Sweep()
	if l.Len() != 0 {
		t.Fatalf("%d buckets left after a minute of silence", l.Len())
	}
}

func TestLimiterIsBounded(t *testing.T) {
	l, clock := newTestLimiter(limiterShards * 4)
	rate := Rate{PerSecond: 1, Burst: 2}

	// An established key, then a flood of made-up keys.
	if !l.Allow(3, rate) {
		t.Fatal("first request refused")
	}
	refused := 0
	for key := uint64(1000); key < 1000+100_000; key++ {
		if !l.Allow(key, rate) {
			refused++
		}
	}
	if l.Len() > limiterShards*4 {
		t.Fatalf("limiter grew to %d buckets, cap is %d", l.Len(), limiterShards*4)
	}
	if refused == 0 {
		t.Fatal("a full limiter must refuse unknown keys")
	}
	if !l.Allow(3, rate) {
		t.Fatal("the established key lost its bucket to the flood")
	}
	// Once the flood's buckets have refilled they are evicted on demand.
	clock.advance(10 * time.Second)
	if !l.Allow(5_000_000, rate) {
		t.Fatal("a new key is still refused after the flood ended")
	}
}

func TestLimiterConcurrent(t *testing.T) {
	l, _ := newTestLimiter(0) // the clock stands still: no refill
	rate := Rate{PerSecond: 100, Burst: 500}
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				if l.Allow(42, rate) {
					allowed.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != 500 {
		t.Fatalf("allowed %d across goroutines, want exactly the burst of 500", allowed.Load())
	}
}

func TestLimiterDoesNotAllocate(t *testing.T) {
	l := NewLimiter(0)
	rate := Rate{PerSecond: 1e6, Burst: 1e6}
	l.Allow(1, rate)
	if allocs := testing.AllocsPerRun(1000, func() { l.Allow(1, rate) }); allocs != 0 {
		t.Fatalf("Allow allocates %.1f times per call", allocs)
	}
}

func TestKeyHasher(t *testing.T) {
	h := newKeyHasher()
	addr := netip.MustParseAddr

	if h.addr(addr("203.0.113.10")) != h.addr(addr("::ffff:203.0.113.10")) {
		t.Fatal("an IPv4-mapped address must share the bucket of its IPv4 form")
	}
	if h.addr(addr("203.0.113.10")) == h.addr(addr("203.0.113.11")) {
		t.Fatal("neighbouring IPv4 addresses must not share a bucket")
	}
	// One IPv6 subscriber controls a whole /64.
	if h.addr(addr("2001:db8:1:2::1")) != h.addr(addr("2001:db8:1:2:ffff:ffff:ffff:ffff")) {
		t.Fatal("addresses of one /64 must share a bucket")
	}
	if h.addr(addr("2001:db8:1:2::1")) == h.addr(addr("2001:db8:1:3::1")) {
		t.Fatal("different /64s must not share a bucket")
	}
	if h.text("dm_sk_live_aaaa") == h.text("dm_sk_live_aaab") {
		t.Fatal("different keys must not share a bucket")
	}
	if other := newKeyHasher(); other.text("dm_sk_live_aaaa") == h.text("dm_sk_live_aaaa") {
		t.Fatal("bucket keys must depend on the per-process seed")
	}
}

func TestInflight(t *testing.T) {
	f := inflight{max: 2}
	if !f.acquire() || !f.acquire() {
		t.Fatal("two slots must be available")
	}
	if f.acquire() {
		t.Fatal("third request must be shed")
	}
	f.release()
	if !f.acquire() {
		t.Fatal("a released slot must be reusable")
	}
	if f.shed.Load() != 1 {
		t.Fatalf("shed = %d", f.shed.Load())
	}
	unlimited := inflight{}
	for i := 0; i < 100; i++ {
		if !unlimited.acquire() {
			t.Fatal("a lane without a cap must never shed")
		}
	}
}

func BenchmarkLimiterAllow(b *testing.B) {
	l := NewLimiter(0)
	rate := Rate{PerSecond: 200, Burst: 400}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		key := uint64(0)
		for pb.Next() {
			key++
			l.Allow(key%4096, rate)
		}
	})
}
