package edge

import (
	"context"
	"hash/maphash"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Rate is a token-bucket setting: PerSecond tokens are added every second up
// to Burst, and each request takes one.
type Rate struct {
	PerSecond float64
	Burst     float64
}

// Scale multiplies both the refill rate and the burst.
func (r Rate) Scale(factor float64) Rate {
	return Rate{PerSecond: r.PerSecond * factor, Burst: r.Burst * factor}
}

const (
	limiterShards = 64
	// defaultMaxBuckets bounds the memory of one Limiter (about 40 bytes per
	// bucket plus map overhead).
	defaultMaxBuckets = 1 << 20
)

// Limiter is a set of independent token buckets addressed by a 64-bit key.
//
// Every traffic lane owns its Limiters, so a flood in one lane can neither
// drain nor evict the buckets of another. Buckets live in 64 separately
// locked shards; a decision is one map lookup and a few float operations and
// never allocates for a key that is already known.
type Limiter struct {
	now         func() int64 // monotonic-enough nanoseconds
	maxPerShard int
	shards      [limiterShards]limiterShard

	allowed atomic.Uint64
	limited atomic.Uint64
}

type limiterShard struct {
	mu sync.Mutex
	m  map[uint64]bucket
	_  [40]byte // keeps neighbouring shard locks off one cache line
}

type bucket struct {
	tokens float64
	last   int64 // when tokens was computed
	fullAt int64 // when the bucket is full again and may be forgotten
}

// NewLimiter returns a Limiter that keeps at most maxBuckets buckets
// (defaultMaxBuckets when maxBuckets <= 0).
func NewLimiter(maxBuckets int) *Limiter {
	if maxBuckets <= 0 {
		maxBuckets = defaultMaxBuckets
	}
	perShard := maxBuckets / limiterShards
	if perShard < 1 {
		perShard = 1
	}
	l := &Limiter{
		now:         func() int64 { return time.Now().UnixNano() },
		maxPerShard: perShard,
	}
	for i := range l.shards {
		l.shards[i].m = make(map[uint64]bucket)
	}
	return l
}

// Allow takes one token from the bucket of key and reports whether there was
// one. A bucket that does not exist yet starts full.
//
// When the Limiter is at capacity and nothing can be evicted, requests for
// unknown keys are refused: under a flood of made-up keys the established
// buckets keep working and memory stays bounded.
func (l *Limiter) Allow(key uint64, rate Rate) bool {
	now := l.now()
	sh := &l.shards[key%limiterShards]
	sh.mu.Lock()
	b, known := sh.m[key]
	if !known {
		if len(sh.m) >= l.maxPerShard {
			sh.sweep(now)
			if len(sh.m) >= l.maxPerShard {
				sh.mu.Unlock()
				l.limited.Add(1)
				return false
			}
		}
		b = bucket{tokens: rate.Burst, last: now}
	} else if elapsed := now - b.last; elapsed > 0 {
		b.tokens += float64(elapsed) * rate.PerSecond / 1e9
		if b.tokens > rate.Burst {
			b.tokens = rate.Burst
		}
		b.last = now
	}
	ok := b.tokens >= 1
	if ok {
		b.tokens--
	}
	if rate.PerSecond > 0 {
		b.fullAt = now + int64((rate.Burst-b.tokens)/rate.PerSecond*1e9)
	} else {
		b.fullAt = now + int64(time.Hour)
	}
	sh.m[key] = b
	sh.mu.Unlock()
	if ok {
		l.allowed.Add(1)
	} else {
		l.limited.Add(1)
	}
	return ok
}

// sweep drops buckets that have refilled completely: forgetting them changes
// no decision, because an unknown key starts with a full bucket.
func (sh *limiterShard) sweep(now int64) {
	for key, b := range sh.m {
		if b.fullAt <= now {
			delete(sh.m, key)
		}
	}
}

// Sweep forgets every bucket that is full again.
func (l *Limiter) Sweep() {
	now := l.now()
	for i := range l.shards {
		sh := &l.shards[i]
		sh.mu.Lock()
		sh.sweep(now)
		sh.mu.Unlock()
	}
}

// Len returns the number of live buckets.
func (l *Limiter) Len() int {
	n := 0
	for i := range l.shards {
		sh := &l.shards[i]
		sh.mu.Lock()
		n += len(sh.m)
		sh.mu.Unlock()
	}
	return n
}

// Counts returns how many requests were allowed and refused so far.
func (l *Limiter) Counts() (allowed, limited uint64) {
	return l.allowed.Load(), l.limited.Load()
}

// RunJanitor sweeps the limiters periodically until ctx is done.
func RunJanitor(ctx context.Context, every time.Duration, limiters ...*Limiter) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, l := range limiters {
				l.Sweep()
			}
		}
	}
}

// keyHasher turns bucket identities into Limiter keys. The seed is random
// per process, so keys cannot be predicted or made to collide from outside,
// and no part of an API key is retained in memory.
type keyHasher struct{ seed maphash.Seed }

func newKeyHasher() keyHasher { return keyHasher{seed: maphash.MakeSeed()} }

func (h keyHasher) text(s string) uint64 { return maphash.String(h.seed, s) }

// addr keys a client address. IPv6 clients are keyed by their /64, the
// smallest block one subscriber normally controls.
func (h keyHasher) addr(ip netip.Addr) uint64 {
	ip = ip.Unmap()
	if ip.Is4() {
		a := ip.As4()
		return maphash.Bytes(h.seed, a[:])
	}
	a := ip.As16()
	return maphash.Bytes(h.seed, a[:8])
}

// inflight is a concurrency cap for one lane.
type inflight struct {
	max  int64
	cur  atomic.Int64
	shed atomic.Uint64
}

func (f *inflight) acquire() bool {
	if f.max <= 0 {
		return true
	}
	if f.cur.Add(1) > f.max {
		f.cur.Add(-1)
		f.shed.Add(1)
		return false
	}
	return true
}

func (f *inflight) release() {
	if f.max > 0 {
		f.cur.Add(-1)
	}
}
