package outboundrelay

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxWorkers                 = 512
	defaultMaxConnsPerWorker          = 64
	defaultMaxPendingClaimsPerWorker  = 64
	defaultReservedBuilderConnsWorker = 16
	defaultMaxTotalConns              = 2048
	defaultMaxControlConns            = 2048
	defaultMaxConnsPerIPPerWorker     = 4
	defaultMaxPublicConnsPerIP        = 16
	defaultMaxPublicPreHandshakePerIP = 8
	defaultPublicConnRatePerIP        = 30.0
	defaultPublicConnBurstPerIP       = 60
	defaultMaxUnauthControlPerIP      = 16
	defaultControlConnRatePerIP       = 30.0
	defaultControlConnBurstPerIP      = 60
	defaultLookupRatePerIP            = 2.0
	defaultLookupBurstPerIP           = 6
	defaultLookupRateGlobal           = 20.0
	defaultLookupBurstGlobal          = 40
	defaultLookupNegativeCacheTTL     = 30 * time.Second
	defaultMaxWorkerBytesPerSec       = 10 << 20  // 10 MiB/s
	defaultMaxDailyBytesPerWorker     = 20 << 30  // 20 GiB/UTC day
	defaultMaxDailyBytesGlobal        = 100 << 30 // 100 GiB/UTC day

	maxTrackedIPs       = 16384
	maxNegCacheEntries  = 4096
	ipIdleEvictWindow   = 2 * time.Minute
	maxBlocklistEntries = 65536
)

var (
	errWorkerDailyQuotaExceeded = errors.New("worker daily egress byte quota exceeded")
	errGlobalDailyQuotaExceeded = errors.New("global daily egress byte quota exceeded")
)

// parsePeerIP extracts and unmaps a canonical netip.Addr from a net.Addr.
func parsePeerIP(addr net.Addr) (netip.Addr, bool) {
	if addr == nil {
		return netip.Addr{}, false
	}
	if tc, ok := addr.(*net.TCPAddr); ok && tc.IP != nil {
		if a, ok := netip.AddrFromSlice(tc.IP); ok {
			return a.Unmap(), true
		}
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	a, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil || !a.IsValid() {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// tokenBucket is a simple mutex-free (caller-locked) continuous token bucket.
type tokenBucket struct {
	tokens   float64
	lastTime time.Time
}

func (b *tokenBucket) allow(now time.Time, rate float64, burst float64) bool {
	if b.lastTime.IsZero() {
		b.tokens = burst
		b.lastTime = now
	} else if dt := now.Sub(b.lastTime).Seconds(); dt > 0 {
		b.tokens += dt * rate
		if b.tokens > burst {
			b.tokens = burst
		}
		b.lastTime = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// ipRateLimiter enforces a per-source-IP token bucket with bounded memory.
type ipRateLimiter struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	now     func() time.Time
	buckets map[netip.Addr]*tokenBucket
}

func newIPRateLimiter(rate float64, burst int, now func() time.Time) *ipRateLimiter {
	if rate <= 0 {
		return nil
	}
	if burst <= 0 {
		burst = 1
	}
	return &ipRateLimiter{
		rate:    rate,
		burst:   float64(burst),
		now:     now,
		buckets: make(map[netip.Addr]*tokenBucket),
	}
}

func (l *ipRateLimiter) allow(ip netip.Addr) bool {
	if l == nil || !ip.IsValid() {
		return true
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[ip]
	if !ok {
		if len(l.buckets) >= maxTrackedIPs {
			l.evictLocked(now)
		}
		b = &tokenBucket{}
		l.buckets[ip] = b
	}
	return b.allow(now, l.rate, l.burst)
}

func (l *ipRateLimiter) evictLocked(now time.Time) {
	cutoff := now.Add(-ipIdleEvictWindow)
	for k, b := range l.buckets {
		if b.lastTime.Before(cutoff) {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) >= maxTrackedIPs {
		var oldestKey netip.Addr
		var oldestTime time.Time
		first := true
		for k, b := range l.buckets {
			if first || b.lastTime.Before(oldestTime) {
				oldestKey = k
				oldestTime = b.lastTime
				first = false
			}
		}
		if !first {
			delete(l.buckets, oldestKey)
		}
	}
}

// globalRateLimiter enforces a single global token bucket.
type globalRateLimiter struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	now    func() time.Time
	bucket tokenBucket
}

func newGlobalRateLimiter(rate float64, burst int, now func() time.Time) *globalRateLimiter {
	if rate <= 0 {
		return nil
	}
	if burst <= 0 {
		burst = 1
	}
	return &globalRateLimiter{
		rate:  rate,
		burst: float64(burst),
		now:   now,
	}
}

func (l *globalRateLimiter) allow() bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.bucket.allow(l.now(), l.rate, l.burst)
}

// negativeLookupCache remembers recent failed or inactive service-key lookups
// so repeated probes do not amplify requests to the chain RPC.
type negativeLookupCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	now     func() time.Time
	entries map[string]time.Time
}

func newNegativeLookupCache(ttl time.Duration, now func() time.Time) *negativeLookupCache {
	if ttl <= 0 {
		return nil
	}
	return &negativeLookupCache{
		ttl:     ttl,
		now:     now,
		entries: make(map[string]time.Time),
	}
}

func (c *negativeLookupCache) isRejected(operator string) bool {
	if c == nil {
		return false
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	exp, ok := c.entries[operator]
	if !ok {
		return false
	}
	if !now.Before(exp) {
		delete(c.entries, operator)
		return false
	}
	return true
}

func (c *negativeLookupCache) recordFailure(operator string) {
	if c == nil || operator == "" {
		return
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= maxNegCacheEntries {
		for k, exp := range c.entries {
			if !now.Before(exp) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxNegCacheEntries {
			var oldestKey string
			var oldestExp time.Time
			first := true
			for k, exp := range c.entries {
				if first || exp.Before(oldestExp) {
					oldestKey = k
					oldestExp = exp
					first = false
				}
			}
			if !first {
				delete(c.entries, oldestKey)
			}
		}
	}
	c.entries[operator] = now.Add(c.ttl)
}

func (c *negativeLookupCache) clear(operator string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.entries, operator)
	c.mu.Unlock()
}

// byteRateLimiter paces throughput for a worker across all of its active streams
// without holding locks while sleeping.
type byteRateLimiter struct {
	mu       sync.Mutex
	rate     float64
	burst    float64
	tokens   float64
	lastTime time.Time
	now      func() time.Time
}

func newByteRateLimiter(bytesPerSec int64, now func() time.Time) *byteRateLimiter {
	if bytesPerSec <= 0 {
		return nil
	}
	// Burst of 0.25s (at least 32 KiB) keeps normal chunk transfers smooth while
	// tightly enforcing the configured steady-state rate.
	burst := float64(bytesPerSec) * 0.25
	if burst < 32*1024 {
		burst = 32 * 1024
	}
	return &byteRateLimiter{
		rate:   float64(bytesPerSec),
		burst:  burst,
		tokens: burst,
		now:    now,
	}
}

func (b *byteRateLimiter) wait(ctx context.Context, n int) error {
	if b == nil || n <= 0 {
		return nil
	}
	need := float64(n)
	for {
		b.mu.Lock()
		now := b.now()
		if b.lastTime.IsZero() {
			b.lastTime = now
		} else if dt := now.Sub(b.lastTime).Seconds(); dt > 0 {
			b.tokens += dt * b.rate
			if b.tokens > b.burst {
				b.tokens = b.burst
			}
			b.lastTime = now
		}
		if b.tokens >= need {
			b.tokens -= need
			b.mu.Unlock()
			return nil
		}
		// Consume what is available when need exceeds burst so large writes
		// still make progress smoothly across multiple short sleeps.
		if need > b.burst {
			if b.tokens >= b.burst {
				need -= b.burst
				b.tokens = 0
				b.mu.Unlock()
				continue
			}
		}
		deficit := need - b.tokens
		if need > b.burst {
			deficit = b.burst - b.tokens
		}
		waitDur := time.Duration(deficit / b.rate * float64(time.Second))
		if waitDur < time.Millisecond {
			waitDur = time.Millisecond
		}
		b.mu.Unlock()

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// dailyByteTracker tracks UTC-day proxied byte totals per worker and globally.
type dailyByteTracker struct {
	mu           sync.Mutex
	day          int64
	workerLimit  int64
	globalLimit  int64
	now          func() time.Time
	globalBytes  int64
	globalAlert  bool
	workerBytes  map[string]int64
	workerAlerts map[string]bool
}

func newDailyByteTracker(workerLimit, globalLimit int64, now func() time.Time) *dailyByteTracker {
	return &dailyByteTracker{
		day:          utcDayBucket(now()),
		workerLimit:  workerLimit,
		globalLimit:  globalLimit,
		now:          now,
		workerBytes:  make(map[string]int64),
		workerAlerts: make(map[string]bool),
	}
}

func utcDayBucket(t time.Time) int64 {
	return t.UTC().Unix() / 86400
}

func (d *dailyByteTracker) rolloverLocked(now time.Time) {
	today := utcDayBucket(now)
	if today != d.day {
		d.day = today
		d.globalBytes = 0
		d.globalAlert = false
		clear(d.workerBytes)
		clear(d.workerAlerts)
	}
}

// check returns nil if neither global nor worker daily cap is already exceeded.
func (d *dailyByteTracker) check(workerKey string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rolloverLocked(d.now())
	if d.globalLimit > 0 && d.globalBytes >= d.globalLimit {
		return errGlobalDailyQuotaExceeded
	}
	if d.workerLimit > 0 && d.workerBytes[workerKey] >= d.workerLimit {
		return errWorkerDailyQuotaExceeded
	}
	return nil
}

// add accounts n proxied bytes for workerKey. It returns the quota error (if
// exceeded) and whether this call is the first time the alert tripped today.
func (d *dailyByteTracker) add(workerKey string, n int64) (err error, firstTrip bool, workerTotal int64, globalTotal int64) {
	if n <= 0 {
		return nil, false, 0, 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rolloverLocked(d.now())
	d.globalBytes += n
	d.workerBytes[workerKey] += n
	workerTotal = d.workerBytes[workerKey]
	globalTotal = d.globalBytes
	if d.globalLimit > 0 && d.globalBytes > d.globalLimit {
		if !d.globalAlert {
			d.globalAlert = true
			firstTrip = true
		}
		return errGlobalDailyQuotaExceeded, firstTrip, workerTotal, globalTotal
	}
	if d.workerLimit > 0 && workerTotal > d.workerLimit {
		if !d.workerAlerts[workerKey] {
			d.workerAlerts[workerKey] = true
			firstTrip = true
		}
		return errWorkerDailyQuotaExceeded, firstTrip, workerTotal, globalTotal
	}
	return nil, false, workerTotal, globalTotal
}

// ReadBlocklistFile reads operator addresses or SNI hostnames from path, one per
// line, ignoring blank lines and '#' comments.
func ReadBlocklistFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if len(out) >= maxBlocklistEntries {
			return nil, fmt.Errorf("blocklist exceeds maximum %d entries", maxBlocklistEntries)
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
