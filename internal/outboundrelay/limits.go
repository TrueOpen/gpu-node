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
	defaultMaxWorkers                  = 512
	defaultMaxConnsPerWorker           = 64
	defaultMaxPendingClaimsPerWorker   = 64
	defaultReservedBuilderConnsWorker  = 16
	defaultMaxTotalConns               = 2048
	defaultMaxControlConns             = 2048
	defaultMaxConnsPerIPPerWorker      = 4
	defaultMaxPublicConnsPerIP         = 16
	defaultMaxPublicPreHandshakePerIP  = 8
	defaultPublicConnRatePerIP         = 30.0
	defaultPublicConnBurstPerIP        = 60
	defaultMaxUnauthControlPerIP       = 16
	defaultMaxScaledUnauthControlPerIP = 512
	defaultMaxUnauthControlGlobal      = 1024
	defaultReservedRegisteredUnauthCtl = 256
	defaultControlConnRatePerIP        = 30.0
	defaultControlConnBurstPerIP       = 60
	defaultLookupRatePerIP             = 2.0
	defaultLookupBurstPerIP            = 6
	defaultLookupRateGlobal            = 20.0
	defaultLookupBurstGlobal           = 40
	defaultLookupNegativeCacheTTL      = 30 * time.Second
	defaultLookupErrorNegativeCacheTTL = 3 * time.Second
	defaultMaxWorkerBytesPerSec        = 10 << 20  // 10 MiB/s
	defaultMaxDailyBytesPerWorker      = 20 << 30  // 20 GiB/UTC day (10 GiB public + 10 GiB builder)
	defaultMaxDailyBytesGlobal         = 100 << 30 // 100 GiB/UTC day (50 GiB public + 50 GiB builder)
	defaultMaxDailyBytesPerPublicIP    = 2 << 30   // 2 GiB/UTC day per non-builder IP (/32 v4, /64 v6)
	defaultRejectionSummaryInterval    = 1 * time.Minute

	maxTrackedIPs       = 16384
	maxNegCacheEntries  = 4096
	maxKnownPubKeys     = 4096
	ipIdleEvictWindow   = 2 * time.Minute
	maxBlocklistEntries = 65536
)

var (
	errPublicIPDailyQuotaExceeded      = errors.New("public source IP daily egress byte quota exceeded")
	errPublicWorkerDailyQuotaExceeded  = errors.New("public worker daily egress byte quota exceeded")
	errPublicGlobalDailyQuotaExceeded  = errors.New("public global daily egress byte quota exceeded")
	errBuilderWorkerDailyQuotaExceeded = errors.New("builder worker daily egress byte quota exceeded")
	errBuilderGlobalDailyQuotaExceeded = errors.New("builder global daily egress byte quota exceeded")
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

// bucketIP normalizes a peer IP for non-builder rate/concurrency/quota bucketing:
// IPv4 addresses are bucketed by exact /32 and IPv6 addresses by /64 prefix so
// an attacker cannot rotate host bits within a /64 allocation.
func bucketIP(ip netip.Addr) netip.Addr {
	if !ip.IsValid() {
		return ip
	}
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip
}

// tokenBucket is a simple mutex-free (caller-locked) continuous token bucket.
type tokenBucket struct {
	tokens    float64
	lastTime  time.Time
	peakBurst float64 // highest burst already credited since last full idle recovery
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
	return l.allowScaled(ip, 1.0, 0)
}

// allowScaled checks the bucket for ip with optional rate multiplier and
// minimum burst (used to scale control-port bursts for NAT IPs that already
// hold authenticated worker sessions).
func (l *ipRateLimiter) allowScaled(ip netip.Addr, rateScale float64, minBurst int) bool {
	if l == nil || !ip.IsValid() {
		return true
	}
	if rateScale < 1.0 {
		rateScale = 1.0
	}
	effRate := l.rate * rateScale
	effBurst := l.burst * rateScale
	if float64(minBurst) > effBurst {
		effBurst = float64(minBurst)
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[ip]
	if !ok {
		if len(l.buckets) >= maxTrackedIPs {
			l.evictLocked(now)
		}
		b = &tokenBucket{
			tokens:    effBurst,
			lastTime:  now,
			peakBurst: effBurst,
		}
		l.buckets[ip] = b
	} else {
		// Apply elapsed-time refill first and clamp tokens if the effective cap shrunk.
		if dt := now.Sub(b.lastTime).Seconds(); dt > 0 {
			b.tokens += dt * effRate
			if b.tokens > effBurst {
				b.tokens = effBurst
			}
			// Only lower peakBurst once enough idle time has elapsed to cover the
			// prior peak naturally at the base rate, preventing rapid shrink/grow
			// cycling from farming free tokens.
			if b.peakBurst > effBurst && dt*l.rate >= b.peakBurst {
				b.peakBurst = effBurst
			}
			b.lastTime = now
		} else if b.tokens > effBurst {
			b.tokens = effBurst
		}
		// Credit only the positive delta when the burst ceiling genuinely grows
		// beyond the peak already granted for this bucket (handles both w=1
		// 60->64 and w>=2 scaling without topping up on repeated calls).
		if effBurst > b.peakBurst {
			b.tokens += effBurst - b.peakBurst
			if b.tokens > effBurst {
				b.tokens = effBurst
			}
			b.peakBurst = effBurst
		}
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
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
// with per-entry TTLs (short for transient RPC errors, longer for confirmed
// non-ACTIVE chain replies).
type negativeLookupCache struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[string]time.Time
}

func newNegativeLookupCache(now func() time.Time) *negativeLookupCache {
	return &negativeLookupCache{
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

func (c *negativeLookupCache) recordFailure(operator string, ttl time.Duration) {
	if c == nil || operator == "" || ttl <= 0 {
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
	c.entries[operator] = now.Add(ttl)
}

func (c *negativeLookupCache) clear(operator string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.entries, operator)
	c.mu.Unlock()
}

// knownPubKeyCache remembers the last verified ACTIVE secp256k1 pubkey for each
// operator so legitimate re-registering workers can prove key possession locally
// and bypass global ABCI lookup starvation while still verifying chain status.
type knownPubKeyCache struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[string]knownPubKeyEntry
}

type knownPubKeyEntry struct {
	pubKey   []byte
	lastSeen time.Time
}

func newKnownPubKeyCache(now func() time.Time) *knownPubKeyCache {
	return &knownPubKeyCache{
		now:     now,
		entries: make(map[string]knownPubKeyEntry),
	}
}

func (c *knownPubKeyCache) get(operator string) ([]byte, bool) {
	if c == nil || operator == "" {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[operator]
	if !ok {
		return nil, false
	}
	return e.pubKey, true
}

func (c *knownPubKeyCache) put(operator string, pubKey []byte) {
	if c == nil || operator == "" || len(pubKey) != 33 {
		return
	}
	cp := append([]byte(nil), pubKey...)
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[operator]; !exists && len(c.entries) >= maxKnownPubKeys {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, e := range c.entries {
			if first || e.lastSeen.Before(oldestTime) {
				oldestKey = k
				oldestTime = e.lastSeen
				first = false
			}
		}
		if !first {
			delete(c.entries, oldestKey)
		}
	}
	c.entries[operator] = knownPubKeyEntry{pubKey: cp, lastSeen: now}
}

func (c *knownPubKeyCache) delete(operator string) {
	if c == nil || operator == "" {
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

// dailyByteTracker tracks UTC-day proxied byte totals in strictly isolated
// budgets for non-builder (public) traffic vs trusted Builder traffic, plus a
// per-source-IP daily cap for non-builder IPs. Counters are in-memory and reset
// on process restart or at UTC midnight.
type dailyByteTracker struct {
	mu  sync.Mutex
	day int64
	now func() time.Time

	publicWorkerLimit  int64
	publicGlobalLimit  int64
	publicIPLimit      int64
	builderWorkerLimit int64
	builderGlobalLimit int64

	publicGlobalBytes  int64
	publicGlobalAlert  bool
	publicWorkerBytes  map[string]int64
	publicWorkerAlerts map[string]bool
	publicIPBytes      map[netip.Addr]int64
	publicIPAlerts     map[netip.Addr]bool

	builderGlobalBytes  int64
	builderGlobalAlert  bool
	builderWorkerBytes  map[string]int64
	builderWorkerAlerts map[string]bool
}

type dailyQuotaLimits struct {
	publicWorker  int64
	publicGlobal  int64
	publicIP      int64
	builderWorker int64
	builderGlobal int64
}

func newDailyByteTracker(lim dailyQuotaLimits, now func() time.Time) *dailyByteTracker {
	return &dailyByteTracker{
		day:                 utcDayBucket(now()),
		now:                 now,
		publicWorkerLimit:   lim.publicWorker,
		publicGlobalLimit:   lim.publicGlobal,
		publicIPLimit:       lim.publicIP,
		builderWorkerLimit:  lim.builderWorker,
		builderGlobalLimit:  lim.builderGlobal,
		publicWorkerBytes:   make(map[string]int64),
		publicWorkerAlerts:  make(map[string]bool),
		publicIPBytes:       make(map[netip.Addr]int64),
		publicIPAlerts:      make(map[netip.Addr]bool),
		builderWorkerBytes:  make(map[string]int64),
		builderWorkerAlerts: make(map[string]bool),
	}
}

func utcDayBucket(t time.Time) int64 {
	return t.UTC().Unix() / 86400
}

func (d *dailyByteTracker) rolloverLocked(now time.Time) {
	today := utcDayBucket(now)
	if today != d.day {
		d.day = today
		d.publicGlobalBytes = 0
		d.publicGlobalAlert = false
		clear(d.publicWorkerBytes)
		clear(d.publicWorkerAlerts)
		clear(d.publicIPBytes)
		clear(d.publicIPAlerts)
		d.builderGlobalBytes = 0
		d.builderGlobalAlert = false
		clear(d.builderWorkerBytes)
		clear(d.builderWorkerAlerts)
	}
}

// check returns nil if the applicable daily quota bucket is not yet exceeded.
func (d *dailyByteTracker) check(workerKey string, ipBucket netip.Addr, isBuilder bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rolloverLocked(d.now())
	if isBuilder {
		if d.builderGlobalLimit > 0 && d.builderGlobalBytes >= d.builderGlobalLimit {
			return errBuilderGlobalDailyQuotaExceeded
		}
		if d.builderWorkerLimit > 0 && d.builderWorkerBytes[workerKey] >= d.builderWorkerLimit {
			return errBuilderWorkerDailyQuotaExceeded
		}
		return nil
	}
	if d.publicGlobalLimit > 0 && d.publicGlobalBytes >= d.publicGlobalLimit {
		return errPublicGlobalDailyQuotaExceeded
	}
	if d.publicWorkerLimit > 0 && d.publicWorkerBytes[workerKey] >= d.publicWorkerLimit {
		return errPublicWorkerDailyQuotaExceeded
	}
	if d.publicIPLimit > 0 && ipBucket.IsValid() && d.publicIPBytes[ipBucket] >= d.publicIPLimit {
		return errPublicIPDailyQuotaExceeded
	}
	return nil
}

// add accounts n proxied bytes into the isolated Builder or public daily budget.
func (d *dailyByteTracker) add(workerKey string, ipBucket netip.Addr, isBuilder bool, n int64) (err error, firstTrip bool, bucketTotal int64, limit int64) {
	if n <= 0 {
		return nil, false, 0, 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rolloverLocked(d.now())
	if isBuilder {
		d.builderGlobalBytes += n
		d.builderWorkerBytes[workerKey] += n
		if d.builderGlobalLimit > 0 && d.builderGlobalBytes > d.builderGlobalLimit {
			if !d.builderGlobalAlert {
				d.builderGlobalAlert = true
				firstTrip = true
			}
			return errBuilderGlobalDailyQuotaExceeded, firstTrip, d.builderGlobalBytes, d.builderGlobalLimit
		}
		if d.builderWorkerLimit > 0 && d.builderWorkerBytes[workerKey] > d.builderWorkerLimit {
			if !d.builderWorkerAlerts[workerKey] {
				d.builderWorkerAlerts[workerKey] = true
				firstTrip = true
			}
			return errBuilderWorkerDailyQuotaExceeded, firstTrip, d.builderWorkerBytes[workerKey], d.builderWorkerLimit
		}
		return nil, false, 0, 0
	}

	d.publicGlobalBytes += n
	d.publicWorkerBytes[workerKey] += n
	if ipBucket.IsValid() && d.publicIPLimit > 0 {
		if _, exists := d.publicIPBytes[ipBucket]; !exists && len(d.publicIPBytes) >= maxTrackedIPs {
			// Evict the smallest tracked IP entry to bound memory without losing
			// high-usage offenders that have already tripped the daily IP cap.
			var minKey netip.Addr
			var minVal int64
			first := true
			for k, v := range d.publicIPBytes {
				if first || v < minVal {
					minKey = k
					minVal = v
					first = false
				}
			}
			if !first {
				delete(d.publicIPBytes, minKey)
				delete(d.publicIPAlerts, minKey)
			}
		}
		d.publicIPBytes[ipBucket] += n
	}

	if d.publicGlobalLimit > 0 && d.publicGlobalBytes > d.publicGlobalLimit {
		if !d.publicGlobalAlert {
			d.publicGlobalAlert = true
			firstTrip = true
		}
		return errPublicGlobalDailyQuotaExceeded, firstTrip, d.publicGlobalBytes, d.publicGlobalLimit
	}
	if d.publicWorkerLimit > 0 && d.publicWorkerBytes[workerKey] > d.publicWorkerLimit {
		if !d.publicWorkerAlerts[workerKey] {
			d.publicWorkerAlerts[workerKey] = true
			firstTrip = true
		}
		return errPublicWorkerDailyQuotaExceeded, firstTrip, d.publicWorkerBytes[workerKey], d.publicWorkerLimit
	}
	if d.publicIPLimit > 0 && ipBucket.IsValid() && d.publicIPBytes[ipBucket] > d.publicIPLimit {
		if !d.publicIPAlerts[ipBucket] {
			d.publicIPAlerts[ipBucket] = true
			firstTrip = true
		}
		return errPublicIPDailyQuotaExceeded, firstTrip, d.publicIPBytes[ipBucket], d.publicIPLimit
	}
	return nil, false, 0, 0
}

// rejectionCounter aggregates dropped/refused connections by reason so the
// relay logs one summary line per minute instead of per-packet spam.
type rejectionCounter struct {
	mu     sync.Mutex
	counts map[string]int64
}

func newRejectionCounter() *rejectionCounter {
	return &rejectionCounter{counts: make(map[string]int64)}
}

func (r *rejectionCounter) inc(reason string) {
	if r == nil || reason == "" {
		return
	}
	r.mu.Lock()
	r.counts[reason]++
	r.mu.Unlock()
}

func (r *rejectionCounter) drain() (map[string]int64, int64) {
	if r == nil {
		return nil, 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.counts) == 0 {
		return nil, 0
	}
	out := make(map[string]int64, len(r.counts))
	var total int64
	for k, v := range r.counts {
		out[k] = v
		total += v
	}
	clear(r.counts)
	return out, total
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
