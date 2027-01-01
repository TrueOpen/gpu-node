package outboundrelay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/wire/dispatch"
)

func parseX509Cert(der []byte) (*x509.Certificate, error) {
	return x509.ParseCertificate(der)
}

// ServiceKeyRecord is the on-chain ACTIVE service key returned for a worker
// operator during service_key relay authentication.
type ServiceKeyRecord struct {
	PubKey    []byte // 33-byte compressed secp256k1 pubkey
	AuthNonce uint64
	Active    bool
}

// ServiceKeyLookup resolves a worker operator's current on-chain service key.
type ServiceKeyLookup func(ctx context.Context, operator string) (ServiceKeyRecord, error)

// ServerConfig configures the stateless L4 TLS-SNI passthrough relay server.
type ServerConfig struct {
	PublicListen  string
	ControlListen string
	ControlTLS    tls.Certificate

	// AuthMode is AuthModeServiceKey or AuthModeToken (mutually exclusive).
	AuthMode string
	// ChainID and LookupKey are required when AuthMode == AuthModeServiceKey.
	ChainID   string
	LookupKey ServiceKeyLookup
	// Token is required when AuthMode == AuthModeToken. AllowedSNIHosts
	// optionally restricts which SNI hosts may register under this token.
	Token           []byte
	RelayDomain     string
	AllowedSNIHosts []string

	MaxWorkers                int
	MaxConnsPerWorker         int
	MaxPendingClaimsPerWorker int
	MaxTotalConns             int
	MaxControlConns           int
	ClientHelloTimeout        time.Duration
	MaxClientHelloBytes       int
	ClaimTimeout              time.Duration
	IdleTimeout               time.Duration
	MaxConnDuration           time.Duration
	HeartbeatInterval         time.Duration
	HeartbeatTimeout          time.Duration

	// ReservedBuilderIPs lists trusted Builder static IPs that are exempt from
	// public per-IP limits and receive dedicated per-worker connection slots,
	// isolated bandwidth buckets, and isolated daily egress byte budgets.
	ReservedBuilderIPs            []string
	ReservedBuilderConnsPerWorker int
	ReservedBuilderConnsGlobal    int

	// Public (:443) per-source-IP DoS controls (non-builders; IPv4 /32, IPv6 /64).
	// Negative disables.
	MaxConnsPerIPPerWorker     int
	MaxPublicConnsPerIP        int
	MaxPublicPreHandshakePerIP int
	PublicConnRatePerIP        float64
	PublicConnBurstPerIP       int

	// Control (:18465) pre-handshake DoS controls. Applied ONLY while
	// unauthenticated and scaled by the number of already-registered workers on
	// the same source IP so multi-worker NAT bursts are never throttled.
	// MaxUnauthControlConnsGlobal caps total concurrent unauthenticated control
	// connections across all IPs; when full, the server evicts the oldest
	// unauthenticated connection from the source IP with the highest
	// unauth_count / max(1, registered_workers) share so floods cannot starve
	// honest worker claims, new registrations, or post-restart reconnects.
	// Negative disables.
	MaxUnauthControlConnsPerIP  int
	MaxUnauthControlConnsGlobal int
	ControlConnRatePerIP        float64
	ControlConnBurstPerIP       int

	// Service-key ABCI LookupKey protections. Negative disables.
	LookupRatePerIP             float64
	LookupBurstPerIP            int
	LookupRateGlobal            float64
	LookupBurstGlobal           int
	LookupNegativeCacheTTL      time.Duration
	LookupErrorNegativeCacheTTL time.Duration

	// Per-worker throughput caps (separate public vs Builder buckets so public
	// saturation cannot starve Builders). Negative disables.
	MaxWorkerBytesPerSec        int64
	MaxWorkerBuilderBytesPerSec int64

	// UTC-day egress byte caps (both directions counted; in-memory, reset on
	// restart and UTC midnight). Public and Builder budgets are strictly
	// isolated so public exhaustion never disconnects Builders. Negative disables.
	MaxDailyBytesPerWorker       int64
	MaxDailyBytesPerWorkerPublic int64
	MaxDailyBytesGlobal          int64
	MaxDailyBytesGlobalPublic    int64
	MaxDailyBytesPerPublicIP     int64

	// RejectionSummaryInterval controls how often aggregated rejection counts
	// are flushed to slog (default 1m; negative disables).
	RejectionSummaryInterval time.Duration

	// BlockedOperators lists operator addresses or SNI hosts rejected at
	// registration and immediately disconnected.
	BlockedOperators []string

	Now    func() time.Time
	Logger *slog.Logger
}

func (c ServerConfig) withDefaults() ServerConfig {
	if c.MaxWorkers <= 0 {
		c.MaxWorkers = defaultMaxWorkers
	}
	if c.MaxConnsPerWorker <= 0 {
		c.MaxConnsPerWorker = defaultMaxConnsPerWorker
	}
	if c.MaxPendingClaimsPerWorker <= 0 {
		c.MaxPendingClaimsPerWorker = defaultMaxPendingClaimsPerWorker
	}
	if c.MaxTotalConns <= 0 {
		c.MaxTotalConns = defaultMaxTotalConns
	}
	if c.MaxControlConns <= 0 {
		c.MaxControlConns = defaultMaxControlConns
	}
	if len(c.ReservedBuilderIPs) > 0 {
		if c.ReservedBuilderConnsPerWorker == 0 {
			c.ReservedBuilderConnsPerWorker = defaultReservedBuilderConnsWorker
			if c.ReservedBuilderConnsPerWorker >= c.MaxConnsPerWorker {
				c.ReservedBuilderConnsPerWorker = c.MaxConnsPerWorker / 4
			}
		}
		if c.ReservedBuilderConnsGlobal == 0 {
			c.ReservedBuilderConnsGlobal = c.MaxTotalConns / 4
			if c.ReservedBuilderConnsGlobal > 256 {
				c.ReservedBuilderConnsGlobal = 256
			}
		}
	}
	if c.MaxConnsPerIPPerWorker == 0 {
		c.MaxConnsPerIPPerWorker = defaultMaxConnsPerIPPerWorker
	}
	if c.MaxPublicConnsPerIP == 0 {
		c.MaxPublicConnsPerIP = defaultMaxPublicConnsPerIP
	}
	if c.MaxPublicPreHandshakePerIP == 0 {
		c.MaxPublicPreHandshakePerIP = defaultMaxPublicPreHandshakePerIP
	}
	if c.PublicConnRatePerIP == 0 {
		c.PublicConnRatePerIP = defaultPublicConnRatePerIP
	}
	if c.PublicConnRatePerIP > 0 && c.PublicConnBurstPerIP <= 0 {
		c.PublicConnBurstPerIP = max(defaultPublicConnBurstPerIP, int(c.PublicConnRatePerIP*2))
	}
	if c.MaxUnauthControlConnsPerIP == 0 {
		c.MaxUnauthControlConnsPerIP = defaultMaxUnauthControlPerIP
	}
	if c.MaxUnauthControlConnsGlobal == 0 {
		if c.MaxControlConns < 4 {
			c.MaxUnauthControlConnsGlobal = c.MaxControlConns
		} else {
			c.MaxUnauthControlConnsGlobal = min(defaultMaxUnauthControlGlobal, c.MaxControlConns/2)
		}
	}
	if c.ControlConnRatePerIP == 0 {
		c.ControlConnRatePerIP = defaultControlConnRatePerIP
	}
	if c.ControlConnRatePerIP > 0 && c.ControlConnBurstPerIP <= 0 {
		c.ControlConnBurstPerIP = max(defaultControlConnBurstPerIP, int(c.ControlConnRatePerIP*2))
	}
	if c.LookupRatePerIP == 0 {
		c.LookupRatePerIP = defaultLookupRatePerIP
	}
	if c.LookupRatePerIP > 0 && c.LookupBurstPerIP <= 0 {
		c.LookupBurstPerIP = defaultLookupBurstPerIP
	}
	if c.LookupRateGlobal == 0 {
		c.LookupRateGlobal = defaultLookupRateGlobal
	}
	if c.LookupRateGlobal > 0 && c.LookupBurstGlobal <= 0 {
		c.LookupBurstGlobal = defaultLookupBurstGlobal
	}
	if c.LookupNegativeCacheTTL == 0 {
		c.LookupNegativeCacheTTL = defaultLookupNegativeCacheTTL
	}
	if c.LookupErrorNegativeCacheTTL == 0 {
		if c.LookupNegativeCacheTTL < 0 {
			c.LookupErrorNegativeCacheTTL = -1
		} else {
			c.LookupErrorNegativeCacheTTL = defaultLookupErrorNegativeCacheTTL
		}
	}
	if c.MaxWorkerBytesPerSec == 0 {
		c.MaxWorkerBytesPerSec = defaultMaxWorkerBytesPerSec
	}
	if c.MaxWorkerBuilderBytesPerSec == 0 {
		c.MaxWorkerBuilderBytesPerSec = c.MaxWorkerBytesPerSec
	}
	if c.MaxDailyBytesPerWorker == 0 {
		c.MaxDailyBytesPerWorker = defaultMaxDailyBytesPerWorker
	}
	if c.MaxDailyBytesPerWorker > 0 && c.MaxDailyBytesPerWorkerPublic == 0 {
		c.MaxDailyBytesPerWorkerPublic = c.MaxDailyBytesPerWorker / 2
	}
	if c.MaxDailyBytesGlobal == 0 {
		c.MaxDailyBytesGlobal = defaultMaxDailyBytesGlobal
	}
	if c.MaxDailyBytesGlobal > 0 && c.MaxDailyBytesGlobalPublic == 0 {
		c.MaxDailyBytesGlobalPublic = c.MaxDailyBytesGlobal / 2
	}
	if c.MaxDailyBytesPerPublicIP == 0 {
		c.MaxDailyBytesPerPublicIP = defaultMaxDailyBytesPerPublicIP
	}
	if c.RejectionSummaryInterval == 0 {
		c.RejectionSummaryInterval = defaultRejectionSummaryInterval
	}
	if c.ClientHelloTimeout <= 0 {
		c.ClientHelloTimeout = 5 * time.Second
	}
	if c.MaxClientHelloBytes <= 0 {
		c.MaxClientHelloBytes = MaxClientHelloBytes
	}
	if c.ClaimTimeout <= 0 {
		c.ClaimTimeout = 5 * time.Second
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = 3 * time.Minute
	}
	if c.MaxConnDuration <= 0 {
		c.MaxConnDuration = 30 * time.Minute
	}
	if c.HeartbeatInterval <= 0 {
		c.HeartbeatInterval = 15 * time.Second
	}
	if c.HeartbeatTimeout <= 0 {
		c.HeartbeatTimeout = 45 * time.Second
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return c
}

// Validate checks ServerConfig invariants before starting the relay.
func (c ServerConfig) Validate() error {
	if len(c.ControlTLS.Certificate) == 0 {
		return errors.New("relay server requires a TLS certificate for the control/data port")
	}
	switch c.AuthMode {
	case AuthModeServiceKey:
		if len(c.Token) > 0 {
			return errors.New("service_key auth mode cannot also set a shared token")
		}
		if strings.TrimSpace(c.ChainID) == "" || c.LookupKey == nil {
			return errors.New("service_key auth mode requires chain_id and service key lookup")
		}
	case AuthModeToken:
		if len(c.Token) < minTokenBytes {
			return fmt.Errorf("token auth mode requires a token of at least %d bytes", minTokenBytes)
		}
		if c.LookupKey != nil {
			return errors.New("token auth mode cannot also set service key lookup")
		}
	default:
		return fmt.Errorf("unknown relay auth_mode %q", c.AuthMode)
	}
	for _, raw := range c.ReservedBuilderIPs {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !addr.IsValid() {
			return fmt.Errorf("invalid reserved builder IP %q", raw)
		}
	}
	if c.ReservedBuilderConnsPerWorker < 0 {
		return errors.New("reserved_builder_conns_per_worker must be non-negative")
	}
	if c.ReservedBuilderConnsGlobal < 0 {
		return errors.New("reserved_builder_conns_global must be non-negative")
	}
	if len(c.ReservedBuilderIPs) > 0 {
		if c.ReservedBuilderConnsPerWorker >= c.MaxConnsPerWorker {
			return fmt.Errorf("reserved_builder_conns_per_worker (%d) must be less than max_conns_per_worker (%d)",
				c.ReservedBuilderConnsPerWorker, c.MaxConnsPerWorker)
		}
		if c.ReservedBuilderConnsGlobal >= c.MaxTotalConns {
			return fmt.Errorf("reserved_builder_conns_global (%d) must be less than max_total_conns (%d)",
				c.ReservedBuilderConnsGlobal, c.MaxTotalConns)
		}
	}
	if c.MaxDailyBytesPerWorker < 0 && c.MaxDailyBytesPerWorkerPublic > 0 {
		return errors.New("max_daily_bytes_per_worker_public cannot be positive when max_daily_bytes_per_worker is disabled (< 0)")
	}
	if c.MaxDailyBytesGlobal < 0 && c.MaxDailyBytesGlobalPublic > 0 {
		return errors.New("max_daily_bytes_global_public cannot be positive when max_daily_bytes_global is disabled (< 0)")
	}
	if c.MaxDailyBytesPerWorker > 0 && c.MaxDailyBytesPerWorkerPublic >= c.MaxDailyBytesPerWorker {
		return fmt.Errorf("max_daily_bytes_per_worker_public (%d) must be less than max_daily_bytes_per_worker (%d)",
			c.MaxDailyBytesPerWorkerPublic, c.MaxDailyBytesPerWorker)
	}
	if c.MaxDailyBytesGlobal > 0 && c.MaxDailyBytesGlobalPublic >= c.MaxDailyBytesGlobal {
		return fmt.Errorf("max_daily_bytes_global_public (%d) must be less than max_daily_bytes_global (%d)",
			c.MaxDailyBytesGlobalPublic, c.MaxDailyBytesGlobal)
	}
	if c.MaxUnauthControlConnsGlobal > 0 && c.MaxUnauthControlConnsGlobal > c.MaxControlConns {
		return fmt.Errorf("max_unauth_control_conns_global (%d) must not exceed max_control_conns (%d)",
			c.MaxUnauthControlConnsGlobal, c.MaxControlConns)
	}
	return nil
}

type workerSession struct {
	id           uint64
	operator     string
	sniHost      string
	ipBucket     netip.Addr
	conn         net.Conn
	sendCh       chan controlMsg
	closeOnce    sync.Once
	closed       chan struct{}
	liveConns    int64 // guarded by Server.mu
	pendClaims   int64 // guarded by Server.mu
	unregistered bool  // guarded by Server.mu
}

func (w *workerSession) quotaKey() string {
	if w.operator != "" {
		return w.operator
	}
	return w.sniHost
}

func (w *workerSession) send(m controlMsg) bool {
	select {
	case w.sendCh <- m:
		return true
	case <-w.closed:
		return false
	default:
		return false
	}
}

func (w *workerSession) close() {
	w.closeOnce.Do(func() {
		close(w.closed)
		forceCloseConn(w.conn)
	})
}

func forceCloseConn(c net.Conn) {
	if c == nil {
		return
	}
	past := time.Unix(1, 0)
	_ = c.SetDeadline(past)
	if pc, ok := c.(*prefixConn); ok {
		forceCloseConn(pc.Conn)
		return
	}
	if nc, ok := c.(interface{ NetConn() net.Conn }); ok {
		if raw := nc.NetConn(); raw != nil {
			_ = raw.SetDeadline(past)
			_ = raw.Close()
		}
	}
	_ = c.Close()
}

type pendingClaim struct {
	sniHost string
	worker  *workerSession
	ch      chan net.Conn
	ctx     context.Context
	cancel  context.CancelFunc
}

type activeStream struct {
	id        uint64
	workerKey string
	operator  string
	sniHost   string
	ipBucket  netip.Addr
	isBuilder bool
	cancel    func(reason string)
}

type ipWorkerKey struct {
	ip      netip.Addr
	sniHost string
}

type unauthControlEntry struct {
	seq     uint64
	ipKey   netip.Addr
	hasIP   bool
	conn    net.Conn
	cancel  context.CancelFunc
	removed bool // guarded by Server.mu
}

// Server is the stateless L4 TLS-SNI passthrough relay. It never terminates the
// outer verifier/builder <-> worker TLS session.
type Server struct {
	cfg             ServerConfig
	relayID         string
	spkiPin         [32]byte
	allowed         map[string]struct{}
	reservedIPs     map[netip.Addr]struct{}
	reservedWorker  int64
	reservedGlobal  int64
	domain          string
	nextID          atomic.Uint64
	ctlSem          chan struct{}
	pubIPLimiter    *ipRateLimiter
	ctlIPLimiter    *ipRateLimiter
	lookupIPLimiter *ipRateLimiter
	lookupGlobal    *globalRateLimiter
	negLookup       *negativeLookupCache
	knownPubKeys    *knownPubKeyCache
	dailyBytes      *dailyByteTracker
	rejections      *rejectionCounter

	mu                        sync.Mutex
	workers                   map[string]*workerSession
	registeredWorkersByIP     map[netip.Addr]int
	claims                    map[string]*pendingClaim
	activeStreams             map[uint64]*activeStream
	blocked                   map[string]struct{}
	workerPublicRateLimiters  map[string]*byteRateLimiter
	workerBuilderRateLimiters map[string]*byteRateLimiter
	totalConns                int64
	pubConnsByIP              map[netip.Addr]int
	pubPreHandshakeByIP       map[netip.Addr]int
	pubIPWorkerConns          map[ipWorkerKey]int
	unauthCtlByIP             map[netip.Addr][]*unauthControlEntry
	unauthCtlNoIP             []*unauthControlEntry
	unauthCtlTotal            int
	unauthCtlSeq              uint64

	pubAddrMu sync.Mutex
	pubAddr   string
	ctlAddr   string
}

// NewServer validates cfg and constructs a Relay Server.
func NewServer(cfg ServerConfig) (*Server, error) {
	cfg = cfg.withDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	pin, err := CertSPKISHA256(cfg.ControlTLS)
	if err != nil {
		return nil, fmt.Errorf("relay control TLS SPKI: %w", err)
	}
	allowed := map[string]struct{}{}
	for _, h := range cfg.AllowedSNIHosts {
		if norm := NormalizeSNIHost(h); norm != "" {
			allowed[norm] = struct{}{}
		}
	}
	reservedIPs := map[netip.Addr]struct{}{}
	for _, raw := range cfg.ReservedBuilderIPs {
		addr, _ := netip.ParseAddr(strings.TrimSpace(raw))
		reservedIPs[addr.Unmap()] = struct{}{}
	}
	var reservedWorker, reservedGlobal int64
	if len(reservedIPs) > 0 {
		reservedWorker = int64(cfg.ReservedBuilderConnsPerWorker)
		reservedGlobal = int64(cfg.ReservedBuilderConnsGlobal)
	}
	blocked := normalizeBlocklist(cfg.BlockedOperators)

	var dLim dailyQuotaLimits
	if cfg.MaxDailyBytesPerWorker > 0 {
		if cfg.MaxDailyBytesPerWorkerPublic > 0 {
			dLim.publicWorker = cfg.MaxDailyBytesPerWorkerPublic
			dLim.builderWorker = cfg.MaxDailyBytesPerWorker - cfg.MaxDailyBytesPerWorkerPublic
		} else {
			dLim.builderWorker = cfg.MaxDailyBytesPerWorker
		}
	}
	if cfg.MaxDailyBytesGlobal > 0 {
		if cfg.MaxDailyBytesGlobalPublic > 0 {
			dLim.publicGlobal = cfg.MaxDailyBytesGlobalPublic
			dLim.builderGlobal = cfg.MaxDailyBytesGlobal - cfg.MaxDailyBytesGlobalPublic
		} else {
			dLim.builderGlobal = cfg.MaxDailyBytesGlobal
		}
	}
	if cfg.MaxDailyBytesPerPublicIP > 0 {
		dLim.publicIP = cfg.MaxDailyBytesPerPublicIP
	}

	var negCache *negativeLookupCache
	if cfg.LookupNegativeCacheTTL > 0 || cfg.LookupErrorNegativeCacheTTL > 0 {
		negCache = newNegativeLookupCache(cfg.Now)
	}

	return &Server{
		cfg:                       cfg,
		relayID:                   hex.EncodeToString(pin[:]),
		spkiPin:                   pin,
		allowed:                   allowed,
		reservedIPs:               reservedIPs,
		reservedWorker:            reservedWorker,
		reservedGlobal:            reservedGlobal,
		domain:                    NormalizeSNIHost(cfg.RelayDomain),
		ctlSem:                    make(chan struct{}, cfg.MaxControlConns),
		pubIPLimiter:              newIPRateLimiter(cfg.PublicConnRatePerIP, cfg.PublicConnBurstPerIP, cfg.Now),
		ctlIPLimiter:              newIPRateLimiter(cfg.ControlConnRatePerIP, cfg.ControlConnBurstPerIP, cfg.Now),
		lookupIPLimiter:           newIPRateLimiter(cfg.LookupRatePerIP, cfg.LookupBurstPerIP, cfg.Now),
		lookupGlobal:              newGlobalRateLimiter(cfg.LookupRateGlobal, cfg.LookupBurstGlobal, cfg.Now),
		negLookup:                 negCache,
		knownPubKeys:              newKnownPubKeyCache(cfg.Now),
		dailyBytes:                newDailyByteTracker(dLim, cfg.Now),
		rejections:                newRejectionCounter(),
		workers:                   map[string]*workerSession{},
		registeredWorkersByIP:     map[netip.Addr]int{},
		claims:                    map[string]*pendingClaim{},
		activeStreams:             map[uint64]*activeStream{},
		blocked:                   blocked,
		workerPublicRateLimiters:  map[string]*byteRateLimiter{},
		workerBuilderRateLimiters: map[string]*byteRateLimiter{},
		pubConnsByIP:              map[netip.Addr]int{},
		pubPreHandshakeByIP:       map[netip.Addr]int{},
		pubIPWorkerConns:          map[ipWorkerKey]int{},
		unauthCtlByIP:             map[netip.Addr][]*unauthControlEntry{},
	}, nil
}

func normalizeBlocklist(entries []string) map[string]struct{} {
	out := make(map[string]struct{}, len(entries))
	for _, raw := range entries {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		out[t] = struct{}{}
		if norm := NormalizeSNIHost(t); norm != "" {
			out[norm] = struct{}{}
		}
	}
	return out
}

func (s *Server) isBlockedLocked(operator, sniHost string) bool {
	if len(s.blocked) == 0 {
		return false
	}
	if operator != "" {
		if _, ok := s.blocked[operator]; ok {
			return true
		}
	}
	if sniHost != "" {
		if _, ok := s.blocked[NormalizeSNIHost(sniHost)]; ok {
			return true
		}
	}
	return false
}

func (s *Server) isBlocked(operator, sniHost string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isBlockedLocked(operator, sniHost)
}

func (s *Server) unregisterWorkerSessionLocked(w *workerSession) {
	if w == nil || w.unregistered {
		return
	}
	w.unregistered = true
	if w.ipBucket.IsValid() {
		if cur := s.registeredWorkersByIP[w.ipBucket]; cur <= 1 {
			delete(s.registeredWorkersByIP, w.ipBucket)
		} else {
			s.registeredWorkersByIP[w.ipBucket] = cur - 1
		}
	}
}

// SetBlockedOperators replaces the active operator/SNI blocklist and immediately
// disconnects any matching control sessions, pending claims, and active streams.
func (s *Server) SetBlockedOperators(entries []string) int {
	next := normalizeBlocklist(entries)
	var toCloseWorkers []*workerSession
	var toCancelClaims []*pendingClaim
	var toCancelStreams []*activeStream

	s.mu.Lock()
	s.blocked = next
	for sni, w := range s.workers {
		if s.isBlockedLocked(w.operator, sni) {
			toCloseWorkers = append(toCloseWorkers, w)
			s.unregisterWorkerSessionLocked(w)
			delete(s.workers, sni)
		}
	}
	for id, pc := range s.claims {
		if s.isBlockedLocked(pc.worker.operator, pc.sniHost) {
			toCancelClaims = append(toCancelClaims, pc)
			delete(s.claims, id)
		}
	}
	for _, st := range s.activeStreams {
		if s.isBlockedLocked(st.operator, st.sniHost) {
			toCancelStreams = append(toCancelStreams, st)
		}
	}
	s.mu.Unlock()

	for _, w := range toCloseWorkers {
		s.cfg.Logger.Warn("disconnecting blocked worker control session",
			"operator", w.operator, "sni_host", w.sniHost)
		w.close()
	}
	for _, pc := range toCancelClaims {
		pc.cancel()
	}
	for _, st := range toCancelStreams {
		st.cancel("operator_blocked")
	}
	return len(toCloseWorkers) + len(toCancelStreams)
}

func (s *Server) isReservedBuilder(ip netip.Addr) bool {
	if !ip.IsValid() || len(s.reservedIPs) == 0 {
		return false
	}
	_, ok := s.reservedIPs[ip.Unmap()]
	return ok
}

func (s *Server) workerRateLimiterLocked(workerKey string, isBuilder bool) *byteRateLimiter {
	if isBuilder {
		if s.cfg.MaxWorkerBuilderBytesPerSec <= 0 {
			return nil
		}
		rl, ok := s.workerBuilderRateLimiters[workerKey]
		if !ok {
			rl = newByteRateLimiter(s.cfg.MaxWorkerBuilderBytesPerSec, s.cfg.Now)
			s.workerBuilderRateLimiters[workerKey] = rl
		}
		return rl
	}
	if s.cfg.MaxWorkerBytesPerSec <= 0 {
		return nil
	}
	rl, ok := s.workerPublicRateLimiters[workerKey]
	if !ok {
		rl = newByteRateLimiter(s.cfg.MaxWorkerBytesPerSec, s.cfg.Now)
		s.workerPublicRateLimiters[workerKey] = rl
	}
	return rl
}

// SPKIPin returns the SHA-256 of the relay control certificate's SPKI.
func (s *Server) SPKIPin() [32]byte { return s.spkiPin }

// PublicAddr returns the bound public listener address once Serve has started.
func (s *Server) PublicAddr() string {
	s.pubAddrMu.Lock()
	defer s.pubAddrMu.Unlock()
	return s.pubAddr
}

// ControlAddr returns the bound control/data listener address once Serve has started.
func (s *Server) ControlAddr() string {
	s.pubAddrMu.Lock()
	defer s.pubAddrMu.Unlock()
	return s.ctlAddr
}

// Serve binds PublicListen and ControlListen and runs until ctx ends.
func (s *Server) Serve(ctx context.Context) error {
	pubLn, err := net.Listen("tcp", s.cfg.PublicListen)
	if err != nil {
		return fmt.Errorf("relay public listen: %w", err)
	}
	defer pubLn.Close()
	ctlRaw, err := net.Listen("tcp", s.cfg.ControlListen)
	if err != nil {
		return fmt.Errorf("relay control listen: %w", err)
	}
	ctlLn := tls.NewListener(ctlRaw, &tls.Config{
		Certificates: []tls.Certificate{s.cfg.ControlTLS},
		MinVersion:   tls.VersionTLS13,
	})
	defer ctlLn.Close()
	return s.ServeListeners(ctx, pubLn, ctlLn)
}

// ServeListeners runs the relay on pre-bound public and TLS control listeners.
func (s *Server) ServeListeners(ctx context.Context, pubLn, ctlLn net.Listener) error {
	s.pubAddrMu.Lock()
	s.pubAddr = pubLn.Addr().String()
	s.ctlAddr = ctlLn.Addr().String()
	s.pubAddrMu.Unlock()

	s.cfg.Logger.Info("outbound relay listening",
		"public", pubLn.Addr().String(),
		"control", ctlLn.Addr().String(),
		"control_tls_pubkey_hash", s.relayID,
		"auth_mode", s.cfg.AuthMode,
		"max_conns_per_worker", s.cfg.MaxConnsPerWorker,
		"reserved_builder_conns_per_worker", s.reservedWorker,
		"reserved_builder_ips", len(s.reservedIPs),
		"max_worker_bytes_per_sec", s.cfg.MaxWorkerBytesPerSec,
		"max_worker_builder_bytes_per_sec", s.cfg.MaxWorkerBuilderBytesPerSec,
		"max_daily_bytes_per_worker", s.cfg.MaxDailyBytesPerWorker,
		"max_daily_bytes_per_worker_public", s.cfg.MaxDailyBytesPerWorkerPublic,
		"max_daily_bytes_global", s.cfg.MaxDailyBytesGlobal,
		"max_daily_bytes_global_public", s.cfg.MaxDailyBytesGlobalPublic,
		"max_daily_bytes_per_public_ip", s.cfg.MaxDailyBytesPerPublicIP,
		"max_unauth_control_conns_global", s.cfg.MaxUnauthControlConnsGlobal)

	if len(s.reservedIPs) == 0 {
		s.cfg.Logger.Warn("outbound relay started without reserved_builder_ips; public traffic is not isolated from Builders")
	}

	go func() {
		<-ctx.Done()
		_ = pubLn.Close()
		_ = ctlLn.Close()
		s.closeAllWorkers()
	}()

	var wg sync.WaitGroup
	if s.cfg.RejectionSummaryInterval > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.rejectionSummaryLoop(ctx)
		}()
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.acceptControlLoop(ctx, ctlLn)
	}()
	go func() {
		defer wg.Done()
		s.acceptPublicLoop(ctx, pubLn)
	}()
	wg.Wait()
	return nil
}

func (s *Server) rejectionSummaryLoop(ctx context.Context) {
	ticker := time.NewTicker(s.cfg.RejectionSummaryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			counts, total := s.rejections.drain()
			if total == 0 {
				continue
			}
			s.cfg.Logger.Warn("relay rejection summary",
				"interval_s", int(s.cfg.RejectionSummaryInterval.Seconds()),
				"total_rejected", total,
				"by_reason", counts)
		}
	}
}

func (s *Server) closeAllWorkers() {
	var streams []*activeStream
	s.mu.Lock()
	for k, w := range s.workers {
		s.unregisterWorkerSessionLocked(w)
		w.close()
		delete(s.workers, k)
	}
	for id, pc := range s.claims {
		pc.cancel()
		delete(s.claims, id)
	}
	for _, st := range s.activeStreams {
		streams = append(streams, st)
	}
	s.mu.Unlock()
	for _, st := range streams {
		st.cancel("server_shutdown")
	}
}

func (s *Server) disconnectStreamsMatching(reason string, match func(*activeStream) bool) {
	var streams []*activeStream
	s.mu.Lock()
	for _, st := range s.activeStreams {
		if match(st) {
			streams = append(streams, st)
		}
	}
	s.mu.Unlock()
	for _, st := range streams {
		st.cancel(reason)
	}
}

func (s *Server) acceptControlLoop(ctx context.Context, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		peerIP, hasIP := parsePeerIP(c.RemoteAddr())
		ipKey := bucketIP(peerIP)

		var regWorkers int
		if hasIP {
			s.mu.Lock()
			regWorkers = s.registeredWorkersByIP[ipKey]
			s.mu.Unlock()
		}

		maxScaledUnauth := max(defaultMaxScaledUnauthControlPerIP, s.cfg.MaxUnauthControlConnsPerIP)
		if maxScaledUnauth > s.cfg.MaxControlConns {
			maxScaledUnauth = s.cfg.MaxControlConns
		}

		if hasIP {
			rateScale := 1.0
			minBurst := 0
			if regWorkers > 0 {
				minBurst = regWorkers * s.cfg.MaxConnsPerWorker
				if minBurst > maxScaledUnauth {
					minBurst = maxScaledUnauth
				}
				maxScale := float64(maxScaledUnauth) / float64(max(1, s.cfg.MaxConnsPerWorker))
				if maxScale < 1.0 {
					maxScale = 1.0
				}
				rateScale = min(float64(regWorkers), maxScale)
			}
			if !s.ctlIPLimiter.allowScaled(ipKey, rateScale, minBurst) {
				s.rejections.inc("control_ip_rate")
				_ = c.Close()
				continue
			}
		}

		connCtx, connCancel := context.WithCancel(ctx)
		var entry *unauthControlEntry
		var evicted *unauthControlEntry
		if s.cfg.MaxUnauthControlConnsPerIP > 0 || s.cfg.MaxUnauthControlConnsGlobal > 0 {
			entry = &unauthControlEntry{
				ipKey:  ipKey,
				hasIP:  hasIP,
				conn:   c,
				cancel: connCancel,
			}
			var rejReason string
			evicted, rejReason = s.acquireUnauthControl(entry, maxScaledUnauth)
			if rejReason != "" {
				connCancel()
				s.rejections.inc(rejReason)
				_ = c.Close()
				continue
			}
		}
		if evicted != nil {
			s.rejections.inc("control_unauth_evicted")
			evicted.cancel()
			forceCloseConn(evicted.conn)
		}
		semAcquired := false
		select {
		case s.ctlSem <- struct{}{}:
			semAcquired = true
		default:
			if evicted != nil {
				timer := time.NewTimer(50 * time.Millisecond)
				select {
				case s.ctlSem <- struct{}{}:
					semAcquired = true
				case <-timer.C:
				case <-ctx.Done():
				}
				timer.Stop()
			}
		}
		if !semAcquired {
			s.releaseUnauthControl(entry)
			connCancel()
			s.rejections.inc("control_global_cap")
			_ = c.Close()
			continue
		}
		go func(conn net.Conn, cCtx context.Context, cCancel context.CancelFunc, ipB netip.Addr, ent *unauthControlEntry) {
			releaseUnauth := sync.OnceFunc(func() {
				s.releaseUnauthControl(ent)
			})
			defer func() {
				releaseUnauth()
				cCancel()
				<-s.ctlSem
			}()
			s.handleControlOrClaim(cCtx, conn, ipB, releaseUnauth)
		}(c, connCtx, connCancel, ipKey, entry)
	}
}

func (s *Server) acquireUnauthControl(entry *unauthControlEntry, maxScaledUnauth int) (evicted *unauthControlEntry, rejectReason string) {
	checkPerIP := entry.hasIP && s.cfg.MaxUnauthControlConnsPerIP > 0
	checkGlobal := s.cfg.MaxUnauthControlConnsGlobal > 0
	if !checkPerIP && !checkGlobal {
		return nil, ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	regWorkers := 0
	if entry.hasIP {
		regWorkers = s.registeredWorkersByIP[entry.ipKey]
	}
	var curList []*unauthControlEntry
	if entry.hasIP {
		curList = s.unauthCtlByIP[entry.ipKey]
	} else {
		curList = s.unauthCtlNoIP
	}
	inCount := len(curList)
	if checkPerIP {
		unauthCap := s.cfg.MaxUnauthControlConnsPerIP
		if regWorkers > 0 {
			scaled := regWorkers * s.cfg.MaxConnsPerWorker
			if scaled > maxScaledUnauth {
				scaled = maxScaledUnauth
			}
			if scaled > unauthCap {
				unauthCap = scaled
			}
		}
		if inCount >= unauthCap {
			return nil, "control_unauth_ip_cap"
		}
	}
	if checkGlobal && s.unauthCtlTotal >= s.cfg.MaxUnauthControlConnsGlobal {
		// Weighted fair-share eviction: find the bucket with the highest
		// unauth_count / max(1, registered_workers) ratio (breaking ties by
		// oldest arrival seq). Evict its oldest unauthenticated connection iff
		// that victim is a different bucket with a strictly higher share than
		// the incoming IP's current share.
		inWeight := uint64(max(1, regWorkers))
		var (
			foundVictim bool
			victimHasIP bool
			victimIP    netip.Addr
			victimCount uint64
			victimW     uint64
			victimSeq   uint64
		)
		consider := func(hasIP bool, ip netip.Addr, list []*unauthControlEntry) {
			if len(list) == 0 {
				return
			}
			cnt := uint64(len(list))
			w := uint64(1)
			if hasIP {
				if rw := s.registeredWorkersByIP[ip]; rw > 1 {
					w = uint64(rw)
				}
			}
			oldestSeq := list[0].seq
			if !foundVictim {
				foundVictim = true
				victimHasIP = hasIP
				victimIP = ip
				victimCount = cnt
				victimW = w
				victimSeq = oldestSeq
				return
			}
			lhs := cnt * victimW
			rhs := victimCount * w
			if lhs > rhs || (lhs == rhs && oldestSeq < victimSeq) {
				victimHasIP = hasIP
				victimIP = ip
				victimCount = cnt
				victimW = w
				victimSeq = oldestSeq
			}
		}
		for ip, list := range s.unauthCtlByIP {
			consider(true, ip, list)
		}
		if len(s.unauthCtlNoIP) > 0 {
			consider(false, netip.Addr{}, s.unauthCtlNoIP)
		}
		sameBucket := foundVictim && (victimHasIP == entry.hasIP) && (!victimHasIP || victimIP == entry.ipKey)
		// Reject if no victim exists, if the incoming IP is itself the heaviest
		// occupant, or if the heaviest victim does not strictly exceed the
		// incoming IP's current weighted share.
		if !foundVictim || sameBucket || victimCount*inWeight <= uint64(inCount)*victimW {
			return nil, "control_unauth_global_cap"
		}
		if victimHasIP {
			vlist := s.unauthCtlByIP[victimIP]
			evicted = vlist[0]
			vlist[0] = nil
			if len(vlist) == 1 {
				delete(s.unauthCtlByIP, victimIP)
			} else {
				s.unauthCtlByIP[victimIP] = vlist[1:]
			}
		} else {
			evicted = s.unauthCtlNoIP[0]
			s.unauthCtlNoIP[0] = nil
			if len(s.unauthCtlNoIP) == 1 {
				s.unauthCtlNoIP = nil
			} else {
				s.unauthCtlNoIP = s.unauthCtlNoIP[1:]
			}
		}
		evicted.removed = true
		if s.unauthCtlTotal > 0 {
			s.unauthCtlTotal--
		}
	}

	s.unauthCtlSeq++
	entry.seq = s.unauthCtlSeq
	if entry.hasIP {
		s.unauthCtlByIP[entry.ipKey] = append(s.unauthCtlByIP[entry.ipKey], entry)
	} else {
		s.unauthCtlNoIP = append(s.unauthCtlNoIP, entry)
	}
	s.unauthCtlTotal++
	return evicted, ""
}

func (s *Server) releaseUnauthControl(entry *unauthControlEntry) {
	if entry == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.removed {
		return
	}
	entry.removed = true
	if entry.hasIP {
		list := s.unauthCtlByIP[entry.ipKey]
		for i, cur := range list {
			if cur == entry {
				if len(list) == 1 {
					delete(s.unauthCtlByIP, entry.ipKey)
				} else {
					copy(list[i:], list[i+1:])
					list[len(list)-1] = nil
					s.unauthCtlByIP[entry.ipKey] = list[:len(list)-1]
				}
				break
			}
		}
	} else {
		for i, cur := range s.unauthCtlNoIP {
			if cur == entry {
				if len(s.unauthCtlNoIP) == 1 {
					s.unauthCtlNoIP = nil
				} else {
					copy(s.unauthCtlNoIP[i:], s.unauthCtlNoIP[i+1:])
					s.unauthCtlNoIP[len(s.unauthCtlNoIP)-1] = nil
					s.unauthCtlNoIP = s.unauthCtlNoIP[:len(s.unauthCtlNoIP)-1]
				}
				break
			}
		}
	}
	if s.unauthCtlTotal > 0 {
		s.unauthCtlTotal--
	}
}

func (s *Server) handleControlOrClaim(ctx context.Context, c net.Conn, ipBucket netip.Addr, releaseUnauth func()) {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReaderSize(c, maxControlLineBytes)
	first, err := readControlMsg(br)
	if err != nil {
		_ = c.Close()
		return
	}
	switch first.Op {
	case "claim":
		s.handleDataClaim(c, br, first, releaseUnauth)
	case "register_init":
		s.handleWorkerRegister(ctx, c, br, first, ipBucket, releaseUnauth)
	default:
		_ = writeControlMsg(c, controlMsg{Op: "error", Error: "unexpected initial op"})
		_ = c.Close()
	}
}

func (s *Server) handleDataClaim(c net.Conn, br *bufio.Reader, req controlMsg, releaseUnauth func()) {
	connID := strings.ToLower(strings.TrimSpace(req.ConnID))
	sniHost := NormalizeSNIHost(req.SNIHost)
	if len(connID) != 32 || sniHost == "" {
		_ = writeControlMsg(c, controlMsg{Op: "error", Error: "invalid claim"})
		_ = c.Close()
		return
	}
	s.mu.Lock()
	pc, ok := s.claims[connID]
	if ok && pc.sniHost == sniHost {
		delete(s.claims, connID)
	} else {
		ok = false
	}
	s.mu.Unlock()
	if !ok {
		_ = writeControlMsg(c, controlMsg{Op: "error", Error: "unknown or expired claim"})
		_ = c.Close()
		return
	}
	// Claim is now authenticated by the unguessable 128-bit connID; release the
	// unauthenticated pre-handshake per-IP slot immediately so multi-worker NAT
	// hosts are never throttled by active data claims.
	releaseUnauth()

	if err := writeControlMsg(c, controlMsg{Op: "ok"}); err != nil {
		pc.cancel()
		_ = c.Close()
		return
	}
	_ = c.SetDeadline(time.Time{})
	wrapped := &prefixConn{Conn: c, br: br}
	select {
	case pc.ch <- wrapped:
	case <-pc.ctx.Done():
		_ = wrapped.Close()
	}
}

func (s *Server) checkSNIAllowed(sniHost, chainID, operator string) error {
	if err := ValidateSNIHost(sniHost, chainID, operator); err != nil {
		return err
	}
	norm := NormalizeSNIHost(sniHost)
	if s.domain != "" && !strings.HasSuffix(norm, "."+s.domain) {
		return fmt.Errorf("sni_host %q does not end with relay domain .%s", norm, s.domain)
	}
	if len(s.allowed) > 0 {
		if _, ok := s.allowed[norm]; !ok {
			return fmt.Errorf("sni_host %q is not in relay allowlist", norm)
		}
	}
	return nil
}

func (s *Server) handleWorkerRegister(ctx context.Context, c net.Conn, br *bufio.Reader, init controlMsg, ipBucket netip.Addr, releaseUnauth func()) {
	defer c.Close()
	if init.AuthMode != s.cfg.AuthMode {
		_ = writeControlMsg(c, controlMsg{Op: "error", Error: "unsupported auth_mode"})
		return
	}
	sniHost := NormalizeSNIHost(init.SNIHost)
	operator := strings.TrimSpace(init.Operator)
	if s.cfg.AuthMode == AuthModeServiceKey {
		if init.ChainID != s.cfg.ChainID || operator == "" {
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: "chain_id or operator mismatch"})
			return
		}
		if err := s.checkSNIAllowed(sniHost, s.cfg.ChainID, operator); err != nil {
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: err.Error()})
			return
		}
	} else {
		// Token mode still validates DNS format, optional relay domain,
		// deterministic prefix when operator+chain_id are supplied, and allowlist.
		if err := s.checkSNIAllowed(sniHost, init.ChainID, operator); err != nil {
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: err.Error()})
			return
		}
	}
	if s.isBlocked(operator, sniHost) {
		s.rejections.inc("worker_blocked")
		_ = writeControlMsg(c, controlMsg{Op: "error", Error: "operator or sni_host is blocked"})
		return
	}

	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		_ = writeControlMsg(c, controlMsg{Op: "error", Error: "internal randomness failure"})
		return
	}
	expires := s.cfg.Now().Add(challengeTTL).Unix()
	if err := writeControlMsg(c, controlMsg{
		Op:          "challenge",
		RelayID:     s.relayID,
		Nonce:       hex.EncodeToString(nonce[:]),
		ExpiresUnix: expires,
	}); err != nil {
		return
	}

	auth, err := readControlMsg(br)
	if err != nil || auth.Op != "register_auth" {
		_ = writeControlMsg(c, controlMsg{Op: "error", Error: "expected register_auth"})
		return
	}
	if s.cfg.Now().Unix() > expires {
		_ = writeControlMsg(c, controlMsg{Op: "error", Error: "challenge expired"})
		return
	}

	if s.cfg.AuthMode == AuthModeToken {
		if subtle.ConstantTimeCompare([]byte(auth.Token), s.cfg.Token) != 1 {
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: "authentication failed"})
			return
		}
	} else {
		if auth.Nonce != hex.EncodeToString(nonce[:]) {
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: "nonce mismatch"})
			return
		}
		sig, err := hex.DecodeString(strings.TrimSpace(auth.Signature))
		if err != nil || len(sig) != dispatch.SignatureSize {
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: "malformed signature"})
			return
		}
		if s.negLookup.isRejected(operator) {
			s.rejections.inc("lookup_neg_cache")
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: "service key lookup recently failed"})
			return
		}
		digest := ChallengeDigest(s.cfg.ChainID, s.relayID, operator, sniHost, nonce, expires)

		// If the worker signs cleanly with its previously verified ACTIVE pubkey,
		// do not consume or block on the global lookup budget (which junk IPs
		// could saturate), while still querying LookupKey to confirm on-chain
		// ACTIVE status and AuthNonce.
		knownPub, hasKnown := s.knownPubKeys.get(operator)
		knownGoodSig := hasKnown && dispatch.VerifyDigestSignature(knownPub, digest[:], sig) == nil

		if !s.lookupIPLimiter.allow(ipBucket) {
			s.rejections.inc("lookup_rate_limit")
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: "service key lookup rate limited"})
			return
		}
		if !knownGoodSig && !s.lookupGlobal.allow() {
			s.rejections.inc("lookup_rate_limit")
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: "service key lookup rate limited"})
			return
		}
		rec, err := s.cfg.LookupKey(ctx, operator)
		if err != nil {
			// Transient RPC/network errors use the short error TTL (default 3s)
			// rather than the 30s inactive-key TTL so RPC blips do not trip the
			// worker's 30s disconnect admission brake.
			s.negLookup.recordFailure(operator, s.cfg.LookupErrorNegativeCacheTTL)
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: "service key lookup failed"})
			return
		}
		if !rec.Active || rec.AuthNonce == 0 || len(rec.PubKey) != 33 {
			s.knownPubKeys.delete(operator)
			s.negLookup.recordFailure(operator, s.cfg.LookupNegativeCacheTTL)
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: "service key is not current and ACTIVE"})
			return
		}
		s.negLookup.clear(operator)
		if hasKnown && !bytes.Equal(knownPub, rec.PubKey) {
			s.knownPubKeys.delete(operator)
		}
		if auth.AuthNonce != rec.AuthNonce {
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: "service key is not current and ACTIVE"})
			return
		}
		if err := dispatch.VerifyDigestSignature(rec.PubKey, digest[:], sig); err != nil {
			// Never poison the negative cache on bad signatures.
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: "signature verification failed"})
			return
		}
		s.knownPubKeys.put(operator, rec.PubKey)
	}

	// Register session with atomic reconnection takeover: replace any stale
	// control session for the same SNI without disturbing live data streams.
	sess := &workerSession{
		id:       s.nextID.Add(1),
		operator: operator,
		sniHost:  sniHost,
		ipBucket: ipBucket,
		conn:     c,
		sendCh:   make(chan controlMsg, 64),
		closed:   make(chan struct{}),
	}
	var replaced *workerSession
	s.mu.Lock()
	if s.isBlockedLocked(operator, sniHost) {
		s.mu.Unlock()
		s.rejections.inc("worker_blocked")
		_ = writeControlMsg(c, controlMsg{Op: "error", Error: "operator or sni_host is blocked"})
		return
	}
	if old, exists := s.workers[sniHost]; exists {
		replaced = old
		s.unregisterWorkerSessionLocked(old)
		s.workers[sniHost] = sess
	} else {
		if len(s.workers) >= s.cfg.MaxWorkers {
			s.mu.Unlock()
			s.rejections.inc("worker_capacity")
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: "relay worker capacity reached"})
			return
		}
		s.workers[sniHost] = sess
	}
	if ipBucket.IsValid() {
		s.registeredWorkersByIP[ipBucket]++
	}
	s.mu.Unlock()
	if replaced != nil {
		replaced.close()
	}

	// Authentication succeeded: release the unauthenticated pre-handshake slot
	// so multi-worker NAT hosts can hold many authenticated sessions behind one IP.
	releaseUnauth()

	defer func() {
		sess.close()
		s.mu.Lock()
		s.unregisterWorkerSessionLocked(sess)
		if cur := s.workers[sniHost]; cur == sess {
			delete(s.workers, sniHost)
		}
		s.mu.Unlock()
	}()

	_ = c.SetDeadline(time.Time{})
	if err := writeControlMsg(c, controlMsg{Op: "registered", SNIHost: sniHost}); err != nil {
		return
	}

	// Writer loop + heartbeat ticker.
	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		ticker := time.NewTicker(s.cfg.HeartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sess.closed:
				return
			case <-ctx.Done():
				sess.close()
				return
			case m := <-sess.sendCh:
				_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if err := writeControlMsg(c, m); err != nil {
					sess.close()
					return
				}
			case <-ticker.C:
				_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if err := writeControlMsg(c, controlMsg{Op: "ping"}); err != nil {
					sess.close()
					return
				}
			}
		}
	}()

	// Reader loop enforces heartbeat timeout.
	for {
		_ = c.SetReadDeadline(time.Now().Add(s.cfg.HeartbeatTimeout))
		m, err := readControlMsg(br)
		if err != nil {
			break
		}
		switch m.Op {
		case "ping":
			sess.send(controlMsg{Op: "pong"})
		case "pong":
			// alive
		default:
			// unknown control op closes the session
			sess.close()
		}
		select {
		case <-sess.closed:
			goto done
		default:
		}
	}
done:
	sess.close()
	writerWG.Wait()
}

func (s *Server) acceptPublicLoop(ctx context.Context, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		peerIP, hasIP := parsePeerIP(c.RemoteAddr())
		isBuilder := hasIP && s.isReservedBuilder(peerIP)
		ipKey := bucketIP(peerIP)

		if !isBuilder && hasIP && !s.pubIPLimiter.allow(ipKey) {
			s.rejections.inc("public_ip_rate")
			_ = c.Close()
			continue
		}

		s.mu.Lock()
		globalLimit := int64(s.cfg.MaxTotalConns)
		if !isBuilder {
			globalLimit -= s.reservedGlobal
		}
		if s.totalConns >= globalLimit {
			s.mu.Unlock()
			s.rejections.inc("public_global_cap")
			_ = c.Close()
			continue
		}
		if !isBuilder && hasIP {
			if s.cfg.MaxPublicConnsPerIP > 0 && s.pubConnsByIP[ipKey] >= s.cfg.MaxPublicConnsPerIP {
				s.mu.Unlock()
				s.rejections.inc("public_ip_cap")
				_ = c.Close()
				continue
			}
			if s.cfg.MaxPublicPreHandshakePerIP > 0 && s.pubPreHandshakeByIP[ipKey] >= s.cfg.MaxPublicPreHandshakePerIP {
				s.mu.Unlock()
				s.rejections.inc("public_prehandshake_ip_cap")
				_ = c.Close()
				continue
			}
			if s.cfg.MaxPublicConnsPerIP > 0 {
				s.pubConnsByIP[ipKey]++
			}
			if s.cfg.MaxPublicPreHandshakePerIP > 0 {
				s.pubPreHandshakeByIP[ipKey]++
			}
		}
		s.totalConns++
		s.mu.Unlock()

		go func(conn net.Conn, ipB netip.Addr, ipValid bool, builder bool) {
			releasePreHandshake := sync.OnceFunc(func() {
				if !builder && ipValid && s.cfg.MaxPublicPreHandshakePerIP > 0 {
					s.mu.Lock()
					if cur := s.pubPreHandshakeByIP[ipB]; cur <= 1 {
						delete(s.pubPreHandshakeByIP, ipB)
					} else {
						s.pubPreHandshakeByIP[ipB] = cur - 1
					}
					s.mu.Unlock()
				}
			})
			defer func() {
				releasePreHandshake()
				_ = conn.Close()
				s.mu.Lock()
				s.totalConns--
				if !builder && ipValid && s.cfg.MaxPublicConnsPerIP > 0 {
					if cur := s.pubConnsByIP[ipB]; cur <= 1 {
						delete(s.pubConnsByIP, ipB)
					} else {
						s.pubConnsByIP[ipB] = cur - 1
					}
				}
				s.mu.Unlock()
			}()
			s.handlePublicConn(ctx, conn, ipB, ipValid, builder, releasePreHandshake)
		}(c, ipKey, hasIP, isBuilder)
	}
}

func (s *Server) workerConnLimit(isBuilder bool) int64 {
	if isBuilder {
		return int64(s.cfg.MaxConnsPerWorker)
	}
	return int64(s.cfg.MaxConnsPerWorker) - s.reservedWorker
}

func (s *Server) workerPendingClaimLimit(isBuilder bool) int64 {
	if isBuilder {
		return int64(s.cfg.MaxPendingClaimsPerWorker)
	}
	reserved := s.reservedWorker
	if half := int64(s.cfg.MaxPendingClaimsPerWorker) / 2; reserved > half {
		reserved = half
	}
	return int64(s.cfg.MaxPendingClaimsPerWorker) - reserved
}

func (s *Server) handlePublicConn(ctx context.Context, pub net.Conn, ipBucket netip.Addr, hasIP bool, isBuilder bool, releasePreHandshake func()) {
	_ = pub.SetReadDeadline(time.Now().Add(s.cfg.ClientHelloTimeout))
	sniHost, helloBytes, err := PeekClientHello(pub, s.cfg.MaxClientHelloBytes)
	releasePreHandshake()
	if err != nil {
		return
	}
	_ = pub.SetReadDeadline(time.Time{})

	var worker *workerSession
	var workerKey string
	var ipWKey ipWorkerKey
	trackedIPWorker := false

	s.mu.Lock()
	var ok bool
	worker, ok = s.workers[sniHost]
	if !ok {
		s.mu.Unlock()
		return
	}
	if s.isBlockedLocked(worker.operator, sniHost) {
		s.mu.Unlock()
		s.rejections.inc("worker_blocked")
		return
	}
	workerKey = worker.quotaKey()
	if worker.liveConns >= s.workerConnLimit(isBuilder) {
		s.mu.Unlock()
		s.rejections.inc("worker_conn_cap")
		return
	}
	if worker.pendClaims >= s.workerPendingClaimLimit(isBuilder) {
		s.mu.Unlock()
		s.rejections.inc("worker_pending_claim_cap")
		return
	}
	if !isBuilder && hasIP && s.cfg.MaxConnsPerIPPerWorker > 0 {
		ipWKey = ipWorkerKey{ip: ipBucket, sniHost: sniHost}
		if s.pubIPWorkerConns[ipWKey] >= s.cfg.MaxConnsPerIPPerWorker {
			s.mu.Unlock()
			s.rejections.inc("public_ip_worker_cap")
			return
		}
		s.pubIPWorkerConns[ipWKey]++
		trackedIPWorker = true
	}
	worker.pendClaims++
	s.mu.Unlock()

	if trackedIPWorker {
		defer func() {
			s.mu.Lock()
			if cur := s.pubIPWorkerConns[ipWKey]; cur <= 1 {
				delete(s.pubIPWorkerConns, ipWKey)
			} else {
				s.pubIPWorkerConns[ipWKey] = cur - 1
			}
			s.mu.Unlock()
		}()
	}

	releasePendingClaim := sync.OnceFunc(func() {
		s.mu.Lock()
		worker.pendClaims--
		s.mu.Unlock()
	})
	defer releasePendingClaim()

	if err := s.dailyBytes.check(workerKey, ipBucket, isBuilder); err != nil {
		s.rejections.inc(quotaReason(err))
		return
	}

	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return
	}
	connID := hex.EncodeToString(idBytes[:])
	claimCtx, cancel := context.WithTimeout(ctx, s.cfg.ClaimTimeout)
	pc := &pendingClaim{sniHost: sniHost, worker: worker, ch: make(chan net.Conn), ctx: claimCtx, cancel: cancel}

	s.mu.Lock()
	s.claims[connID] = pc
	s.mu.Unlock()

	cleanupClaim := func() {
		cancel()
		s.mu.Lock()
		if cur := s.claims[connID]; cur == pc {
			delete(s.claims, connID)
		}
		s.mu.Unlock()
		releasePendingClaim()
	}

	clientIP, clientPort := extractPeerIPPort(pub.RemoteAddr())
	if !worker.send(controlMsg{Op: "accept", ConnID: connID, ClientIP: clientIP, ClientPort: clientPort}) {
		cleanupClaim()
		return
	}

	var workerConn net.Conn
	select {
	case workerConn = <-pc.ch:
		cleanupClaim()
	case <-claimCtx.Done():
		cleanupClaim()
		return
	case <-worker.closed:
		cleanupClaim()
		return
	}
	defer workerConn.Close()

	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()

	var closeReasonMu sync.Mutex
	closeReason := "eof"
	setCloseReason := func(reason string) {
		closeReasonMu.Lock()
		if closeReason == "eof" && reason != "" {
			closeReason = reason
		}
		closeReasonMu.Unlock()
	}
	getCloseReason := func() string {
		closeReasonMu.Lock()
		defer closeReasonMu.Unlock()
		return closeReason
	}
	abortStream := func(reason string) {
		setCloseReason(reason)
		streamCancel()
		forceCloseConn(pub)
		forceCloseConn(workerConn)
	}

	streamID := s.nextID.Add(1)
	var workerRL *byteRateLimiter
	s.mu.Lock()
	if s.isBlockedLocked(worker.operator, sniHost) {
		s.mu.Unlock()
		s.rejections.inc("worker_blocked")
		return
	}
	if worker.liveConns >= s.workerConnLimit(isBuilder) {
		s.mu.Unlock()
		s.rejections.inc("worker_conn_cap")
		return
	}
	worker.liveConns++
	workerRL = s.workerRateLimiterLocked(workerKey, isBuilder)
	s.activeStreams[streamID] = &activeStream{
		id:        streamID,
		workerKey: workerKey,
		operator:  worker.operator,
		sniHost:   sniHost,
		ipBucket:  ipBucket,
		isBuilder: isBuilder,
		cancel:    abortStream,
	}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		worker.liveConns--
		delete(s.activeStreams, streamID)
		s.mu.Unlock()
	}()

	startTime := s.cfg.Now()
	var bytesToWorker, bytesToClient atomic.Int64
	defer func() {
		dur := s.cfg.Now().Sub(startTime)
		if dur < 0 {
			dur = 0
		}
		s.cfg.Logger.Info("relay connection closed",
			"operator", worker.operator,
			"sni_host", sniHost,
			"remote_ip", clientIP,
			"is_builder", isBuilder,
			"bytes_to_worker", bytesToWorker.Load(),
			"bytes_to_client", bytesToClient.Load(),
			"duration_ms", dur.Milliseconds(),
			"close_reason", getCloseReason())
	}()

	// Replay the exact pre-read ClientHello bytes first (counted against quota).
	if err := s.accountAndEnforceBytes(workerKey, worker.operator, sniHost, ipBucket, isBuilder, int64(len(helloBytes))); err != nil {
		setCloseReason(quotaReason(err))
		return
	}
	if err := workerRL.wait(streamCtx, len(helloBytes)); err != nil {
		setCloseReason("rate_limit_canceled")
		return
	}
	_ = workerConn.SetWriteDeadline(time.Now().Add(s.cfg.ClaimTimeout))
	if _, err := workerConn.Write(helloBytes); err != nil {
		setCloseReason("write_hello_error")
		return
	}
	bytesToWorker.Add(int64(len(helloBytes)))
	_ = workerConn.SetWriteDeadline(time.Time{})

	// Transparently splice ciphertext bidirectionally with idle + max duration
	// bounds, isolated throughput pacing, and isolated daily byte quotas.
	deadlineEnd := time.Now().Add(s.cfg.MaxConnDuration)
	a := &boundedConn{Conn: pub, now: time.Now, idle: s.cfg.IdleTimeout, end: deadlineEnd}
	b := &boundedConn{Conn: workerConn, now: time.Now, idle: s.cfg.IdleTimeout, end: deadlineEnd}

	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn, counter *atomic.Int64) {
		buf := make([]byte, 32*1024)
		for {
			nr, rerr := src.Read(buf)
			if nr > 0 {
				if qerr := s.accountAndEnforceBytes(workerKey, worker.operator, sniHost, ipBucket, isBuilder, int64(nr)); qerr != nil {
					abortStream(quotaReason(qerr))
					break
				}
				if werr := workerRL.wait(streamCtx, nr); werr != nil {
					break
				}
				nw, werr := writeFull(dst, buf[:nr])
				if nw > 0 {
					counter.Add(int64(nw))
				}
				if werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		if streamCtx.Err() == nil {
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}
		done <- struct{}{}
	}
	go cp(b, a, &bytesToWorker)
	go cp(a, b, &bytesToClient)

	for finished := 0; finished < 2; {
		select {
		case <-done:
			finished++
		case <-streamCtx.Done():
			forceCloseConn(pub)
			forceCloseConn(workerConn)
			for finished < 2 {
				<-done
				finished++
			}
		}
	}
	_ = pub.Close()
	_ = workerConn.Close()
}

func writeFull(w io.Writer, p []byte) (int, error) {
	total := 0
	for total < len(p) {
		n, err := w.Write(p[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func quotaReason(err error) string {
	switch {
	case errors.Is(err, errPublicIPDailyQuotaExceeded):
		return "public_ip_daily_quota"
	case errors.Is(err, errPublicWorkerDailyQuotaExceeded):
		return "public_worker_daily_quota"
	case errors.Is(err, errPublicGlobalDailyQuotaExceeded):
		return "public_global_daily_quota"
	case errors.Is(err, errBuilderWorkerDailyQuotaExceeded):
		return "builder_worker_daily_quota"
	case errors.Is(err, errBuilderGlobalDailyQuotaExceeded):
		return "builder_global_daily_quota"
	default:
		return "quota_exceeded"
	}
}

func (s *Server) accountAndEnforceBytes(workerKey, operator, sniHost string, ipBucket netip.Addr, isBuilder bool, n int64) error {
	err, firstTrip, total, limit := s.dailyBytes.add(workerKey, ipBucket, isBuilder, n)
	if err == nil {
		return nil
	}
	reason := quotaReason(err)
	s.rejections.inc(reason)

	switch {
	case errors.Is(err, errPublicIPDailyQuotaExceeded):
		if firstTrip {
			s.cfg.Logger.Warn("ALARM: public source IP daily egress byte cap exceeded; disconnecting IP streams",
				"remote_ip_bucket", ipBucket.String(),
				"ip_bytes", total,
				"ip_limit_bytes", limit)
		}
		s.disconnectStreamsMatching(reason, func(st *activeStream) bool {
			return !st.isBuilder && st.ipBucket == ipBucket
		})
	case errors.Is(err, errPublicWorkerDailyQuotaExceeded):
		if firstTrip {
			s.cfg.Logger.Warn("ALARM: public worker daily egress byte cap exceeded; disconnecting non-builder worker streams",
				"operator", operator,
				"sni_host", sniHost,
				"worker_public_bytes", total,
				"worker_public_limit_bytes", limit)
		}
		s.disconnectStreamsMatching(reason, func(st *activeStream) bool {
			return !st.isBuilder && st.workerKey == workerKey
		})
	case errors.Is(err, errPublicGlobalDailyQuotaExceeded):
		if firstTrip {
			s.cfg.Logger.Error("ALARM: public global daily egress byte cap exceeded; disconnecting all non-builder streams",
				"public_global_bytes", total,
				"public_global_limit_bytes", limit)
		}
		s.disconnectStreamsMatching(reason, func(st *activeStream) bool {
			return !st.isBuilder
		})
	case errors.Is(err, errBuilderWorkerDailyQuotaExceeded):
		if firstTrip {
			s.cfg.Logger.Error("ALARM: builder worker daily egress byte cap exceeded; disconnecting builder worker streams",
				"operator", operator,
				"sni_host", sniHost,
				"worker_builder_bytes", total,
				"worker_builder_limit_bytes", limit)
		}
		s.disconnectStreamsMatching(reason, func(st *activeStream) bool {
			return st.isBuilder && st.workerKey == workerKey
		})
	case errors.Is(err, errBuilderGlobalDailyQuotaExceeded):
		if firstTrip {
			s.cfg.Logger.Error("ALARM: builder global daily egress byte cap exceeded; disconnecting all builder streams",
				"builder_global_bytes", total,
				"builder_global_limit_bytes", limit)
		}
		s.disconnectStreamsMatching(reason, func(st *activeStream) bool {
			return st.isBuilder
		})
	}
	return err
}

func extractPeerIPPort(addr net.Addr) (string, int) {
	if addr == nil {
		return "", 0
	}
	if tc, ok := addr.(*net.TCPAddr); ok && tc.IP != nil {
		return tc.IP.String(), tc.Port
	}
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return "", 0
	}
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)
	return host, port
}

// boundedConn refreshes read/write deadlines on activity while enforcing both
// idle timeout and an absolute maximum connection lifetime (safe for HTTP/2).
type boundedConn struct {
	net.Conn
	now  func() time.Time
	idle time.Duration
	end  time.Time
}

func (c *boundedConn) nextDeadline() time.Time {
	d := c.now().Add(c.idle)
	if d.After(c.end) {
		return c.end
	}
	return d
}

func (c *boundedConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(c.nextDeadline())
	return c.Conn.Read(p)
}

func (c *boundedConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(c.nextDeadline())
	return c.Conn.Write(p)
}

func (c *boundedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
