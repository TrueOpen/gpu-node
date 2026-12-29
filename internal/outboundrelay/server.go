package outboundrelay

import (
	"bufio"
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

	Now    func() time.Time
	Logger *slog.Logger
}

func (c ServerConfig) withDefaults() ServerConfig {
	if c.MaxWorkers <= 0 {
		c.MaxWorkers = 512
	}
	if c.MaxConnsPerWorker <= 0 {
		c.MaxConnsPerWorker = 16
	}
	if c.MaxPendingClaimsPerWorker <= 0 {
		c.MaxPendingClaimsPerWorker = 16
	}
	if c.MaxTotalConns <= 0 {
		c.MaxTotalConns = 2048
	}
	if c.MaxControlConns <= 0 {
		c.MaxControlConns = 2048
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
	return nil
}

type workerSession struct {
	id         uint64
	operator   string
	sniHost    string
	conn       net.Conn
	sendCh     chan controlMsg
	closeOnce  sync.Once
	closed     chan struct{}
	liveConns  atomic.Int64
	pendClaims atomic.Int64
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
		_ = w.conn.Close()
	})
}

type pendingClaim struct {
	sniHost string
	worker  *workerSession
	ch      chan net.Conn
	ctx     context.Context
	cancel  context.CancelFunc
}

// Server is the stateless L4 TLS-SNI passthrough relay. It never terminates the
// outer verifier/builder <-> worker TLS session.
type Server struct {
	cfg     ServerConfig
	relayID string
	spkiPin [32]byte
	allowed map[string]struct{}
	domain  string
	nextID  atomic.Uint64
	ctlSem  chan struct{}

	mu         sync.Mutex
	workers    map[string]*workerSession
	claims     map[string]*pendingClaim
	totalConns int64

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
	return &Server{
		cfg:     cfg,
		relayID: hex.EncodeToString(pin[:]),
		spkiPin: pin,
		allowed: allowed,
		domain:  NormalizeSNIHost(cfg.RelayDomain),
		ctlSem:  make(chan struct{}, cfg.MaxControlConns),
		workers: map[string]*workerSession{},
		claims:  map[string]*pendingClaim{},
	}, nil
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
		"auth_mode", s.cfg.AuthMode)

	go func() {
		<-ctx.Done()
		_ = pubLn.Close()
		_ = ctlLn.Close()
		s.closeAllWorkers()
	}()

	var wg sync.WaitGroup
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

func (s *Server) closeAllWorkers() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, w := range s.workers {
		w.close()
		delete(s.workers, k)
	}
	for id, pc := range s.claims {
		pc.cancel()
		delete(s.claims, id)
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
		select {
		case s.ctlSem <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		go func(conn net.Conn) {
			defer func() { <-s.ctlSem }()
			s.handleControlOrClaim(ctx, conn)
		}(c)
	}
}

func (s *Server) handleControlOrClaim(ctx context.Context, c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReaderSize(c, maxControlLineBytes)
	first, err := readControlMsg(br)
	if err != nil {
		_ = c.Close()
		return
	}
	switch first.Op {
	case "claim":
		s.handleDataClaim(c, br, first)
	case "register_init":
		s.handleWorkerRegister(ctx, c, br, first)
	default:
		_ = writeControlMsg(c, controlMsg{Op: "error", Error: "unexpected initial op"})
		_ = c.Close()
	}
}

func (s *Server) handleDataClaim(c net.Conn, br *bufio.Reader, req controlMsg) {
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

func (s *Server) handleWorkerRegister(ctx context.Context, c net.Conn, br *bufio.Reader, init controlMsg) {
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
		rec, err := s.cfg.LookupKey(ctx, operator)
		if err != nil {
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: "service key lookup failed"})
			return
		}
		if !rec.Active || rec.AuthNonce == 0 || auth.AuthNonce != rec.AuthNonce || len(rec.PubKey) != 33 {
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: "service key is not current and ACTIVE"})
			return
		}
		digest := ChallengeDigest(s.cfg.ChainID, s.relayID, operator, sniHost, nonce, expires)
		if err := dispatch.VerifyDigestSignature(rec.PubKey, digest[:], sig); err != nil {
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: "signature verification failed"})
			return
		}
	}

	// Register session with atomic reconnection takeover: replace any stale
	// control session for the same SNI without disturbing live data streams.
	sess := &workerSession{
		id:       s.nextID.Add(1),
		operator: operator,
		sniHost:  sniHost,
		conn:     c,
		sendCh:   make(chan controlMsg, 64),
		closed:   make(chan struct{}),
	}
	var replaced *workerSession
	s.mu.Lock()
	if old, exists := s.workers[sniHost]; exists {
		replaced = old
		s.workers[sniHost] = sess
	} else {
		if len(s.workers) >= s.cfg.MaxWorkers {
			s.mu.Unlock()
			_ = writeControlMsg(c, controlMsg{Op: "error", Error: "relay worker capacity reached"})
			return
		}
		s.workers[sniHost] = sess
	}
	s.mu.Unlock()
	if replaced != nil {
		replaced.close()
	}

	defer func() {
		sess.close()
		s.mu.Lock()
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
		s.mu.Lock()
		if s.totalConns >= int64(s.cfg.MaxTotalConns) {
			s.mu.Unlock()
			_ = c.Close()
			continue
		}
		s.totalConns++
		s.mu.Unlock()
		go func(conn net.Conn) {
			defer func() {
				_ = conn.Close()
				s.mu.Lock()
				s.totalConns--
				s.mu.Unlock()
			}()
			s.handlePublicConn(ctx, conn)
		}(c)
	}
}

func (s *Server) handlePublicConn(ctx context.Context, pub net.Conn) {
	_ = pub.SetReadDeadline(time.Now().Add(s.cfg.ClientHelloTimeout))
	sniHost, helloBytes, err := PeekClientHello(pub, s.cfg.MaxClientHelloBytes)
	if err != nil {
		return
	}
	_ = pub.SetReadDeadline(time.Time{})

	s.mu.Lock()
	worker, ok := s.workers[sniHost]
	s.mu.Unlock()
	if !ok {
		return
	}
	if worker.liveConns.Load() >= int64(s.cfg.MaxConnsPerWorker) {
		return
	}
	if worker.pendClaims.Add(1) > int64(s.cfg.MaxPendingClaimsPerWorker) {
		worker.pendClaims.Add(-1)
		return
	}

	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		worker.pendClaims.Add(-1)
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
		worker.pendClaims.Add(-1)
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

	// Enforce per-worker live stream cap atomically.
	if worker.liveConns.Add(1) > int64(s.cfg.MaxConnsPerWorker) {
		worker.liveConns.Add(-1)
		return
	}
	defer worker.liveConns.Add(-1)

	// Replay the exact pre-read ClientHello bytes first.
	_ = workerConn.SetWriteDeadline(time.Now().Add(s.cfg.ClaimTimeout))
	if _, err := workerConn.Write(helloBytes); err != nil {
		return
	}
	_ = workerConn.SetWriteDeadline(time.Time{})

	// Transparently splice ciphertext bidirectionally with idle + max duration
	// bounds, propagating half-close (CloseWrite) so in-flight responses finish
	// without truncation when the other direction hits EOF first.
	deadlineEnd := time.Now().Add(s.cfg.MaxConnDuration)
	a := &boundedConn{Conn: pub, now: time.Now, idle: s.cfg.IdleTimeout, end: deadlineEnd}
	b := &boundedConn{Conn: workerConn, now: time.Now, idle: s.cfg.IdleTimeout, end: deadlineEnd}

	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(b, a)
	go cp(a, b)

	for finished := 0; finished < 2; {
		select {
		case <-done:
			finished++
		case <-ctx.Done():
			_ = pub.Close()
			_ = workerConn.Close()
			for finished < 2 {
				<-done
				finished++
			}
		}
	}
	_ = pub.Close()
	_ = workerConn.Close()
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
