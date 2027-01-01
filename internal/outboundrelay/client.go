package outboundrelay

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	DefaultDisconnectBrakeGrace = 30 * time.Second
	MinDisconnectBrakeGrace     = 5 * time.Second
	MaxDisconnectBrakeGrace     = 120 * time.Second

	defaultClaimDialTimeout = 5 * time.Second
	defaultMaxInFlightClaim = 64
	defaultAcceptQueue      = 64
	defaultReconnectMin     = 200 * time.Millisecond
	defaultReconnectMax     = 10 * time.Second
)

// ControlEndpoint names one relay server's control/data TLS listener and its
// pinned SPKI SHA-256.
type ControlEndpoint struct {
	Address       string
	TLSPubkeyHash [32]byte
}

// ClientConfig configures the worker-side outbound reverse relay listener.
type ClientConfig struct {
	ChainID   string
	Operator  string
	SNIHost   string
	Endpoints []ControlEndpoint

	AuthMode  string
	TokenFile string
	Token     []byte // optional direct token for tests; TokenFile is preferred in production
	Sign      func(ctx context.Context, digest [32]byte) ([]byte, error)
	AuthNonce func(ctx context.Context) (uint64, error)

	DisconnectBrakeGrace time.Duration
	ClaimDialTimeout     time.Duration
	MaxInFlightClaims    int
	ReconnectMin         time.Duration
	ReconnectMax         time.Duration
	HeartbeatTimeout     time.Duration
	Now                  func() time.Time
	Logger               *slog.Logger
}

func (c ClientConfig) withDefaults() ClientConfig {
	if c.DisconnectBrakeGrace <= 0 {
		c.DisconnectBrakeGrace = DefaultDisconnectBrakeGrace
	}
	if c.ClaimDialTimeout <= 0 {
		c.ClaimDialTimeout = defaultClaimDialTimeout
	}
	if c.MaxInFlightClaims <= 0 {
		c.MaxInFlightClaims = defaultMaxInFlightClaim
	}
	if c.ReconnectMin <= 0 {
		c.ReconnectMin = defaultReconnectMin
	}
	if c.ReconnectMax <= 0 {
		c.ReconnectMax = defaultReconnectMax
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

// Client maintains multi-active outbound control connections to all configured
// relays, accepts claimed data connections via net.Listener, and reports
// AdmissionBrakeActive() when not yet connected or when all relays have been
// disconnected longer than DisconnectBrakeGrace.
type Client struct {
	cfg   ClientConfig
	token []byte

	acceptCh  chan net.Conn
	claimSem  chan struct{}
	closeOnce sync.Once
	closed    chan struct{}
	cancel    context.CancelFunc
	wg        sync.WaitGroup

	stateMu           sync.Mutex
	activeRelays      int
	connectedEver     bool
	disconnectedSince time.Time
	started           bool
}

// NewClient validates cfg (including loading any 0600 TokenFile) and returns a
// Client starting in the braked state until its first relay registration.
func NewClient(cfg ClientConfig) (*Client, error) {
	cfg = cfg.withDefaults()
	if len(cfg.Endpoints) == 0 {
		return nil, errors.New("outbound relay requires at least one control endpoint")
	}
	if err := ValidateSNIHost(cfg.SNIHost, cfg.ChainID, cfg.Operator); err != nil {
		return nil, err
	}
	if cfg.DisconnectBrakeGrace < MinDisconnectBrakeGrace || cfg.DisconnectBrakeGrace > MaxDisconnectBrakeGrace {
		return nil, fmt.Errorf("disconnect_brake_grace %s must be between %s and %s", cfg.DisconnectBrakeGrace, MinDisconnectBrakeGrace, MaxDisconnectBrakeGrace)
	}
	var token []byte
	switch cfg.AuthMode {
	case AuthModeServiceKey:
		if strings.TrimSpace(cfg.TokenFile) != "" || len(cfg.Token) > 0 {
			return nil, errors.New("service_key auth mode cannot also set token_file")
		}
		if cfg.Sign == nil || cfg.AuthNonce == nil {
			return nil, errors.New("service_key auth mode requires Sign and AuthNonce")
		}
	case AuthModeToken:
		if len(cfg.Token) > 0 {
			token = append([]byte(nil), cfg.Token...)
		} else {
			if strings.TrimSpace(cfg.TokenFile) == "" {
				return nil, errors.New("token auth mode requires token_file")
			}
			var err error
			token, err = ReadTokenFile(cfg.TokenFile)
			if err != nil {
				return nil, err
			}
		}
		if len(token) < minTokenBytes {
			return nil, fmt.Errorf("relay token must be at least %d bytes", minTokenBytes)
		}
	default:
		return nil, fmt.Errorf("unknown outbound relay auth_mode %q", cfg.AuthMode)
	}
	return &Client{
		cfg:      cfg,
		token:    token,
		acceptCh: make(chan net.Conn, defaultAcceptQueue),
		claimSem: make(chan struct{}, cfg.MaxInFlightClaims),
		closed:   make(chan struct{}),
	}, nil
}

// Start launches one multi-active control loop per configured relay endpoint.
func (c *Client) Start(ctx context.Context) {
	c.stateMu.Lock()
	if c.started {
		c.stateMu.Unlock()
		return
	}
	c.started = true
	runCtx, cancel := context.WithCancel(ctx)
	c.cancel = cancel
	c.stateMu.Unlock()

	for _, ep := range c.cfg.Endpoints {
		c.wg.Add(1)
		go func(endpoint ControlEndpoint) {
			defer c.wg.Done()
			c.runEndpointLoop(runCtx, endpoint)
		}(ep)
	}
	go func() {
		<-runCtx.Done()
		_ = c.Close()
	}()
}

// Wait blocks until all control loops have stopped after Close or context cancel.
func (c *Client) Wait() { c.wg.Wait() }

// AdmissionBrakeActive returns true before the first successful relay
// registration, or when all relays have been disconnected for at least
// DisconnectBrakeGrace.
func (c *Client) AdmissionBrakeActive() bool {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.activeRelays > 0 {
		return false
	}
	if !c.connectedEver {
		return true
	}
	if c.disconnectedSince.IsZero() {
		return true
	}
	return !c.cfg.Now().Before(c.disconnectedSince.Add(c.cfg.DisconnectBrakeGrace))
}

// ActiveRelays returns the number of currently registered relay control sessions.
func (c *Client) ActiveRelays() int {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.activeRelays
}

func (c *Client) markConnected() {
	c.stateMu.Lock()
	prev := c.activeRelays
	c.activeRelays++
	c.connectedEver = true
	c.disconnectedSince = time.Time{}
	c.stateMu.Unlock()
	if prev == 0 {
		c.cfg.Logger.Info("outbound relay connected; worker material endpoint reachable via relay", "sni_host", c.cfg.SNIHost)
	}
}

func (c *Client) markDisconnected() {
	c.stateMu.Lock()
	c.activeRelays--
	if c.activeRelays <= 0 {
		c.activeRelays = 0
		if c.disconnectedSince.IsZero() {
			c.disconnectedSince = c.cfg.Now()
		}
	}
	rem := c.activeRelays
	c.stateMu.Unlock()
	if rem == 0 {
		c.cfg.Logger.Warn("all outbound relay control connections are down; admission brake engages after grace period",
			"sni_host", c.cfg.SNIHost, "grace", c.cfg.DisconnectBrakeGrace.String())
	}
}

func (c *Client) runEndpointLoop(ctx context.Context, ep ControlEndpoint) {
	backoff := c.cfg.ReconnectMin
	for {
		if ctx.Err() != nil {
			return
		}
		connected, err := c.runOnce(ctx, ep)
		if connected {
			backoff = c.cfg.ReconnectMin
		}
		if err != nil && ctx.Err() == nil {
			c.cfg.Logger.Warn("outbound relay control session ended", "relay", ep.Address, "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-c.closed:
			return
		case <-time.After(backoff):
			backoff = min(backoff*2, c.cfg.ReconnectMax)
		}
	}
}

func (c *Client) dialPinned(ctx context.Context, ep ControlEndpoint, timeout time.Duration) (net.Conn, error) {
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config:    pinnedControlTLS(ep.TLSPubkeyHash),
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return d.DialContext(dctx, "tcp", ep.Address)
}

func (c *Client) runOnce(ctx context.Context, ep ControlEndpoint) (bool, error) {
	conn, err := c.dialPinned(ctx, ep, 10*time.Second)
	if err != nil {
		return false, err
	}
	defer conn.Close()

	doneWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-c.closed:
			_ = conn.Close()
		case <-doneWatch:
		}
	}()
	defer close(doneWatch)

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := writeControlMsg(conn, controlMsg{
		Op:       "register_init",
		ChainID:  c.cfg.ChainID,
		Operator: c.cfg.Operator,
		SNIHost:  NormalizeSNIHost(c.cfg.SNIHost),
		AuthMode: c.cfg.AuthMode,
	}); err != nil {
		return false, err
	}

	br := bufio.NewReaderSize(conn, maxControlLineBytes)
	chal, err := readControlMsg(br)
	if err != nil {
		return false, err
	}
	if chal.Op != "challenge" {
		return false, fmt.Errorf("relay refused register_init: %s", chal.Error)
	}
	wantRelayID := hex.EncodeToString(ep.TLSPubkeyHash[:])
	if !strings.EqualFold(chal.RelayID, wantRelayID) {
		return false, errors.New("relay challenge relay_id does not match pinned tls_pubkey_hash")
	}

	authMsg := controlMsg{Op: "register_auth", Nonce: chal.Nonce}
	if c.cfg.AuthMode == AuthModeToken {
		authMsg.Token = string(c.token)
	} else {
		nonceBytes, err := hex.DecodeString(chal.Nonce)
		if err != nil || len(nonceBytes) != 32 {
			return false, errors.New("invalid relay challenge nonce")
		}
		var nonce [32]byte
		copy(nonce[:], nonceBytes)
		authNonce, err := c.cfg.AuthNonce(ctx)
		if err != nil {
			return false, fmt.Errorf("read service authorization nonce: %w", err)
		}
		digest := ChallengeDigest(c.cfg.ChainID, wantRelayID, c.cfg.Operator, c.cfg.SNIHost, nonce, chal.ExpiresUnix)
		sig, err := c.cfg.Sign(ctx, digest)
		if err != nil {
			return false, fmt.Errorf("sign relay challenge: %w", err)
		}
		authMsg.Signature = hex.EncodeToString(sig)
		authMsg.AuthNonce = authNonce
	}
	if err := writeControlMsg(conn, authMsg); err != nil {
		return false, err
	}
	ack, err := readControlMsg(br)
	if err != nil {
		return false, err
	}
	if ack.Op != "registered" {
		return false, fmt.Errorf("relay refused registration: %s", ack.Error)
	}

	_ = conn.SetDeadline(time.Time{})
	c.markConnected()
	defer c.markDisconnected()

	for {
		_ = conn.SetReadDeadline(time.Now().Add(c.cfg.HeartbeatTimeout))
		msg, err := readControlMsg(br)
		if err != nil {
			return true, err
		}
		switch msg.Op {
		case "ping":
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := writeControlMsg(conn, controlMsg{Op: "pong"}); err != nil {
				return true, err
			}
		case "pong":
		case "accept":
			c.spawnClaim(ctx, ep, msg)
		case "error":
			return true, fmt.Errorf("relay error: %s", msg.Error)
		}
	}
}

func (c *Client) spawnClaim(ctx context.Context, ep ControlEndpoint, msg controlMsg) {
	select {
	case c.claimSem <- struct{}{}:
	default:
		c.cfg.Logger.Warn("dropping relay accept: too many in-flight claims", "relay", ep.Address)
		return
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer func() { <-c.claimSem }()
		c.claimDataConn(ctx, ep, msg)
	}()
}

func (c *Client) claimDataConn(ctx context.Context, ep ControlEndpoint, msg controlMsg) {
	conn, err := c.dialPinned(ctx, ep, c.cfg.ClaimDialTimeout)
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Now().Add(c.cfg.ClaimDialTimeout))
	if err := writeControlMsg(conn, controlMsg{
		Op:      "claim",
		ConnID:  msg.ConnID,
		SNIHost: NormalizeSNIHost(c.cfg.SNIHost),
	}); err != nil {
		_ = conn.Close()
		return
	}
	br := bufio.NewReaderSize(conn, maxControlLineBytes)
	ack, err := readControlMsg(br)
	if err != nil || ack.Op != "ok" {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})

	wrapped := &prefixConn{
		Conn:   conn,
		br:     br,
		remote: parseClientRemoteAddr(msg.ClientIP, msg.ClientPort),
	}
	select {
	case c.acceptCh <- wrapped:
	case <-c.closed:
		_ = wrapped.Close()
	case <-ctx.Done():
		_ = wrapped.Close()
	}
}

// Accept implements net.Listener.
func (c *Client) Accept() (net.Conn, error) {
	select {
	case conn := <-c.acceptCh:
		return conn, nil
	case <-c.closed:
		return nil, net.ErrClosed
	}
}

// Close implements net.Listener.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.stateMu.Lock()
		cancel := c.cancel
		c.stateMu.Unlock()
		if cancel != nil {
			cancel()
		}
		for {
			select {
			case conn := <-c.acceptCh:
				_ = conn.Close()
			default:
				return
			}
		}
	})
	return nil
}

type relayAddr string

func (a relayAddr) Network() string { return "outbound-relay" }
func (a relayAddr) String() string  { return string(a) }

// Addr implements net.Listener.
func (c *Client) Addr() net.Addr { return relayAddr(NormalizeSNIHost(c.cfg.SNIHost)) }
