package outboundrelay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// pipeAddrConn wraps a net.Conn (typically net.Pipe) with a caller-specified
// RemoteAddr so tests can exercise distinct public/Builder/NAT IPs without
// opening real TCP sockets.
type pipeAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *pipeAddrConn) RemoteAddr() net.Addr { return c.remote }

type pipeListener struct {
	addr   net.Addr
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener(addr string) *pipeListener {
	return &pipeListener{
		addr:   &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0},
		ch:     make(chan net.Conn, 512),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return l.addr }

func (l *pipeListener) dialFrom(ip string, port int) (net.Conn, error) {
	clientSide, serverSide := net.Pipe()
	wrapped := &pipeAddrConn{
		Conn:   serverSide,
		remote: &net.TCPAddr{IP: net.ParseIP(ip), Port: port},
	}
	select {
	case l.ch <- wrapped:
		return clientSide, nil
	case <-l.closed:
		_ = clientSide.Close()
		_ = serverSide.Close()
		return nil, net.ErrClosed
	}
}

func startPipeRelay(t *testing.T, cfg ServerConfig) (*Server, *pipeListener, *pipeListener, func()) {
	t.Helper()
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	pubLn := newPipeListener("pub")
	ctlRaw := newPipeListener("ctl")
	ctlLn := tls.NewListener(ctlRaw, &tls.Config{
		Certificates: []tls.Certificate{cfg.ControlTLS},
		MinVersion:   tls.VersionTLS13,
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.ServeListeners(ctx, pubLn, ctlLn)
	}()
	stop := func() {
		cancel()
		_ = pubLn.Close()
		_ = ctlLn.Close()
		<-done
	}
	return srv, pubLn, ctlRaw, stop
}

// buildFakeClientHello builds a minimal syntactically valid TLS ClientHello
// carrying the requested SNI hostname for L4 passthrough tests.
func buildFakeClientHello(sni string) []byte {
	sniBytes := []byte(sni)
	// server_name extension payload:
	// list_len(2) + name_type(1=0x00) + name_len(2) + name
	extDataLen := 2 + 1 + 2 + len(sniBytes)
	extData := make([]byte, 0, extDataLen)
	extData = append(extData, byte((1+2+len(sniBytes))>>8), byte(1+2+len(sniBytes)))
	extData = append(extData, 0x00)
	extData = append(extData, byte(len(sniBytes)>>8), byte(len(sniBytes)))
	extData = append(extData, sniBytes...)

	// extension: type(2=0x0000) + len(2) + extData
	exts := make([]byte, 0, 4+len(extData))
	exts = append(exts, 0x00, 0x00, byte(len(extData)>>8), byte(len(extData)))
	exts = append(exts, extData...)

	// ClientHello body:
	// version(2) + random(32) + sid_len(1) + ciphers(2+2) + comp(1+1) + exts_len(2) + exts
	body := make([]byte, 0, 43+len(exts))
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)                   // session id len
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher suites
	body = append(body, 0x01, 0x00)             // compression methods
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)

	// Handshake header: type(1=0x01) + len(3) + body
	hs := make([]byte, 0, 4+len(body))
	hs = append(hs, 0x01, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	// TLS record header: type(1=0x16) + version(2=0x0301) + len(2) + hs
	rec := make([]byte, 0, 5+len(hs))
	rec = append(rec, 0x16, 0x03, 0x01, byte(len(hs)>>8), byte(len(hs)))
	rec = append(rec, hs...)
	return rec
}

// pipeWorker registers a token-mode worker over ctlRaw from natIP and handles
// accept->claim automatically, passing each claimed stream to onStream.
func startPipeTokenWorker(
	t *testing.T,
	ctlRaw *pipeListener,
	relayPin [32]byte,
	natIP string,
	operator string,
	sni string,
	token string,
	onStream func(c net.Conn),
) func() {
	t.Helper()
	raw, err := ctlRaw.dialFrom(natIP, 40000)
	if err != nil {
		t.Fatalf("dialFrom control: %v", err)
	}
	tlsConn := tls.Client(raw, pinnedControlTLS(relayPin))
	if err := tlsConn.Handshake(); err != nil {
		_ = raw.Close()
		t.Fatalf("control TLS handshake: %v", err)
	}
	br := newBufReader(tlsConn)
	if err := writeControlMsg(tlsConn, controlMsg{
		Op:       "register_init",
		AuthMode: AuthModeToken,
		Operator: operator,
		SNIHost:  sni,
	}); err != nil {
		t.Fatalf("write register_init: %v", err)
	}
	ch, err := readControlMsg(br)
	if err != nil || ch.Op != "challenge" {
		t.Fatalf("read challenge: op=%q err=%v (%+v)", ch.Op, err, ch)
	}
	if err := writeControlMsg(tlsConn, controlMsg{
		Op:    "register_auth",
		Token: token,
	}); err != nil {
		t.Fatalf("write register_auth: %v", err)
	}
	reg, err := readControlMsg(br)
	if err != nil || reg.Op != "registered" {
		t.Fatalf("read registered: op=%q err=%v (%+v)", reg.Op, err, reg)
	}

	stopCh := make(chan struct{})
	var stopOnce sync.Once
	go func() {
		for {
			m, err := readControlMsg(br)
			if err != nil {
				return
			}
			switch m.Op {
			case "ping":
				_ = writeControlMsg(tlsConn, controlMsg{Op: "pong"})
			case "accept":
				go func(connID string) {
					dRaw, err := ctlRaw.dialFrom(natIP, 40001)
					if err != nil {
						return
					}
					dTLS := tls.Client(dRaw, pinnedControlTLS(relayPin))
					if err := dTLS.Handshake(); err != nil {
						_ = dRaw.Close()
						return
					}
					dbr := newBufReader(dTLS)
					if err := writeControlMsg(dTLS, controlMsg{
						Op:      "claim",
						ConnID:  connID,
						SNIHost: sni,
					}); err != nil {
						_ = dTLS.Close()
						return
					}
					ack, err := readControlMsg(dbr)
					if err != nil || ack.Op != "ok" {
						_ = dTLS.Close()
						return
					}
					onStream(&prefixConn{Conn: dTLS, br: dbr})
				}(m.ConnID)
			}
		}
	}()

	return func() {
		stopOnce.Do(func() {
			close(stopCh)
			_ = tlsConn.Close()
		})
	}
}

func newBufReader(r io.Reader) *bufioReader {
	return bufioNewReaderSize(r, maxControlLineBytes)
}

type bufioReader = bufio.Reader

var bufioNewReaderSize = bufio.NewReaderSize

func TestHardeningConfigDefaultsAndValidation(t *testing.T) {
	relayCert, _ := makeSelfSignedCert(t, "relay.example.com")
	tok := []byte("super-secret-relay-token-0123456789")

	srv, err := NewServer(ServerConfig{
		ControlTLS:         relayCert,
		AuthMode:           AuthModeToken,
		Token:              tok,
		ReservedBuilderIPs: []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if srv.cfg.MaxConnsPerWorker != 64 {
		t.Fatalf("MaxConnsPerWorker = %d, want 64", srv.cfg.MaxConnsPerWorker)
	}
	if srv.cfg.MaxPendingClaimsPerWorker != 64 {
		t.Fatalf("MaxPendingClaimsPerWorker = %d, want 64", srv.cfg.MaxPendingClaimsPerWorker)
	}
	if defaultMaxInFlightClaim != 64 {
		t.Fatalf("defaultMaxInFlightClaim = %d, want 64", defaultMaxInFlightClaim)
	}
	if srv.reservedWorker != 16 {
		t.Fatalf("reservedWorker = %d, want 16", srv.reservedWorker)
	}
	if srv.cfg.MaxWorkerBytesPerSec != 10<<20 {
		t.Fatalf("MaxWorkerBytesPerSec = %d, want %d", srv.cfg.MaxWorkerBytesPerSec, int64(10<<20))
	}
	if srv.cfg.MaxWorkerBuilderBytesPerSec != 10<<20 {
		t.Fatalf("MaxWorkerBuilderBytesPerSec = %d, want %d", srv.cfg.MaxWorkerBuilderBytesPerSec, int64(10<<20))
	}
	if srv.cfg.MaxDailyBytesPerWorker != 20<<30 || srv.cfg.MaxDailyBytesPerWorkerPublic != 10<<30 {
		t.Fatalf("worker daily caps = (%d, public %d), want (20GiB, 10GiB)", srv.cfg.MaxDailyBytesPerWorker, srv.cfg.MaxDailyBytesPerWorkerPublic)
	}
	if srv.cfg.MaxDailyBytesGlobal != 100<<30 || srv.cfg.MaxDailyBytesGlobalPublic != 50<<30 {
		t.Fatalf("global daily caps = (%d, public %d), want (100GiB, 50GiB)", srv.cfg.MaxDailyBytesGlobal, srv.cfg.MaxDailyBytesGlobalPublic)
	}
	if srv.cfg.MaxDailyBytesPerPublicIP != 2<<30 {
		t.Fatalf("MaxDailyBytesPerPublicIP = %d, want 2GiB", srv.cfg.MaxDailyBytesPerPublicIP)
	}
	if srv.cfg.MaxUnauthControlConnsGlobal != 1024 {
		t.Fatalf("MaxUnauthControlConnsGlobal = %d, want 1024", srv.cfg.MaxUnauthControlConnsGlobal)
	}

	// Invalid reserved builder IP fails closed.
	if _, err := NewServer(ServerConfig{
		ControlTLS:         relayCert,
		AuthMode:           AuthModeToken,
		Token:              tok,
		ReservedBuilderIPs: []string{"not-an-ip"},
	}); err == nil {
		t.Fatal("expected error for invalid reserved builder IP")
	}

	// ReservedBuilderConnsPerWorker >= MaxConnsPerWorker fails closed.
	if _, err := NewServer(ServerConfig{
		ControlTLS:                    relayCert,
		AuthMode:                      AuthModeToken,
		Token:                         tok,
		MaxConnsPerWorker:             16,
		ReservedBuilderIPs:            []string{"203.0.113.1"},
		ReservedBuilderConnsPerWorker: 16,
	}); err == nil {
		t.Fatal("expected error when reserved builder conns >= max conns per worker")
	}

	// Public daily share >= total daily cap fails closed.
	if _, err := NewServer(ServerConfig{
		ControlTLS:                   relayCert,
		AuthMode:                     AuthModeToken,
		Token:                        tok,
		MaxDailyBytesPerWorker:       1000,
		MaxDailyBytesPerWorkerPublic: 1000,
	}); err == nil {
		t.Fatal("expected error when public worker daily cap >= total worker daily cap")
	}
	if _, err := NewServer(ServerConfig{
		ControlTLS:                   relayCert,
		AuthMode:                     AuthModeToken,
		Token:                        tok,
		MaxDailyBytesPerWorker:       -1,
		MaxDailyBytesPerWorkerPublic: 1024,
	}); err == nil {
		t.Fatal("expected error when public worker daily cap is positive while total worker daily cap is disabled (-1)")
	}
	if _, err := NewServer(ServerConfig{
		ControlTLS:                relayCert,
		AuthMode:                  AuthModeToken,
		Token:                     tok,
		MaxDailyBytesGlobal:       -1,
		MaxDailyBytesGlobalPublic: 1024,
	}); err == nil {
		t.Fatal("expected error when public global daily cap is positive while total global daily cap is disabled (-1)")
	}
	if _, err := NewServer(ServerConfig{
		ControlTLS:                  relayCert,
		AuthMode:                    AuthModeToken,
		Token:                       tok,
		MaxControlConns:             100,
		MaxUnauthControlConnsGlobal: 101,
	}); err == nil {
		t.Fatal("expected error when max_unauth_control_conns_global > max_control_conns")
	}
	if _, err := NewServer(ServerConfig{
		ControlTLS:                  relayCert,
		AuthMode:                    AuthModeToken,
		Token:                       tok,
		MaxUnauthControlConnsGlobal: -1,
	}); err != nil {
		t.Fatalf("expected disabled global unauth control cap to validate cleanly, got %v", err)
	}
}

func TestReservedBuilderSlotsAndPerIPWorkerCap(t *testing.T) {
	relayCert, relayPin := makeSelfSignedCert(t, "relay.example.com")
	tok := "super-secret-relay-token-0123456789"
	sni := "w-0123456789abcdef.relay.example.com"
	hello := buildFakeClientHello(sni)

	_, pubLn, ctlRaw, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:                    relayCert,
		AuthMode:                      AuthModeToken,
		Token:                         []byte(tok),
		RelayDomain:                   "relay.example.com",
		MaxConnsPerWorker:             8,
		ReservedBuilderIPs:            []string{"198.51.100.10"},
		ReservedBuilderConnsPerWorker: 3, // non-builder cap = 5, builder cap = 8
		MaxConnsPerIPPerWorker:        2,
		MaxPublicConnsPerIP:           16,
		MaxPublicPreHandshakePerIP:    16,
		PublicConnRatePerIP:           -1,
		ControlConnRatePerIP:          -1,
		MaxWorkerBytesPerSec:          -1,
	})
	defer stop()

	holdCh := make(chan struct{})
	defer close(holdCh)
	stopWorker := startPipeTokenWorker(t, ctlRaw, relayPin, "192.0.2.10", "trueopen1worker", sni, tok, func(c net.Conn) {
		defer c.Close()
		buf := make([]byte, len(hello))
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		_, _ = c.Write([]byte("OK"))
		<-holdCh
	})
	defer stopWorker()

	openStream := func(ip string) (net.Conn, bool) {
		c, err := pubLn.dialFrom(ip, 50000)
		if err != nil {
			return nil, false
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(hello); err != nil {
			_ = c.Close()
			return nil, false
		}
		ack := make([]byte, 2)
		if _, err := io.ReadFull(c, ack); err != nil || string(ack) != "OK" {
			_ = c.Close()
			return nil, false
		}
		_ = c.SetDeadline(time.Time{})
		return c, true
	}

	var opened []net.Conn
	defer func() {
		for _, c := range opened {
			_ = c.Close()
		}
	}()

	// 1. Single non-builder IP can open 2 streams, 3rd must be refused by MaxConnsPerIPPerWorker=2.
	for i := 0; i < 2; i++ {
		c, ok := openStream("203.0.113.1")
		if !ok {
			t.Fatalf("non-builder stream %d from 203.0.113.1 unexpectedly rejected", i+1)
		}
		opened = append(opened, c)
	}
	if c, ok := openStream("203.0.113.1"); ok {
		_ = c.Close()
		t.Fatal("3rd concurrent stream from same non-builder IP should be rejected by MaxConnsPerIPPerWorker=2")
	}

	// 2. Fill remaining 3 non-builder slots (total 5 of 8; 3 reserved for Builders).
	for _, ip := range []string{"203.0.113.2", "203.0.113.2", "203.0.113.3"} {
		c, ok := openStream(ip)
		if !ok {
			t.Fatalf("non-builder stream from %s unexpectedly rejected", ip)
		}
		opened = append(opened, c)
	}
	// 6th non-builder stream must be refused even from a brand-new IP because 3 slots are reserved for Builders.
	if c, ok := openStream("203.0.113.4"); ok {
		_ = c.Close()
		t.Fatal("non-builder stream stole a reserved Builder slot")
	}

	// 3. Configured Builder IP (including IPv4-mapped IPv6 form) fills all 3 reserved slots (6, 7, 8),
	// immune to MaxConnsPerIPPerWorker=2; 9th exceeds MaxConnsPerWorker=8 and is refused.
	for i, ip := range []string{"198.51.100.10", "::ffff:198.51.100.10", "198.51.100.10"} {
		c, ok := openStream(ip)
		if !ok {
			t.Fatalf("reserved Builder stream #%d (%s) was rejected", i+1, ip)
		}
		opened = append(opened, c)
	}
	if c, ok := openStream("198.51.100.10"); ok {
		_ = c.Close()
		t.Fatal("9th stream should be rejected by MaxConnsPerWorker=8")
	}
}

func TestPreHandshakeUnauthControlCapDoesNotThrottleAuthenticatedNATWorkers(t *testing.T) {
	relayCert, relayPin := makeSelfSignedCert(t, "relay.example.com")
	tok := "super-secret-relay-token-0123456789"
	natIP := "198.51.100.50"

	_, pubLn, ctlRaw, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:                 relayCert,
		AuthMode:                   AuthModeToken,
		Token:                      []byte(tok),
		RelayDomain:                "relay.example.com",
		MaxUnauthControlConnsPerIP: 2,
		ControlConnRatePerIP:       -1,
		PublicConnRatePerIP:        -1,
		MaxWorkerBytesPerSec:       -1,
	})
	defer stop()

	holdCh := make(chan struct{})
	defer close(holdCh)

	// 1. Register 4 distinct workers behind the SAME NAT IP (exceeding MaxUnauthControlConnsPerIP=2).
	// All 4 must succeed because authenticated control sessions release their unauth slot.
	var snis []string
	for i := 0; i < 4; i++ {
		sni := fmt.Sprintf("w-%016x.relay.example.com", i+1)
		snis = append(snis, sni)
		helloLen := len(buildFakeClientHello(sni))
		stopW := startPipeTokenWorker(t, ctlRaw, relayPin, natIP, fmt.Sprintf("trueopen1w%d", i+1), sni, tok, func(c net.Conn) {
			defer c.Close()
			buf := make([]byte, helloLen)
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			_, _ = c.Write([]byte("OK"))
			<-holdCh
		})
		defer stopW()
	}

	// 2. Open 4 simultaneous proxied data streams (4 concurrent authenticated data claims from natIP).
	for i, sni := range snis {
		c, err := pubLn.dialFrom(fmt.Sprintf("203.0.113.%d", i+10), 51000)
		if err != nil {
			t.Fatalf("dial pub %d: %v", i, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(buildFakeClientHello(sni)); err != nil {
			t.Fatalf("write hello %d: %v", i, err)
		}
		ack := make([]byte, 2)
		if _, err := io.ReadFull(c, ack); err != nil || string(ack) != "OK" {
			t.Fatalf("NAT worker stream %d failed: %q err=%v", i, string(ack), err)
		}
		_ = c.SetDeadline(time.Time{})
	}

	// 3. Now open 2 unauthenticated idle connections from an UNREGISTERED IP:
	// the 3rd must be refused (registered natIP scales with its 4 workers).
	unregIP := "198.51.100.99"
	idle1, err := ctlRaw.dialFrom(unregIP, 52001)
	if err != nil {
		t.Fatal(err)
	}
	defer idle1.Close()
	idleTLS1 := tls.Client(idle1, pinnedControlTLS(relayPin))
	if err := idleTLS1.Handshake(); err != nil {
		t.Fatalf("idle1 handshake: %v", err)
	}
	idle2, err := ctlRaw.dialFrom(unregIP, 52002)
	if err != nil {
		t.Fatal(err)
	}
	defer idle2.Close()
	idleTLS2 := tls.Client(idle2, pinnedControlTLS(relayPin))
	if err := idleTLS2.Handshake(); err != nil {
		t.Fatalf("idle2 handshake: %v", err)
	}

	// 3rd unauthenticated connection from same unregistered IP must be closed immediately.
	idle3, err := ctlRaw.dialFrom(unregIP, 52003)
	if err != nil {
		t.Fatal(err)
	}
	defer idle3.Close()
	_ = idle3.SetDeadline(time.Now().Add(1 * time.Second))
	idleTLS3 := tls.Client(idle3, pinnedControlTLS(relayPin))
	if err := idleTLS3.Handshake(); err == nil {
		// Even if TLS handshake raced accept, reading a register challenge must fail.
		_ = writeControlMsg(idleTLS3, controlMsg{Op: "register_init", AuthMode: AuthModeToken, SNIHost: snis[0]})
		if msg, rerr := readControlMsg(newBufReader(idleTLS3)); rerr == nil {
			t.Fatalf("3rd unauthenticated control conn was not rejected: got %+v", msg)
		}
	}
}

func TestPublicPreHandshakePerIPCapProtectsGlobalSlots(t *testing.T) {
	relayCert, relayPin := makeSelfSignedCert(t, "relay.example.com")
	tok := "super-secret-relay-token-0123456789"
	sni := "w-abcdef0123456789.relay.example.com"
	hello := buildFakeClientHello(sni)

	_, pubLn, ctlRaw, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:                 relayCert,
		AuthMode:                   AuthModeToken,
		Token:                      []byte(tok),
		RelayDomain:                "relay.example.com",
		MaxPublicPreHandshakePerIP: 2,
		MaxPublicConnsPerIP:        10,
		MaxTotalConns:              20,
		PublicConnRatePerIP:        -1,
		ControlConnRatePerIP:       -1,
		MaxWorkerBytesPerSec:       -1,
	})
	defer stop()

	stopW := startPipeTokenWorker(t, ctlRaw, relayPin, "192.0.2.20", "trueopen1w", sni, tok, func(c net.Conn) {
		defer c.Close()
		buf := make([]byte, len(hello))
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		_, _ = c.Write([]byte("OK"))
	})
	defer stopW()

	// Attacker opens 2 stalled pre-ClientHello connections (sending 0 bytes).
	s1, _ := pubLn.dialFrom("203.0.113.99", 60001)
	defer s1.Close()
	s2, _ := pubLn.dialFrom("203.0.113.99", 60002)
	defer s2.Close()

	// Wait briefly for acceptPublicLoop to accept both stalled connections.
	time.Sleep(50 * time.Millisecond)

	// 3rd connection from attacker IP must be closed immediately before ClientHello.
	s3, _ := pubLn.dialFrom("203.0.113.99", 60003)
	defer s3.Close()
	_ = s3.SetDeadline(time.Now().Add(1 * time.Second))
	if _, err := s3.Write(hello); err == nil {
		var b [1]byte
		if _, rerr := s3.Read(b[:]); rerr == nil {
			t.Fatal("3rd pre-handshake connection from attacker IP should have been closed")
		}
	}

	// Honest client from a different IP still succeeds immediately.
	honest, err := pubLn.dialFrom("203.0.113.100", 60004)
	if err != nil {
		t.Fatal(err)
	}
	defer honest.Close()
	_ = honest.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := honest.Write(hello); err != nil {
		t.Fatalf("honest write hello: %v", err)
	}
	ack := make([]byte, 2)
	if _, err := io.ReadFull(honest, ack); err != nil || string(ack) != "OK" {
		t.Fatalf("honest client blocked by attacker pre-handshake stall: %q err=%v", string(ack), err)
	}
}

func TestABCIKeyLookupRateLimitAndNegativeCache(t *testing.T) {
	chainID := "trueopen-testnet-2"
	relayCert, relayPin := makeSelfSignedCert(t, "relay.example.com")
	honestOp := "trueopen1sxpus493lvtkrfceu3axf9pcw6xezzukka9d95"
	unknownOp := "trueopen1unknown000000000000000000000000000000"
	honestSNI := DeterministicSNIPrefix(chainID, honestOp) + ".relay.example.com"
	unknownSNI := DeterministicSNIPrefix(chainID, unknownOp) + ".relay.example.com"
	pub, sign := makeSecpSigner(t)
	_, forgedSign := makeSecpSigner(t)

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var unknownLookups atomic.Int64
	var totalLookups atomic.Int64

	_, _, ctlRaw, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:                  relayCert,
		AuthMode:                    AuthModeServiceKey,
		ChainID:                     chainID,
		RelayDomain:                 "relay.example.com",
		ControlConnRatePerIP:        -1,
		LookupRatePerIP:             0.01, // effectively no refill during test unless clock advances
		LookupBurstPerIP:            3,
		LookupRateGlobal:            0.01,
		LookupBurstGlobal:           6,
		LookupNegativeCacheTTL:      30 * time.Second,
		LookupErrorNegativeCacheTTL: 30 * time.Second,
		Now:                         nowFn,
		LookupKey: func(_ context.Context, op string) (ServiceKeyRecord, error) {
			totalLookups.Add(1)
			if op == honestOp {
				return ServiceKeyRecord{PubKey: pub, AuthNonce: 7, Active: true}, nil
			}
			unknownLookups.Add(1)
			return ServiceKeyRecord{}, errors.New("not found")
		},
	})
	defer stop()

	tryRegister := func(ip, op, sni string, signer func(context.Context, [32]byte) ([]byte, error), authNonce uint64) controlMsg {
		raw, err := ctlRaw.dialFrom(ip, 45000)
		if err != nil {
			t.Fatalf("dialFrom: %v", err)
		}
		defer raw.Close()
		tc := tls.Client(raw, pinnedControlTLS(relayPin))
		if err := tc.Handshake(); err != nil {
			t.Fatalf("handshake: %v", err)
		}
		br := newBufReader(tc)
		_ = writeControlMsg(tc, controlMsg{
			Op:       "register_init",
			ChainID:  chainID,
			Operator: op,
			SNIHost:  sni,
			AuthMode: AuthModeServiceKey,
		})
		ch, err := readControlMsg(br)
		if err != nil || ch.Op != "challenge" {
			t.Fatalf("challenge: %+v err=%v", ch, err)
		}
		var nonce [32]byte
		nb, _ := hex.DecodeString(ch.Nonce)
		copy(nonce[:], nb)
		digest := ChallengeDigest(chainID, ch.RelayID, op, sni, nonce, ch.ExpiresUnix)
		sig, err := signer(context.Background(), digest)
		if err != nil {
			t.Fatal(err)
		}
		_ = writeControlMsg(tc, controlMsg{
			Op:        "register_auth",
			Nonce:     ch.Nonce,
			AuthNonce: authNonce,
			Signature: hex.EncodeToString(sig),
		})
		resp, err := readControlMsg(br)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		return resp
	}

	// 1. Negative cache absorbs repeated probes for unknownOp without hitting LookupKey again.
	resp1 := tryRegister("198.51.100.1", unknownOp, unknownSNI, forgedSign, 1)
	if resp1.Op != "error" {
		t.Fatalf("unknownOp expected error, got %+v", resp1)
	}
	for i := 0; i < 3; i++ {
		resp := tryRegister("198.51.100.2", unknownOp, unknownSNI, forgedSign, 1)
		if resp.Op != "error" || !strings.Contains(resp.Error, "recently failed") {
			t.Fatalf("probe %d expected negative-cache rejection, got %+v", i, resp)
		}
	}
	if got := unknownLookups.Load(); got != 1 {
		t.Fatalf("unknownLookups = %d, want 1 (negative cache did not absorb repeats)", got)
	}

	// 2. Advancing past TTL (31s) expires negative cache and invokes LookupKey once more.
	advance(31 * time.Second)
	_ = tryRegister("198.51.100.3", unknownOp, unknownSNI, forgedSign, 1)
	if got := unknownLookups.Load(); got != 2 {
		t.Fatalf("unknownLookups after TTL expiry = %d, want 2", got)
	}

	// 3. Forged signature against an active honest operator must NOT poison negative cache.
	forgedResp := tryRegister("198.51.100.4", honestOp, honestSNI, forgedSign, 7)
	if forgedResp.Op != "error" || !strings.Contains(forgedResp.Error, "signature verification failed") {
		t.Fatalf("forgedResp = %+v", forgedResp)
	}
	honestResp := tryRegister("198.51.100.5", honestOp, honestSNI, sign, 7)
	if honestResp.Op != "registered" {
		t.Fatalf("honest operator blocked after forged signature attempt: %+v", honestResp)
	}

	// 4. Per-IP lookup rate limit blocks attacker IP after burst=3 without calling LookupKey.
	// Advance clock by 1000s to refill both per-IP and global buckets cleanly.
	advance(1000 * time.Second)
	beforePerIP := totalLookups.Load()
	for i := 0; i < 3; i++ {
		op := fmt.Sprintf("trueopen1burstip%030d", i)
		sni := DeterministicSNIPrefix(chainID, op) + ".relay.example.com"
		_ = tryRegister("198.51.100.77", op, sni, forgedSign, 1)
	}
	rateLimited := tryRegister("198.51.100.77", "trueopen1burstip000000000000000000000000000099",
		DeterministicSNIPrefix(chainID, "trueopen1burstip000000000000000000000000000099")+".relay.example.com",
		forgedSign, 1)
	if rateLimited.Op != "error" || !strings.Contains(rateLimited.Error, "rate limited") {
		t.Fatalf("expected per-IP lookup rate limit, got %+v", rateLimited)
	}
	if got := totalLookups.Load() - beforePerIP; got != 3 {
		t.Fatalf("per-IP lookup count = %d, want 3", got)
	}

	// 5. Global lookup rate limit (burst=6) stops distributed IPs after remaining 3 slots.
	beforeDist := totalLookups.Load()
	var globalRejected bool
	for i := 0; i < 6; i++ {
		ip := fmt.Sprintf("198.51.101.%d", i+1)
		op := fmt.Sprintf("trueopen1distbot%030d", i)
		sni := DeterministicSNIPrefix(chainID, op) + ".relay.example.com"
		r := tryRegister(ip, op, sni, forgedSign, 1)
		if strings.Contains(r.Error, "rate limited") {
			globalRejected = true
		}
	}
	if !globalRejected {
		t.Fatal("expected global lookup rate limit to trigger across distributed IPs")
	}
	if got := totalLookups.Load() - beforeDist; got > 3 {
		t.Fatalf("distributed lookups bypassed global burst: got %d, want <= 3", got)
	}
}

func TestDailyByteCapsAutoDisconnectAndUTCRollover(t *testing.T) {
	relayCert, relayPin := makeSelfSignedCert(t, "relay.example.com")
	tok := "super-secret-relay-token-0123456789"
	sni1 := "w-1111111111111111.relay.example.com"
	sni2 := "w-2222222222222222.relay.example.com"
	hello1 := buildFakeClientHello(sni1)
	hello2 := buildFakeClientHello(sni2)

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 31, 23, 50, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{mu: &logMu, w: &logBuf}, nil))

	_, pubLn, ctlRaw, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:                   relayCert,
		AuthMode:                     AuthModeToken,
		Token:                        []byte(tok),
		RelayDomain:                  "relay.example.com",
		PublicConnRatePerIP:          -1,
		ControlConnRatePerIP:         -1,
		MaxWorkerBytesPerSec:         -1,
		MaxDailyBytesPerWorker:       8192, // 4096 public + 4096 builder
		MaxDailyBytesPerWorkerPublic: 4096,
		MaxDailyBytesGlobal:          14000, // 7000 public + 7000 builder
		MaxDailyBytesGlobalPublic:    7000,
		MaxDailyBytesPerPublicIP:     -1,
		Now:                          nowFn,
		Logger:                       logger,
	})
	defer stop()

	// Both workers stream 16 KiB back after reading ClientHello.
	bigPayload := bytes.Repeat([]byte("A"), 16*1024)
	streamWorker := func(op, sni string, helloLen int) func() {
		return startPipeTokenWorker(t, ctlRaw, relayPin, "192.0.2.30", op, sni, tok, func(c net.Conn) {
			defer c.Close()
			buf := make([]byte, helloLen)
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			// Write in 1 KiB chunks so auto-disconnect triggers cleanly mid-stream.
			for off := 0; off < len(bigPayload); off += 1024 {
				if _, err := c.Write(bigPayload[off : off+1024]); err != nil {
					return
				}
			}
		})
	}
	stopW1 := streamWorker("trueopen1w1", sni1, len(hello1))
	defer stopW1()
	stopW2 := streamWorker("trueopen1w2", sni2, len(hello2))
	defer stopW2()

	// 1. Worker 1 hits its 4096-byte daily cap and is auto-disconnected mid-stream.
	c1, err := pubLn.dialFrom("203.0.113.10", 55001)
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c1.Write(hello1)
	got1, _ := io.ReadAll(c1)
	_ = c1.Close()
	if len(got1) >= len(bigPayload) {
		t.Fatalf("worker 1 was not auto-disconnected on daily quota: received %d bytes", len(got1))
	}

	// Subsequent connection to Worker 1 is refused immediately.
	c1Again, _ := pubLn.dialFrom("203.0.113.11", 55002)
	_ = c1Again.SetDeadline(time.Now().Add(1 * time.Second))
	_, _ = c1Again.Write(hello1)
	got1Again, _ := io.ReadAll(c1Again)
	_ = c1Again.Close()
	if len(got1Again) != 0 {
		t.Fatalf("worker 1 accepted new stream after exceeding daily quota: got %d bytes", len(got1Again))
	}

	// 2. Worker 2 can still transfer until the 7000-byte GLOBAL daily cap trips.
	c2, _ := pubLn.dialFrom("203.0.113.12", 55003)
	_ = c2.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c2.Write(hello2)
	got2, _ := io.ReadAll(c2)
	_ = c2.Close()
	if len(got2) == 0 || len(got2) >= len(bigPayload) {
		t.Fatalf("worker 2 expected partial transfer then global auto-disconnect, got %d bytes", len(got2))
	}

	// 3. Advance clock past UTC midnight (+15m -> 2027-01-01 00:05 UTC): quotas reset!
	advance(15 * time.Minute)
	c1NextDay, _ := pubLn.dialFrom("203.0.113.13", 55004)
	_ = c1NextDay.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c1NextDay.Write(hello1)
	gotNextDay, _ := io.ReadAll(c1NextDay)
	_ = c1NextDay.Close()
	if len(gotNextDay) == 0 {
		t.Fatal("worker 1 still blocked after UTC day rollover")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		logMu.Lock()
		logs := logBuf.String()
		logMu.Unlock()
		if strings.Contains(logs, "public_worker_daily_quota") && strings.Contains(logs, "public_global_daily_quota") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	t.Fatalf("expected both public_worker_daily_quota and public_global_daily_quota in audit/alarm logs:\n%s", logs)
}

func TestPerWorkerBandwidthThrottle(t *testing.T) {
	relayCert, relayPin := makeSelfSignedCert(t, "relay.example.com")
	tok := "super-secret-relay-token-0123456789"
	sni := "w-3333333333333333.relay.example.com"
	hello := buildFakeClientHello(sni)
	payload := bytes.Repeat([]byte("B"), 96*1024) // 96 KiB

	_, pubLn, ctlRaw, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:             relayCert,
		AuthMode:               AuthModeToken,
		Token:                  []byte(tok),
		RelayDomain:            "relay.example.com",
		PublicConnRatePerIP:    -1,
		ControlConnRatePerIP:   -1,
		MaxWorkerBytesPerSec:   64 * 1024, // 64 KiB/s (burst 32 KiB -> 96 KiB takes ~1.0s)
		MaxDailyBytesPerWorker: -1,
		MaxDailyBytesGlobal:    -1,
	})
	defer stop()

	stopW := startPipeTokenWorker(t, ctlRaw, relayPin, "192.0.2.40", "trueopen1bw", sni, tok, func(c net.Conn) {
		defer c.Close()
		buf := make([]byte, len(hello))
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		_, _ = c.Write(payload)
	})
	defer stopW()

	start := time.Now()
	c, err := pubLn.dialFrom("203.0.113.20", 56001)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(hello); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	_, err = io.ReadFull(c, got)
	_ = c.Close()
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %d bytes, want %d", len(got), len(payload))
	}
	if elapsed < 600*time.Millisecond {
		t.Fatalf("96 KiB at 64 KiB/s completed too fast (%v); bandwidth limiter did not pace stream", elapsed)
	}
}

func TestDynamicBlocklistDisconnectsActiveControlAndDataStreams(t *testing.T) {
	chainID := "trueopen-testnet-2"
	operator := "trueopen1sxpus493lvtkrfceu3axf9pcw6xezzukka9d95"
	sni := DeterministicSNIPrefix(chainID, operator) + ".relay.example.com"
	relayCert, relayPin := makeSelfSignedCert(t, "relay.example.com")
	pub, sign := makeSecpSigner(t)
	hello := buildFakeClientHello(sni)

	var lookups atomic.Int64
	var logBuf bytes.Buffer
	var logMu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{mu: &logMu, w: &logBuf}, nil))

	srv, pubLn, ctlRaw, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:           relayCert,
		AuthMode:             AuthModeServiceKey,
		ChainID:              chainID,
		RelayDomain:          "relay.example.com",
		PublicConnRatePerIP:  -1,
		ControlConnRatePerIP: -1,
		MaxWorkerBytesPerSec: -1,
		Logger:               logger,
		LookupKey: func(_ context.Context, op string) (ServiceKeyRecord, error) {
			lookups.Add(1)
			return ServiceKeyRecord{PubKey: pub, AuthNonce: 5, Active: true}, nil
		},
	})
	defer stop()

	// Register worker via service_key over ctlRaw.
	ctlConnRaw, err := ctlRaw.dialFrom("192.0.2.50", 41000)
	if err != nil {
		t.Fatal(err)
	}
	ctlTLS := tls.Client(ctlConnRaw, pinnedControlTLS(relayPin))
	if err := ctlTLS.Handshake(); err != nil {
		t.Fatal(err)
	}
	br := newBufReader(ctlTLS)
	_ = writeControlMsg(ctlTLS, controlMsg{
		Op:       "register_init",
		ChainID:  chainID,
		Operator: operator,
		SNIHost:  sni,
		AuthMode: AuthModeServiceKey,
	})
	ch, _ := readControlMsg(br)
	var nonce [32]byte
	nb, _ := hex.DecodeString(ch.Nonce)
	copy(nonce[:], nb)
	digest := ChallengeDigest(chainID, ch.RelayID, operator, sni, nonce, ch.ExpiresUnix)
	sig, _ := sign(context.Background(), digest)
	_ = writeControlMsg(ctlTLS, controlMsg{
		Op:        "register_auth",
		Nonce:     ch.Nonce,
		AuthNonce: 5,
		Signature: hex.EncodeToString(sig),
	})
	if reg, err := readControlMsg(br); err != nil || reg.Op != "registered" {
		t.Fatalf("register: %+v err=%v", reg, err)
	}

	controlClosed := make(chan struct{})
	go func() {
		defer close(controlClosed)
		for {
			m, err := readControlMsg(br)
			if err != nil {
				return
			}
			if m.Op == "accept" {
				go func(cid string) {
					dRaw, _ := ctlRaw.dialFrom("192.0.2.50", 41001)
					dTLS := tls.Client(dRaw, pinnedControlTLS(relayPin))
					if err := dTLS.Handshake(); err != nil {
						return
					}
					dbr := newBufReader(dTLS)
					_ = writeControlMsg(dTLS, controlMsg{Op: "claim", ConnID: cid, SNIHost: sni})
					if ack, err := readControlMsg(dbr); err != nil || ack.Op != "ok" {
						return
					}
					buf := make([]byte, len(hello))
					_, _ = io.ReadFull(&prefixConn{Conn: dTLS, br: dbr}, buf)
					_, _ = dTLS.Write([]byte("HOLD"))
					_, _ = io.Copy(io.Discard, dTLS)
					_ = dTLS.Close()
				}(m.ConnID)
			}
		}
	}()

	// Open an active proxied data stream.
	pubConn, err := pubLn.dialFrom("203.0.113.50", 57001)
	if err != nil {
		t.Fatal(err)
	}
	defer pubConn.Close()
	_ = pubConn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = pubConn.Write(hello)
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(pubConn, hdr); err != nil || string(hdr) != "HOLD" {
		t.Fatalf("stream setup: %q err=%v", string(hdr), err)
	}

	// Block the operator dynamically: both control session and live stream must drop immediately.
	kicked := srv.SetBlockedOperators([]string{operator})
	if kicked < 2 {
		t.Fatalf("SetBlockedOperators kicked = %d, want >= 2 (control + active stream)", kicked)
	}
	select {
	case <-controlClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked worker control session did not close")
	}
	var b [1]byte
	if _, err := pubConn.Read(b[:]); err == nil {
		t.Fatal("active data stream was not closed when operator was blocked")
	}

	// Blocked operator attempting to re-register is rejected BEFORE LookupKey.
	lookupsBefore := lookups.Load()
	r2, _ := ctlRaw.dialFrom("192.0.2.50", 41002)
	defer r2.Close()
	r2TLS := tls.Client(r2, pinnedControlTLS(relayPin))
	_ = r2TLS.Handshake()
	_ = writeControlMsg(r2TLS, controlMsg{
		Op: "register_init", ChainID: chainID, Operator: operator, SNIHost: sni, AuthMode: AuthModeServiceKey,
	})
	rej, _ := readControlMsg(newBufReader(r2TLS))
	if rej.Op != "error" || !strings.Contains(rej.Error, "blocked") {
		t.Fatalf("blocked re-register expected blocked error, got %+v", rej)
	}
	if lookups.Load() != lookupsBefore {
		t.Fatal("blocked operator triggered ABCI LookupKey")
	}

	// ReadBlocklistFile parses comments and blanks properly.
	bf := filepath.Join(t.TempDir(), "blocked.txt")
	if err := os.WriteFile(bf, []byte("# comment\n\n  "+operator+" # inline note\nw-abcd.relay.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := ReadBlocklistFile(bf)
	if err != nil || len(entries) != 2 || entries[0] != operator || entries[1] != "w-abcd.relay.example.com" {
		t.Fatalf("ReadBlocklistFile = %v err=%v", entries, err)
	}

	// Audit log contains operator_blocked close_reason.
	time.Sleep(50 * time.Millisecond)
	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(logs, `"close_reason":"operator_blocked"`) {
		t.Fatalf("audit log missing operator_blocked:\n%s", logs)
	}
}

func TestAuditLogEmitsStructuredConnectionFields(t *testing.T) {
	relayCert, relayPin := makeSelfSignedCert(t, "relay.example.com")
	tok := "super-secret-relay-token-0123456789"
	sni := "w-4444444444444444.relay.example.com"
	hello := buildFakeClientHello(sni)

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{mu: &logMu, w: &logBuf}, nil))

	_, pubLn, ctlRaw, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:           relayCert,
		AuthMode:             AuthModeToken,
		Token:                []byte(tok),
		RelayDomain:          "relay.example.com",
		ReservedBuilderIPs:   []string{"198.51.100.88"},
		PublicConnRatePerIP:  -1,
		ControlConnRatePerIP: -1,
		MaxWorkerBytesPerSec: -1,
		Logger:               logger,
	})
	defer stop()

	stopW := startPipeTokenWorker(t, ctlRaw, relayPin, "192.0.2.60", "trueopen1auditop", sni, tok, func(c net.Conn) {
		defer c.Close()
		buf := make([]byte, len(hello))
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		_, _ = c.Write([]byte("audit-reply-bytes"))
	})
	defer stopW()

	c, err := pubLn.dialFrom("198.51.100.88", 58001)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write(hello)
	reply := make([]byte, len("audit-reply-bytes"))
	_, _ = io.ReadFull(c, reply)
	_ = c.Close()
	if string(reply) != "audit-reply-bytes" {
		t.Fatalf("reply = %q", string(reply))
	}

	// Wait briefly for server goroutine defer to flush audit log line.
	deadline := time.Now().Add(2 * time.Second)
	var rec map[string]any
	for time.Now().Before(deadline) {
		logMu.Lock()
		lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
		logMu.Unlock()
		for _, line := range lines {
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) == nil && m["msg"] == "relay connection closed" {
				rec = m
				break
			}
		}
		if rec != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if rec == nil {
		t.Fatalf("audit log record not emitted:\n%s", logBuf.String())
	}
	if rec["operator"] != "trueopen1auditop" || rec["sni_host"] != sni || rec["remote_ip"] != "198.51.100.88" {
		t.Fatalf("unexpected identity fields: %+v", rec)
	}
	if rec["is_builder"] != true || rec["close_reason"] != "eof" {
		t.Fatalf("unexpected builder/reason fields: %+v", rec)
	}
	if int(rec["bytes_to_worker"].(float64)) != len(hello) {
		t.Fatalf("bytes_to_worker = %v, want %d", rec["bytes_to_worker"], len(hello))
	}
	if int(rec["bytes_to_client"].(float64)) != len("audit-reply-bytes") {
		t.Fatalf("bytes_to_client = %v, want %d", rec["bytes_to_client"], len("audit-reply-bytes"))
	}
	if _, ok := rec["duration_ms"].(float64); !ok {
		t.Fatalf("duration_ms missing: %+v", rec)
	}
}

func TestMemoryFootprintUnder2048ConcurrentStreams(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 2048-stream memory check in short mode")
	}
	const (
		numWorkers       = 64
		streamsPerWorker = 32
		totalStreams     = numWorkers * streamsPerWorker // 2048
	)
	relayCert, relayPin := makeSelfSignedCert(t, "relay.example.com")
	tok := "super-secret-relay-token-0123456789"

	_, pubLn, ctlRaw, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:                 relayCert,
		AuthMode:                   AuthModeToken,
		Token:                      []byte(tok),
		RelayDomain:                "relay.example.com",
		MaxWorkers:                 512,
		MaxConnsPerWorker:          64,
		MaxPendingClaimsPerWorker:  64,
		MaxTotalConns:              2048,
		MaxControlConns:            4096,
		MaxConnsPerIPPerWorker:     -1,
		MaxPublicConnsPerIP:        -1,
		MaxPublicPreHandshakePerIP: -1,
		PublicConnRatePerIP:        -1,
		MaxUnauthControlConnsPerIP: -1,
		ControlConnRatePerIP:       -1,
		MaxWorkerBytesPerSec:       -1,
		Logger:                     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	defer stop()

	holdCh := make(chan struct{})
	defer close(holdCh)

	snis := make([]string, numWorkers)
	hellos := make([][]byte, numWorkers)
	for i := 0; i < numWorkers; i++ {
		sni := fmt.Sprintf("w-%016x.relay.example.com", 0x1000+i)
		snis[i] = sni
		hellos[i] = buildFakeClientHello(sni)
		hLen := len(hellos[i])
		stopW := startPipeTokenWorker(t, ctlRaw, relayPin, fmt.Sprintf("192.0.2.%d", (i%200)+1),
			fmt.Sprintf("trueopen1memw%03d", i), sni, tok, func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, hLen)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				_, _ = c.Write([]byte("OK"))
				<-holdCh
			})
		defer stopW()
	}

	conns := make([]net.Conn, totalStreams)
	var wg sync.WaitGroup
	sem := make(chan struct{}, 128)
	var failed atomic.Int64
	for w := 0; w < numWorkers; w++ {
		for s := 0; s < streamsPerWorker; s++ {
			idx := w*streamsPerWorker + s
			wg.Add(1)
			sem <- struct{}{}
			go func(wi, idx int) {
				defer wg.Done()
				defer func() { <-sem }()
				c, err := pubLn.dialFrom(fmt.Sprintf("203.0.113.%d", (idx%250)+1), 30000+(idx%20000))
				if err != nil {
					failed.Add(1)
					return
				}
				_ = c.SetDeadline(time.Now().Add(15 * time.Second))
				if _, err := c.Write(hellos[wi]); err != nil {
					_ = c.Close()
					failed.Add(1)
					return
				}
				ack := make([]byte, 2)
				if _, err := io.ReadFull(c, ack); err != nil || string(ack) != "OK" {
					_ = c.Close()
					failed.Add(1)
					return
				}
				_ = c.SetDeadline(time.Time{})
				conns[idx] = c
			}(w, idx)
		}
	}
	wg.Wait()
	defer func() {
		for _, c := range conns {
			if c != nil {
				_ = c.Close()
			}
		}
	}()
	if f := failed.Load(); f != 0 {
		t.Fatalf("%d of %d concurrent streams failed to establish", f, totalStreams)
	}

	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	vmRSSKiB := readVmRSSKiB()
	t.Logf("2048 concurrent streams active: HeapAlloc=%.1f MiB HeapInuse=%.1f MiB Sys=%.1f MiB VmRSS=%.1f MiB NumGoroutine=%d",
		float64(ms.HeapAlloc)/(1<<20), float64(ms.HeapInuse)/(1<<20), float64(ms.Sys)/(1<<20),
		float64(vmRSSKiB)/1024.0, runtime.NumGoroutine())

	// Note: this process hosts BOTH the relay server AND all 2048 simulated
	// worker+client endpoints; even combined, HeapInuse must stay well below 768 MiB.
	if ms.HeapInuse > 768<<20 {
		t.Fatalf("HeapInuse %.1f MiB exceeded 768 MiB budget at 2048 concurrent streams", float64(ms.HeapInuse)/(1<<20))
	}
}

func readVmRSSKiB() int64 {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				v, _ := strconv.ParseInt(fields[1], 10, 64)
				return v
			}
		}
	}
	return 0
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func fetchPipeBytes(pub *pipeListener, ip string, port int, hello []byte, n int) int {
	c, err := pub.dialFrom(ip, port)
	if err != nil {
		return -1
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(hello); err != nil {
		return 0
	}
	b := make([]byte, n)
	got, _ := io.ReadFull(c, b)
	return got
}

// Must-Fix #1: Exhausting non-builder per-worker, global, or per-IP daily byte
// caps disconnects ONLY non-builder streams and NEVER cuts off Builders.
func TestPublicQuotaExhaustionNeverDisconnectsBuilders(t *testing.T) {
	const tok = "super-secret-relay-token-0123456789"
	for _, tc := range []struct {
		name          string
		workerTotal   int64
		globalTotal   int64
		perPublicIP   int64
		otherPublicOK bool
	}{
		{"worker_public_cap", 64 << 10, 1 << 30, -1, false},
		{"global_public_cap", 1 << 30, 64 << 10, -1, false},
		{"per_public_ip_cap", 1 << 30, 1 << 30, 32 << 10, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, pin := makeSelfSignedCert(t, "relay.example.com")
			s1, s2 := "w-1111111111111111.relay.example.com", "w-2222222222222222.relay.example.com"
			h1, h2 := buildFakeClientHello(s1), buildFakeClientHello(s2)

			_, pub, ctl, stop := startPipeRelay(t, ServerConfig{
				ControlTLS:               cert,
				AuthMode:                 AuthModeToken,
				Token:                    []byte(tok),
				RelayDomain:              "relay.example.com",
				MaxWorkerBytesPerSec:     -1,
				MaxDailyBytesPerWorker:   tc.workerTotal,
				MaxDailyBytesGlobal:      tc.globalTotal,
				MaxDailyBytesPerPublicIP: tc.perPublicIP,
				ReservedBuilderIPs:       []string{"198.51.100.7"},
				Logger:                   slog.New(slog.NewTextHandler(io.Discard, nil)),
			})
			defer stop()

			serve := func(l int) func(net.Conn) {
				return func(c net.Conn) {
					defer c.Close()
					_, _ = io.ReadFull(c, make([]byte, l))
					_, _ = c.Write(bytes.Repeat([]byte("k"), 512))
					_, _ = io.Copy(io.Discard, c)
				}
			}
			d1 := startPipeTokenWorker(t, ctl, pin, "192.0.2.1", "trueopen1a", s1, tok, serve(len(h1)))
			defer d1()
			d2 := startPipeTokenWorker(t, ctl, pin, "192.0.2.2", "trueopen1b", s2, tok, serve(len(h2)))
			defer d2()

			if got := fetchPipeBytes(pub, "198.51.100.7", 1, h1, 512); got != 512 {
				t.Fatalf("builder before attack = %d, want 512", got)
			}

			// Attacker IP pumps > 64 KiB into worker 1 until auto-disconnected.
			c, _ := pub.dialFrom("203.0.113.9", 2)
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = c.Write(h1)
			go io.Copy(io.Discard, c)
			for i := 0; i < 80; i++ {
				if _, err := c.Write(make([]byte, 1024)); err != nil {
					break
				}
			}
			_ = c.Close()
			time.Sleep(50 * time.Millisecond)

			// Same attacker IP must now be rejected.
			if got := fetchPipeBytes(pub, "203.0.113.9", 3, h1, 512); got != 0 {
				t.Fatalf("attacker IP still served %d bytes after burning quota", got)
			}
			// Under per-IP cap, a different honest public IP still works; under worker/global public cap it is rejected.
			otherPub := fetchPipeBytes(pub, "203.0.113.10", 4, h1, 512)
			if tc.otherPublicOK && otherPub != 512 {
				t.Fatalf("distinct public IP blocked by attacker per-IP cap: got %d, want 512", otherPub)
			}
			if !tc.otherPublicOK && otherPub != 0 {
				t.Fatalf("public IP bypassed exhausted worker/global public cap: got %d, want 0", otherPub)
			}

			// CRITICAL: Builder MUST still fetch full 512 bytes from BOTH workers.
			if got := fetchPipeBytes(pub, "198.51.100.7", 5, h1, 512); got != 512 {
				t.Fatalf("Builder cut off on same worker after public quota exhaustion: got %d, want 512", got)
			}
			if got := fetchPipeBytes(pub, "198.51.100.7", 6, h2, 512); got != 512 {
				t.Fatalf("Builder cut off on other worker after public quota exhaustion: got %d, want 512", got)
			}
		})
	}
}

// Must-Fix #2: Builder has an isolated per-worker bandwidth bucket so 12 external
// IPs x 4 streams saturating the public bucket cannot starve Builder throughput.
func TestBuilderBandwidthIsolatedFromPublicSaturation(t *testing.T) {
	const tok = "super-secret-relay-token-0123456789"
	cert, pin := makeSelfSignedCert(t, "relay.example.com")
	s1 := "w-1111111111111111.relay.example.com"
	h := buildFakeClientHello(s1)

	_, pub, ctl, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:                  cert,
		AuthMode:                    AuthModeToken,
		Token:                       []byte(tok),
		RelayDomain:                 "relay.example.com",
		MaxWorkerBytesPerSec:        4 << 20,
		MaxWorkerBuilderBytesPerSec: 4 << 20,
		MaxDailyBytesPerWorker:      -1,
		MaxDailyBytesGlobal:         -1,
		MaxDailyBytesPerPublicIP:    -1,
		ReservedBuilderIPs:          []string{"198.51.100.7"},
		Logger:                      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	defer stop()

	d := startPipeTokenWorker(t, ctl, pin, "192.0.2.1", "trueopen1a", s1, tok, func(c net.Conn) {
		defer c.Close()
		_, _ = io.ReadFull(c, make([]byte, len(h)))
		b := make([]byte, 32<<10)
		for {
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	})
	defer d()

	// 12 attacker IPs x 4 streams = 48 saturated external streams.
	var cs []net.Conn
	for i := 0; i < 12; i++ {
		for j := 0; j < 4; j++ {
			c, _ := pub.dialFrom(fmt.Sprintf("203.0.113.%d", i+1), 100+j)
			cs = append(cs, c)
			go func(conn net.Conn) {
				_, _ = conn.Write(h)
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}
	defer func() {
		for _, c := range cs {
			_ = c.Close()
		}
	}()
	time.Sleep(300 * time.Millisecond)

	// Measure Builder throughput for 2s under full public saturation.
	bc, err := pub.dialFrom("198.51.100.7", 9)
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Close()
	_, _ = bc.Write(h)
	_ = bc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _ := io.Copy(io.Discard, bc)
	kibPerSec := n / 2 / 1024
	t.Logf("Builder throughput under 48 saturated public streams: %d KiB/s (limit 4096 KiB/s)", kibPerSec)
	if kibPerSec < 2500 {
		t.Fatalf("Builder starved by public load: %d KiB/s, want >= 2500 KiB/s", kibPerSec)
	}
}

// Must-Fix #3: NAT source IPs with already-registered worker control sessions
// scale their pre-handshake control cap & burst to (workers * MaxConnsPerWorker)
// so 1x40 and 4x12 claim bursts with 100ms TLS handshakes all succeed.
func TestNATClaimBurstScalesWithRegisteredWorkers(t *testing.T) {
	const tok = "super-secret-relay-token-0123456789"
	for _, tc := range [][2]int{{1, 40}, {4, 12}} {
		t.Run(fmt.Sprintf("workers=%d_each=%d", tc[0], tc[1]), func(t *testing.T) {
			cert, pin := makeSelfSignedCert(t, "relay.example.com")
			_, pub, ctl, stop := startPipeRelay(t, ServerConfig{
				ControlTLS:         cert,
				AuthMode:           AuthModeToken,
				Token:              []byte(tok),
				RelayDomain:        "relay.example.com",
				ReservedBuilderIPs: []string{"198.51.100.7"},
				Logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
			})
			defer stop()

			var hellos [][]byte
			for w := 0; w < tc[0]; w++ {
				sni := fmt.Sprintf("w-%016x.relay.example.com", w+1)
				h := buildFakeClientHello(sni)
				hellos = append(hellos, h)

				raw, _ := ctl.dialFrom("192.0.2.1", 1)
				tc1 := tls.Client(raw, pinnedControlTLS(pin))
				br := newBufReader(tc1)
				_ = writeControlMsg(tc1, controlMsg{
					Op: "register_init", AuthMode: AuthModeToken, Operator: fmt.Sprintf("trueopen1w%d", w), SNIHost: sni,
				})
				_, _ = readControlMsg(br)
				_ = writeControlMsg(tc1, controlMsg{Op: "register_auth", Token: tok})
				if m, err := readControlMsg(br); err != nil || m.Op != "registered" {
					t.Fatalf("register worker %d: %+v err=%v", w, m, err)
				}
				go func(br *bufioReader, sni string, hLen int) {
					for {
						m, err := readControlMsg(br)
						if err != nil {
							return
						}
						if m.Op != "accept" {
							continue
						}
						go func(connID string) {
							r, err := ctl.dialFrom("192.0.2.1", 2)
							if err != nil {
								return
							}
							time.Sleep(100 * time.Millisecond)
							d := tls.Client(r, pinnedControlTLS(pin))
							if d.Handshake() != nil {
								_ = r.Close()
								return
							}
							_ = writeControlMsg(d, controlMsg{Op: "claim", ConnID: connID, SNIHost: sni})
							if a, err := readControlMsg(newBufReader(d)); err != nil || a.Op != "ok" {
								_ = d.Close()
								return
							}
							_, _ = io.ReadFull(d, make([]byte, hLen))
							_, _ = d.Write([]byte("OK"))
							_, _ = io.Copy(io.Discard, d)
							_ = d.Close()
						}(m.ConnID)
					}
				}(br, sni, len(h))
			}

			var ok atomic.Int64
			var wg sync.WaitGroup
			for w := range hellos {
				for i := 0; i < tc[1]; i++ {
					wg.Add(1)
					go func(wi, idx int) {
						defer wg.Done()
						if fetchPipeBytes(pub, "198.51.100.7", 1000+idx, hellos[wi], 2) == 2 {
							ok.Add(1)
						}
					}(w, i)
				}
			}
			wg.Wait()
			want := int64(tc[0] * tc[1])
			if got := ok.Load(); got != want {
				t.Fatalf("NAT burst served %d/%d streams", got, want)
			}
		})
	}
}

// Polish #1 & #2: Verified known workers bypass global ABCI lookup starvation
// while still checking live on-chain status; transient RPC errors use the short
// 3s negative TTL whereas confirmed inactive keys use the 30s TTL.
func TestKnownWorkerBypassesGlobalLookupStarvationAndShortErrorNegCache(t *testing.T) {
	chainID := "trueopen-testnet-2"
	cert, pin := makeSelfSignedCert(t, "relay.example.com")
	pubKey, sign := makeSecpSigner(t)
	realOp := "trueopen1realnode00000000000000000000000000000"
	blipOp := "trueopen1blipnode00000000000000000000000000000"
	inactOp := "trueopen1inactnod00000000000000000000000000000"

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var blipErr atomic.Bool
	blipErr.Store(true)
	var realLookups, blipLookups, inactLookups atomic.Int64

	_, _, ctl, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:                  cert,
		AuthMode:                    AuthModeServiceKey,
		ChainID:                     chainID,
		RelayDomain:                 "relay.example.com",
		ControlConnRatePerIP:        -1,
		LookupRatePerIP:             100,
		LookupBurstPerIP:            100,
		LookupRateGlobal:            0.01,
		LookupBurstGlobal:           4,
		LookupNegativeCacheTTL:      30 * time.Second,
		LookupErrorNegativeCacheTTL: 3 * time.Second,
		Now:                         nowFn,
		Logger:                      slog.New(slog.NewTextHandler(io.Discard, nil)),
		LookupKey: func(_ context.Context, op string) (ServiceKeyRecord, error) {
			switch op {
			case realOp:
				realLookups.Add(1)
				return ServiceKeyRecord{PubKey: pubKey, AuthNonce: 1, Active: true}, nil
			case blipOp:
				blipLookups.Add(1)
				if blipErr.Load() {
					return ServiceKeyRecord{}, errors.New("rpc timeout")
				}
				return ServiceKeyRecord{PubKey: pubKey, AuthNonce: 1, Active: true}, nil
			case inactOp:
				inactLookups.Add(1)
				return ServiceKeyRecord{PubKey: pubKey, AuthNonce: 1, Active: false}, nil
			default:
				return ServiceKeyRecord{}, errors.New("not found")
			}
		},
	})
	defer stop()

	reg := func(ip, op string, good bool) controlMsg {
		raw, err := ctl.dialFrom(ip, 1)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer raw.Close()
		c := tls.Client(raw, pinnedControlTLS(pin))
		br := newBufReader(c)
		sni := DeterministicSNIPrefix(chainID, op) + ".relay.example.com"
		_ = writeControlMsg(c, controlMsg{Op: "register_init", AuthMode: AuthModeServiceKey, ChainID: chainID, Operator: op, SNIHost: sni})
		ch, err := readControlMsg(br)
		if err != nil || ch.Op != "challenge" {
			t.Fatalf("challenge: %+v err=%v", ch, err)
		}
		sig := make([]byte, 64)
		if good {
			var nonce [32]byte
			nb, _ := hex.DecodeString(ch.Nonce)
			copy(nonce[:], nb)
			dg := ChallengeDigest(chainID, ch.RelayID, op, sni, nonce, ch.ExpiresUnix)
			sig, _ = sign(context.Background(), dg)
		}
		_ = writeControlMsg(c, controlMsg{Op: "register_auth", Nonce: ch.Nonce, AuthNonce: 1, Signature: hex.EncodeToString(sig)})
		m, err := readControlMsg(br)
		if err != nil {
			t.Fatalf("response: %v", err)
		}
		return m
	}

	// 1. Real worker registers once so its verified ACTIVE pubkey is remembered.
	if m := reg("192.0.2.1", realOp, true); m.Op != "registered" {
		t.Fatalf("initial register failed: %+v", m)
	}

	// 2. Junk IPs drain the entire global lookup burst (4).
	for i := 0; i < 6; i++ {
		_ = reg(fmt.Sprintf("203.0.113.%d", i+1), fmt.Sprintf("trueopen1junk%031d", i), false)
	}
	// Verify an unknown caller IS rate-limited by the empty global bucket.
	if m := reg("203.0.113.99", "trueopen1junk9900000000000000000000000000000", false); !strings.Contains(m.Error, "rate limited") {
		t.Fatalf("expected unknown caller to hit global lookup rate limit, got %+v", m)
	}

	// 3. Known real worker re-registers 10 times under global starvation: ALL 10
	// must succeed AND still invoke LookupKey on every attempt.
	beforeReal := realLookups.Load()
	for i := 0; i < 10; i++ {
		if m := reg("192.0.2.1", realOp, true); m.Op != "registered" {
			t.Fatalf("known worker try %d starved under global flood: %+v", i+1, m)
		}
	}
	if got := realLookups.Load() - beforeReal; got != 10 {
		t.Fatalf("known worker bypassed LookupKey: lookups=%d, want 10", got)
	}

	// 4. Short 3s error TTL vs 30s inactive-key TTL.
	advance(1000 * time.Second) // refill global bucket
	_ = reg("192.0.2.2", blipOp, true)
	_ = reg("192.0.2.3", inactOp, true)
	if blipLookups.Load() != 1 || inactLookups.Load() != 1 {
		t.Fatalf("initial lookups: blip=%d inact=%d", blipLookups.Load(), inactLookups.Load())
	}

	// After 4s (> 3s error TTL, < 30s inactive TTL): blipOp recovers, inactOp stays cached.
	blipErr.Store(false)
	advance(4 * time.Second)
	if m := reg("192.0.2.2", blipOp, true); m.Op != "registered" {
		t.Fatalf("transient RPC error should clear after 4s (> 3s TTL), got %+v", m)
	}
	if m := reg("192.0.2.3", inactOp, true); !strings.Contains(m.Error, "recently failed") || inactLookups.Load() != 1 {
		t.Fatalf("confirmed inactive key should stay negatively cached at 4s: resp=%+v lookups=%d", m, inactLookups.Load())
	}
}

// Polish #3, #4, #5: IPv6 /64 bucketing, startup warning when no
// ReservedBuilderIPs configured, and periodic aggregated rejection summary log.
func TestIPv6Prefix64BucketingAndRejectionSummaryLog(t *testing.T) {
	const tok = "super-secret-relay-token-0123456789"
	cert, pin := makeSelfSignedCert(t, "relay.example.com")
	sni := "w-5555555555555555.relay.example.com"
	hello := buildFakeClientHello(sni)

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{mu: &logMu, w: &logBuf}, nil))

	_, pub, ctl, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:               cert,
		AuthMode:                 AuthModeToken,
		Token:                    []byte(tok),
		RelayDomain:              "relay.example.com",
		MaxConnsPerIPPerWorker:   1,
		PublicConnRatePerIP:      -1,
		ControlConnRatePerIP:     -1,
		MaxWorkerBytesPerSec:     -1,
		RejectionSummaryInterval: 40 * time.Millisecond,
		Logger:                   logger,
	})
	defer stop()

	holdCh := make(chan struct{})
	defer close(holdCh)
	stopW := startPipeTokenWorker(t, ctl, pin, "192.0.2.70", "trueopen1v6", sni, tok, func(c net.Conn) {
		defer c.Close()
		_, _ = io.ReadFull(c, make([]byte, len(hello)))
		_, _ = c.Write([]byte("OK"))
		<-holdCh
	})
	defer stopW()

	// Open 1 live stream from 2001:db8:abcd:1::1; a 2nd stream from a DIFFERENT
	// host in the SAME /64 (2001:db8:abcd:1::99) must be rejected by MaxConnsPerIPPerWorker=1.
	c1, err := pub.dialFrom("2001:db8:abcd:1::1", 50001)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	_, _ = c1.Write(hello)
	ack := make([]byte, 2)
	if _, err := io.ReadFull(c1, ack); err != nil || string(ack) != "OK" {
		t.Fatalf("first IPv6 stream failed: %q err=%v", string(ack), err)
	}

	if got := fetchPipeBytes(pub, "2001:db8:abcd:1::99", 50002, hello, 2); got != 0 {
		t.Fatalf("same IPv6 /64 host bypassed MaxConnsPerIPPerWorker=1: got %d", got)
	}

	// A host in a DIFFERENT /64 (2001:db8:abcd:2::1) must still succeed.
	if got := fetchPipeBytes(pub, "2001:db8:abcd:2::1", 50003, hello, 2); got != 2 {
		t.Fatalf("different IPv6 /64 host unexpectedly blocked: got %d", got)
	}

	// Verify startup warning (empty ReservedBuilderIPs) AND aggregated rejection summary log.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		logMu.Lock()
		logs := logBuf.String()
		logMu.Unlock()
		if strings.Contains(logs, "without reserved_builder_ips") &&
			strings.Contains(logs, "relay rejection summary") &&
			strings.Contains(logs, "public_ip_worker_cap") {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	t.Fatalf("missing startup warning or aggregated rejection summary:\n%s", logs)
}

func TestAllowScaledBurstTopUpBoundedAndNoCycleFarming(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	ip := netip.MustParseAddr("192.0.2.1")

	// 1. Fresh IP calling allowScaled(ip, 2.0, 128) allows exactly 128 and rejects the 129th.
	fresh := newIPRateLimiter(30, 60, clock)
	for i := 0; i < 128; i++ {
		if !fresh.allowScaled(ip, 2.0, 128) {
			t.Fatalf("fresh allowScaled rejected call %d/128", i+1)
		}
	}
	if fresh.allowScaled(ip, 2.0, 128) {
		t.Fatal("fresh allowScaled allowed 129th instant call past burst 128")
	}

	// 2. Pre-existing bucket (1 token consumed at base burst 60) scaling to w=0,1,2,8
	// must allow exactly intendedBurst - 1 across 20,000 instant attempts.
	for _, tc := range []struct {
		workers       int
		scale         float64
		minBurst      int
		intendedBurst int
	}{
		{workers: 0, scale: 1.0, minBurst: 0, intendedBurst: 60},
		{workers: 1, scale: 1.0, minBurst: 64, intendedBurst: 64},
		{workers: 2, scale: 2.0, minBurst: 128, intendedBurst: 128},
		{workers: 8, scale: 8.0, minBurst: 512, intendedBurst: 512},
	} {
		l := newIPRateLimiter(30, 60, clock)
		if !l.allow(ip) {
			t.Fatalf("w=%d initial allow failed", tc.workers)
		}
		allowed := 0
		for i := 0; i < 20000; i++ {
			if l.allowScaled(ip, tc.scale, tc.minBurst) {
				allowed++
			}
		}
		want := tc.intendedBurst - 1
		if allowed != want {
			t.Fatalf("w=%d: instant attempts allowed=%d, want %d (intended burst %d minus 1 initial)", tc.workers, allowed, want, tc.intendedBurst)
		}
	}

	// 3. Register/unregister cycling attack (w=8 -> drain -> w=0 -> w=8 repeated) must farm 0 tokens.
	cycle := newIPRateLimiter(30, 60, clock)
	for i := 0; i < 512; i++ {
		if !cycle.allowScaled(ip, 8.0, 512) {
			t.Fatalf("cycle initial drain rejected at %d", i+1)
		}
	}
	for round := 0; round < 50; round++ {
		if cycle.allowScaled(ip, 1.0, 0) {
			t.Fatalf("cycle round %d allowed token after shrink to w=0", round)
		}
		if cycle.allowScaled(ip, 8.0, 512) {
			t.Fatalf("cycle round %d farmed token on w=0 -> w=8 bounce", round)
		}
	}

	// 4. Shrinking cap clamps remaining tokens immediately down to the new cap.
	shrink := newIPRateLimiter(30, 60, clock)
	if !shrink.allowScaled(ip, 8.0, 512) { // 511 remaining
		t.Fatal("shrink initial call failed")
	}
	allowedAfterShrink := 0
	for i := 0; i < 200; i++ {
		if shrink.allowScaled(ip, 1.0, 64) {
			allowedAfterShrink++
		}
	}
	if allowedAfterShrink != 64 {
		t.Fatalf("shrink allowed %d instant calls, want 64", allowedAfterShrink)
	}
}

func TestOneNATIPCannotExhaustGlobalControlSlots(t *testing.T) {
	cert, pin := makeSelfSignedCert(t, "relay.example.com")
	tok := "super-secret-relay-token-0123456789"
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	_, _, ctl, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:           cert,
		AuthMode:             AuthModeToken,
		Token:                []byte(tok),
		RelayDomain:          "relay.example.com",
		ControlConnRatePerIP: -1, // isolate the 512 per-IP unauth concurrency cap from rate limiting
		Logger:               quiet,
	})
	defer stop()

	// Register 32 workers behind one NAT IP.
	for i := 0; i < 32; i++ {
		defer startPipeTokenWorker(t, ctl, pin, "192.0.2.1", fmt.Sprintf("trueopen1nat%d", i), fmt.Sprintf("w-%016x.relay.example.com", i+1), tok, func(c net.Conn) {
			_ = c.Close()
		})()
	}

	// Flood 2100 idle unauthenticated connections from the same NAT IP (exceeding MaxControlConns=2048).
	// The per-IP hard cap (512) must reject connections past 512 so global
	// MaxControlConns (2048) remains available for other operators.
	var held []net.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	for i := 0; i < 2100; i++ {
		if c, err := ctl.dialFrom("192.0.2.1", 6000+i); err == nil {
			held = append(held, c)
		}
	}
	for len(ctl.ch) > 0 {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(80 * time.Millisecond)

	// Another honest operator from a different IP must still connect and complete TLS handshake.
	raw, err := ctl.dialFrom("192.0.2.77", 7001)
	if err != nil {
		t.Fatalf("other node dial failed: %v", err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
	c := tls.Client(raw, pinnedControlTLS(pin))
	if err := c.Handshake(); err != nil {
		t.Fatalf("other node refused while 32-worker NAT IP flooded idle control conns: %v", err)
	}
}

func TestRotatedKeyEvictsKnownPubKeyEvenOnStaleAuthNonce(t *testing.T) {
	cert, pin := makeSelfSignedCert(t, "relay.example.com")
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	chainID := "trueopen-testnet-2"
	op := "trueopen1rotatenonce00000000000000000000000"
	sni := DeterministicSNIPrefix(chainID, op) + ".relay.example.com"
	pub1, sign1 := makeSecpSigner(t)
	pub2, _ := makeSecpSigner(t)

	var mu sync.Mutex
	curRec := ServiceKeyRecord{PubKey: pub1, AuthNonce: 1, Active: true}

	srv, _, ctl, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:           cert,
		AuthMode:             AuthModeServiceKey,
		ChainID:              chainID,
		RelayDomain:          "relay.example.com",
		ControlConnRatePerIP: -1,
		LookupRatePerIP:      -1,
		LookupRateGlobal:     -1,
		Logger:               quiet,
		LookupKey: func(_ context.Context, _ string) (ServiceKeyRecord, error) {
			mu.Lock()
			defer mu.Unlock()
			return curRec, nil
		},
	})
	defer stop()

	reg := func(authNonce uint64) controlMsg {
		raw, err := ctl.dialFrom("198.51.100.80", 1)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer raw.Close()
		c := tls.Client(raw, pinnedControlTLS(pin))
		br := newBufReader(c)
		_ = writeControlMsg(c, controlMsg{Op: "register_init", AuthMode: AuthModeServiceKey, ChainID: chainID, Operator: op, SNIHost: sni})
		ch, err := readControlMsg(br)
		if err != nil || ch.Op != "challenge" {
			t.Fatalf("challenge: %+v err=%v", ch, err)
		}
		var nonce [32]byte
		nb, _ := hex.DecodeString(ch.Nonce)
		copy(nonce[:], nb)
		dg := ChallengeDigest(chainID, ch.RelayID, op, sni, nonce, ch.ExpiresUnix)
		sig, err := sign1(context.Background(), dg)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		_ = writeControlMsg(c, controlMsg{Op: "register_auth", Nonce: ch.Nonce, AuthNonce: authNonce, Signature: hex.EncodeToString(sig)})
		m, err := readControlMsg(br)
		if err != nil {
			t.Fatalf("response: %v", err)
		}
		return m
	}

	// 1. Successful registration populates knownPubKeys[op] = pub1.
	if resp := reg(1); resp.Op != "registered" {
		t.Fatalf("initial register failed: resp=%+v", resp)
	}
	if _, ok := srv.knownPubKeys.get(op); !ok {
		t.Fatal("expected knownPubKeys to cache pub1 after registration")
	}

	// 2. Rotate on-chain key to (pub2, AuthNonce=2). Stale client retries with (pub1, AuthNonce=1).
	mu.Lock()
	curRec = ServiceKeyRecord{PubKey: pub2, AuthNonce: 2, Active: true}
	mu.Unlock()
	if resp := reg(1); resp.Op != "error" {
		t.Fatalf("expected stale AuthNonce error, got resp=%+v", resp)
	}
	// Stale cached pub1 must be evicted even though rejection happened at AuthNonce check.
	if _, ok := srv.knownPubKeys.get(op); ok {
		t.Fatal("stale knownPubKeys entry was not evicted when key rotated and client sent old AuthNonce")
	}
}

func waitUnauthZero(t *testing.T, srv *Server, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		tot, byIP, noIP := srv.unauthCtlTotal, len(srv.unauthCtlByIP), len(srv.unauthCtlNoIP)
		srv.mu.Unlock()
		if tot == 0 && byIP == 0 && noIP == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	t.Fatalf("unauth control counters did not return to zero: total=%d byIP=%d noIP=%d", srv.unauthCtlTotal, len(srv.unauthCtlByIP), len(srv.unauthCtlNoIP))
}

func TestFairShareUnauthEvictionAllFourAttackMatrices(t *testing.T) {
	cases := []struct {
		name          string
		regIPs        int
		workersPerIP  int
		connsPerRegIP int
		unregIPs      int
		expectEvict   bool
	}{
		{name: "no_attack", regIPs: 0, workersPerIP: 0, connsPerRegIP: 0, unregIPs: 0, expectEvict: false},
		{name: "2_reg_ips_x_8_nodes", regIPs: 2, workersPerIP: 8, connsPerRegIP: 512, unregIPs: 0, expectEvict: true},
		{name: "1_reg_ip_x_4_nodes_plus_48_unreg_ips", regIPs: 1, workersPerIP: 4, connsPerRegIP: 256, unregIPs: 48, expectEvict: true},
		{name: "48_unreg_ips", regIPs: 0, workersPerIP: 0, connsPerRegIP: 0, unregIPs: 48, expectEvict: false},
		{name: "100_unreg_ips", regIPs: 0, workersPerIP: 0, connsPerRegIP: 0, unregIPs: 100, expectEvict: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert, pin := makeSelfSignedCert(t, "relay.example.com")
			tok := "super-secret-relay-token-0123456789"
			srv, pub, ctl, stop := startPipeRelay(t, ServerConfig{
				ControlTLS:           cert,
				AuthMode:             AuthModeToken,
				Token:                []byte(tok),
				RelayDomain:          "relay.example.com",
				ControlConnRatePerIP: -1, // isolate fair-share unauth eviction from runner-speed token-bucket timing
				Logger:               slog.New(slog.NewTextHandler(io.Discard, nil)),
			})
			defer stop()

			for i := 0; i < tc.regIPs; i++ {
				for w := 0; w < tc.workersPerIP; w++ {
					id := i*8 + w + 1
					defer startPipeTokenWorker(t, ctl, pin, fmt.Sprintf("192.0.2.%d", i+1), fmt.Sprintf("trueopen1atk%d", id),
						fmt.Sprintf("w-%016x.relay.example.com", id), tok, func(c net.Conn) { _ = c.Close() })()
				}
			}

			honestSNI := "w-00000000000000aa.relay.example.com"
			hello := buildFakeClientHello(honestSNI)
			defer startPipeTokenWorker(t, ctl, pin, "192.0.2.99", "trueopen1honest", honestSNI, tok, func(c net.Conn) {
				defer c.Close()
				b := make([]byte, len(hello))
				if _, err := io.ReadFull(c, b); err == nil {
					_, _ = c.Write([]byte("PONG"))
				}
			})()

			var held []net.Conn
			closeHeld := func() {
				for _, c := range held {
					_ = c.Close()
				}
				held = nil
			}
			defer closeHeld()

			for i := 0; i < tc.unregIPs; i++ {
				for k := 0; k < 16; k++ {
					if c, err := ctl.dialFrom(fmt.Sprintf("198.51.%d.%d", i/200, i%200+1), 20000+k); err == nil {
						held = append(held, c)
					}
				}
			}
			for i := 0; i < tc.regIPs; i++ {
				for k := 0; k < tc.connsPerRegIP; k++ {
					if c, err := ctl.dialFrom(fmt.Sprintf("192.0.2.%d", i+1), 10000+k); err == nil {
						held = append(held, c)
					}
				}
			}
			for len(ctl.ch) > 0 {
				time.Sleep(5 * time.Millisecond)
			}
			if tc.expectEvict {
				satDeadline := time.Now().Add(3 * time.Second)
				for time.Now().Before(satDeadline) {
					srv.mu.Lock()
					tot := srv.unauthCtlTotal
					srv.mu.Unlock()
					if tot >= srv.cfg.MaxUnauthControlConnsGlobal {
						break
					}
					time.Sleep(5 * time.Millisecond)
				}
			} else {
				time.Sleep(50 * time.Millisecond)
			}

			for r := 0; r < 5; r++ {
				// Use a distinct public client IP per probe so asynchronous server-side
				// teardown of earlier probes cannot race against defaultMaxConnsPerIPPerWorker=4
				// on delivery 5/5 under loaded -race CI runners.
				p, err := pub.dialFrom(fmt.Sprintf("203.0.113.%d", 55+r), 30000+r)
				if err != nil {
					t.Fatalf("public dial %d: %v", r, err)
				}
				_ = p.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err := p.Write(hello); err != nil {
					p.Close()
					t.Fatalf("public write %d: %v", r, err)
				}
				b := make([]byte, 4)
				if _, err := io.ReadFull(p, b); err != nil {
					p.Close()
					t.Fatalf("honest worker delivery %d/5 failed under %s: %v", r+1, tc.name, err)
				}
				p.Close()
				if string(b) != "PONG" {
					t.Fatalf("delivery %d got %q, want PONG", r, b)
				}
			}

			// A brand-new unregistered worker on a fresh IP must also register cleanly.
			newSNI := "w-00000000000000bb.relay.example.com"
			stopNew := startPipeTokenWorker(t, ctl, pin, "203.0.113.200", "trueopen1new", newSNI, tok, func(c net.Conn) {
				_ = c.Close()
			})
			defer stopNew()

			counts, _ := srv.rejections.drain()
			if tc.expectEvict && counts["control_unauth_evicted"] == 0 {
				t.Fatalf("expected control_unauth_evicted under %s, got %v", tc.name, counts)
			}

			closeHeld()
			waitUnauthZero(t, srv, 3*time.Second)
		})
	}
}

func TestFairShareEvictionSustainedReconnectFloodOver10s(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping >10s sustained flood test in short mode")
	}
	cert, pin := makeSelfSignedCert(t, "relay.example.com")
	tok := "super-secret-relay-token-0123456789"
	srv, pub, ctl, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:                  cert,
		AuthMode:                    AuthModeToken,
		Token:                       []byte(tok),
		RelayDomain:                 "relay.example.com",
		MaxControlConns:             2048,
		MaxUnauthControlConnsGlobal: 1024,
		ControlConnRatePerIP:        -1, // stress eviction continuously without rate-limiter assist
		Logger:                      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	defer stop()

	// Seed 2 attacker NAT IPs x 8 registered workers each + 1 honest worker.
	for i := 0; i < 2; i++ {
		for w := 0; w < 8; w++ {
			id := i*8 + w + 1
			defer startPipeTokenWorker(t, ctl, pin, fmt.Sprintf("192.0.2.%d", i+1), fmt.Sprintf("trueopen1sustain%d", id),
				fmt.Sprintf("w-%016x.relay.example.com", id), tok, func(c net.Conn) { _ = c.Close() })()
		}
	}
	honestSNI := "w-00000000000000cc.relay.example.com"
	hello := buildFakeClientHello(honestSNI)
	defer startPipeTokenWorker(t, ctl, pin, "192.0.2.99", "trueopen1honestcc", honestSNI, tok, func(c net.Conn) {
		defer c.Close()
		b := make([]byte, len(hello))
		if _, err := io.ReadFull(c, b); err == nil {
			_, _ = c.Write([]byte("PONG"))
		}
	})()

	// Sustained attacker goroutines: immediately re-dial whenever an idle conn is closed/evicted.
	floodCtx, stopFlood := context.WithCancel(context.Background())
	var floodWG sync.WaitGroup
	var atkMu sync.Mutex
	atkConns := map[net.Conn]struct{}{}
	launchAttacker := func(ip string, port int) {
		floodWG.Add(1)
		go func() {
			defer floodWG.Done()
			buf := make([]byte, 1)
			for floodCtx.Err() == nil {
				c, err := ctl.dialFrom(ip, port)
				if err != nil {
					return
				}
				atkMu.Lock()
				if floodCtx.Err() != nil {
					atkMu.Unlock()
					_ = c.Close()
					return
				}
				atkConns[c] = struct{}{}
				atkMu.Unlock()
				// Block until evicted or timed out, then immediately reconnect.
				_, _ = c.Read(buf)
				atkMu.Lock()
				delete(atkConns, c)
				atkMu.Unlock()
				_ = c.Close()
			}
		}()
	}
	// 2 registered attacker IPs x 300 slots + 40 unregistered IPs x 16 slots = 1240 active attacker loops (> 1024 cap).
	for i := 0; i < 2; i++ {
		ip := fmt.Sprintf("192.0.2.%d", i+1)
		for k := 0; k < 300; k++ {
			launchAttacker(ip, 10000+k)
		}
	}
	for i := 0; i < 40; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i+1)
		for k := 0; k < 16; k++ {
			launchAttacker(ip, 20000+k)
		}
	}
	defer func() {
		stopFlood()
		atkMu.Lock()
		for c := range atkConns {
			_ = c.Close()
		}
		atkMu.Unlock()
		floodWG.Wait()
	}()

	// Wait until global unauth pool reaches full saturation.
	satDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(satDeadline) {
		srv.mu.Lock()
		tot := srv.unauthCtlTotal
		srv.mu.Unlock()
		if tot >= 1024 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Probe continuously for > 10 seconds (11 probes spaced 1s apart).
	start := time.Now()
	for round := 0; round < 11; round++ {
		p, err := pub.dialFrom(fmt.Sprintf("203.0.113.%d", 55+round), 31000+round)
		if err != nil {
			t.Fatalf("round %d public dial: %v", round, err)
		}
		_ = p.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := p.Write(hello); err != nil {
			p.Close()
			t.Fatalf("round %d public write: %v", round, err)
		}
		b := make([]byte, 4)
		if _, err := io.ReadFull(p, b); err != nil {
			p.Close()
			t.Fatalf("round %d honest delivery failed during sustained >10s flood: %v", round, err)
		}
		p.Close()
		if string(b) != "PONG" {
			t.Fatalf("round %d got %q, want PONG", round, b)
		}

		// Every 3rd second, also verify a brand-new unregistered node can register cleanly.
		if round%3 == 0 {
			newSNI := fmt.Sprintf("w-%016x.relay.example.com", 0x9000+round)
			stopNew := startPipeTokenWorker(t, ctl, pin, fmt.Sprintf("203.0.113.%d", 100+round),
				fmt.Sprintf("trueopen1fresh%d", round), newSNI, tok, func(c net.Conn) { _ = c.Close() })
			stopNew()
		}
		if round < 10 {
			time.Sleep(1 * time.Second)
		}
	}
	if elapsed := time.Since(start); elapsed < 10*time.Second {
		t.Fatalf("sustained flood test ran only %v, want >= 10s", elapsed)
	}

	stopFlood()
	atkMu.Lock()
	for c := range atkConns {
		_ = c.Close()
	}
	atkMu.Unlock()
	floodWG.Wait()
	waitUnauthZero(t, srv, 3*time.Second)
}

func TestFairShareEvictionEightHonestWorkersSharedIPNoSelfEviction(t *testing.T) {
	cert, pin := makeSelfSignedCert(t, "relay.example.com")
	tok := "super-secret-relay-token-0123456789"
	srv, pub, ctl, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:                  cert,
		AuthMode:                    AuthModeToken,
		Token:                       []byte(tok),
		RelayDomain:                 "relay.example.com",
		MaxControlConns:             2048,
		MaxUnauthControlConnsGlobal: 1024,
		Logger:                      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	defer stop()

	// 8 honest workers sharing ONE NAT IP (192.0.2.88), each serving multiple concurrent streams.
	const sharedWorkers = 8
	const streamsPerWorker = 3
	snis := make([]string, sharedWorkers)
	hellos := make([][]byte, sharedWorkers)
	for i := 0; i < sharedWorkers; i++ {
		sni := fmt.Sprintf("w-%016x.relay.example.com", 0x8800+i)
		snis[i] = sni
		hellos[i] = buildFakeClientHello(sni)
		hLen := len(hellos[i])
		defer startPipeTokenWorker(t, ctl, pin, "192.0.2.88", fmt.Sprintf("trueopen1nat8w%d", i), sni, tok, func(c net.Conn) {
			defer c.Close()
			b := make([]byte, hLen)
			if _, err := io.ReadFull(c, b); err != nil {
				return
			}
			_, _ = c.Write([]byte("OK8W"))
		})()
	}

	// Fill the 1024 global unauth pool with attackers (1 registered IP x 4 workers + 64 unregistered IPs).
	for w := 0; w < 4; w++ {
		defer startPipeTokenWorker(t, ctl, pin, "192.0.2.1", fmt.Sprintf("trueopen1atk8_%d", w),
			fmt.Sprintf("w-%016x.relay.example.com", 0x100+w), tok, func(c net.Conn) { _ = c.Close() })()
	}
	var held []net.Conn
	closeHeld := func() {
		for _, c := range held {
			_ = c.Close()
		}
		held = nil
	}
	defer closeHeld()
	for i := 0; i < 64; i++ {
		for k := 0; k < 16; k++ {
			if c, err := ctl.dialFrom(fmt.Sprintf("198.51.100.%d", i+1), 20000+k); err == nil {
				held = append(held, c)
			}
		}
	}
	for k := 0; k < 256; k++ {
		if c, err := ctl.dialFrom("192.0.2.1", 10000+k); err == nil {
			held = append(held, c)
		}
	}
	for len(ctl.ch) > 0 {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)

	// Concurrently fire 8 x 3 = 24 streams across all 8 shared-IP workers simultaneously.
	var wg sync.WaitGroup
	var failed atomic.Int64
	for w := 0; w < sharedWorkers; w++ {
		for s := 0; s < streamsPerWorker; s++ {
			wg.Add(1)
			go func(wi, si int) {
				defer wg.Done()
				p, err := pub.dialFrom(fmt.Sprintf("203.0.113.%d", 10+wi), 35000+wi*10+si)
				if err != nil {
					failed.Add(1)
					return
				}
				defer p.Close()
				_ = p.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err := p.Write(hellos[wi]); err != nil {
					failed.Add(1)
					return
				}
				b := make([]byte, 4)
				if _, err := io.ReadFull(p, b); err != nil || string(b) != "OK8W" {
					failed.Add(1)
				}
			}(w, s)
		}
	}
	wg.Wait()
	if got := failed.Load(); got != 0 {
		t.Fatalf("8 honest workers sharing 1 IP had %d/%d stream failures under flood (possible self-eviction)", got, sharedWorkers*streamsPerWorker)
	}

	closeHeld()
	waitUnauthZero(t, srv, 3*time.Second)
}

func TestFairShareEvictionRelayRestartUnderOngoingAttack(t *testing.T) {
	cert, pin := makeSelfSignedCert(t, "relay.example.com")
	tok := "super-secret-relay-token-0123456789"
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Phase 1: relay #1 starts, honest worker registers, then relay #1 stops (simulating restart).
	_, _, ctl1, stop1 := startPipeRelay(t, ServerConfig{
		ControlTLS:  cert,
		AuthMode:    AuthModeToken,
		Token:       []byte(tok),
		RelayDomain: "relay.example.com",
		Logger:      quiet,
	})
	honestSNI := "w-00000000000000dd.relay.example.com"
	hello := buildFakeClientHello(honestSNI)
	stopW1 := startPipeTokenWorker(t, ctl1, pin, "192.0.2.77", "trueopen1restart", honestSNI, tok, func(c net.Conn) {
		_ = c.Close()
	})
	stopW1()
	stop1()

	// Phase 2: fresh relay #2 starts with ZERO registered workers and is IMMEDIATELY flooded
	// by 80 unregistered attacker IPs x 16 = 1280 connections filling all 1024 global unauth slots.
	srv2, pub2, ctl2, stop2 := startPipeRelay(t, ServerConfig{
		ControlTLS:  cert,
		AuthMode:    AuthModeToken,
		Token:       []byte(tok),
		RelayDomain: "relay.example.com",
		Logger:      quiet,
	})
	defer stop2()

	var held []net.Conn
	closeHeld := func() {
		for _, c := range held {
			_ = c.Close()
		}
		held = nil
	}
	defer closeHeld()
	for i := 0; i < 80; i++ {
		for k := 0; k < 16; k++ {
			if c, err := ctl2.dialFrom(fmt.Sprintf("198.51.100.%d", i+1), 22000+k); err == nil {
				held = append(held, c)
			}
		}
	}
	for len(ctl2.ch) > 0 {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)

	// Honest worker (currently unregistered after restart, regWorkers=0) MUST evict a heavy attacker
	// and re-register cleanly, then serve 5/5 data requests!
	stopW2 := startPipeTokenWorker(t, ctl2, pin, "192.0.2.77", "trueopen1restart", honestSNI, tok, func(c net.Conn) {
		defer c.Close()
		b := make([]byte, len(hello))
		if _, err := io.ReadFull(c, b); err == nil {
			_, _ = c.Write([]byte("BACK"))
		}
	})
	defer stopW2()

	for r := 0; r < 5; r++ {
		p, err := pub2.dialFrom("203.0.113.55", 36000+r)
		if err != nil {
			t.Fatalf("post-restart public dial %d: %v", r, err)
		}
		_ = p.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		if _, err := p.Write(hello); err != nil {
			p.Close()
			t.Fatalf("post-restart write %d: %v", r, err)
		}
		b := make([]byte, 4)
		if _, err := io.ReadFull(p, b); err != nil || string(b) != "BACK" {
			p.Close()
			t.Fatalf("post-restart delivery %d/5 failed: resp=%q err=%v", r+1, b, err)
		}
		p.Close()
	}

	closeHeld()
	waitUnauthZero(t, srv2, 3*time.Second)
}

func TestFairShareEvictionSelfHeaviestRejectedAndExactZeroAccounting(t *testing.T) {
	cert, pin := makeSelfSignedCert(t, "relay.example.com")
	tok := "super-secret-relay-token-0123456789"
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, _, ctl, stop := startPipeRelay(t, ServerConfig{
		ControlTLS:                  cert,
		AuthMode:                    AuthModeToken,
		Token:                       []byte(tok),
		RelayDomain:                 "relay.example.com",
		MaxControlConns:             32,
		MaxUnauthControlConnsPerIP:  16,
		MaxUnauthControlConnsGlobal: 8,
		ControlConnRatePerIP:        -1,
		Logger:                      quiet,
	})
	defer stop()

	// Honest IP holds 1 idle unauth conn; heavy IP holds 7 idle unauth conns (total=8=cap).
	honestConn, err := ctl.dialFrom("192.0.2.90", 40001)
	if err != nil {
		t.Fatalf("honest dial: %v", err)
	}
	var heavy []net.Conn
	for i := 0; i < 7; i++ {
		c, err := ctl.dialFrom("198.51.100.1", 40100+i)
		if err != nil {
			t.Fatalf("heavy dial %d: %v", i, err)
		}
		heavy = append(heavy, c)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		tot := srv.unauthCtlTotal
		srv.mu.Unlock()
		if tot == 8 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// An 8th connection from the ALREADY heaviest IP (198.51.100.1) MUST be rejected
	// with control_unauth_global_cap and MUST NOT evict honest IP's single connection!
	extra, err := ctl.dialFrom("198.51.100.1", 40200)
	if err == nil {
		_ = extra.SetDeadline(time.Now().Add(500 * time.Millisecond))
		if herr := tls.Client(extra, pinnedControlTLS(pin)).Handshake(); herr == nil {
			extra.Close()
			t.Fatal("expected heaviest IP to be rejected instead of evicting lighter honest IP")
		}
		extra.Close()
	}
	counts, _ := srv.rejections.drain()
	if counts["control_unauth_global_cap"] == 0 {
		t.Fatalf("expected control_unauth_global_cap rejection, got %v", counts)
	}
	if counts["control_unauth_evicted"] != 0 {
		t.Fatalf("heaviest IP must not trigger eviction, got %v", counts)
	}

	// Honest IP's connection must still be intact and able to complete TLS handshake!
	_ = honestConn.SetDeadline(time.Now().Add(2 * time.Second))
	if err := tls.Client(honestConn, pinnedControlTLS(pin)).Handshake(); err != nil {
		t.Fatalf("honest IP connection was unexpectedly closed: %v", err)
	}

	// Now a fresh lighter IP (0 conns) arrives: it MUST evict and immediately close
	// the oldest connection (heavy[0]) from the heaviest IP (198.51.100.1).
	fresh, err := ctl.dialFrom("192.0.2.91", 40300)
	if err != nil {
		t.Fatalf("fresh dial: %v", err)
	}
	defer fresh.Close()
	_ = heavy[0].SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	var one [1]byte
	if _, rerr := heavy[0].Read(one[:]); rerr == nil {
		t.Fatal("expected evicted oldest connection heavy[0] to be closed immediately")
	} else if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		t.Fatalf("evicted oldest connection heavy[0] timed out instead of being closed immediately: %v", rerr)
	}
	_ = fresh.Close()

	// Tear down and verify exact zero accounting (including evicted + normal closes).
	_ = honestConn.Close()
	for _, c := range heavy {
		_ = c.Close()
	}
	waitUnauthZero(t, srv, 2*time.Second)
}
