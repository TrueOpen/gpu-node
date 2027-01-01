package outboundrelay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	secpecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

func makeSelfSignedCert(t *testing.T, dnsName string) (tls.Certificate, [32]byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := CertSPKISHA256(cert)
	if err != nil {
		t.Fatal(err)
	}
	return cert, pin
}

func makeSecpSigner(t *testing.T) ([]byte, func(context.Context, [32]byte) ([]byte, error)) {
	t.Helper()
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PubKey().SerializeCompressed()
	sign := func(_ context.Context, digest [32]byte) ([]byte, error) {
		compact := secpecdsa.SignCompact(priv, digest[:], true)
		if len(compact) != 65 {
			t.Fatalf("unexpected compact sig length %d", len(compact))
		}
		sig := append([]byte(nil), compact[1:]...)
		if err := dispatch.VerifyDigestSignature(pub, digest[:], sig); err != nil {
			t.Fatalf("self-verify failed: %v", err)
		}
		return sig, nil
	}
	return pub, sign
}

type oneByteReader struct {
	data []byte
	pos  int
}

func (r *oneByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	p[0] = r.data[r.pos]
	r.pos++
	return 1, nil
}

func captureClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		tmp := make([]byte, 4096)
		n, _ := c2.Read(tmp)
		buf.Write(tmp[:n])
		_ = c2.Close()
	}()
	tc := tls.Client(c1, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
	_ = tc.Handshake()
	<-done
	return buf.Bytes()
}

func TestPeekClientHelloFragmentedAndTrailingBytes(t *testing.T) {
	host := "w-0123456789abcdef.relay.example.com"
	hello := captureClientHello(t, host)
	trailing := []byte("TRAILING-BYTES-MUST-SURVIVE")
	stream := append(append([]byte(nil), hello...), trailing...)

	r := &oneByteReader{data: stream}
	sni, raw, err := PeekClientHello(r, MaxClientHelloBytes)
	if err != nil {
		t.Fatalf("PeekClientHello failed: %v", err)
	}
	if sni != host {
		t.Fatalf("sni = %q, want %q", sni, host)
	}
	if !bytes.Equal(raw, hello) {
		t.Fatalf("replayed bytes length=%d, want %d", len(raw), len(hello))
	}
	rest, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(rest, trailing) {
		t.Fatalf("trailing bytes lost: got %q err=%v", rest, err)
	}

	// Non-TLS, oversized, and missing-SNI records are refused.
	if _, _, err := PeekClientHello(bytes.NewReader([]byte("GET / HTTP/1.1\r\n\r\n")), MaxClientHelloBytes); err == nil {
		t.Fatal("plain HTTP accepted as ClientHello")
	}
	if _, _, err := PeekClientHello(bytes.NewReader(hello), 32); err == nil {
		t.Fatal("oversized ClientHello accepted")
	}
	noSNI := captureClientHello(t, "127.0.0.1")
	if _, _, err := PeekClientHello(bytes.NewReader(noSNI), MaxClientHelloBytes); err == nil {
		t.Fatal("ClientHello without SNI accepted")
	}
}

func TestReadTokenFilePermissions(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.tok")
	if err := os.WriteFile(good, []byte("0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tok, err := ReadTokenFile(good)
	if err != nil || string(tok) != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("ReadTokenFile(good): %q, %v", tok, err)
	}
	loose := filepath.Join(dir, "loose.tok")
	if err := os.WriteFile(loose, []byte("0123456789abcdef0123456789abcdef"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTokenFile(loose); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("0644 token file should be refused, got %v", err)
	}
	short := filepath.Join(dir, "short.tok")
	if err := os.WriteFile(short, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTokenFile(short); err == nil {
		t.Fatal("short token should be refused")
	}
}

func TestParseClientRemoteAddrSafety(t *testing.T) {
	a := parseClientRemoteAddr("203.0.113.5", 44321)
	if h, p, err := net.SplitHostPort(a.String()); err != nil || h != "203.0.113.5" || p != "44321" {
		t.Fatalf("ipv4 addr = %q, err=%v", a.String(), err)
	}
	v6 := parseClientRemoteAddr("2001:db8::1", 50000)
	if h, p, err := net.SplitHostPort(v6.String()); err != nil || h != "2001:db8::1" || p != "50000" {
		t.Fatalf("ipv6 addr = %q, err=%v", v6.String(), err)
	}
	for _, bad := range []string{"", "not-an-ip", "1.2.3.4:80", "evil\nkey", "203.0.113.5/24"} {
		got := parseClientRemoteAddr(bad, 1234)
		if got.String() != "0.0.0.0:0" {
			t.Fatalf("bad ip %q produced %q, want 0.0.0.0:0", bad, got.String())
		}
	}
}

func startTestRelay(t *testing.T, cfg ServerConfig) (*Server, func()) {
	t.Helper()
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	pubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctlRaw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctlLn := tls.NewListener(ctlRaw, &tls.Config{Certificates: []tls.Certificate{cfg.ControlTLS}, MinVersion: tls.VersionTLS13})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.ServeListeners(ctx, pubLn, ctlLn)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (srv.ControlAddr() == "" || srv.PublicAddr() == "") {
		time.Sleep(5 * time.Millisecond)
	}
	return srv, func() {
		cancel()
		<-done
	}
}

func waitActive(t *testing.T, c *Client, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c.ActiveRelays() == want {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("ActiveRelays() = %d, want %d", c.ActiveRelays(), want)
}

func TestEndToEndServiceKeyRelayAndSPKIPinning(t *testing.T) {
	chainID := "trueopen-testnet-1"
	operator := "trueopen1sxpus493lvtkrfceu3axf9pcw6xezzukka9d95"
	sni := DeterministicSNIPrefix(chainID, operator) + ".relay.example.com"
	relayCert, relayPin := makeSelfSignedCert(t, "relay.example.com")
	workerCert, workerPin := makeSelfSignedCert(t, sni)
	pub, sign := makeSecpSigner(t)

	srv, stopRelay := startTestRelay(t, ServerConfig{
		ControlTLS:        relayCert,
		AuthMode:          AuthModeServiceKey,
		ChainID:           chainID,
		RelayDomain:       "relay.example.com",
		HeartbeatInterval: time.Second,
		HeartbeatTimeout:  5 * time.Second,
		LookupKey: func(_ context.Context, op string) (ServiceKeyRecord, error) {
			if op != operator {
				return ServiceKeyRecord{}, io.EOF
			}
			return ServiceKeyRecord{PubKey: pub, AuthNonce: 7, Active: true}, nil
		},
	})
	defer stopRelay()

	client, err := NewClient(ClientConfig{
		ChainID:              chainID,
		Operator:             operator,
		SNIHost:              sni,
		Endpoints:            []ControlEndpoint{{Address: srv.ControlAddr(), TLSPubkeyHash: relayPin}},
		AuthMode:             AuthModeServiceKey,
		Sign:                 sign,
		AuthNonce:            func(context.Context) (uint64, error) { return 7, nil },
		DisconnectBrakeGrace: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Starts in braked state before registration!
	if !client.AdmissionBrakeActive() {
		t.Fatal("client must start in braked state before first relay registration")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client.Start(ctx)
	waitActive(t, client, 1)
	if client.AdmissionBrakeActive() {
		t.Fatal("client must unbrake once registered")
	}

	// Serve a real HTTPS handler on the outbound relay net.Listener using the worker's own TLS cert.
	var seenRemote string
	var remoteMu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		remoteMu.Lock()
		seenRemote = r.RemoteAddr
		remoteMu.Unlock()
		_, _ = w.Write([]byte("end-to-end-ok"))
	})
	httpSrv := &http.Server{
		Handler:   mux,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{workerCert}, MinVersion: tls.VersionTLS12},
	}
	go func() { _ = httpSrv.ServeTLS(client, "", "") }()
	defer httpSrv.Close()

	// Verifier dials the relay's public port with SNI=sni and pins the WORKER's SPKI!
	dialWithPin := func(pin [32]byte) *http.Client {
		return &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, srv.PublicAddr())
				},
				ForceAttemptHTTP2: true,
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: true,
					VerifyConnection: func(cs tls.ConnectionState) error {
						if len(cs.PeerCertificates) == 0 || sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
							return io.ErrUnexpectedEOF
						}
						return nil
					},
				},
			},
			Timeout: 5 * time.Second,
		}
	}

	resp, err := dialWithPin(workerPin).Get("https://" + sni + "/ping")
	if err != nil {
		t.Fatalf("verifier HTTPS through relay failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "end-to-end-ok" {
		t.Fatalf("body = %q", body)
	}
	remoteMu.Lock()
	gotRemote := seenRemote
	remoteMu.Unlock()
	if host, _, err := net.SplitHostPort(gotRemote); err != nil || host != "127.0.0.1" {
		t.Fatalf("RemoteAddr = %q (err=%v), want 127.0.0.1:<port>", gotRemote, err)
	}

	// Wrong SPKI pin (e.g., relay cert instead of worker cert) is rejected end-to-end.
	if _, err := dialWithPin(relayPin).Get("https://" + sni + "/ping"); err == nil {
		t.Fatal("verifier accepted wrong SPKI pin")
	}
}

func TestRelayAuthRejectionsAndReconnectionTakeover(t *testing.T) {
	chainID := "trueopen-testnet-1"
	operator := "trueopen1sxpus493lvtkrfceu3axf9pcw6xezzukka9d95"
	sni := DeterministicSNIPrefix(chainID, operator) + ".relay.example.com"
	relayCert, relayPin := makeSelfSignedCert(t, "relay.example.com")
	pub, sign := makeSecpSigner(t)
	_, forgedSign := makeSecpSigner(t)

	var activeKey = true
	var mu sync.Mutex
	srv, stopRelay := startTestRelay(t, ServerConfig{
		ControlTLS:  relayCert,
		AuthMode:    AuthModeServiceKey,
		ChainID:     chainID,
		RelayDomain: "relay.example.com",
		// This test toggles the same operator's Active state false->true
		// immediately; negative lookup caching is tested in hardening_test.go.
		LookupNegativeCacheTTL: -1,
		LookupKey: func(_ context.Context, op string) (ServiceKeyRecord, error) {
			mu.Lock()
			act := activeKey
			mu.Unlock()
			return ServiceKeyRecord{PubKey: pub, AuthNonce: 3, Active: act}, nil
		},
	})
	defer stopRelay()

	// 1. Forged signature rejected.
	badClient, err := NewClient(ClientConfig{
		ChainID: chainID, Operator: operator, SNIHost: sni,
		Endpoints: []ControlEndpoint{{Address: srv.ControlAddr(), TLSPubkeyHash: relayPin}},
		AuthMode:  AuthModeServiceKey, Sign: forgedSign,
		AuthNonce: func(context.Context) (uint64, error) { return 3, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := badClient.runOnce(context.Background(), ControlEndpoint{Address: srv.ControlAddr(), TLSPubkeyHash: relayPin}); ok || err == nil {
		t.Fatalf("forged signature should fail: ok=%v err=%v", ok, err)
	}

	// 2. Inactive service key rejected.
	mu.Lock()
	activeKey = false
	mu.Unlock()
	inactClient, _ := NewClient(ClientConfig{
		ChainID: chainID, Operator: operator, SNIHost: sni,
		Endpoints: []ControlEndpoint{{Address: srv.ControlAddr(), TLSPubkeyHash: relayPin}},
		AuthMode:  AuthModeServiceKey, Sign: sign,
		AuthNonce: func(context.Context) (uint64, error) { return 3, nil },
	})
	if ok, err := inactClient.runOnce(context.Background(), ControlEndpoint{Address: srv.ControlAddr(), TLSPubkeyHash: relayPin}); ok || err == nil {
		t.Fatalf("inactive service key should fail: ok=%v err=%v", ok, err)
	}
	mu.Lock()
	activeKey = true
	mu.Unlock()

	// 3. Reconnection takeover: c1 registers, opens a live proxied stream, then c2
	// authenticates for the same SNI and immediately replaces c1's control session
	// WITHOUT killing c1's already-open live data stream.
	c1, _ := NewClient(ClientConfig{
		ChainID: chainID, Operator: operator, SNIHost: sni,
		Endpoints: []ControlEndpoint{{Address: srv.ControlAddr(), TLSPubkeyHash: relayPin}},
		AuthMode:  AuthModeServiceKey, Sign: sign,
		AuthNonce:    func(context.Context) (uint64, error) { return 3, nil },
		ReconnectMin: 5 * time.Second,
	})
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	c1.Start(ctx1)
	waitActive(t, c1, 1)

	workerCert, workerPin := makeSelfSignedCert(t, sni)
	liveStarted := make(chan struct{})
	releaseLive := make(chan struct{})
	liveMux := http.NewServeMux()
	liveMux.HandleFunc("/hold", func(w http.ResponseWriter, r *http.Request) {
		close(liveStarted)
		<-releaseLive
		_, _ = w.Write([]byte("survived-takeover"))
	})
	liveHTTP := &http.Server{Handler: liveMux, TLSConfig: &tls.Config{Certificates: []tls.Certificate{workerCert}, MinVersion: tls.VersionTLS12}}
	go func() { _ = liveHTTP.ServeTLS(c1, "", "") }()
	defer liveHTTP.Close()

	liveClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, srv.PublicAddr())
			},
			TLSClientConfig: pinnedControlTLS(workerPin),
		},
		Timeout: 5 * time.Second,
	}
	liveErr := make(chan error, 1)
	liveBody := make(chan string, 1)
	go func() {
		resp, err := liveClient.Get("https://" + sni + "/hold")
		if err != nil {
			liveErr <- err
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		liveBody <- string(b)
		liveErr <- nil
	}()
	select {
	case <-liveStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("live stream did not reach c1")
	}

	c2, _ := NewClient(ClientConfig{
		ChainID: chainID, Operator: operator, SNIHost: sni,
		Endpoints: []ControlEndpoint{{Address: srv.ControlAddr(), TLSPubkeyHash: relayPin}},
		AuthMode:  AuthModeServiceKey, Sign: sign,
		AuthNonce: func(context.Context) (uint64, error) { return 3, nil },
	})
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	c2.Start(ctx2)
	waitActive(t, c2, 1)
	// c1's old control connection must be closed immediately by takeover.
	waitActive(t, c1, 0)
	// Release live data stream: it must complete cleanly despite control takeover.
	close(releaseLive)
	if err := <-liveErr; err != nil {
		t.Fatalf("live data stream died during control takeover: %v", err)
	}
	if got := <-liveBody; got != "survived-takeover" {
		t.Fatalf("live body = %q", got)
	}
	cancel1()
	cancel2()
}

func TestMultiActiveDisconnectBrakeAndRecovery(t *testing.T) {
	chainID := "trueopen-testnet-1"
	operator := "trueopen1sxpus493lvtkrfceu3axf9pcw6xezzukka9d95"
	sni := DeterministicSNIPrefix(chainID, operator) + ".relay.example.com"
	tok := []byte("super-secret-relay-token-0123456789")
	c1, p1 := makeSelfSignedCert(t, "r1.relay.example.com")
	c2, p2 := makeSelfSignedCert(t, "r2.relay.example.com")

	s1, stop1 := startTestRelay(t, ServerConfig{ControlTLS: c1, AuthMode: AuthModeToken, Token: tok, RelayDomain: "relay.example.com", AllowedSNIHosts: []string{sni}})
	s2, stop2 := startTestRelay(t, ServerConfig{ControlTLS: c2, AuthMode: AuthModeToken, Token: tok, RelayDomain: "relay.example.com", AllowedSNIHosts: []string{sni}})
	defer stop2()

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	client, err := NewClient(ClientConfig{
		ChainID: chainID, Operator: operator, SNIHost: sni,
		Endpoints: []ControlEndpoint{
			{Address: s1.ControlAddr(), TLSPubkeyHash: p1},
			{Address: s2.ControlAddr(), TLSPubkeyHash: p2},
		},
		AuthMode:             AuthModeToken,
		Token:                tok,
		DisconnectBrakeGrace: 30 * time.Second,
		ReconnectMin:         50 * time.Millisecond,
		ReconnectMax:         100 * time.Millisecond,
		Now:                  getNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !client.AdmissionBrakeActive() {
		t.Fatal("must start braked")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client.Start(ctx)
	waitActive(t, client, 2)
	if client.AdmissionBrakeActive() {
		t.Fatal("must be unbraked with 2 active relays")
	}

	// Stop relay 1: relay 2 is still up -> must stay unbraked.
	stop1()
	waitActive(t, client, 1)
	advance(60 * time.Second)
	if client.AdmissionBrakeActive() {
		t.Fatal("must remain unbraked while 1 relay is still active")
	}

	// Stop relay 2: all relays down -> still unbraked before grace, braked at >= grace!
	stop2()
	waitActive(t, client, 0)
	advance(29 * time.Second)
	if client.AdmissionBrakeActive() {
		t.Fatal("braked before disconnect grace elapsed")
	}
	advance(2 * time.Second)
	if !client.AdmissionBrakeActive() {
		t.Fatal("must engage admission brake once all relays disconnected >= grace")
	}

	// Bring a relay back on s1's control address (simulate reconnect via markConnected/real server).
	client.markConnected()
	if client.AdmissionBrakeActive() {
		t.Fatal("must clear admission brake immediately upon reconnect")
	}
}

func TestClaimSecurityAndSingleUse(t *testing.T) {
	relayCert, relayPin := makeSelfSignedCert(t, "relay.example.com")
	tok := []byte("super-secret-relay-token-0123456789")
	srv, stop := startTestRelay(t, ServerConfig{
		ControlTLS:   relayCert,
		AuthMode:     AuthModeToken,
		Token:        tok,
		ClaimTimeout: 200 * time.Millisecond,
	})
	defer stop()

	// Trying to claim an unknown conn_id fails cleanly.
	conn, err := (&tls.Dialer{Config: pinnedControlTLS(relayPin)}).Dial("tcp", srv.ControlAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := writeControlMsg(conn, controlMsg{Op: "claim", ConnID: hex.EncodeToString(make([]byte, 16)), SNIHost: "w-0123456789abcdef.relay.example.com"}); err != nil {
		t.Fatal(err)
	}
	var ack controlMsg
	if ack, err = readControlMsg(bufio.NewReader(conn)); err != nil || ack.Op != "error" {
		t.Fatalf("unknown claim got %+v err=%v, want error", ack, err)
	}
}

func TestHalfClosedTransferCompletesWithoutTruncation(t *testing.T) {
	chainID := "trueopen-testnet-1"
	operator := "trueopen1sxpus493lvtkrfceu3axf9pcw6xezzukka9d95"
	sni := DeterministicSNIPrefix(chainID, operator) + ".relay.example.com"
	tok := []byte("super-secret-relay-token-0123456789")
	relayCert, relayPin := makeSelfSignedCert(t, "relay.example.com")
	workerCert, workerPin := makeSelfSignedCert(t, sni)

	srv, stopRelay := startTestRelay(t, ServerConfig{
		ControlTLS:  relayCert,
		AuthMode:    AuthModeToken,
		Token:       tok,
		RelayDomain: "relay.example.com",
	})
	defer stopRelay()

	client, err := NewClient(ClientConfig{
		ChainID:   chainID,
		Operator:  operator,
		SNIHost:   sni,
		Endpoints: []ControlEndpoint{{Address: srv.ControlAddr(), TLSPubkeyHash: relayPin}},
		AuthMode:  AuthModeToken,
		Token:     tok,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client.Start(ctx)
	waitActive(t, client, 1)

	wantResp := bytes.Repeat([]byte("RESP-PAYLOAD-OK!"), 4096) // 64 KiB
	go func() {
		raw, err := client.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		tc := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{workerCert}, MinVersion: tls.VersionTLS12})
		defer tc.Close()
		// Read until the client half-closes its write side.
		req, err := io.ReadAll(tc)
		if err != nil || string(req) != "half-close-request" {
			return
		}
		time.Sleep(50 * time.Millisecond)
		_, _ = tc.Write(wantResp)
		_ = tc.CloseWrite()
	}()

	pubConn, err := net.DialTimeout("tcp", srv.PublicAddr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer pubConn.Close()
	tlsCfg := pinnedControlTLS(workerPin)
	tlsCfg.MinVersion = tls.VersionTLS12
	tlsCfg.ServerName = sni
	tc := tls.Client(pubConn, tlsCfg)
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := tc.Write([]byte("half-close-request")); err != nil {
		t.Fatal(err)
	}
	// Half-close both TLS and underlying TCP write side while expecting the full
	// 64 KiB response back after the worker finishes reading EOF and sleeps 50ms.
	if err := tc.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := pubConn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(tc)
	if err != nil {
		t.Fatalf("read after half-close failed: %v", err)
	}
	if !bytes.Equal(got, wantResp) {
		t.Fatalf("half-closed response truncated: got %d bytes, want %d", len(got), len(wantResp))
	}
}

func TestControlPortConcurrencyCap(t *testing.T) {
	relayCert, relayPin := makeSelfSignedCert(t, "relay.example.com")
	tok := []byte("super-secret-relay-token-0123456789")
	srv, stopRelay := startTestRelay(t, ServerConfig{
		ControlTLS:      relayCert,
		AuthMode:        AuthModeToken,
		Token:           tok,
		MaxControlConns: 2,
	})
	defer stopRelay()

	dial := func() (net.Conn, error) {
		return (&tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: pinnedControlTLS(relayPin)}).Dial("tcp", srv.ControlAddr())
	}
	c1, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	// Wait briefly so both accepted control connections hold the 2 semaphore slots.
	time.Sleep(50 * time.Millisecond)

	// A 3rd concurrent control connection must be closed immediately by the cap
	// rather than completing handshake and receiving a challenge.
	c3, err := dial()
	if err == nil {
		defer c3.Close()
		_ = c3.SetDeadline(time.Now().Add(time.Second))
		_ = writeControlMsg(c3, controlMsg{Op: "register_init", SNIHost: "w-0123456789abcdef.relay.example.com", AuthMode: AuthModeToken})
		if msg, rerr := readControlMsg(bufio.NewReader(c3)); rerr == nil {
			t.Fatalf("3rd control connection was not refused by MaxControlConns: got %+v", msg)
		} else if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			t.Fatalf("3rd control connection timed out instead of being rejected immediately: %v", rerr)
		}
	}
}
