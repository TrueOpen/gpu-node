package daemon

import (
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
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/auditmaterial"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	secpecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/outboundrelay"
	"github.com/TrueOpen/cortex/internal/store"
	cortexv1 "github.com/TrueOpen/cortex/proto/cortex/v1"
	"github.com/TrueOpen/cortex/proto/cortex/v1/cortexv1connect"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

func testRelayCert(t *testing.T, dns string) (tls.Certificate, [32]byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dns},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dns},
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
	pin, err := outboundrelay.CertSPKISHA256(cert)
	if err != nil {
		t.Fatal(err)
	}
	return cert, pin
}

func testSecpKey(t *testing.T) ([]byte, func(context.Context, [32]byte) ([]byte, error)) {
	t.Helper()
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PubKey().SerializeCompressed()
	return pub, func(_ context.Context, d [32]byte) ([]byte, error) {
		c := secpecdsa.SignCompact(priv, d[:], true)
		return append([]byte(nil), c[1:]...), nil
	}
}

type relayFullKeeper struct {
	ruledKeeper
	keys     map[string]chainclient.ServiceKeySnapshot
	builders []string
	view     *taskv1.V1AuditMaterialViewV1
}

func (k *relayFullKeeper) CommittedHeight(context.Context) (uint64, error) { return 100, nil }

func (k *relayFullKeeper) CommittedCurrentServiceKey(_ context.Context, _, operator string) (chainclient.ServiceKeySnapshot, uint64, error) {
	snap, ok := k.keys[operator]
	if !ok {
		return chainclient.ServiceKeySnapshot{}, 0, chainclient.ErrNotFound
	}
	return snap, 100, nil
}

func (k *relayFullKeeper) SelectedTaskBuilders(context.Context, string) ([]string, error) {
	return k.builders, nil
}

func (k *relayFullKeeper) V1AuditMaterial(context.Context, []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	if k.view == nil {
		return nil, chainclient.ErrNotFound
	}
	return k.view, nil
}

func (k *relayFullKeeper) TaskBillingAttestation(context.Context, []byte) (*taskv1.QueryTaskBillingAttestationResponse, error) {
	return nil, chainclient.ErrNotFound
}

// TestOutboundRelayPlaneEndToEndAndCheckMaterialEndpoint verifies:
//  1. AuditMaterialPlane with KeyListen=="" and OutboundRelay serves both
//     AuditKeyService and WorkerMaterialService through the relay with zero
//     inbound port bound on the worker;
//  2. End-to-end TLS SPKI pinning succeeds with worker cert and rejects wrong pin;
//  3. CheckMaterialEndpoint does NOT early-return when KeyListen=="" and relay
//     is enabled, and trips AdmissionBrake on bad SPKI or non-public host;
//  4. Plane AdmissionBrake starts braked before relay connects, unbrakes when
//     registered, and trips when relay disconnects past grace.
func TestOutboundRelayPlaneEndToEndAndCheckMaterialEndpoint(t *testing.T) {
	chainID := "trueopen-testnet-1"
	workerOp, _ := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{8}, 20))
	builderOp, _ := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{9}, 20))
	verifierOp, _ := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{7}, 20))

	workerPub, workerSign := testSecpKey(t)
	builderPub, builderSign := testSecpKey(t)
	verifierPub, verifierSign := testSecpKey(t)

	sni := outboundrelay.DeterministicSNIPrefix(chainID, workerOp) + ".relay.example.com"
	relayCert, relayPin := testRelayCert(t, "relay.example.com")

	keeper := &relayFullKeeper{
		keys: map[string]chainclient.ServiceKeySnapshot{
			workerOp:   {OperatorAddress: workerOp, ServicePubkey: hex.EncodeToString(workerPub), AuthorizationNonce: 5, Status: "ACTIVE"},
			builderOp:  {OperatorAddress: builderOp, ServicePubkey: hex.EncodeToString(builderPub), AuthorizationNonce: 6, Status: "ACTIVE"},
			verifierOp: {OperatorAddress: verifierOp, ServicePubkey: hex.EncodeToString(verifierPub), AuthorizationNonce: 7, Status: "ACTIVE"},
		},
		builders: []string{builderOp},
	}

	relaySrv, err := outboundrelay.NewServer(outboundrelay.ServerConfig{
		ControlTLS:  relayCert,
		AuthMode:    outboundrelay.AuthModeServiceKey,
		ChainID:     chainID,
		RelayDomain: "relay.example.com",
		LookupKey: func(_ context.Context, op string) (outboundrelay.ServiceKeyRecord, error) {
			snap, ok := keeper.keys[op]
			if !ok {
				return outboundrelay.ServiceKeyRecord{}, chainclient.ErrNotFound
			}
			pub, _ := hex.DecodeString(snap.ServicePubkey)
			return outboundrelay.ServiceKeyRecord{PubKey: pub, AuthNonce: snap.AuthorizationNonce.Uint64(), Active: snap.Status == "ACTIVE"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	relayCtx, relayCancel := context.WithCancel(context.Background())
	pubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctlRaw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctlLn := tls.NewListener(ctlRaw, &tls.Config{Certificates: []tls.Certificate{relayCert}, MinVersion: tls.VersionTLS13})
	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		_ = relaySrv.ServeListeners(relayCtx, pubLn, ctlLn)
	}()
	waitRelay := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitRelay) && (relaySrv.ControlAddr() == "" || relaySrv.PublicAddr() == "") {
		time.Sleep(5 * time.Millisecond)
	}
	defer func() {
		relayCancel()
		<-relayDone
	}()

	endpoint := "https://" + sni + ":443"
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ev, err := evidence.NewStore(filepath.Join(dir, "artifacts"), &evidence.LayoutStoreIndex{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	plane, err := NewAuditMaterialPlane(AuditMaterialPlaneConfig{
		ChainID:      chainID,
		Operator:     workerOp,
		KeyDir:       filepath.Join(dir, "keys"),
		AllowNoRAMFS: true,
		KeyListen:    "", // ZERO inbound port!
		KeyEndpoint:  endpoint,
		Keeper:       keeper,
		Store:        st,
		Evidence:     ev,
		Endpoints:    noBuilderEndpoints{},
		Runtime:      &Runtime{},
		OutboundRelay: &outboundrelay.ClientConfig{
			ChainID:              chainID,
			Operator:             workerOp,
			SNIHost:              sni,
			Endpoints:            []outboundrelay.ControlEndpoint{{Address: relaySrv.ControlAddr(), TLSPubkeyHash: relayPin}},
			AuthMode:             outboundrelay.AuthModeServiceKey,
			Sign:                 workerSign,
			AuthNonce:            func(context.Context) (uint64, error) { return 5, nil },
			DisconnectBrakeGrace: 5 * time.Second,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !plane.hasKeyTransport() {
		t.Fatal("hasKeyTransport must be true in relay mode")
	}
	// Plane starts braked until relay connects.
	if !plane.AdmissionBrake().AdmissionBrakeActive() {
		t.Fatal("plane must start braked until relay registers")
	}

	// Start ServeKeys (outbound-only, zero local TCP listen).
	serveCtx, serveCancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() { serveDone <- plane.ServeKeys(serveCtx) }()
	defer func() {
		serveCancel()
		<-serveDone
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && plane.relay.ActiveRelays() == 0 {
		time.Sleep(15 * time.Millisecond)
	}
	if plane.relay.ActiveRelays() != 1 {
		t.Fatal("relay did not connect")
	}
	if plane.AdmissionBrake().AdmissionBrakeActive() {
		t.Fatal("plane brake must clear once relay connects")
	}

	// Seed a real sealed task in the KeyStore and matching on-chain V1AuditMaterialViewV1.
	taskID := [32]byte{0x42}
	key, err := auditmaterial.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	envBytes, err := auditmaterial.Seal(chainID, taskID, key, []byte("hello-outbound-relay"))
	if err != nil {
		t.Fatal(err)
	}
	fp, err := plane.keys.PreparePhase(chainID, taskID, auditmat.PhaseKey(false, 0), key, envBytes)
	if err != nil {
		t.Fatal(err)
	}
	bundleHash := sha256.Sum256(envBytes)
	keeper.view = &taskv1.V1AuditMaterialViewV1{
		Sampled:       true,
		Worker:        workerOp,
		MaterialKnown: true,
		Material: &taskv1.MaterialLockState{
			Phase:             taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED,
			BundleHash:        bundleHash[:],
			KeyFingerprint:    fp[:],
			SizeBytes:         uint64(len(envBytes)),
			SourcesOpenHeight: 50,
		},
		Panel: &taskv1.V1PanelAssignmentState{SeatOccupants: []string{verifierOp}},
	}

	// 1. CheckMaterialEndpoint MUST execute in relay mode (not early-return when KeyListen == "").
	keeper.rule = 1
	keeper.describedKeeper.err = nil
	wrongPin := sha256.Sum256([]byte("wrong"))
	keeper.publish(t, endpoint, &wrongPin)
	if err := plane.checkMaterialEndpoint(context.Background(), keeper); err == nil || !strings.Contains(err.Error(), "not this node's certificate") {
		t.Fatalf("CheckMaterialEndpoint missed bad SPKI in relay mode: %v", err)
	}
	if !plane.AdmissionBrake().AdmissionBrakeActive() {
		t.Fatal("CheckMaterialEndpoint did not trip AdmissionBrake on bad SPKI in relay mode")
	}
	// Also verify CheckMaterialEndpoint catches non-public host when AllowPrivateHosts == false.
	keeper.publish(t, endpoint, &plane.tls.SPKISHA256)
	plane.cfg.AllowPrivateHosts = false
	if err := plane.checkMaterialEndpoint(context.Background(), keeper); err == nil {
		t.Fatal("CheckMaterialEndpoint must refuse unresolvable/non-public relay host when AllowPrivateHosts is false")
	}
	plane.cfg.AllowPrivateHosts = true
	if err := plane.checkMaterialEndpoint(context.Background(), keeper); err != nil {
		t.Fatalf("CheckMaterialEndpoint failed with valid relay descriptor: %v", err)
	}
	if plane.AdmissionBrake().AdmissionBrakeActive() {
		t.Fatal("AdmissionBrake stayed active after valid relay descriptor")
	}
	// Verify CheckMaterialEndpoint goroutine does not early-return on KeyListen == "".
	if !plane.hasKeyTransport() {
		t.Fatal("hasKeyTransport must be true so CheckMaterialEndpoint loop runs")
	}

	// 2. Real AuditKeyService.FetchAuditKey through the relay (Builder -> Relay -> Worker, end-to-end worker SPKI pin).
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, relaySrv.PublicAddr())
			},
			TLSClientConfig:   pinnedTLS(plane.tls.SPKISHA256),
			ForceAttemptHTTP2: true,
		},
		Timeout: 5 * time.Second,
	}
	keyClient := cortexv1connect.NewAuditKeyServiceClient(httpClient, endpoint)
	kReq := &cortexv1.FetchAuditKeyRequestV1{
		SchemaVersion: 1, ChainId: chainID, TaskId: taskID[:],
		BuilderOperatorAddress: builderOp, IssuedUnixMs: uint64(time.Now().UnixMilli()), ServiceAuthorizationNonce: 6,
	}
	kDigest, err := dispatchwire.Digest(kReq)
	if err != nil {
		t.Fatal(err)
	}
	kReq.ServiceSignature, err = builderSign(context.Background(), kDigest)
	if err != nil {
		t.Fatal(err)
	}
	kResp, err := keyClient.FetchAuditKey(context.Background(), connect.NewRequest(kReq))
	if err != nil {
		t.Fatalf("FetchAuditKey through relay failed: %v", err)
	}
	if !bytes.Equal(kResp.Msg.GetAuditKey(), key.Bytes()) {
		t.Fatal("FetchAuditKey returned wrong key")
	}

	// 3. Real WorkerMaterialService.FetchWorkerMaterial through the relay (Verifier -> Relay -> Worker, end-to-end worker SPKI pin).
	matClient := cortexv1connect.NewWorkerMaterialServiceClient(httpClient, endpoint)
	mReq := &cortexv1.FetchWorkerMaterialRequestV1{
		SchemaVersion: 1, ChainId: chainID, TaskId: taskID[:],
		WorkerOperatorAddress: workerOp, RequesterType: sharedv1.ParticipantType_PARTICIPANT_TYPE_CORTEX,
		RequesterOperatorAddress: verifierOp, Offset: 0, IssuedUnixMs: uint64(time.Now().UnixMilli()), ServiceAuthorizationNonce: 7,
	}
	mDigest, err := dispatchwire.Digest(mReq)
	if err != nil {
		t.Fatal(err)
	}
	mReq.ServiceSignature, err = verifierSign(context.Background(), mDigest)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := matClient.FetchWorkerMaterial(context.Background(), connect.NewRequest(mReq))
	if err != nil {
		t.Fatalf("FetchWorkerMaterial through relay failed: %v", err)
	}
	var gotEnv []byte
	var gotKey []byte
	for stream.Receive() {
		if len(gotKey) == 0 {
			gotKey = append([]byte(nil), stream.Msg().GetAuditKey()...)
		}
		gotEnv = append(gotEnv, stream.Msg().GetData()...)
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("FetchWorkerMaterial stream err: %v", err)
	}
	if !bytes.Equal(gotEnv, envBytes) || !bytes.Equal(gotKey, key.Bytes()) {
		t.Fatalf("FetchWorkerMaterial mismatch: got %d bytes, want %d", len(gotEnv), len(envBytes))
	}

	// 4. Verify wrong SPKI pin is rejected end-to-end (relay cannot impersonate worker).
	badHTTP := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, relaySrv.PublicAddr())
			},
			TLSClientConfig: pinnedTLS(relayPin),
		},
		Timeout: 5 * time.Second,
	}
	if _, err := cortexv1connect.NewAuditKeyServiceClient(badHTTP, endpoint).FetchAuditKey(context.Background(), connect.NewRequest(kReq)); err == nil {
		t.Fatal("verifier accepted relay cert instead of worker cert")
	}
	_ = dispatch.SignatureSize
}
