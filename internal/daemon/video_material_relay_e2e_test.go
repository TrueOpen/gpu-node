package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/auditmaterial"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/outboundrelay"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/worker"
	cortexv1 "github.com/TrueOpen/cortex/proto/cortex/v1"
	"github.com/TrueOpen/cortex/proto/cortex/v1/cortexv1connect"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type videoRelayKeeper struct {
	mu       sync.Mutex
	height   uint64
	views    map[[32]byte]*taskv1.V1AuditMaterialViewV1
	keys     map[string]chainclient.ServiceKeySnapshot
	builders []string
}

func (k *videoRelayKeeper) AnchorAudit(context.Context, string) (*taskv1.AnchorAuditState, error) {
	return nil, chainclient.ErrNotFound
}

func (k *videoRelayKeeper) TaskV1ProtocolEnabled(context.Context, string) (bool, error) {
	return true, nil
}

func (k *videoRelayKeeper) CommittedHeight(context.Context) (uint64, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.height, nil
}

func (k *videoRelayKeeper) CommittedCurrentServiceKey(_ context.Context, _, operator string) (chainclient.ServiceKeySnapshot, uint64, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	snap, ok := k.keys[operator]
	if !ok {
		return chainclient.ServiceKeySnapshot{}, 0, chainclient.ErrNotFound
	}
	return snap, k.height, nil
}

func (k *videoRelayKeeper) SelectedTaskBuilders(context.Context, string) ([]string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]string(nil), k.builders...), nil
}

func (k *videoRelayKeeper) V1AuditMaterial(_ context.Context, id []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var key [32]byte
	copy(key[:], id)
	v, ok := k.views[key]
	if !ok {
		return nil, chainclient.ErrNotFound
	}
	return v, nil
}

func (k *videoRelayKeeper) TaskBillingAttestation(context.Context, []byte) (*taskv1.QueryTaskBillingAttestationResponse, error) {
	return nil, chainclient.ErrNotFound
}

// TestRestartedVideoNodeDeliversPersistedMaterialThroughOutboundRelay verifies
// the combined video-material + outbound-relay flow end-to-end:
//  1. A video node with KeyListen=="" (zero public inbound TCP port),
//     OutboundRelay, and a configured disk copy advertises v2 and parks a
//     delivered video order on disk immediately at delivery.
//  2. A simulated reboot stops the node, wipes the ephemeral ramfs KeyDir, and
//     empties the video engine's in-memory store (404 for input/file/opening).
//  3. After restart, the node reconnects outbound-only to the relay using its
//     persisted TLS identity, handles the unsampled draw (raising parked height
//     and calling DELETE /v1/order/<id>), and when the chain subsequently
//     samples the unpaid order, auditmat.Service recovers the bundle from disk
//     without touching the empty engine.
//  4. Both AuditKeyService.FetchAuditKey and WorkerMaterialService.FetchWorkerMaterial
//     succeed end-to-end through the relay with worker SPKI pinning, returning
//     byte-exact input.bin, output.bin, and anchor-opening.ivo, while a relay
//     cert SPKI pin is rejected.
func TestRestartedVideoNodeDeliversPersistedMaterialThroughOutboundRelay(t *testing.T) {
	ctx := context.Background()
	chainID := "trueopen-testnet-1"
	workerOp, _ := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{8}, 20))
	builderOp, _ := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{9}, 20))
	verifierOp, _ := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{7}, 20))

	workerPub, workerSign := testSecpKey(t)
	builderPub, builderSign := testSecpKey(t)
	verifierPub, verifierSign := testSecpKey(t)

	sni := outboundrelay.DeterministicSNIPrefix(chainID, workerOp) + ".relay.example.com"
	endpoint := "https://" + sni + ":443"
	relayCert, relayPin := testRelayCert(t, "relay.example.com")

	keeper := &videoRelayKeeper{
		height: 100,
		views:  map[[32]byte]*taskv1.V1AuditMaterialViewV1{},
		keys: map[string]chainclient.ServiceKeySnapshot{
			workerOp:   {OperatorAddress: workerOp, ServicePubkey: hex.EncodeToString(workerPub), AuthorizationNonce: 5, Status: "ACTIVE"},
			builderOp:  {OperatorAddress: builderOp, ServicePubkey: hex.EncodeToString(builderPub), AuthorizationNonce: 6, Status: "ACTIVE"},
			verifierOp: {OperatorAddress: verifierOp, ServicePubkey: hex.EncodeToString(verifierPub), AuthorizationNonce: 7, Status: "ACTIVE"},
		},
		builders: []string{builderOp},
	}

	// Start real outbound L4 TLS-SNI passthrough relay server.
	relaySrv, err := outboundrelay.NewServer(outboundrelay.ServerConfig{
		ControlTLS:  relayCert,
		AuthMode:    outboundrelay.AuthModeServiceKey,
		ChainID:     chainID,
		RelayDomain: "relay.example.com",
		LookupKey: func(_ context.Context, op string) (outboundrelay.ServiceKeyRecord, error) {
			keeper.mu.Lock()
			snap, ok := keeper.keys[op]
			keeper.mu.Unlock()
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
	relayCtx, relayCancel := context.WithCancel(ctx)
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

	// Video registry + commitment fixture.
	taskID := strings.Repeat("b2", 32)
	var taskIDBytes [32]byte
	rawID, _ := hex.DecodeString(taskID)
	copy(taskIDBytes[:], rawID)

	envClass := strings.Repeat("55", 32)
	entryRaw := `{
  "kind": "video",
  "calls_per_step": 1,
  "guidance_milli_min": 1000,
  "guidance_milli_max": 10000,
  "specs": [{"width": 832, "height": 480, "frames": 17, "steps": 4, "batch_cap": 1, "work_units": 500}]
}`
	regRaw := `{"format":"ivc-registry-1","env_class_id":"` + envClass + `","models":{"wan-video":` + entryRaw + `}}`
	registry, err := imgvid.ParseRegistry([]byte(regRaw))
	if err != nil {
		t.Fatal(err)
	}
	regHash, err := imgvid.ModelID(envClass, registry.Models["wan-video"])
	if err != nil {
		t.Fatal(err)
	}
	inputBytes := []byte(`{"prompt":"a sunlit river","negative_prompt":"","seed":"99","guidance_milli":5000}`)
	videoBytes := []byte("fake-mp4-video-payload-persisted-across-reboot")
	openingBytes := []byte("IVO1-video-opening-persisted-across-reboot")
	req, err := imgvid.BuildRequest(registry, regHash, 500, imgvid.VideoGeneration, taskID, inputBytes)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := registry.Entry("wan-video")
	if err != nil {
		t.Fatal(err)
	}
	leaves, err := imgvid.LeafCount(req.Steps, entry.CallsPerStep)
	if err != nil {
		t.Fatal(err)
	}
	root, filePath := testVideoMerkleRootAndPath(t, entry, req, videoBytes)
	fileSum := sha256.Sum256(videoBytes)
	openSum := sha256.Sum256(openingBytes)
	commitment := imgvid.ServiceCommitment{
		RequestID:      taskID,
		Root:           hex.EncodeToString(root[:]),
		NLeaves:        leaves,
		OpeningSHA256:  hex.EncodeToString(openSum[:]),
		OpeningBytes:   uint64(len(openingBytes)),
		FileSHA256:     hex.EncodeToString(fileSum[:]),
		FileBytes:      uint64(len(videoBytes)),
		MediaType:      "video/mp4",
		OutputFilePath: filePath,
		DeviceID:       "GPU-0",
		SessionID:      "s1",
	}

	var engineMu sync.Mutex
	engineWiped := false
	var deleteHits atomic.Int64
	videoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		engineMu.Lock()
		wiped := engineWiped
		engineMu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/health":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "role": "worker", "delete_order": true})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/generate":
			_, _ = io.Copy(io.Discard, r.Body)
			_ = json.NewEncoder(w).Encode(commitment)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/file/"+taskID:
			if wiped {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(videoBytes)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/input/"+taskID:
			if wiped {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(inputBytes)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/opening/"+taskID:
			if wiped {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(openingBytes)
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/order/"+taskID:
			deleteHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": !wiped})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer videoSrv.Close()

	// Persistent directories (survive reboot) vs ephemeral ramDir (wiped on reboot).
	rootDir := t.TempDir()
	ramDir := filepath.Join(rootDir, "ramfs-keys")
	diskDir := filepath.Join(rootDir, "disk-copy")
	tlsDir := filepath.Join(rootDir, "audit-tls")
	stateDir := filepath.Join(rootDir, "diffusion-state")
	storeDir := filepath.Join(rootDir, "store")
	artDir := filepath.Join(rootDir, "artifacts")
	secret := &auditmat.DiskSecret{Value: []byte("an operator's long secret"), Source: "test"}

	buildNode := func(minFree uint64) (*DiffusionWorker, *AuditMaterialPlane, *store.Store) {
		st, err := store.Open(ctx, storeDir)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := evidence.NewStore(artDir, &evidence.LayoutStoreIndex{Store: st})
		if err != nil {
			st.Close()
			t.Fatal(err)
		}
		dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
			Service:       &imgvid.Service{BaseURL: videoSrv.URL},
			Registry:      registry,
			StateDir:      stateDir,
			PublicBaseURL: "https://video.example/ivc",
			Operator:      workerOp,
			Chain:         keeper,
			RecordTTL:     time.Hour,
		})
		if err != nil {
			st.Close()
			t.Fatal(err)
		}
		rt := &Runtime{}
		plane, err := NewAuditMaterialPlane(AuditMaterialPlaneConfig{
			ChainID:      chainID,
			Operator:     workerOp,
			KeyDir:       ramDir,
			AllowNoRAMFS: true,
			KeyListen:    "", // ZERO public inbound TCP port!
			KeyEndpoint:  endpoint,
			TLSDir:       tlsDir,
			DiskDir:      diskDir,
			DiskSecret:   secret,
			MinFreeDisk:  minFree,
			Keeper:       keeper,
			Store:        st,
			Evidence:     ev,
			Endpoints:    noBuilderEndpoints{},
			Runtime:      rt,
			Diffusion:    dw,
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
			st.Close()
			t.Fatal(err)
		}
		return dw, plane, st
	}

	// --- BOOT 1: deliver video order (parked on disk) over outbound-only node ---
	dw1, plane1, st1 := buildNode(1 << 20)
	if !plane1.hasKeyTransport() {
		t.Fatal("hasKeyTransport must be true in relay mode")
	}
	if got := plane1.materialProtocolVersion(); got != materialProtocolV2 {
		t.Fatalf("video node with disk copy advertised %s, want %s", got, materialProtocolV2)
	}
	if !plane1.AdmissionBrake().AdmissionBrakeActive() {
		t.Fatal("plane must start braked until relay connects")
	}
	serveCtx1, serveCancel1 := context.WithCancel(ctx)
	serveDone1 := make(chan error, 1)
	go func() { serveDone1 <- plane1.ServeKeys(serveCtx1) }()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && plane1.relay.ActiveRelays() == 0; {
		time.Sleep(15 * time.Millisecond)
	}
	if plane1.relay.ActiveRelays() != 1 {
		t.Fatal("boot 1 relay did not connect")
	}
	if plane1.AdmissionBrake().AdmissionBrakeActive() {
		t.Fatal("boot 1 brake should clear once relay connects and disk is healthy")
	}

	if _, err := dw1.Generator(regHash).GenerateDiffusion(ctx, worker.DiffusionTask{
		TaskID:    taskID,
		SessionID: strings.Repeat("22", 32),
		Input:     inputBytes,
		Generation: nodewire.GenerationContext{
			TaskType: 7,
			Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 500},
		},
	}); err != nil {
		t.Fatalf("GenerateDiffusion: %v", err)
	}
	dw1.saves.saving.Wait()
	if got, ok := plane1.keys.ParkedTask(taskIDBytes); !ok || got.Height != 100 {
		t.Fatalf("video not parked at delivery: ok=%v %+v", ok, got)
	}
	if deleteHits.Load() != 0 {
		t.Fatal("engine order must not be deleted before lottery draw")
	}
	boot1Pin := plane1.tls.SPKISHA256

	// --- SIMULATED REBOOT: stop node, wipe ramfs KeyDir, empty engine RAM ---
	serveCancel1()
	<-serveDone1
	_ = st1.Close()
	if err := os.RemoveAll(ramDir); err != nil {
		t.Fatal(err)
	}
	engineMu.Lock()
	engineWiped = true
	engineMu.Unlock()

	// --- BOOT 2: restarted node with empty ramfs & wiped engine, zero inbound port ---
	dw2, plane2, st2 := buildNode(1 << 20)
	defer st2.Close()
	if plane2.tls.SPKISHA256 != boot1Pin {
		t.Fatal("TLS SPKI identity did not survive reboot")
	}
	if plane2.keys.Has(taskIDBytes) {
		t.Fatal("fresh ramfs should not hold in-memory key yet")
	}
	serveCtx2, serveCancel2 := context.WithCancel(ctx)
	serveDone2 := make(chan error, 1)
	go func() { serveDone2 <- plane2.ServeKeys(serveCtx2) }()
	defer func() {
		serveCancel2()
		<-serveDone2
	}()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && plane2.relay.ActiveRelays() == 0; {
		time.Sleep(15 * time.Millisecond)
	}
	if plane2.relay.ActiveRelays() != 1 {
		t.Fatal("boot 2 relay did not connect")
	}

	// Unsampled draw at height 200 (recheckable): worker raises parked height to
	// 200 and calls DELETE /v1/order/<id> without touching engine's wiped files.
	keeper.mu.Lock()
	keeper.height = 205
	keeper.views[taskIDBytes] = &taskv1.V1AuditMaterialViewV1{
		TaskId:          taskIDBytes[:],
		AuditKnown:      true,
		DrawHeight:      200,
		Worker:          workerOp,
		RecheckPossible: true,
	}
	keeper.mu.Unlock()
	if err := dw2.Step(ctx); err != nil {
		t.Fatalf("boot 2 Step at unsampled draw: %v", err)
	}
	if got, ok := plane2.keys.ParkedTask(taskIDBytes); !ok || got.Height != 200 {
		t.Fatalf("parked height not raised to 200 after restart: ok=%v %+v", ok, got)
	}
	if deleteHits.Load() != 1 {
		t.Fatalf("expected 1 DELETE /v1/order call after draw, got %d", deleteHits.Load())
	}
	if _, err := dw2.tasks.get(taskID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("task record should be removed after confirmed delete: %v", err)
	}

	// Chain now samples the unpaid order! Drive auditmat.Service on the restarted
	// node: it recovers the plaintext bundle from disk (ParkedBundle), seals it
	// into the fresh KeyStore, and fails only when dialing noBuilderEndpoints.
	keeper.mu.Lock()
	keeper.height = 210
	keeper.views[taskIDBytes] = &taskv1.V1AuditMaterialViewV1{
		TaskId:        taskIDBytes[:],
		AuditKnown:    true,
		DrawHeight:    200,
		Sampled:       true,
		Worker:        workerOp,
		MaterialKnown: true,
		Material: &taskv1.MaterialLockState{
			Phase:     taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_UPLOAD,
			DueHeight: 300,
		},
	}
	keeper.mu.Unlock()
	_ = plane2.svc.Step(ctx, auditmat.TaskRef{TaskID: taskIDBytes})

	fp, key, envBytes, ok, err := plane2.keys.PhaseMaterial(chainID, taskIDBytes, auditmat.PhaseKey(false, 0))
	if err != nil || !ok {
		t.Fatalf("restarted node did not recover & seal parked video bundle from disk: ok=%v err=%v", ok, err)
	}
	defer key.Zero()

	// Chain locks the recovered bundle and opens sources for the verifier panel.
	bundleHash := sha256.Sum256(envBytes)
	keeper.mu.Lock()
	keeper.views[taskIDBytes] = &taskv1.V1AuditMaterialViewV1{
		TaskId:        taskIDBytes[:],
		AuditKnown:    true,
		DrawHeight:    200,
		Sampled:       true,
		Worker:        workerOp,
		MaterialKnown: true,
		Material: &taskv1.MaterialLockState{
			Phase:             taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED,
			BundleHash:        bundleHash[:],
			KeyFingerprint:    fp[:],
			SizeBytes:         uint64(len(envBytes)),
			SourcesOpenHeight: 210,
		},
		Panel: &taskv1.V1PanelAssignmentState{SeatOccupants: []string{verifierOp}},
	}
	keeper.mu.Unlock()

	// Deliver BOTH key (Builder) and encrypted video material (Verifier) THROUGH
	// the outbound relay using end-to-end worker SPKI pinning.
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, relaySrv.PublicAddr())
			},
			TLSClientConfig:   pinnedTLS(plane2.tls.SPKISHA256),
			ForceAttemptHTTP2: true,
		},
		Timeout: 5 * time.Second,
	}

	keyClient := cortexv1connect.NewAuditKeyServiceClient(httpClient, endpoint)
	kReq := &cortexv1.FetchAuditKeyRequestV1{
		SchemaVersion: 1, ChainId: chainID, TaskId: taskIDBytes[:],
		BuilderOperatorAddress: builderOp, IssuedUnixMs: uint64(time.Now().UnixMilli()), ServiceAuthorizationNonce: 6,
	}
	kDigest, err := dispatchwire.Digest(kReq)
	if err != nil {
		t.Fatal(err)
	}
	kReq.ServiceSignature, err = builderSign(ctx, kDigest)
	if err != nil {
		t.Fatal(err)
	}
	kResp, err := keyClient.FetchAuditKey(ctx, connect.NewRequest(kReq))
	if err != nil {
		t.Fatalf("FetchAuditKey through relay after reboot failed: %v", err)
	}
	if !bytes.Equal(kResp.Msg.GetAuditKey(), key.Bytes()) {
		t.Fatal("FetchAuditKey returned wrong key")
	}

	matClient := cortexv1connect.NewWorkerMaterialServiceClient(httpClient, endpoint)
	mReq := &cortexv1.FetchWorkerMaterialRequestV1{
		SchemaVersion: 1, ChainId: chainID, TaskId: taskIDBytes[:],
		WorkerOperatorAddress: workerOp, RequesterType: sharedv1.ParticipantType_PARTICIPANT_TYPE_CORTEX,
		RequesterOperatorAddress: verifierOp, Offset: 0, IssuedUnixMs: uint64(time.Now().UnixMilli()), ServiceAuthorizationNonce: 7,
	}
	mDigest, err := dispatchwire.Digest(mReq)
	if err != nil {
		t.Fatal(err)
	}
	mReq.ServiceSignature, err = verifierSign(ctx, mDigest)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := matClient.FetchWorkerMaterial(ctx, connect.NewRequest(mReq))
	if err != nil {
		t.Fatalf("FetchWorkerMaterial through relay after reboot failed: %v", err)
	}
	var gotEnv, gotKey []byte
	for stream.Receive() {
		if len(gotKey) == 0 {
			gotKey = append([]byte(nil), stream.Msg().GetAuditKey()...)
		}
		gotEnv = append(gotEnv, stream.Msg().GetData()...)
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("FetchWorkerMaterial stream err: %v", err)
	}
	openedKey, err := auditmaterial.KeyFromBytes(gotKey)
	if err != nil {
		t.Fatalf("KeyFromBytes: %v", err)
	}
	defer openedKey.Zero()
	packed, err := auditmaterial.Open(chainID, taskIDBytes, openedKey, gotEnv)
	if err != nil {
		t.Fatalf("Open delivered envelope: %v", err)
	}
	bundle, err := auditmaterial.Unpack(packed, 1<<20)
	if err != nil {
		t.Fatalf("Unpack delivered bundle: %v", err)
	}
	if got, _ := bundle.Get(auditmaterial.InputName); !bytes.Equal(got, inputBytes) {
		t.Fatal("delivered input.bin mismatch")
	}
	if got, _ := bundle.Get(auditmaterial.OutputName); !bytes.Equal(got, videoBytes) {
		t.Fatal("delivered output.bin mismatch")
	}
	if got, _ := bundle.Get(AuditMaterialOpeningName); !bytes.Equal(got, openingBytes) {
		t.Fatal("delivered anchor-opening.ivo mismatch")
	}

	// Relay certificate pin must be rejected end-to-end (relay cannot MITM).
	badHTTP := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, relaySrv.PublicAddr())
			},
			TLSClientConfig: pinnedTLS(relayPin),
		},
		Timeout: 5 * time.Second,
	}
	if _, err := cortexv1connect.NewAuditKeyServiceClient(badHTTP, endpoint).FetchAuditKey(ctx, connect.NewRequest(kReq)); err == nil {
		t.Fatal("verifier accepted relay cert pin instead of worker cert pin")
	}
}

// TestCombinedAdmissionBrakePreservesBothDiskLowAndRelayDisconnect proves that
// planeBrake.AdmissionBrakeActive keeps both diskLowActive() and
// relay.AdmissionBrakeActive() independently functional after merging both branches.
func TestCombinedAdmissionBrakePreservesBothDiskLowAndRelayDisconnect(t *testing.T) {
	ctx := context.Background()
	chainID := "trueopen-testnet-1"
	workerOp, _ := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{8}, 20))
	workerPub, workerSign := testSecpKey(t)
	sni := outboundrelay.DeterministicSNIPrefix(chainID, workerOp) + ".relay.example.com"
	endpoint := "https://" + sni + ":443"
	relayCert, relayPin := testRelayCert(t, "relay.example.com")

	keeper := &videoRelayKeeper{
		height: 100,
		views:  map[[32]byte]*taskv1.V1AuditMaterialViewV1{},
		keys: map[string]chainclient.ServiceKeySnapshot{
			workerOp: {OperatorAddress: workerOp, ServicePubkey: hex.EncodeToString(workerPub), AuthorizationNonce: 5, Status: "ACTIVE"},
		},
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
	relayCtx, relayCancel := context.WithCancel(ctx)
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
	for wait := time.Now().Add(2 * time.Second); time.Now().Before(wait) && relaySrv.ControlAddr() == ""; {
		time.Sleep(5 * time.Millisecond)
	}
	defer func() {
		relayCancel()
		<-relayDone
	}()

	secret := &auditmat.DiskSecret{Value: []byte("an operator's long secret"), Source: "test"}

	makePlane := func(diskSub string, minFree uint64) (*AuditMaterialPlane, *store.Store) {
		t.Helper()
		dir := t.TempDir()
		st, err := store.Open(ctx, filepath.Join(dir, "store"))
		if err != nil {
			t.Fatal(err)
		}
		ev, err := evidence.NewStore(filepath.Join(dir, "artifacts"), &evidence.LayoutStoreIndex{Store: st})
		if err != nil {
			st.Close()
			t.Fatal(err)
		}
		p, err := NewAuditMaterialPlane(AuditMaterialPlaneConfig{
			ChainID:      chainID,
			Operator:     workerOp,
			KeyDir:       filepath.Join(dir, "keys"),
			AllowNoRAMFS: true,
			KeyListen:    "",
			KeyEndpoint:  endpoint,
			DiskDir:      filepath.Join(dir, diskSub),
			DiskSecret:   secret,
			MinFreeDisk:  minFree,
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
			st.Close()
			t.Fatal(err)
		}
		return p, st
	}

	// Subcase A: healthy disk + relay disconnected -> brake ON; relay connected -> brake OFF.
	pHealthy, stHealthy := makePlane("disk-ok", 1<<20)
	defer stHealthy.Close()
	if !pHealthy.AdmissionBrake().AdmissionBrakeActive() {
		t.Fatal("brake must be active before relay connects even when disk is healthy")
	}
	sCtx, sCancel := context.WithCancel(ctx)
	sDone := make(chan error, 1)
	go func() { sDone <- pHealthy.ServeKeys(sCtx) }()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && pHealthy.relay.ActiveRelays() == 0; {
		time.Sleep(15 * time.Millisecond)
	}
	if pHealthy.relay.ActiveRelays() != 1 {
		t.Fatal("relay did not connect for healthy disk plane")
	}
	if pHealthy.AdmissionBrake().AdmissionBrakeActive() {
		t.Fatal("brake must clear when both relay and disk are healthy")
	}
	sCancel()
	<-sDone

	// Subcase B: relay CONNECTED + disk low -> brake MUST STAY ON!
	pLowDisk, stLowDisk := makePlane("disk-low", 1<<60)
	defer stLowDisk.Close()
	sCtx2, sCancel2 := context.WithCancel(ctx)
	sDone2 := make(chan error, 1)
	go func() { sDone2 <- pLowDisk.ServeKeys(sCtx2) }()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && pLowDisk.relay.ActiveRelays() == 0; {
		time.Sleep(15 * time.Millisecond)
	}
	if pLowDisk.relay.ActiveRelays() != 1 {
		t.Fatal("relay did not connect for low-disk plane")
	}
	if !pLowDisk.AdmissionBrake().AdmissionBrakeActive() {
		t.Fatal("brake must remain active when disk is low even though relay is connected")
	}
	sCancel2()
	<-sDone2
}
