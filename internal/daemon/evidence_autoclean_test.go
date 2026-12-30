package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type autoCleanKeeperStub struct {
	mu          sync.Mutex
	height      uint64
	heightErr   error
	views       map[[32]byte]*taskv1.V1AuditMaterialViewV1
	viewErr     error
	openChalls  map[string]uint64
	challErr    error
	anchorAudit map[string]*taskv1.AnchorAuditState
}

func (k *autoCleanKeeperStub) CommittedHeight(context.Context) (uint64, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.heightErr != nil {
		return 0, k.heightErr
	}
	return k.height, nil
}

func (k *autoCleanKeeperStub) V1AuditMaterial(_ context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.viewErr != nil {
		return nil, k.viewErr
	}
	var id [32]byte
	copy(id[:], taskID)
	if v, ok := k.views[id]; ok {
		return v, nil
	}
	return nil, chainclient.ErrNotFound
}

func (k *autoCleanKeeperStub) TaskChallengeSummary(_ context.Context, _ string, taskID string) (chainclient.TaskChallengeSummarySnapshot, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.challErr != nil {
		return chainclient.TaskChallengeSummarySnapshot{}, k.challErr
	}
	return chainclient.TaskChallengeSummarySnapshot{OpenChallengeCount: k.openChalls[taskID]}, nil
}

func (k *autoCleanKeeperStub) AnchorAudit(_ context.Context, taskID string) (*taskv1.AnchorAuditState, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if a, ok := k.anchorAudit[taskID]; ok {
		return a, nil
	}
	return nil, chainclient.ErrNotFound
}

func openAutoCleanFixture(t *testing.T) (string, *store.Store, *evidence.Store) {
	t.Helper()
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "evidence")
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "cortex.kv"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	evStore, err := evidence.NewStore(root, &evidence.LayoutStoreIndex{Store: db})
	if err != nil {
		t.Fatalf("evidence.NewStore: %v", err)
	}
	return root, db, evStore
}

func walkResidualFiles(t *testing.T, root string) (int, int64) {
	t.Helper()
	count := 0
	var size int64
	err := filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if !info.IsDir() {
			count++
			size += info.Size()
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return count, size
}

func TestEvidenceAutoCleanerFailClosedOnRecheckOpenAuditAndChainOutage(t *testing.T) {
	ctx := context.Background()
	root, db, evStore := openAutoCleanFixture(t)

	const secretPrompt = "TOP_SECRET_USER_PROMPT_DO_NOT_LOG"
	const secretOutput = "TOP_SECRET_MODEL_OUTPUT_DO_NOT_LOG"

	idRecheck := [32]byte{0x11}
	idAudited := [32]byte{0x22}
	idUnknown := [32]byte{0x33}
	idUnfinished := [32]byte{0x44}

	writeTask := func(id [32]byte, terminal bool) codec.Hash {
		th := codec.HashBytes(id[:])
		tid := hex.EncodeToString(id[:])
		if _, err := evStore.Write(ctx, evidence.WriteRequest{
			TaskHash: th, SessionID: "s1", TaskID: tid,
			Kind: string(layout.ArtifactTaskInput), Data: []byte(secretPrompt),
			FinalityHeight: 100, CleanupHeight: 160,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := evStore.Write(ctx, evidence.WriteRequest{
			TaskHash: th, SessionID: "s1", TaskID: tid,
			Kind: string(layout.ArtifactWorkerOutput), Data: []byte(secretOutput),
		}); err != nil {
			t.Fatal(err)
		}
		if terminal {
			if err := layout.MergeEvidence(ctx, db, layout.StoredHash(th), layout.Evidence{
				TaskID:               tid,
				SessionID:            "s1",
				TerminalOrSettled:    true,
				RetentionStartHeight: 100,
				CleanupHeight:        160,
				Worked:               &layout.WorkedTask{},
			}); err != nil {
				t.Fatal(err)
			}
		}
		return th
	}

	hRecheck := writeTask(idRecheck, true)
	hAudited := writeTask(idAudited, true)
	hUnknown := writeTask(idUnknown, true)
	hUnfinished := writeTask(idUnfinished, false)

	if err := db.SetKeeperLastProcessedHeight(ctx, 500); err != nil {
		t.Fatal(err)
	}
	keeper := &autoCleanKeeperStub{
		height: 500,
		views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{
			idRecheck: {TaskId: idRecheck[:], AuditKnown: true, DrawHeight: 110, RecheckPossible: true},
			idAudited: {TaskId: idAudited[:], AuditKnown: true, DrawHeight: 110, Sampled: true, Conclusion: taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED},
			// idUnknown absent from keeper.views
		},
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cleaner, err := NewEvidenceAutoCleaner(EvidenceAutoCleanerConfig{
		Root:                   root,
		Store:                  db,
		Keeper:                 keeper,
		RetentionPolicyVersion: "retention-v1",
		MinimumRetentionBlocks: 60,
		SweepGracePeriod:       0,
		V1Required:             true,
		Logger:                 logger,
	})
	if err != nil {
		t.Fatalf("NewEvidenceAutoCleaner: %v", err)
	}

	// Pass 1: none may be deleted (recheck=true, audit open, unknown first pass, unfinished).
	res, err := cleaner.StepWithResult(ctx)
	if err != nil {
		t.Fatalf("Step 1 error: %v", err)
	}
	if res.Cleaned != 0 || res.Trashed != 0 {
		t.Fatalf("pass 1 unexpectedly cleaned %+v", res)
	}
	for _, h := range []codec.Hash{hRecheck, hAudited, hUnknown, hUnfinished} {
		if err := evStore.VerifyTaskObjects(ctx, h); err != nil {
			t.Fatalf("task %x lost bytes on pass 1: %v", h, err)
		}
	}

	// Chain outage: CommittedHeight fails -> fail-closed, 0 cleaned, alarm logged without plaintext.
	keeper.mu.Lock()
	keeper.heightErr = errors.New("rpc timeout")
	keeper.mu.Unlock()
	cleaner.runStep(ctx)
	snap := cleaner.Snapshot()
	if snap.Errors != 1 || snap.ConsecutiveFailures != 1 {
		t.Fatalf("outage snapshot = %+v, want Errors=1 ConsecutiveFailures=1", snap)
	}
	if strings.Contains(logBuf.String(), secretPrompt) || strings.Contains(logBuf.String(), secretOutput) {
		t.Fatalf("alarm log leaked user plaintext: %s", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), "ALARM:") {
		t.Fatalf("expected ALARM log on failure, got: %s", logBuf.String())
	}

	// Chain recovers, V1AuditMaterial fails -> still fail-closed, 0 cleaned.
	keeper.mu.Lock()
	keeper.heightErr = nil
	keeper.viewErr = errors.New("abci query failed")
	keeper.mu.Unlock()
	if res, err := cleaner.StepWithResult(ctx); err == nil || res.Cleaned != 0 {
		t.Fatalf("V1AuditMaterial error should fail closed: res=%+v err=%v", res, err)
	}

	// Chain recovers, height advances to 505: idUnknown now clears on second pass,
	// while idRecheck (recheck_possible=true), idAudited (open audit), and idUnfinished remain.
	keeper.mu.Lock()
	keeper.viewErr = nil
	keeper.height = 505
	keeper.mu.Unlock()
	if err := db.SetKeeperLastProcessedHeight(ctx, 505); err != nil {
		t.Fatal(err)
	}
	res, err = cleaner.StepWithResult(ctx)
	if err != nil {
		t.Fatalf("recovery Step error: %v", err)
	}
	if res.Cleaned != 1 {
		t.Fatalf("expected only second-pass unknown task cleaned, got %+v", res)
	}
	if snap := cleaner.Snapshot(); snap.ConsecutiveFailures != 0 || snap.LastSuccessUnix == 0 {
		t.Fatalf("expected ConsecutiveFailures reset to 0 after success, got %+v", snap)
	}
	for _, h := range []codec.Hash{hRecheck, hAudited, hUnfinished} {
		if err := evStore.VerifyTaskObjects(ctx, h); err != nil {
			t.Fatalf("protected task %x lost bytes: %v", h, err)
		}
	}
}

func TestEvidenceAutoCleanerZeroResidueAndCrashOrphanRecovery(t *testing.T) {
	ctx := context.Background()
	root, db, evStore := openAutoCleanFixture(t)

	// 1. Write a worked text task with input on owner hash and output on child dispatch scope.
	id := [32]byte{0xaa}
	taskID := hex.EncodeToString(id[:])
	taskHash := codec.HashBytes([]byte("worked-text-task"))
	ticketHash := layout.StoredHash{0xbb}
	scopeHash := codec.Hash(layout.DispatchEvidenceScope(layout.StoredHash(taskHash), ticketHash))

	if _, _, err := layout.PutDispatchOffer(ctx, db, layout.DispatchRecord{
		TicketHash: ticketHash, TaskID: layout.StoredHash(id), TaskHash: layout.StoredHash(taskHash),
		Builder: "trueopen1builder", Ticket: []byte{1}, SignedOrder: []byte{1},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := evStore.Write(ctx, evidence.WriteRequest{
		TaskHash: taskHash, SessionID: "sess-1", TaskID: taskID,
		Kind: string(layout.ArtifactTaskInput), Data: []byte("user prompt input"),
		FinalityHeight: 200, CleanupHeight: 260,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := evStore.Write(ctx, evidence.WriteRequest{
		TaskHash: scopeHash, SessionID: "sess-1", TaskID: taskID,
		Kind: string(layout.ArtifactWorkerOutput), Data: []byte("model generated output"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := layout.MergeEvidence(ctx, db, layout.StoredHash(taskHash), layout.Evidence{
		TaskID:               taskID,
		SessionID:            "sess-1",
		TerminalOrSettled:    true,
		RetentionStartHeight: 200,
		CleanupHeight:        260,
		Worked:               &layout.WorkedTask{DispatchTicketHash: ticketHash},
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Simulate crash-orphaned unindexed directory under tasks/ + stale verifier scratch + orphan opening.
	orphanHash := codec.HashBytes([]byte("crash-orphan"))
	orphanFile := filepath.Join(root, "tasks", hex.EncodeToString(orphanHash[:])[:2], hex.EncodeToString(orphanHash[:]), "input", "abc")
	if err := os.MkdirAll(filepath.Dir(orphanFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orphanFile, []byte("orphan prompt"), 0o600); err != nil {
		t.Fatal(err)
	}

	verifierWorkDir := filepath.Join(t.TempDir(), "checker-work")
	verifierMatDir := filepath.Join(verifierWorkDir, "v1-material")
	if err := os.MkdirAll(verifierMatDir, 0o700); err != nil {
		t.Fatal(err)
	}
	orphanTaskHex := strings.Repeat("c", 64)
	activeTaskHex := strings.Repeat("d", 64)
	stalePaths := []string{
		filepath.Join(verifierWorkDir, "tasks-"+orphanTaskHex+".json"),
		filepath.Join(verifierWorkDir, "verdict-"+orphanTaskHex+".json"),
		filepath.Join(verifierMatDir, orphanTaskHex+".input.bin"),
		filepath.Join(verifierMatDir, orphanTaskHex+".ivo"),
		filepath.Join(verifierMatDir, orphanTaskHex+".bin"),
		filepath.Join(verifierMatDir, activeTaskHex+".input.bin"),
	}
	oldTime := time.Now().Add(-10 * time.Minute)
	for _, p := range stalePaths {
		if err := os.WriteFile(p, []byte("scratch"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}
	// Fresh in-flight atomic *.tmp must survive periodic sweeps.
	freshMatTmp := filepath.Join(verifierMatDir, orphanTaskHex+".ivo.live123.tmp")
	if err := os.WriteFile(freshMatTmp, []byte("inflight"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Diffusion state dir with one stale orphaned opening .ivo and one fresh .tmp.
	diffStateDir := t.TempDir()
	diffWorker, err := NewDiffusionWorker(DiffusionWorkerConfig{
		Service:       &imgvid.Service{},
		Registry:      imgvid.Registry{},
		StateDir:      diffStateDir,
		PublicBaseURL: "https://worker.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	orphanOpening := filepath.Join(diffStateDir, "openings", orphanTaskHex+".ivo")
	if err := os.WriteFile(orphanOpening, []byte("orphan opening bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(orphanOpening, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	freshOpeningTmp := filepath.Join(diffStateDir, "openings", orphanTaskHex+".ivo.live999.tmp")
	if err := os.WriteFile(freshOpeningTmp, []byte("inflight opening"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := db.SetKeeperLastProcessedHeight(ctx, 300); err != nil {
		t.Fatal(err)
	}
	keeper := &autoCleanKeeperStub{
		height: 300,
		views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{
			id: {TaskId: id[:], AuditKnown: true, DrawHeight: 205, Sampled: false, RecheckPossible: false},
		},
	}

	cleaner, err := NewEvidenceAutoCleaner(EvidenceAutoCleanerConfig{
		Root:                   root,
		Store:                  db,
		Keeper:                 keeper,
		Diffusion:              diffWorker,
		VerifierWorkDirs:       []string{verifierWorkDir},
		VerifierMaterialDirs:   []string{verifierMatDir},
		IsVerifierTaskActive:   func(tid string) bool { return tid == activeTaskHex },
		RetentionPolicyVersion: "retention-v1",
		MinimumRetentionBlocks: 60,
		SweepGracePeriod:       0,
		V1Required:             true,
	})
	if err != nil {
		t.Fatalf("NewEvidenceAutoCleaner: %v", err)
	}

	res, err := cleaner.StepWithResult(ctx)
	if err != nil {
		t.Fatalf("StepWithResult: %v", err)
	}
	if res.Cleaned != 2 || res.OrphansTrashed != 1 || res.OpeningsRemoved != 1 || res.VerifierRemoved != 5 {
		t.Fatalf("unexpected step result: %+v", res)
	}

	// Evidence root must have strictly 0 files / 0 bytes remaining.
	files, bytesLeft := walkResidualFiles(t, root)
	if files != 0 || bytesLeft != 0 {
		t.Fatalf("evidence root residual files=%d bytes=%d, want 0/0", files, bytesLeft)
	}
	// Stale orphan opening must be gone; fresh in-flight *.tmp files must survive.
	if _, err := os.Stat(orphanOpening); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphan opening still exists: %v", err)
	}
	if _, err := os.Stat(freshOpeningTmp); err != nil {
		t.Fatalf("fresh in-flight opening tmp was deleted: %v", err)
	}
	if _, err := os.Stat(freshMatTmp); err != nil {
		t.Fatalf("fresh in-flight verifier material tmp was deleted: %v", err)
	}
	// Active verifier file must stay; orphan verifier files must be gone.
	if _, err := os.Stat(filepath.Join(verifierMatDir, activeTaskHex+".input.bin")); err != nil {
		t.Fatalf("active verifier file was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(verifierMatDir, orphanTaskHex+".input.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphan verifier material still exists: %v", err)
	}
	if snap := cleaner.Snapshot(); snap.CleanedTasks != 2 || snap.RetainedBytes != 0 || snap.Errors != 0 {
		t.Fatalf("snapshot = %+v", snap)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDiffusionV1ServiceCleanupCoversImageSpeechAndVideoWithRetry(t *testing.T) {
	ctx := context.Background()
	stateDir := t.TempDir()
	now := time.Unix(1_700_000_000, 0).UTC()

	var (
		mu             sync.Mutex
		deleteCalls    = map[string]int{}
		failFirstOnce  = true
		storedOnEngine = map[string]bool{}
		healthHits     atomic.Int64
	)

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/v1/health":
				healthHits.Add(1)
				body, _ := json.Marshal(map[string]any{"ok": true, "role": "worker", "delete_order": true})
				return &http.Response{StatusCode: http.StatusOK, ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{"Content-Type": {"application/json"}}}, nil
			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/order/"):
				tid := strings.TrimPrefix(r.URL.Path, "/v1/order/")
				mu.Lock()
				defer mu.Unlock()
				deleteCalls[tid]++
				if failFirstOnce {
					failFirstOnce = false
					errBody := []byte(`{"error":"io busy"}`)
					return &http.Response{StatusCode: http.StatusInternalServerError, ContentLength: int64(len(errBody)), Body: io.NopCloser(bytes.NewReader(errBody))}, nil
				}
				existed := storedOnEngine[tid]
				delete(storedOnEngine, tid)
				body, _ := json.Marshal(map[string]bool{"deleted": existed})
				return &http.Response{StatusCode: http.StatusOK, ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{"Content-Type": {"application/json"}}}, nil
			default:
				notFound := []byte(`{}`)
				return &http.Response{StatusCode: http.StatusNotFound, ContentLength: int64(len(notFound)), Body: io.NopCloser(bytes.NewReader(notFound))}, nil
			}
		}),
	}

	reg := imgvid.Registry{Models: map[string]json.RawMessage{
		"img-model":   json.RawMessage(`{"calls_per_step":1,"kind":"image"}`),
		"tts-model":   json.RawMessage(`{"calls_per_step":1,"kind":"speech","speech":{"channels":1,"sample_rate":24000}}`),
		"video-model": json.RawMessage(`{"calls_per_step":1,"kind":"video"}`),
	}}

	keeper := &autoCleanKeeperStub{
		height: 1000,
		views:  map[[32]byte]*taskv1.V1AuditMaterialViewV1{},
	}

	makeWorker := func() *DiffusionWorker {
		w, err := NewDiffusionWorker(DiffusionWorkerConfig{
			Service:       &imgvid.Service{BaseURL: "http://ivc.local", Client: client},
			Registry:      reg,
			StateDir:      stateDir,
			PublicBaseURL: "https://worker.example",
			Operator:      "trueopen1worker",
			Chain:         keeper,
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		w.setMaterialRoom(&AuditMaterialRoom{})
		return w
	}

	w := makeWorker()

	type caseOrder struct {
		id    [32]byte
		hexID string
		model string
	}
	orders := []caseOrder{
		{id: [32]byte{0x01}, hexID: hex.EncodeToString((&[32]byte{0x01})[:]), model: "img-model"},
		{id: [32]byte{0x02}, hexID: hex.EncodeToString((&[32]byte{0x02})[:]), model: "tts-model"},
		{id: [32]byte{0x03}, hexID: hex.EncodeToString((&[32]byte{0x03})[:]), model: "video-model"},
	}

	for _, o := range orders {
		h := sha256.Sum256([]byte(o.model))
		storedOnEngine[o.hexID] = true
		if err := w.tasks.putIfAbsent(diffusionTaskRecord{
			TaskID:        o.hexID,
			SessionID:     "sess",
			Model:         o.model,
			InputHash:     hex.EncodeToString(h[:]),
			Root:          hex.EncodeToString(h[:]),
			OpeningSHA256: hex.EncodeToString(h[:]),
			OpeningBytes:  16,
			OutputHash:    hex.EncodeToString(h[:]),
			RecordedAt:    now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stateDir, "openings", o.hexID+".ivo"), []byte("opening"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Initially recheck_possible=true -> must NOT delete any modality.
		keeper.views[o.id] = &taskv1.V1AuditMaterialViewV1{
			TaskId: o.id[:], AuditKnown: true, DrawHeight: 900, Sampled: false, RecheckPossible: true, Worker: "trueopen1worker",
		}
	}

	if err := w.Step(ctx); err != nil {
		t.Fatalf("Step with recheck_possible=true: %v", err)
	}
	mu.Lock()
	if len(storedOnEngine) != 3 {
		t.Fatalf("orders deleted while recheck_possible=true: %v", storedOnEngine)
	}
	mu.Unlock()

	// Advance past videoV1RecheckPollEvery (10m) and flip recheck_possible=false for all 3 modalities.
	now = now.Add(videoV1RecheckPollEvery + time.Second)
	for _, o := range orders {
		keeper.views[o.id].RecheckPossible = false
	}

	// First pass hits injected 500 on first order -> keeps PendingDelete=true on disk, deletes the other 2.
	err := w.Step(ctx)
	if err == nil {
		t.Fatal("expected error from injected 500 on first DELETE")
	}
	recs, rErr := w.tasks.list()
	if rErr != nil || len(recs) != 1 || !recs[0].PendingDelete {
		t.Fatalf("expected 1 PendingDelete record surviving 500, got %+v (err=%v)", recs, rErr)
	}

	// Simulate cortexd restart: new DiffusionWorker picks up persisted PendingDelete and completes deletion.
	wRestarted := makeWorker()
	if err := wRestarted.Step(ctx); err != nil {
		t.Fatalf("Step after restart: %v", err)
	}
	recs, rErr = wRestarted.tasks.list()
	if rErr != nil || len(recs) != 0 {
		t.Fatalf("expected 0 task records after restart retry, got %+v (err=%v)", recs, rErr)
	}
	mu.Lock()
	remaining := len(storedOnEngine)
	mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 orders left on engine, got %d", remaining)
	}
	openingsLeft, _ := walkResidualFiles(t, filepath.Join(stateDir, "openings"))
	if openingsLeft != 0 {
		t.Fatalf("expected 0 opening files left, got %d", openingsLeft)
	}
}

func TestEvidenceAutoCleanerTrashGraceBoundaryAndIOErrorRetry(t *testing.T) {
	ctx := context.Background()
	root, db, evStore := openAutoCleanFixture(t)

	id := [32]byte{0x55}
	taskID := hex.EncodeToString(id[:])
	taskHash := codec.HashBytes([]byte("grace-and-io-retry"))
	if _, err := evStore.Write(ctx, evidence.WriteRequest{
		TaskHash: taskHash, SessionID: "s1", TaskID: taskID,
		Kind: string(layout.ArtifactTaskInput), Data: []byte("prompt-bytes"),
		FinalityHeight: 100, CleanupHeight: 160,
	}); err != nil {
		t.Fatal(err)
	}
	if err := layout.MergeEvidence(ctx, db, layout.StoredHash(taskHash), layout.Evidence{
		TaskID: taskID, SessionID: "s1", TerminalOrSettled: true,
		RetentionStartHeight: 100, CleanupHeight: 160, Worked: &layout.WorkedTask{},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetKeeperLastProcessedHeight(ctx, 200); err != nil {
		t.Fatal(err)
	}
	keeper := &autoCleanKeeperStub{
		height: 200,
		views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{
			id: {TaskId: id[:], AuditKnown: true, DrawHeight: 105, RecheckPossible: false},
		},
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cleaner, err := NewEvidenceAutoCleaner(EvidenceAutoCleanerConfig{
		Root:                   root,
		Store:                  db,
		Keeper:                 keeper,
		RetentionPolicyVersion: "retention-v1",
		MinimumRetentionBlocks: 60,
		SweepGracePeriod:       5 * time.Minute,
		V1Required:             true,
		Logger:                 logger,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Pass 1: retires to trash/, but SweepGracePeriod (5m) holds it in trash/.
	res, err := cleaner.StepWithResult(ctx)
	if err != nil {
		t.Fatalf("pass 1: %v", err)
	}
	if res.Cleaned != 1 || res.Trashed != 1 || res.TrashRemoved != 0 {
		t.Fatalf("pass 1 = %+v, want Cleaned=1 Trashed=1 TrashRemoved=0", res)
	}
	hashHex := hex.EncodeToString(taskHash[:])
	trashTaskPath := filepath.Join(root, "trash", hashHex[:2], hashHex)
	if _, err := os.Stat(trashTaskPath); err != nil {
		t.Fatalf("expected trashed dir during grace period: %v", err)
	}

	// Backdate trashed dir past grace period, then simulate IO/permission failure on shard dir.
	past := time.Now().Add(-10 * time.Minute)
	if err := os.Chtimes(trashTaskPath, past, past); err != nil {
		t.Fatal(err)
	}
	shardDir := filepath.Dir(trashTaskPath)
	if os.Geteuid() != 0 {
		if err := os.Chmod(trashTaskPath, 0o500); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(shardDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(shardDir, 0o700)
			_ = os.Chmod(trashTaskPath, 0o700)
		})

		cleaner.runStep(ctx)
		snap := cleaner.Snapshot()
		if snap.Errors == 0 || snap.ConsecutiveFailures == 0 {
			t.Fatalf("expected IO error recorded, got %+v", snap)
		}
		if !strings.Contains(logBuf.String(), "ALARM:") {
			t.Fatalf("expected ALARM log on IO failure, got: %s", logBuf.String())
		}

		// Restore write permission; next pass retries and physically removes all bytes.
		if err := os.Chmod(shardDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(trashTaskPath, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(trashTaskPath, past, past); err != nil {
			t.Fatal(err)
		}
	}

	res, err = cleaner.StepWithResult(ctx)
	if err != nil {
		t.Fatalf("retry pass: %v", err)
	}
	if res.TrashRemoved != 1 {
		t.Fatalf("retry pass = %+v, want TrashRemoved=1", res)
	}
	if snap := cleaner.Snapshot(); snap.ConsecutiveFailures != 0 || snap.RemovedTrash != 1 {
		t.Fatalf("post-retry snapshot = %+v", snap)
	}
	files, bytesLeft := walkResidualFiles(t, root)
	if files != 0 || bytesLeft != 0 {
		t.Fatalf("residual files=%d bytes=%d after trash sweep, want 0/0", files, bytesLeft)
	}
}

func TestEvidenceAutoCleanerAuditPlaneHoldsTaskBlocksRetirement(t *testing.T) {
	ctx := context.Background()
	root, db, evStore := openAutoCleanFixture(t)

	id := [32]byte{0x66}
	taskID := hex.EncodeToString(id[:])
	taskHash := codec.HashBytes([]byte("held-by-audit-plane"))
	if _, err := evStore.Write(ctx, evidence.WriteRequest{
		TaskHash: taskHash, SessionID: "s1", TaskID: taskID,
		Kind: string(layout.ArtifactTaskInput), Data: []byte("held-input"),
		FinalityHeight: 100, CleanupHeight: 160,
	}); err != nil {
		t.Fatal(err)
	}
	if err := layout.MergeEvidence(ctx, db, layout.StoredHash(taskHash), layout.Evidence{
		TaskID: taskID, SessionID: "s1", TerminalOrSettled: true,
		RetentionStartHeight: 100, CleanupHeight: 160, Worked: &layout.WorkedTask{},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetKeeperLastProcessedHeight(ctx, 200); err != nil {
		t.Fatal(err)
	}
	keeper := &autoCleanKeeperStub{
		height: 200,
		views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{
			id: {TaskId: id[:], AuditKnown: true, DrawHeight: 105, RecheckPossible: false},
		},
	}

	keys, err := auditmat.OpenKeyStore(filepath.Join(t.TempDir(), "keys"), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.UpdateTaskState(id, func(s *auditmat.TaskState) bool {
		s.SampledHeight = 105
		return true
	}); err != nil {
		t.Fatal(err)
	}
	plane := &AuditMaterialPlane{keys: keys}

	cleaner, err := NewEvidenceAutoCleaner(EvidenceAutoCleanerConfig{
		Root:                   root,
		Store:                  db,
		Keeper:                 keeper,
		AuditPlane:             plane,
		RetentionPolicyVersion: "retention-v1",
		MinimumRetentionBlocks: 60,
		SweepGracePeriod:       0,
	})
	if err != nil {
		t.Fatal(err)
	}

	// While AuditMaterialPlane still holds task state, auto-cleaner must not retire it.
	res, err := cleaner.StepWithResult(ctx)
	if err != nil || res.Cleaned != 0 {
		t.Fatalf("retired while AuditPlane holds task: res=%+v err=%v", res, err)
	}

	// Once AuditMaterialPlane destroys task state, next pass retires and deletes to 0 bytes.
	if err := keys.Destroy(id); err != nil {
		t.Fatal(err)
	}
	res, err = cleaner.StepWithResult(ctx)
	if err != nil || res.Cleaned != 1 {
		t.Fatalf("failed to retire after AuditPlane release: res=%+v err=%v", res, err)
	}
	files, bytesLeft := walkResidualFiles(t, root)
	if files != 0 || bytesLeft != 0 {
		t.Fatalf("residual files=%d bytes=%d, want 0/0", files, bytesLeft)
	}
}

func TestEvidenceAutoCleanerFailClosedOnNilKeeperAndZeroProcessedHeight(t *testing.T) {
	ctx := context.Background()
	root, db, evStore := openAutoCleanFixture(t)

	id := [32]byte{0x71}
	taskID := hex.EncodeToString(id[:])
	taskHash := codec.HashBytes([]byte("fail-closed-height-guard"))
	if _, err := evStore.Write(ctx, evidence.WriteRequest{
		TaskHash: taskHash, SessionID: "s1", TaskID: taskID,
		Kind: string(layout.ArtifactTaskInput), Data: []byte("prompt"),
		FinalityHeight: 100, CleanupHeight: 160,
	}); err != nil {
		t.Fatal(err)
	}
	if err := layout.MergeEvidence(ctx, db, layout.StoredHash(taskHash), layout.Evidence{
		TaskID: taskID, SessionID: "s1", TerminalOrSettled: true,
		RetentionStartHeight: 100, CleanupHeight: 160,
	}); err != nil {
		t.Fatal(err)
	}

	// Case 1: Keeper == nil with processed > 0 must fail closed and return an error.
	if err := db.SetKeeperLastProcessedHeight(ctx, 500); err != nil {
		t.Fatal(err)
	}
	nilCleaner, err := NewEvidenceAutoCleaner(EvidenceAutoCleanerConfig{
		Root: root, Store: db, Keeper: nil,
		RetentionPolicyVersion: "retention-v1", MinimumRetentionBlocks: 60, SweepGracePeriod: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := nilCleaner.StepWithResult(ctx)
	if err == nil || res.ChainReadable || res.Cleaned != 0 {
		t.Fatalf("nil keeper should fail closed with error: res=%+v err=%v", res, err)
	}

	// Case 2: KeeperLastProcessedHeight == 0 while chain tip is 500 must fail closed (0 cleaned).
	if err := db.SetKeeperLastProcessedHeight(ctx, 0); err != nil {
		t.Fatal(err)
	}
	keeper := &autoCleanKeeperStub{
		height: 500,
		views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{
			id: {TaskId: id[:], AuditKnown: true, DrawHeight: 105, RecheckPossible: false},
		},
	}
	zeroProcCleaner, err := NewEvidenceAutoCleaner(EvidenceAutoCleanerConfig{
		Root: root, Store: db, Keeper: keeper,
		RetentionPolicyVersion: "retention-v1", MinimumRetentionBlocks: 60, SweepGracePeriod: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err = zeroProcCleaner.StepWithResult(ctx)
	if err != nil || res.ChainReadable || res.Cleaned != 0 {
		t.Fatalf("processed==0 must fail closed without jumping to tip: res=%+v err=%v", res, err)
	}
	if err := evStore.VerifyTaskObjects(ctx, taskHash); err != nil {
		t.Fatalf("evidence lost while processed==0: %v", err)
	}
}

func TestEvidenceAutoCleanerTwoPassUnknownGuardAppliesWithoutV1RequiredOrWorked(t *testing.T) {
	ctx := context.Background()
	root, db, evStore := openAutoCleanFixture(t)

	id := [32]byte{0x72}
	taskID := hex.EncodeToString(id[:])
	taskHash := codec.HashBytes([]byte("verifier-unknown-two-pass"))
	if _, err := evStore.Write(ctx, evidence.WriteRequest{
		TaskHash: taskHash, SessionID: "s1", TaskID: taskID,
		Kind: string(layout.ArtifactTaskInput), Data: []byte("verifier-input"),
		FinalityHeight: 100, CleanupHeight: 160,
	}); err != nil {
		t.Fatal(err)
	}
	// Worked == nil and V1Required == false.
	if err := layout.MergeEvidence(ctx, db, layout.StoredHash(taskHash), layout.Evidence{
		TaskID: taskID, SessionID: "s1", TerminalOrSettled: true,
		RetentionStartHeight: 100, CleanupHeight: 160,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetKeeperLastProcessedHeight(ctx, 300); err != nil {
		t.Fatal(err)
	}
	keeper := &autoCleanKeeperStub{height: 300, views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{}}

	cleaner, err := NewEvidenceAutoCleaner(EvidenceAutoCleanerConfig{
		Root: root, Store: db, Keeper: keeper,
		RetentionPolicyVersion: "retention-v1", MinimumRetentionBlocks: 60,
		SweepGracePeriod: 0, V1Required: false,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Pass 1 at height 300: unknown V1 must hold even when V1Required=false & Worked=nil.
	res, err := cleaner.StepWithResult(ctx)
	if err != nil || res.Cleaned != 0 {
		t.Fatalf("pass 1 bypassed two-pass guard: res=%+v err=%v", res, err)
	}

	// Pass 2 at strictly higher height 305: now clears.
	keeper.height = 305
	if err := db.SetKeeperLastProcessedHeight(ctx, 305); err != nil {
		t.Fatal(err)
	}
	res, err = cleaner.StepWithResult(ctx)
	if err != nil || res.Cleaned != 1 {
		t.Fatalf("pass 2 did not clear unknown task: res=%+v err=%v", res, err)
	}
	if files, bytesLeft := walkResidualFiles(t, root); files != 0 || bytesLeft != 0 {
		t.Fatalf("residual files=%d bytes=%d, want 0/0", files, bytesLeft)
	}
}

func TestEvidenceAutoCleanerChildScopeAfterDispatchGCAndMissingOwnerDoesNotAbort(t *testing.T) {
	ctx := context.Background()
	root, db, evStore := openAutoCleanFixture(t)

	// Task A: DispatchRecord was already deleted by dispatch_gc, but owner
	// Evidence still carries Worked.DispatchTicketHash. Both scope and owner must retire.
	idA := [32]byte{0x81}
	taskIDA := hex.EncodeToString(idA[:])
	ownerA := codec.HashBytes([]byte("owner-A-post-dispatch-gc"))
	ticketA := layout.StoredHash{0x91}
	scopeA := codec.Hash(layout.DispatchEvidenceScope(layout.StoredHash(ownerA), ticketA))
	if _, err := evStore.Write(ctx, evidence.WriteRequest{
		TaskHash: ownerA, SessionID: "s1", TaskID: taskIDA,
		Kind: string(layout.ArtifactTaskInput), Data: []byte("prompt-A"),
		FinalityHeight: 100, CleanupHeight: 160,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := evStore.Write(ctx, evidence.WriteRequest{
		TaskHash: scopeA, SessionID: "s1", TaskID: taskIDA,
		Kind: string(layout.ArtifactWorkerOutput), Data: []byte("output-A"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := layout.InferAssignmentBatch(ctx, db, layout.StoredHash(ownerA), layout.TaskRecord{}, layout.InferRecord{
		TaskID: taskIDA, DispatchTicketHash: ticketA, Stage: layout.StageSucceeded,
	}); err != nil {
		t.Fatal(err)
	}
	if err := layout.TaskTerminalBatch(ctx, db, layout.StoredHash(ownerA), layout.Evidence{
		TaskID: taskIDA, SessionID: "s1", TerminalOrSettled: true,
		RetentionStartHeight: 100, CleanupHeight: 160,
	}); err != nil {
		t.Fatal(err)
	}

	// Task B: DispatchRecord still exists and points to a missing owner Evidence row,
	// while scopeB has matured RetentionStartHeight. Must NOT head-of-line abort Task A.
	ownerB := codec.HashBytes([]byte("missing-owner-B"))
	ticketB := layout.StoredHash{0x92}
	scopeB := codec.Hash(layout.DispatchEvidenceScope(layout.StoredHash(ownerB), ticketB))
	if _, _, err := layout.PutDispatchOffer(ctx, db, layout.DispatchRecord{
		TicketHash: ticketB, TaskID: layout.StoredHash{0x82}, TaskHash: layout.StoredHash(ownerB),
		Builder: "trueopen1builder", Ticket: []byte{1}, SignedOrder: []byte{1},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := evStore.Write(ctx, evidence.WriteRequest{
		TaskHash: scopeB, SessionID: "s1", TaskID: hex.EncodeToString((&[32]byte{0x82})[:]),
		Kind: string(layout.ArtifactWorkerOutput), Data: []byte("dangling-scope-B"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := layout.MergeEvidence(ctx, db, layout.StoredHash(scopeB), layout.Evidence{
		RetentionStartHeight: 100, CleanupHeight: 160, TerminalOrSettled: false,
	}); err != nil {
		t.Fatal(err)
	}

	if err := db.SetKeeperLastProcessedHeight(ctx, 300); err != nil {
		t.Fatal(err)
	}
	keeper := &autoCleanKeeperStub{
		height: 300,
		views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{
			idA: {TaskId: idA[:], AuditKnown: true, DrawHeight: 105, RecheckPossible: false},
		},
	}
	cleaner, err := NewEvidenceAutoCleaner(EvidenceAutoCleanerConfig{
		Root: root, Store: db, Keeper: keeper,
		RetentionPolicyVersion: "retention-v1", MinimumRetentionBlocks: 60, SweepGracePeriod: 0,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := cleaner.StepWithResult(ctx)
	if err != nil {
		t.Fatalf("StepWithResult aborted on missing owner: %v", err)
	}
	if res.Cleaned != 2 {
		t.Fatalf("expected both ownerA and scopeA cleaned after dispatch_gc, got %+v", res)
	}
	if _, err := layout.GetEvidenceRecord(ctx, db, layout.StoredHash(ownerA)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ownerA still indexed: %v", err)
	}
	if _, err := layout.GetEvidenceRecord(ctx, db, layout.StoredHash(scopeA)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("scopeA leaked after dispatch_gc: %v", err)
	}
}

func TestEvidenceAutoCleanerAuditPlaneProtectsUnindexedBundleViaTaskIDMapping(t *testing.T) {
	ctx := context.Background()
	root, db, evStore := openAutoCleanFixture(t)

	// Distinct taskID != taskHash != scopeHash.
	id := [32]byte{0x99}
	taskID := hex.EncodeToString(id[:])
	taskHash := codec.HashBytes([]byte("distinct-task-hash"))
	ticketHash := layout.StoredHash{0x9a}
	scopeHash := codec.Hash(layout.DispatchEvidenceScope(layout.StoredHash(taskHash), ticketHash))

	// Publish a bundle directly under scopeHash (PublishBundle writes no Evidence index row).
	if _, err := evStore.PublishBundle(ctx, evidence.BundleRequest{
		ID:        evidence.WorkerTokenBundle(scopeHash),
		Manifest:  []byte(`{"v":1}`),
		Artifacts: [][]byte{[]byte("token-ids-payload")},
	}); err != nil {
		t.Fatal(err)
	}
	// Record InferRecord linking taskID -> taskHash + ticketHash, then mark task held in AuditMaterialPlane.
	if err := layout.InferAssignmentBatch(ctx, db, layout.StoredHash(taskHash), layout.TaskRecord{}, layout.InferRecord{
		TaskID: taskID, DispatchTicketHash: ticketHash, Stage: layout.StageSucceeded,
	}); err != nil {
		t.Fatal(err)
	}
	keys, err := auditmat.OpenKeyStore(filepath.Join(t.TempDir(), "keys"), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.UpdateTaskState(id, func(s *auditmat.TaskState) bool {
		s.SampledHeight = 105
		return true
	}); err != nil {
		t.Fatal(err)
	}
	plane := &AuditMaterialPlane{keys: keys}

	if err := db.SetKeeperLastProcessedHeight(ctx, 300); err != nil {
		t.Fatal(err)
	}
	keeper := &autoCleanKeeperStub{height: 300, views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{}}
	cleaner, err := NewEvidenceAutoCleaner(EvidenceAutoCleanerConfig{
		Root: root, Store: db, Keeper: keeper, AuditPlane: plane,
		RetentionPolicyVersion: "retention-v1", MinimumRetentionBlocks: 60, SweepGracePeriod: 0,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Pass 1: ReconcileOrphans must NOT reap unindexed scopeHash while AuditPlane holds taskID.
	res, err := cleaner.StepWithResult(ctx)
	if err != nil {
		t.Fatalf("pass 1: %v", err)
	}
	if res.OrphansTrashed != 0 {
		t.Fatalf("ReconcileOrphans trashed active bundle scope while AuditPlane held taskID: %+v", res)
	}
	if _, _, err := evStore.ReadBundleManifest(evidence.WorkerTokenBundle(scopeHash)); err != nil {
		t.Fatalf("bundle lost while AuditPlane held taskID: %v", err)
	}

	// Once InferRecord is cleared and AuditPlane destroys taskID, ReconcileOrphans reaps it cleanly.
	if err := layout.TaskTerminalBatch(ctx, db, layout.StoredHash(taskHash), layout.Evidence{
		TaskID: taskID, TerminalOrSettled: true, RetentionStartHeight: 100, CleanupHeight: 160,
	}); err != nil {
		t.Fatal(err)
	}
	if err := keys.Destroy(id); err != nil {
		t.Fatal(err)
	}
	if err := (&evidence.LayoutStoreIndex{Store: db}).DeleteEvidence(ctx, taskHash); err != nil {
		t.Fatal(err)
	}
	res, err = cleaner.StepWithResult(ctx)
	if err != nil {
		t.Fatalf("pass 2: %v", err)
	}
	if res.OrphansTrashed != 1 {
		t.Fatalf("expected unindexed scope reaped after release, got %+v", res)
	}
	if files, bytesLeft := walkResidualFiles(t, root); files != 0 || bytesLeft != 0 {
		t.Fatalf("residual files=%d bytes=%d, want 0/0", files, bytesLeft)
	}
}
