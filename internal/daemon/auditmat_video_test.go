package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/worker"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

func kindRegistry(kind string) imgvid.Registry {
	return imgvid.Registry{Models: map[string]json.RawMessage{"m": json.RawMessage(`{"calls_per_step":1,"kind":"` + kind + `"}`)}}
}

// A node says that it keeps the material of every order only when it does.
func TestMaterialProtocolVersionSaysWhatIsKept(t *testing.T) {
	video := &DiffusionWorker{cfg: DiffusionWorkerConfig{Service: &imgvid.Service{}, Registry: kindRegistry("video")}}
	image := &DiffusionWorker{cfg: DiffusionWorkerConfig{Service: &imgvid.Service{}, Registry: kindRegistry("image")}}
	speech := &DiffusionWorker{cfg: DiffusionWorkerConfig{Service: &imgvid.Service{}, Registry: imgvid.Registry{
		Models: map[string]json.RawMessage{"m": json.RawMessage(`{"calls_per_step":1,"kind":"speech","speech":{"channels":1,"sample_rate":24000}}`)},
	}}}
	mixed := &DiffusionWorker{cfg: DiffusionWorkerConfig{Service: &imgvid.Service{}, Registry: imgvid.Registry{
		Models: map[string]json.RawMessage{
			"v": json.RawMessage(`{"calls_per_step":1,"kind":"video"}`),
			"i": json.RawMessage(`{"calls_per_step":1,"kind":"image"}`),
		},
	}}}
	empty := &DiffusionWorker{cfg: DiffusionWorkerConfig{Service: &imgvid.Service{}, Registry: imgvid.Registry{}}}
	bad := &DiffusionWorker{cfg: DiffusionWorkerConfig{Service: &imgvid.Service{}, Registry: imgvid.Registry{
		Models: map[string]json.RawMessage{"m": json.RawMessage(`{invalid`)},
	}}}
	staged := &DiffusionWorker{cfg: DiffusionWorkerConfig{MM7Loopback: &imgvid.MM7LoopbackClient{}, Registry: kindRegistry("image")}}
	for _, c := range []struct {
		what      string
		diffusion *DiffusionWorker
		disk      bool
		want      string
	}{
		{"text", nil, false, materialProtocolV2},
		{"text with a disk copy", nil, true, materialProtocolV2},
		{"staged images", staged, false, materialProtocolV1},
		{"staged images with a disk copy", staged, true, materialProtocolV2},
		{"service images", image, false, materialProtocolV1},
		{"service images with a disk copy", image, true, materialProtocolV1},
		{"service speech", speech, false, materialProtocolV1},
		{"service speech with a disk copy", speech, true, materialProtocolV1},
		{"video", video, false, materialProtocolV1},
		{"video with a disk copy", video, true, materialProtocolV2},
		{"mixed video and image with a disk copy", mixed, true, materialProtocolV1},
		{"empty service registry with a disk copy", empty, true, materialProtocolV1},
		{"malformed service registry with a disk copy", bad, true, materialProtocolV1},
	} {
		p := &AuditMaterialPlane{cfg: AuditMaterialPlaneConfig{Diffusion: c.diffusion}}
		if c.disk {
			p.cfg.DiskDir, p.cfg.DiskSecret = filepath.Join(t.TempDir(), "disk"), &auditmat.DiskSecret{Source: "test"}
		}
		if got := p.materialProtocolVersion(); got != c.want {
			t.Errorf("%s: %s, want %s", c.what, got, c.want)
		}
	}
}

// videoHarness wires a real DiffusionWorker serving a video entry behind an
// ivc.Service fake, together with an optional AuditMaterialPlane and fake chain.
type videoHarness struct {
	t            *testing.T
	taskID       string
	taskIDBytes  [32]byte
	registration string
	input        []byte
	file         []byte
	opening      []byte
	registry     imgvid.Registry

	mu            sync.Mutex
	serviceStatus int // 0 => normal 200
	fileGone      bool
	corruptFile   bool
	advertDelete  bool
	deleteStatus  int // 0 => 200 {"deleted": !deleteAbsent}
	deleteAbsent  bool
	readHits      atomic.Int64
	deleteHits    atomic.Int64
	srv           *httptest.Server
	stateDir      string

	keeper *videoPlaneKeeper
	worker *DiffusionWorker
	plane  *AuditMaterialPlane
	now    time.Time
	nowMu  sync.Mutex
}

type videoPlaneKeeper struct {
	*planeKeeper
	v1Queries atomic.Int64
}

func (k *videoPlaneKeeper) AnchorAudit(context.Context, string) (*taskv1.AnchorAuditState, error) {
	return nil, chainclient.ErrNotFound
}

func (k *videoPlaneKeeper) V1AuditMaterial(ctx context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	k.v1Queries.Add(1)
	return k.planeKeeper.V1AuditMaterial(ctx, taskID)
}

func (k *videoPlaneKeeper) TaskV1ProtocolEnabled(context.Context, string) (bool, error) {
	return true, nil
}

func newVideoHarness(t *testing.T, withPlane, withDisk bool) *videoHarness {
	t.Helper()
	taskID := strings.Repeat("a1", 32)
	var idBytes [32]byte
	rawID, _ := hex.DecodeString(taskID)
	copy(idBytes[:], rawID)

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

	input := []byte(`{"prompt":"a red bicycle","negative_prompt":"","seed":"42","guidance_milli":5000}`)
	file := []byte("fake-mp4-video-bytes-for-test")
	opening := []byte("IVO1-video-opening-bytes")
	req, err := imgvid.BuildRequest(registry, regHash, 500, imgvid.VideoGeneration, taskID, input)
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
	fileSum := sha256.Sum256(file)
	openSum := sha256.Sum256(opening)
	root, filePath := testVideoMerkleRootAndPath(t, entry, req, file)

	h := &videoHarness{
		t:            t,
		taskID:       taskID,
		taskIDBytes:  idBytes,
		registration: regHash,
		input:        input,
		file:         file,
		opening:      opening,
		registry:     registry,
		now:          time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
	}
	commitment := imgvid.ServiceCommitment{
		RequestID:      taskID,
		Root:           hex.EncodeToString(root[:]),
		NLeaves:        leaves,
		OpeningSHA256:  hex.EncodeToString(openSum[:]),
		OpeningBytes:   uint64(len(opening)),
		FileSHA256:     hex.EncodeToString(fileSum[:]),
		FileBytes:      uint64(len(file)),
		MediaType:      "video/mp4",
		OutputFilePath: filePath,
		DeviceID:       "GPU-0",
		SessionID:      "s1",
	}

	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		status := h.serviceStatus
		gone := h.fileGone
		corrupt := h.corruptFile
		advertDelete := h.advertDelete
		delStatus := h.deleteStatus
		delAbsent := h.deleteAbsent
		h.mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/health":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "role": "worker", "delete_order": advertDelete})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/order/"+taskID:
			h.deleteHits.Add(1)
			if delStatus != 0 {
				w.WriteHeader(delStatus)
				if delStatus == http.StatusConflict {
					_, _ = w.Write([]byte(`{"error":"order is generating"}`))
				}
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": !delAbsent})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/generate":
			_, _ = io.Copy(io.Discard, r.Body)
			h.mu.Lock()
			h.fileGone = false
			h.corruptFile = false
			h.mu.Unlock()
			_ = json.NewEncoder(w).Encode(commitment)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/file/"+taskID:
			h.readHits.Add(1)
			if status != 0 {
				w.WriteHeader(status)
				return
			}
			if gone {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if corrupt {
				_, _ = w.Write([]byte("corrupted-mp4"))
				return
			}
			_, _ = w.Write(h.file)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/input/"+taskID:
			h.readHits.Add(1)
			if status != 0 {
				w.WriteHeader(status)
				return
			}
			if gone {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(h.input)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/opening/"+taskID:
			h.readHits.Add(1)
			if status != 0 {
				w.WriteHeader(status)
				return
			}
			if gone {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(h.opening)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(h.srv.Close)

	h.keeper = &videoPlaneKeeper{
		planeKeeper: &planeKeeper{height: 100, views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{}},
	}
	h.stateDir = filepath.Join(t.TempDir(), "state")
	w, err := NewDiffusionWorker(DiffusionWorkerConfig{
		Service:       &imgvid.Service{BaseURL: h.srv.URL},
		Registry:      registry,
		StateDir:      h.stateDir,
		PublicBaseURL: "https://video.example/ivc",
		Operator:      "trueopen1worker",
		Chain:         h.keeper,
		RecordTTL:     time.Hour,
		Now: func() time.Time {
			h.nowMu.Lock()
			defer h.nowMu.Unlock()
			return h.now
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.worker = w

	if withPlane {
		pcfg := AuditMaterialPlaneConfig{
			Keeper:    h.keeper,
			Diffusion: h.worker,
		}
		if withDisk {
			pcfg.DiskDir = filepath.Join(t.TempDir(), "disk")
			pcfg.DiskSecret = &auditmat.DiskSecret{Value: []byte("an operator's long secret"), Source: "test"}
		}
		h.plane = newTestAuditMaterialPlane(t, pcfg)
	}
	return h
}

func testVideoMerkleRootAndPath(t *testing.T, entry imgvid.Entry, req imgvid.Request, file []byte) ([32]byte, []string) {
	t.Helper()
	leaves, err := imgvid.LeafCount(req.Steps, entry.CallsPerStep)
	if err != nil {
		t.Fatal(err)
	}
	// Exact path length for the last leaf (index = leaves - 1) in RFC 6962 / 9162.
	depth := 0
	for node, last := leaves-1, leaves-1; last != 0; {
		depth++
		if node&1 == 0 {
			for node&1 == 0 && node != 0 {
				node >>= 1
				last >>= 1
			}
		}
		node >>= 1
		last >>= 1
	}
	pathBytes := make([][32]byte, depth)
	pathHex := make([]string, depth)
	for i := range pathBytes {
		pathBytes[i] = sha256.Sum256([]byte{byte(i + 1)})
		pathHex[i] = hex.EncodeToString(pathBytes[i][:])
	}
	root, gotLeaves, err := entry.FileRoot(req, file, pathBytes)
	if err != nil || gotLeaves != leaves {
		t.Fatalf("FileRoot: leaves=%d want=%d err=%v", gotLeaves, leaves, err)
	}
	return root, pathHex
}

func (h *videoHarness) generate(t *testing.T) {
	t.Helper()
	_, err := h.worker.Generator(h.registration).GenerateDiffusion(context.Background(), worker.DiffusionTask{
		TaskID:    h.taskID,
		SessionID: strings.Repeat("22", 32),
		Input:     h.input,
		Generation: nodewire.GenerationContext{
			TaskType: 7,
			Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 500},
		},
	})
	if err != nil {
		t.Fatalf("GenerateDiffusion: %v", err)
	}
}

func (h *videoHarness) advance(d time.Duration) {
	h.nowMu.Lock()
	h.now = h.now.Add(d)
	h.nowMu.Unlock()
}

// Missing (404) or mismatched files from the ivc service wrap ErrSourceLost;
// 5xx and transport errors stay retryable.
func TestVideoAuditMaterialSourceLostErrors(t *testing.T) {
	ctx := context.Background()
	h := newVideoHarness(t, true, false)
	h.generate(t)

	h.mu.Lock()
	h.fileGone = true
	h.mu.Unlock()
	if _, _, _, _, err := h.worker.auditMaterialFiles(ctx, h.taskID); !errors.Is(err, auditmat.ErrSourceLost) {
		t.Fatalf("404 from ivc service: got %v, want ErrSourceLost", err)
	}

	h.mu.Lock()
	h.fileGone = false
	h.corruptFile = true
	h.mu.Unlock()
	if _, _, _, _, err := h.worker.auditMaterialFiles(ctx, h.taskID); !errors.Is(err, auditmat.ErrSourceLost) {
		t.Fatalf("hash mismatch from ivc service: got %v, want ErrSourceLost", err)
	}

	h.mu.Lock()
	h.corruptFile = false
	h.serviceStatus = http.StatusInternalServerError
	h.mu.Unlock()
	if _, _, _, _, err := h.worker.auditMaterialFiles(ctx, h.taskID); err == nil || errors.Is(err, auditmat.ErrSourceLost) {
		t.Fatalf("500 from ivc service: got %v, want non-ErrSourceLost error", err)
	}
}

// Covers Pitfalls 1, 2, 3, and reboot survival:
//   - Video is parked on disk immediately at delivery, while the engine source stays until draw.
//   - Pre-draw sweepParked does not delete the parked bundle on unknown chain answers while the
//     diffusion task record exists.
//   - Before dropping the task record on an unsampled draw, parked height is raised to drawHeight
//     so a lagging chain node cannot make sweepParked delete the bundle.
//   - After a reboot that empties engine RAM, the parked bundle on disk is still readable.
func TestVideoParkedAtDeliverySurvivesPreDrawSweepAndLaggingChain(t *testing.T) {
	ctx := context.Background()
	h := newVideoHarness(t, true, true)
	h.generate(t)

	// Parked immediately at delivery (height 100), record still held (source not released yet).
	parked, ok := h.plane.keys.ParkedTask(h.taskIDBytes)
	if !ok || parked.Height != 100 {
		t.Fatalf("not parked at delivery: ok=%v %+v", ok, parked)
	}
	if _, err := h.worker.tasks.get(h.taskID); err != nil {
		t.Fatalf("task record should stay until draw: %v", err)
	}

	// Pitfall 1: pre-draw sweeps get materialUnknown at height >= 100, yet must keep the bundle
	// as long as the diffusion task record exists.
	sweepNow := time.Now()
	for i := range 4 {
		h.keeper.mu.Lock()
		h.keeper.height = uint64(105 + i)
		h.keeper.mu.Unlock()
		sweepNow = sweepNow.Add(parkedSweepEvery)
		h.plane.sweepParked(ctx, sweepNow)
		if len(h.plane.keys.ParkedTasks()) != 1 {
			t.Fatalf("pre-draw sweep %d dropped the parked bundle while task record exists", i+1)
		}
	}

	// Draw happens unsampled at height 250 with RecheckPossible=true.
	view := unsampledView(h.taskIDBytes, true)
	view.DrawHeight = 250
	h.keeper.mu.Lock()
	h.keeper.height = 255
	h.keeper.views[h.taskIDBytes] = view
	h.keeper.mu.Unlock()

	// Engine loses RAM right before draw — already parked on disk, so Step still succeeds!
	h.mu.Lock()
	h.fileGone = true
	h.mu.Unlock()

	if err := h.worker.Step(ctx); err != nil {
		t.Fatalf("Step at draw: %v", err)
	}
	// Task record is now dropped.
	if _, err := h.worker.tasks.get(h.taskID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("task record not dropped after unsampled draw: %v", err)
	}
	// Pitfall 2: parked height must have been raised to drawHeight (250) before record removal.
	if got, ok := h.plane.keys.ParkedTask(h.taskIDBytes); !ok || got.Height != 250 {
		t.Fatalf("parked height not raised to drawHeight 250: ok=%v %+v", ok, got)
	}

	// Simulate a lagging chain node at height 200 (between delivery 100 and draw 250)
	// that does not know the order yet: sweepParked must NOT delete it!
	h.keeper.mu.Lock()
	h.keeper.height = 200
	delete(h.keeper.views, h.taskIDBytes)
	h.keeper.mu.Unlock()
	for i := range 3 {
		sweepNow = sweepNow.Add(parkedSweepEvery)
		h.plane.sweepParked(ctx, sweepNow)
		if len(h.plane.keys.ParkedTasks()) != 1 {
			t.Fatalf("lagging chain node at height 200 dropped parked bundle on sweep %d", i+1)
		}
	}

	// Verify parked bundle opens intact after engine RAM is gone.
	packed, ok, err := h.plane.keys.ParkedBundle(h.taskIDBytes)
	if err != nil || !ok {
		t.Fatalf("ParkedBundle: ok=%v err=%v", ok, err)
	}
	bundle, err := auditmaterial.Unpack(packed, 1<<20)
	if err != nil {
		t.Fatalf("Unpack: %v", err)
	}
	if got, _ := bundle.Get(auditmaterial.OutputName); !bytes.Equal(got, h.file) {
		t.Fatal("parked bundle output does not match delivered video")
	}

	// Once the chain reports RecheckPossible=false (paid), sweepParked removes it.
	paid := unsampledView(h.taskIDBytes, false)
	paid.DrawHeight = 250
	h.keeper.mu.Lock()
	h.keeper.height = 300
	h.keeper.views[h.taskIDBytes] = paid
	h.keeper.mu.Unlock()
	sweepNow = sweepNow.Add(parkedAskEvery)
	h.plane.sweepParked(ctx, sweepNow)
	if len(h.plane.keys.ParkedTasks()) != 0 {
		t.Fatal("parked bundle not removed after RecheckPossible became false")
	}
}

// Pitfall 4: when no disk copy is configured, the video engine's source (and
// task record) must stay until the order can no longer be rechecked.
func TestVideoWithoutDiskCopyKeepsSourceUntilRecheckEnds(t *testing.T) {
	ctx := context.Background()
	h := newVideoHarness(t, true, false)
	h.generate(t)

	view := unsampledView(h.taskIDBytes, true)
	view.DrawHeight = 150
	h.keeper.mu.Lock()
	h.keeper.views[h.taskIDBytes] = view
	h.keeper.mu.Unlock()

	if err := h.worker.Step(ctx); err != nil {
		t.Fatalf("Step without disk copy: %v", err)
	}
	if _, err := h.worker.tasks.get(h.taskID); err != nil {
		t.Fatalf("record dropped while RecheckPossible=true and no disk copy: %v", err)
	}
	// OnV1AuditMaterialDone must also keep it while RecheckPossible=true.
	h.worker.OnV1AuditMaterialDone(ctx, h.taskID)
	if _, err := h.worker.tasks.get(h.taskID); err != nil {
		t.Fatalf("OnV1AuditMaterialDone dropped record without disk copy: %v", err)
	}

	// Once RecheckPossible becomes false and the poll interval passes, it is dropped.
	h.keeper.mu.Lock()
	h.keeper.views[h.taskIDBytes].RecheckPossible = false
	h.keeper.mu.Unlock()
	h.advance(videoV1RecheckPollEvery)
	if err := h.worker.Step(ctx); err != nil {
		t.Fatalf("Step after recheck ended: %v", err)
	}
	if _, err := h.worker.tasks.get(h.taskID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("record not dropped after RecheckPossible=false: %v", err)
	}
}

// Pitfall 5: if a video task's source was lost before parking (e.g. engine
// reboot) and Step marked MaterialLost, regenerating the task via
// GenerateDiffusion clears MaterialLost and parks the regenerated bundle.
func TestVideoRegenerationAfterRestartClearsLostMarker(t *testing.T) {
	ctx := context.Background()
	h := newVideoHarness(t, true, true)
	// First generate with disk full / engine returning 500 so delivery-time park fails.
	h.mu.Lock()
	h.serviceStatus = http.StatusInternalServerError
	h.mu.Unlock()
	// Delivery itself uses /v1/file once; instead write the task record directly as if
	// a reboot happened right after putIfAbsent and before parking finished.
	h.mu.Lock()
	h.serviceStatus = 0
	h.fileGone = true
	h.mu.Unlock()

	fileSum := sha256.Sum256(h.file)
	inSum := sha256.Sum256(h.input)
	openSum := sha256.Sum256(h.opening)
	req, _ := imgvid.BuildRequest(h.registry, h.registration, 500, imgvid.VideoGeneration, h.taskID, h.input)
	entry, _ := h.registry.Entry("wan-video")
	root, _ := testVideoMerkleRootAndPath(t, entry, req, h.file)
	if err := h.worker.tasks.putIfAbsent(diffusionTaskRecord{
		TaskID:        h.taskID,
		Model:         "wan-video",
		InputHash:     hex.EncodeToString(inSum[:]),
		Root:          hex.EncodeToString(root[:]),
		OpeningSHA256: hex.EncodeToString(openSum[:]),
		OpeningBytes:  uint64(len(h.opening)),
		OutputHash:    hex.EncodeToString(fileSum[:]),
		RecordedAt:    h.now,
	}); err != nil {
		t.Fatal(err)
	}

	// Step sees engine 404 -> marks MaterialLost=true so subsequent steps don't spam.
	if err := h.worker.Step(ctx); err != nil {
		t.Fatalf("Step with lost source: %v", err)
	}
	rec, err := h.worker.tasks.get(h.taskID)
	if err != nil || !rec.MaterialLost {
		t.Fatalf("expected MaterialLost=true, got rec=%+v err=%v", rec, err)
	}
	hitsBefore := h.readHits.Load()
	if err := h.worker.Step(ctx); err != nil {
		t.Fatalf("second Step: %v", err)
	}
	if h.readHits.Load() != hitsBefore {
		t.Fatal("Step retried parking even though MaterialLost was already set")
	}

	// Regenerating after restart clears MaterialLost and parks the video on disk.
	h.generate(t)
	rec, err = h.worker.tasks.get(h.taskID)
	if err != nil || rec.MaterialLost {
		t.Fatalf("MaterialLost not cleared on regeneration: rec=%+v err=%v", rec, err)
	}
	if _, ok := h.plane.keys.ParkedTask(h.taskIDBytes); !ok {
		t.Fatal("regenerated video was not parked on disk")
	}
}

// Pitfall 6 + paced polling: a video node without the audit material plane
// emits zero V1AuditMaterial queries; with the plane enabled, pre-draw queries
// are paced by videoV1PollEvery.
func TestVideoV1PollingIsPacedAndGatedOnAuditMaterialPlane(t *testing.T) {
	ctx := context.Background()
	noPlane := newVideoHarness(t, false, false)
	noPlane.generate(t)
	if err := noPlane.worker.Step(ctx); err != nil {
		t.Fatalf("Step without plane: %v", err)
	}
	if got := noPlane.keeper.v1Queries.Load(); got != 0 {
		t.Fatalf("video node without audit material plane queried V1AuditMaterial %d times, want 0", got)
	}

	withPlane := newVideoHarness(t, true, true)
	withPlane.generate(t)
	if err := withPlane.worker.Step(ctx); err != nil {
		t.Fatalf("first Step: %v", err)
	}
	if got := withPlane.keeper.v1Queries.Load(); got != 1 {
		t.Fatalf("first Step queries = %d, want 1", got)
	}
	// Immediate second pass within videoV1PollEvery does not re-query chain.
	withPlane.advance(videoV1PollEvery - time.Second)
	if err := withPlane.worker.Step(ctx); err != nil {
		t.Fatalf("paced Step: %v", err)
	}
	if got := withPlane.keeper.v1Queries.Load(); got != 1 {
		t.Fatalf("paced Step queries = %d, want 1", got)
	}
	withPlane.advance(time.Second)
	if err := withPlane.worker.Step(ctx); err != nil {
		t.Fatalf("after interval Step: %v", err)
	}
	if got := withPlane.keeper.v1Queries.Load(); got != 2 {
		t.Fatalf("after interval queries = %d, want 2", got)
	}
}

// Item 3: notify engine via DELETE /v1/order/<id> when /v1/health advertises
// delete_order=true; retain the task record as a durable retry queue across 409
// generating, 5xx, and cortexd restarts until confirmed 200 {"deleted": ...}.
func TestVideoDeleteOrderRetryQueueAndRestart(t *testing.T) {
	ctx := context.Background()
	h := newVideoHarness(t, true, true)
	h.mu.Lock()
	h.advertDelete = true
	h.mu.Unlock()
	if err := h.worker.Probe(ctx); err != nil {
		t.Fatalf("Probe: %v", err)
	}

	h.generate(t)
	// Engine source must not be deleted at delivery before the draw.
	if h.deleteHits.Load() != 0 {
		t.Fatal("DELETE /v1/order called before lottery draw")
	}

	view := unsampledView(h.taskIDBytes, true)
	view.DrawHeight = 300
	h.keeper.mu.Lock()
	h.keeper.height = 305
	h.keeper.views[h.taskIDBytes] = view
	h.keeper.mu.Unlock()

	// 409 Conflict (order generating): record stays with PendingDelete=true, parked height already raised.
	h.mu.Lock()
	h.deleteStatus = http.StatusConflict
	h.mu.Unlock()
	if err := h.worker.Step(ctx); err == nil {
		t.Fatal("Step succeeded despite 409 from DELETE /v1/order")
	}
	rec, err := h.worker.tasks.get(h.taskID)
	if err != nil || !rec.PendingDelete {
		t.Fatalf("record not retained as retry queue on 409: rec=%+v err=%v", rec, err)
	}
	if h.worker.holdsPreDrawTask(h.taskIDBytes) {
		t.Fatal("holdsPreDrawTask must be false once PendingDelete is set")
	}
	if got, ok := h.plane.keys.ParkedTask(h.taskIDBytes); !ok || got.Height != 300 {
		t.Fatalf("parked height not raised before delete: ok=%v %+v", ok, got)
	}

	// Retry on 500 does not re-query V1AuditMaterial and still keeps record.
	queriesBefore := h.keeper.v1Queries.Load()
	h.mu.Lock()
	h.deleteStatus = http.StatusInternalServerError
	h.mu.Unlock()
	if err := h.worker.Step(ctx); err == nil {
		t.Fatal("Step succeeded despite 500 from DELETE /v1/order")
	}
	if h.keeper.v1Queries.Load() != queriesBefore {
		t.Fatal("PendingDelete retry emitted extra chain query")
	}
	if _, err := h.worker.tasks.get(h.taskID); err != nil {
		t.Fatalf("record dropped on 500: %v", err)
	}

	// Simulate cortexd restart pointing at the same StateDir; engine now confirms 200 {"deleted": false} (idempotent).
	restarted, err := NewDiffusionWorker(DiffusionWorkerConfig{
		Service:       &imgvid.Service{BaseURL: h.srv.URL},
		Registry:      h.registry,
		StateDir:      h.stateDir,
		PublicBaseURL: "https://video.example/ivc",
		Operator:      "trueopen1worker",
		Chain:         h.keeper,
		RecordTTL:     time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.deleteStatus = 0
	h.deleteAbsent = true
	h.mu.Unlock()
	if err := restarted.Step(ctx); err != nil {
		t.Fatalf("restarted Step retry: %v", err)
	}
	if _, err := restarted.tasks.get(h.taskID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("record not dropped after confirmed delete: %v", err)
	}
	if h.deleteHits.Load() < 3 {
		t.Fatalf("expected at least 3 DELETE attempts, got %d", h.deleteHits.Load())
	}
}

// Item 3 compatibility: older ivc services without delete_order=true are not
// sent DELETE /v1/order/<id>.
func TestVideoDeleteOrderSkippedWhenNotAdvertised(t *testing.T) {
	ctx := context.Background()
	h := newVideoHarness(t, true, true)
	h.generate(t)

	view := unsampledView(h.taskIDBytes, true)
	view.DrawHeight = 200
	h.keeper.mu.Lock()
	h.keeper.views[h.taskIDBytes] = view
	h.keeper.mu.Unlock()

	if err := h.worker.Step(ctx); err != nil {
		t.Fatalf("Step: %v", err)
	}
	if h.deleteHits.Load() != 0 {
		t.Fatalf("DELETE called %d times although health did not advertise delete_order", h.deleteHits.Load())
	}
	if _, err := h.worker.tasks.get(h.taskID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("record not dropped: %v", err)
	}
}

// Item 4: disk free space pre-check (free > min_free_disk_bytes + reserved)
// stops new orders on both the pause/stop path (AdmissionBrake) and the
// quote/offer path (Dispatcher.HandleOffer -> MaterialRoom.Reserve).
func TestDiskPrecheckRefusesOfferAndEngagesAdmissionBrake(t *testing.T) {
	ctx := context.Background()
	diskDir := filepath.Join(t.TempDir(), "disk")
	if err := os.MkdirAll(diskDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(diskDir, &st); err != nil {
		t.Fatal(err)
	}
	realFree := uint64(st.Bavail) * uint64(st.Bsize)
	if realFree < 64<<20 {
		t.Skipf("not enough free disk (%d) for boundary test", realFree)
	}
	secret := &auditmat.DiskSecret{Value: []byte("an operator's long secret"), Source: "test"}

	// Case 1: floor >= realFree -> AdmissionBrake active AND HandleOffer rejects NO_CAPACITY.
	pLow := newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{
		DiskDir:     filepath.Join(t.TempDir(), "disk-low"),
		DiskSecret:  secret,
		MinFreeDisk: realFree,
	})
	if !pLow.AdmissionBrake().AdmissionBrakeActive() {
		t.Fatal("AdmissionBrakeActive should be true when free <= min_free_disk_bytes")
	}
	roomLow := &AuditMaterialRoom{}
	roomLow.Bind(pLow.keys)
	xLow := newDispatchHarness(t, 4, func(c *DispatcherConfig) {
		c.AuditMaterial, c.MaterialRoom, c.MaterialReservationGraceBlocks = true, roomLow, 100
	})
	if err := xLow.handle(ctx); err != nil {
		t.Fatal(err)
	}
	if rec := xLow.record(t); rec.RejectClass != classMaterialRoom {
		t.Fatalf("low-disk offer: reject %q, want %q", rec.RejectClass, classMaterialRoom)
	}
	if free, _ := xLow.leases.FreeSlots(); free != 4 {
		t.Fatalf("lease not returned after low-disk reject: %d free", free)
	}

	// Case 2: floor just below current free (enough headroom for plane init and
	// 0 reserved, but less than the >1 MiB order reservation) -> brake off
	// initially, HandleOffer still rejects NO_CAPACITY because free <= floor + orderBytes.
	if err := syscall.Statfs(diskDir, &st); err != nil {
		t.Fatal(err)
	}
	tightFree := uint64(st.Bavail) * uint64(st.Bsize)
	pTight := newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{
		DiskDir:     filepath.Join(t.TempDir(), "disk-tight"),
		DiskSecret:  secret,
		MinFreeDisk: tightFree - (512 << 10),
	})
	if pTight.AdmissionBrake().AdmissionBrakeActive() {
		t.Fatal("AdmissionBrakeActive should be false when free > floor + 0")
	}
	roomTight := &AuditMaterialRoom{}
	roomTight.Bind(pTight.keys)
	xTight := newDispatchHarness(t, 4, func(c *DispatcherConfig) {
		c.AuditMaterial, c.MaterialRoom, c.MaterialReservationGraceBlocks = true, roomTight, 100
	})
	if err := xTight.handle(ctx); err != nil {
		t.Fatal(err)
	}
	if rec := xTight.record(t); rec.RejectClass != classMaterialRoom {
		t.Fatalf("tight-disk offer: reject %q, want %q", rec.RejectClass, classMaterialRoom)
	}

	// Case 3: plenty of free space -> brake off AND HandleOffer accepts.
	pOK := newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{
		DiskDir:     filepath.Join(t.TempDir(), "disk-ok"),
		DiskSecret:  secret,
		MinFreeDisk: 1 << 20,
	})
	if pOK.AdmissionBrake().AdmissionBrakeActive() {
		t.Fatal("AdmissionBrakeActive should be false when plenty of disk is free")
	}
	roomOK := &AuditMaterialRoom{}
	roomOK.Bind(pOK.keys)
	xOK := newDispatchHarness(t, 4, func(c *DispatcherConfig) {
		c.AuditMaterial, c.MaterialRoom, c.MaterialReservationGraceBlocks = true, roomOK, 100
	})
	if err := xOK.handle(ctx); err != nil {
		t.Fatal(err)
	}
	if rec := xOK.record(t); rec.RejectClass != "" {
		t.Fatalf("ok-disk offer rejected: %q (%s)", rec.RejectClass, rec.StateReason)
	}
}
