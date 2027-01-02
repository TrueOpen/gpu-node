package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/worker"
)

// residentHarness is a node whose image and speech orders are generated and
// staged by a resident engine, with the audit material kept on a disk directory.
// The orders go through GenerateDiffusion, and their material is read from the
// engine's stage as on a real node.
type residentHarness struct {
	srv    *httptest.Server
	worker *DiffusionWorker
	plane  *AuditMaterialPlane
	models map[string]string
	logs   *lockedBuffer

	mu     sync.Mutex
	stages map[string]residentStage
	reads  map[string]int
	// refuse answers every read of an order's stage after the one its generation
	// makes, when it is not zero.
	refuse int
}

type residentStage struct {
	input, output, opening []byte
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

var residentKinds = []string{"image", "speech"}

func newResidentHarness(t *testing.T) *residentHarness {
	t.Helper()
	h := &residentHarness{
		models: map[string]string{},
		logs:   &lockedBuffer{},
		stages: map[string]residentStage{},
		reads:  map[string]int{},
	}
	png := buildCanonicalRGB8PNG(32, 32)
	wav := buildTestWAV22k(2205)
	commit := func(w http.ResponseWriter, opening []byte) {
		sum := sha256.Sum256(opening)
		w.Header().Set(imgvid.HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
		w.Header().Set(imgvid.HeaderMM7CommitmentBytes, strconv.Itoa(len(opening)))
	}
	stage := func(r *http.Request, output, opening []byte) {
		input, _ := base64.StdEncoding.DecodeString(r.Header.Get(imgvid.HeaderMM7InputB64))
		h.mu.Lock()
		h.stages[r.Header.Get(imgvid.HeaderMM7OrderID)] = residentStage{input: input, output: output, opening: opening}
		h.mu.Unlock()
	}
	// read returns an order's stage, or the status to answer with.
	read := func(order string) (residentStage, int) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.reads[order]++
		if h.refuse != 0 && h.reads[order] > 1 {
			return residentStage{}, h.refuse
		}
		staged, ok := h.stages[order]
		if !ok {
			return residentStage{}, http.StatusNotFound
		}
		return staged, 0
	}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		order := strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/")
		staged := order != r.URL.Path
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/healthz":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "busy": false, "queue_depth": 0})
		case r.Method == http.MethodPost && r.URL.Path == "/images/generations":
			opening := []byte(`{"schema":"` + imgvid.MM7SchemaIVOv1 + `","hook_version":"v1","order_id":"` + r.Header.Get(imgvid.HeaderMM7OrderID) + `","model_id":"m","seed":7,"meta":{}}` + "\n")
			stage(r, png, opening)
			commit(w, opening)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]string{{"b64_json": base64.StdEncoding.EncodeToString(png)}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/audio/speech":
			opening := []byte(`{"schema":"trueopen.mm7.avo.v1","order_id":"` + r.Header.Get(imgvid.HeaderMM7OrderID) + `","model_id":"piper-zh-cn-huayan","seed":` + r.Header.Get(imgvid.HeaderMM7Seed) + `,"sample_rate":22050,"merkle_root":"` + strings.Repeat("bb", 32) + `"}` + "\n")
			stage(r, wav, opening)
			commit(w, opening)
			_, _ = w.Write(wav)
		case staged && r.Method == http.MethodPost && strings.HasSuffix(order, "/pin"):
			_ = json.NewEncoder(w).Encode(map[string]any{"order_id": strings.TrimSuffix(order, "/pin"), "pinned": true})
		case staged && r.Method == http.MethodGet && strings.HasSuffix(order, "/bundle"):
			order = strings.TrimSuffix(order, "/bundle")
			got, status := read(order)
			if status != 0 {
				w.WriteHeader(status)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"order_id":    order,
				"input_b64":   base64.StdEncoding.EncodeToString(got.input),
				"output_b64":  base64.StdEncoding.EncodeToString(got.output),
				"opening_b64": base64.StdEncoding.EncodeToString(got.opening),
			})
		case staged && r.Method == http.MethodGet:
			got, status := read(order)
			if status != 0 {
				w.WriteHeader(status)
				return
			}
			commit(w, got.opening)
			_, _ = w.Write(got.opening)
		case staged && r.Method == http.MethodDelete:
			h.mu.Lock()
			_, ok := h.stages[order]
			delete(h.stages, order)
			h.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"order_id": order, "destroyed": ok})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(h.srv.Close)

	regJSON := `{
  "format": "ivc-registry-1",
  "env_class_id": "` + strings.Repeat("66", 32) + `",
  "models": {
    "m": {
      "kind": "image",
      "calls_per_step": 1,
      "guidance_milli_min": 1000,
      "guidance_milli_max": 20000,
      "specs": [{"width": 256, "height": 256, "frames": null, "steps": 4, "batch_cap": 1, "n": 1, "work_units": 200}]
    },
    "piper": {
      "kind": "speech",
      "worker_model": "piper-zh-cn-huayan",
      "samples_per_frame": 1,
      "speech": {
        "input": "mm7-tts-v1",
        "units": "weighted-v1",
        "speed_milli_min": 500,
        "speed_milli_max": 2000,
        "sample_rate": 22050,
        "channels": 1,
        "chunk_samples": 1024,
        "voices": ["zh_CN-huayan-medium"]
      },
      "specs": [{"max_units": 128, "max_frames": 220500, "work_units": 40}]
    }
  }
}`
	regPath := filepath.Join(t.TempDir(), "registry.json")
	if err := os.WriteFile(regPath, []byte(regJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	regSum := sha256.Sum256([]byte(regJSON))
	registry, err := LoadDiffusionRegistry(regPath, hex.EncodeToString(regSum[:]))
	if err != nil {
		t.Fatal(err)
	}
	for kind, name := range map[string]string{"image": "m", "speech": "piper"} {
		if h.models[kind], err = imgvid.ModelID(registry.EnvClassID, registry.Models[name]); err != nil {
			t.Fatal(err)
		}
	}
	chain := newMM7FakeV1Chain()
	h.worker, err = NewDiffusionWorker(DiffusionWorkerConfig{
		MM7Loopback: &imgvid.MM7LoopbackClient{
			BaseURL:                        h.srv.URL,
			Secret:                         testMM7LoopbackSecret,
			AllowInsecurePlainHTTPForTests: true,
		},
		Registry:  registry,
		StateDir:  filepath.Join(t.TempDir(), "state"),
		Operator:  "trueopen1worker",
		Chain:     chain,
		RecordTTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.worker.log = slog.New(slog.NewTextHandler(h.logs, nil))
	h.plane = newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{
		Keeper:     chain,
		Diffusion:  h.worker,
		DiskDir:    filepath.Join(t.TempDir(), "disk"),
		DiskSecret: &auditmat.DiskSecret{Value: []byte("an operator's long secret"), Source: "test"},
	})
	t.Cleanup(h.worker.saves.saving.Wait)
	return h
}

// generate runs one order of the kind through GenerateDiffusion, and waits for
// the save that the generation started to end.
func (h *residentHarness) generate(t *testing.T, kind string) (string, [32]byte) {
	t.Helper()
	id := sha256.Sum256([]byte("resident order " + kind + " " + t.Name()))
	task := worker.DiffusionTask{
		TaskID:    hex.EncodeToString(id[:]),
		SessionID: strings.Repeat("11", 32),
	}
	switch kind {
	case "image":
		task.Input = []byte(`{"prompt":"sunrise","negative_prompt":"","seed":"7","guidance_milli":7000}`)
		task.Generation = nodewire.GenerationContext{TaskType: 5, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 200}}
	case "speech":
		task.Input = []byte(`{"text":"你好","voice":"zh_CN-huayan-medium","speed_milli":1000,"seed":"88"}`)
		task.Generation = nodewire.GenerationContext{TaskType: 8, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 40}}
	default:
		t.Fatalf("no order of kind %q", kind)
	}
	delivery, err := h.worker.Generator(h.models[kind]).GenerateDiffusion(context.Background(), task)
	if err != nil {
		t.Fatalf("GenerateDiffusion: %v", err)
	}
	if len(delivery.File) == 0 {
		t.Fatal("no file generated")
	}
	h.worker.saves.saving.Wait()
	return task.TaskID, id
}

func isNotSaved(err error) bool {
	return errors.Is(err, worker.ErrMaterialNotSaved) && !errors.Is(err, worker.ErrMaterialLost)
}

func (h *residentHarness) stageReads(taskID string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.reads[taskID]
}

func (h *residentHarness) refuseReads(status int) {
	h.mu.Lock()
	h.refuse = status
	h.mu.Unlock()
}

// The generation of an image or speech order writes its material to disk, read
// from the engine's stage. With audit_material.save_before_delivery the wait
// before the delivery then finds it there and reads nothing more.
func TestResidentOrderIsOnDiskOnceGenerated(t *testing.T) {
	for _, kind := range residentKinds {
		for _, first := range []bool{false, true} {
			name := kind + "/saved beside the delivery"
			if first {
				name = kind + "/saved before the delivery"
			}
			t.Run(name, func(t *testing.T) {
				h := newResidentHarness(t)
				h.worker.cfg.SaveAtDelivery, h.worker.cfg.SaveBeforeDelivery = !first, first
				taskID, id := h.generate(t, kind)
				if !h.plane.hasParked(id) {
					t.Fatalf("the generation left nothing on disk; log:\n%s", h.logs)
				}
				if record, err := h.worker.tasks.get(taskID); err != nil || record.MaterialLost || !record.MM7Loopback {
					t.Fatalf("lost %v, staged %v, %v", record.MaterialLost, record.MM7Loopback, err)
				}
				if h.plane.AdmissionBrake().AdmissionBrakeActive() || strings.Contains(h.logs.String(), "ALARM") {
					t.Fatalf("orders are stopped, or an alarm is raised:\n%s", h.logs)
				}
				saver := h.worker.Generator(h.models[kind]).(worker.DiffusionMaterialSaver)
				if saver.SavesMaterialFirst() != first {
					t.Fatalf("SavesMaterialFirst is %v", !first)
				}
				reads := h.stageReads(taskID)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := saver.AwaitMaterialSaved(ctx, taskID); err != nil || h.stageReads(taskID) != reads {
					t.Fatalf("the wait: %v, %d reads more", err, h.stageReads(taskID)-reads)
				}
			})
		}
	}
}

// With neither switch the generation writes nothing to disk, nobody waits for it,
// and the order is kept after its draw.
func TestResidentOrderIsLeftForTheDrawByDefault(t *testing.T) {
	for _, kind := range residentKinds {
		t.Run(kind, func(t *testing.T) {
			h := newResidentHarness(t)
			taskID, id := h.generate(t, kind)
			h.worker.saves.saving.Wait()
			if h.plane.hasParked(id) || strings.Contains(h.logs.String(), "audit material saved") {
				t.Fatalf("the generation saved the material:\n%s", h.logs)
			}
			if record, err := h.worker.tasks.get(taskID); err != nil || record.MaterialLost {
				t.Fatalf("lost %v, %v", record.MaterialLost, err)
			}
			if h.worker.Generator(h.models[kind]).(worker.DiffusionMaterialSaver).SavesMaterialFirst() ||
				h.plane.AdmissionBrake().AdmissionBrakeActive() || strings.Contains(h.logs.String(), "ALARM") {
				t.Fatalf("the delivery waits, orders are stopped, or an alarm is raised:\n%s", h.logs)
			}
			if err := h.plane.keepUnsampled(t.Context(), id); err != nil || !h.plane.hasParked(id) {
				t.Fatalf("not kept after the draw: %v", err)
			}
		})
	}
}

// Without audit_material.save_before_delivery, a stage that cannot be read or a
// disk that takes no write when the order is generated is told and nothing else:
// the material is not called lost, orders are still taken, and the order is
// kept after its draw as it always was.
func TestResidentOrderNotSavedAtGenerationIsKeptAfterTheDraw(t *testing.T) {
	for _, kind := range residentKinds {
		for _, why := range []string{"the disk", "the engine"} {
			t.Run(kind+"/"+why, func(t *testing.T) {
				h := newResidentHarness(t)
				h.worker.cfg.SaveAtDelivery = true
				parked := filepath.Join(h.plane.cfg.DiskDir, "parked")
				if why == "the disk" {
					// A file where the directory of the parked bundles goes.
					if err := os.WriteFile(parked, nil, 0o600); err != nil {
						t.Fatal(err)
					}
				} else {
					h.refuseReads(http.StatusNotFound)
				}
				taskID, id := h.generate(t, kind)
				if !strings.Contains(h.logs.String(), "is not on disk before its draw") {
					t.Fatalf("the generation tried no save, or did not tell that it failed:\n%s", h.logs)
				}
				record, err := h.worker.tasks.get(taskID)
				if err != nil || record.MaterialLost || h.plane.hasParked(id) {
					t.Fatalf("lost %v, saved %v, %v", record.MaterialLost, h.plane.hasParked(id), err)
				}
				h.worker.retryMaterialSave(record)
				h.worker.saves.saving.Wait()
				if h.plane.AdmissionBrake().AdmissionBrakeActive() || h.worker.saves.stopsOrders() {
					t.Fatal("new orders are stopped")
				}
				if record, err = h.worker.tasks.get(taskID); err != nil || record.MaterialLost {
					t.Fatalf("lost %v, %v", record.MaterialLost, err)
				}
				if why == "the disk" {
					if err := os.Remove(parked); err != nil {
						t.Fatal(err)
					}
				} else {
					h.refuseReads(0)
				}
				if err := h.plane.keepUnsampled(t.Context(), id); err != nil || !h.plane.hasParked(id) {
					t.Fatalf("not kept after the draw: %v", err)
				}
			})
		}
	}
}

// With audit_material.save_before_delivery, the save that the generation of an
// image or speech order starts is the one the delivery waits for: while the
// disk takes no write the order is held back and new orders stop, and once it
// does the order goes out and a test write lets orders in.
func TestResidentOrderWaitsForItsSave(t *testing.T) {
	old := materialSaveRetry
	materialSaveRetry = 10 * time.Millisecond
	t.Cleanup(func() { materialSaveRetry = old })
	for _, kind := range residentKinds {
		t.Run(kind, func(t *testing.T) {
			h := newResidentHarness(t)
			h.worker.cfg.SaveBeforeDelivery = true
			parked := filepath.Join(h.plane.cfg.DiskDir, "parked")
			if err := os.WriteFile(parked, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			taskID, id := h.generate(t, kind)
			brake := h.plane.AdmissionBrake()
			// Owed by the save that the generation started: nothing else has asked.
			if !h.worker.saves.isOwed(taskID) || !brake.AdmissionBrakeActive() {
				t.Fatalf("the generation started no save, or new orders are still taken:\n%s", h.logs)
			}
			saver := h.worker.Generator(h.models[kind]).(worker.DiffusionMaterialSaver)
			await := func(limit time.Duration) error {
				ctx, cancel := context.WithTimeout(context.Background(), limit)
				defer cancel()
				return saver.AwaitMaterialSaved(ctx, taskID)
			}
			if err := await(100 * time.Millisecond); !isNotSaved(err) {
				t.Fatalf("got %v, want ErrMaterialNotSaved", err)
			}
			h.worker.saves.saving.Wait()
			if record, err := h.worker.tasks.get(taskID); err != nil || record.MaterialLost {
				t.Fatalf("lost %v, %v", record.MaterialLost, err)
			}
			if h.plane.probeDisk(); !brake.AdmissionBrakeActive() {
				t.Fatal("a test write lets orders in while one is not saved")
			}
			if err := os.Remove(parked); err != nil {
				t.Fatal(err)
			}
			if err := await(5 * time.Second); err != nil || !h.plane.hasParked(id) {
				t.Fatalf("not saved once the disk works: %v", err)
			}
			h.worker.saves.saving.Wait()
			if h.plane.probeDisk(); brake.AdmissionBrakeActive() {
				t.Fatal("orders stay stopped after the test write")
			}
		})
	}
}
