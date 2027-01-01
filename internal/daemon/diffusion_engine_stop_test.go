package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/worker"
)

func buildCanonical16kMonoWAV(samples int) []byte {
	dataLen := uint32(samples * 2)
	var buf bytes.Buffer
	buf.WriteString("RIFF")
	_ = binary.Write(&buf, binary.LittleEndian, uint32(36)+dataLen)
	buf.WriteString("WAVEfmt ")
	_ = binary.Write(&buf, binary.LittleEndian, uint32(16))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(24000))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(48000))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(2))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(16))
	buf.WriteString("data")
	_ = binary.Write(&buf, binary.LittleEndian, dataLen)
	buf.Write(make([]byte, int(dataLen)))
	return buf.Bytes()
}

// A withdrawn video order (ivc/ivcw service) keeps its /v1/generate request open
// on EngineContext until the engine answers, deletes the uncommitted order on
// the service, records no task file, and returns only once the engine is done.
func TestEngineStopWithdrawnServiceVideoOrderWaitsAndCleansUp(t *testing.T) {
	h := newVideoHarness(t, false, false)
	t.Cleanup(h.worker.CloseEngineGate)

	h.mu.Lock()
	h.advertDelete = true
	h.mu.Unlock()

	genStarted := make(chan struct{})
	releaseGen := make(chan struct{})
	origHandler := h.srv.Config.Handler
	h.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/generate" {
			close(genStarted)
			<-releaseGen
		}
		origHandler.ServeHTTP(w, r)
	})

	execCtx, cancelCause := context.WithCancelCause(worker.WithProcessStop(context.Background()))
	done := make(chan error, 1)
	go func() {
		_, err := h.worker.Generator(h.registration).GenerateDiffusion(execCtx, worker.DiffusionTask{
			TaskID:    h.taskID,
			SessionID: strings.Repeat("22", 32),
			Input:     h.input,
			Generation: nodewire.GenerationContext{
				TaskType: 7,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 500},
			},
		})
		done <- err
	}()

	select {
	case <-genStarted:
	case err := <-done:
		t.Fatalf("GenerateDiffusion returned before /v1/generate: %v", err)
	}
	cancelCause(worker.ErrOrderWithdrawn)

	select {
	case err := <-done:
		t.Fatalf("GenerateDiffusion returned while video engine was still generating: %v", err)
	case <-time.After(40 * time.Millisecond):
	}

	close(releaseGen)
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got err %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("GenerateDiffusion did not return after engine finished")
	}

	if _, err := h.worker.tasks.get(h.taskID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("withdrawn video order persisted a task record: %v", err)
	}
	if h.deleteHits.Load() == 0 {
		t.Fatal("expected uncommitted service order to be cleaned via DELETE /v1/order/<id>")
	}
}

// Withdrawn MM7 image and TTS speech orders keep their engine requests open on
// EngineContext until the engine finishes, destroy their uncommitted stages, and
// write no task record.
func TestEngineStopWithdrawnMM7ImageAndSpeechOrdersWaitAndDestroyStage(t *testing.T) {
	png := buildCanonicalRGB8PNG(32, 32)
	wav := buildCanonical16kMonoWAV(24000)

	for _, tc := range []struct {
		name      string
		kind      string
		taskType  uint32
		workUnits uint64
		entryJSON string
		inputJSON string
	}{
		{
			name:      "image",
			kind:      "image",
			taskType:  5,
			workUnits: 200,
			entryJSON: `{"kind":"image","calls_per_step":1,"guidance_milli_min":1000,"guidance_milli_max":20000,"specs":[{"width":256,"height":256,"frames":null,"steps":4,"batch_cap":1,"n":1,"work_units":200}]}`,
			inputJSON: `{"prompt":"mountain sunrise","negative_prompt":"","seed":"7","guidance_milli":7000}`,
		},
		{
			name:      "speech",
			kind:      "speech",
			taskType:  8,
			workUnits: 50,
			entryJSON: `{"kind":"speech","samples_per_frame":1,"speech":{"input":"mm7-tts-v1","units":"weighted-v1","speed_milli_min":1000,"speed_milli_max":1000,"sample_rate":24000,"channels":1,"chunk_samples":2000,"voices":["af_heart"]},"specs":[{"max_units":128,"max_frames":240000,"work_units":50}]}`,
			inputJSON: `{"text":"hello world","voice":"af_heart","speed_milli":1000,"seed":"9"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			genStarted := make(chan struct{})
			releaseGen := make(chan struct{})
			var stageDeletes atomic.Int32
			var openings sync.Map

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/healthz" {
					// Keep /healthz busy=true as if reference verifiers are active on the shared
					// WorkerSupervisor; once run_ivc_blocking returns HTTP 200, withdrawal cleanup
					// must destroy the uncommitted stage immediately without waiting on /healthz.
					_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "busy": true, "queue_depth": 0})
					return
				}
				switch {
				case r.Method == http.MethodPost && (r.URL.Path == "/images/generations" || r.URL.Path == "/audio/speech"):
					close(genStarted)
					<-releaseGen
					orderID := r.Header.Get(imgvid.HeaderMM7OrderID)
					schema := imgvid.MM7SchemaIVOv1
					if tc.kind == "speech" {
						schema = imgvid.MM7SchemaAVOv1
					}
					opening := []byte(`{"schema":"` + schema + `","hook_version":"v1","order_id":"` + orderID + `","model_id":"m","seed":1,"meta":{}}` + "\n")
					openings.Store(orderID, opening)
					sum := sha256.Sum256(opening)
					w.Header().Set(imgvid.HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
					w.Header().Set(imgvid.HeaderMM7CommitmentBytes, strconv.Itoa(len(opening)))
					if tc.kind == "image" {
						_ = json.NewEncoder(w).Encode(map[string]any{
							"data": []map[string]string{{"b64_json": base64.StdEncoding.EncodeToString(png)}},
						})
					} else {
						w.Header().Set("Content-Type", "audio/wav")
						_, _ = w.Write(wav)
					}
				case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"):
					orderID := strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/")
					val, ok := openings.Load(orderID)
					if !ok {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					raw := val.([]byte)
					sum := sha256.Sum256(raw)
					w.Header().Set(imgvid.HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
					w.Header().Set(imgvid.HeaderMM7CommitmentBytes, strconv.Itoa(len(raw)))
					_, _ = w.Write(raw)
				case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"):
					orderID := strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/")
					openings.Delete(orderID)
					stageDeletes.Add(1)
					_ = json.NewEncoder(w).Encode(map[string]any{"order_id": orderID, "destroyed": true})
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			regJSON := `{"format":"ivc-registry-1","env_class_id":"` + strings.Repeat("44", 32) + `","models":{"m":` + tc.entryJSON + `}}`
			regPath := filepath.Join(t.TempDir(), "registry.json")
			if err := os.WriteFile(regPath, []byte(regJSON), 0o600); err != nil {
				t.Fatal(err)
			}
			regSum := sha256.Sum256([]byte(regJSON))
			registry, err := LoadDiffusionRegistry(regPath, hex.EncodeToString(regSum[:]))
			if err != nil {
				t.Fatal(err)
			}
			regHash, err := imgvid.ModelID(registry.EnvClassID, registry.Models["m"])
			if err != nil {
				t.Fatal(err)
			}

			dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
				MM7Loopback: &imgvid.MM7LoopbackClient{
					BaseURL:                        srv.URL,
					Secret:                         testMM7LoopbackSecret,
					AllowInsecurePlainHTTPForTests: true,
				},
				Registry:        registry,
				StateDir:        t.TempDir(),
				Operator:        "trueopen1worker",
				Chain:           newMM7FakeV1Chain(),
				EngineStopLimit: 2 * time.Second,
				EngineIdlePoll:  10 * time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(dw.CloseEngineGate)

			taskID := strings.Repeat("c3", 32)
			execCtx, cancelCause := context.WithCancelCause(worker.WithProcessStop(context.Background()))
			done := make(chan error, 1)
			go func() {
				_, err := dw.Generator(regHash).GenerateDiffusion(execCtx, worker.DiffusionTask{
					TaskID:    taskID,
					SessionID: strings.Repeat("11", 32),
					Input:     []byte(tc.inputJSON),
					Generation: nodewire.GenerationContext{
						TaskType: tc.taskType,
						Params:   nodewire.GenerationParamsV1{MaxOutputTokens: tc.workUnits},
					},
				})
				done <- err
			}()

			select {
			case <-genStarted:
			case err := <-done:
				t.Fatalf("%s GenerateDiffusion returned before engine call: %v", tc.name, err)
			}
			cancelCause(worker.ErrOrderWithdrawn)
			select {
			case err := <-done:
				t.Fatalf("returned before %s engine finished: %v", tc.name, err)
			case <-time.After(40 * time.Millisecond):
			}

			close(releaseGen)
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("got err %v, want context.Canceled", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s GenerateDiffusion did not return after engine finished", tc.name)
			}
			if _, err := dw.tasks.get(taskID); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("withdrawn %s order persisted a task record: %v", tc.name, err)
			}
			if stageDeletes.Load() == 0 {
				t.Fatalf("withdrawn %s order did not delete uncommitted MM7 stage", tc.name)
			}
		})
	}
}

// When a timed-out / transport-interrupted generation (or explicit worker_hung)
// leaves the MM7 engine busy past EngineStopLimit, DiffusionWorker closes order
// intake, emits an ALARM, and once the engine reports idle again destroys any
// uncommitted pre-staged input.bin / stage before reopening intake. Also
// verifies startup GateIntake closes intake when the engine starts out busy.
func TestEngineStopTimeoutClosesIntakeAlarmsAndReopensWhenEngineBecomesIdle(t *testing.T) {
	var busy atomic.Bool
	busy.Store(true)
	releaseHungPost := make(chan struct{})
	var releaseOnce sync.Once
	releaseServerPost := func() { releaseOnce.Do(func() { close(releaseHungPost) }) }

	var stagedInputs sync.Map
	var deletedStages sync.Map

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/healthz":
			isBusy := busy.Load()
			qd := 0
			if isBusy {
				qd = 1
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "busy": isBusy, "queue_depth": qd})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/") && strings.HasSuffix(r.URL.Path, "/input"):
			oid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"), "/input")
			stagedInputs.Store(oid, true)
			_ = json.NewEncoder(w).Encode(map[string]any{"order_id": oid, "staged": true})
		case r.Method == http.MethodPost && r.URL.Path == "/images/generations":
			// Simulate a hung generation POST where the client times out before the
			// server finishes run_ivc_blocking.
			select {
			case <-r.Context().Done():
				return
			case <-releaseHungPost:
				return
			}
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"):
			oid := strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/")
			stagedInputs.Delete(oid)
			deletedStages.Store(oid, true)
			_ = json.NewEncoder(w).Encode(map[string]any{"order_id": oid, "destroyed": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	defer releaseServerPost()

	regJSON := `{"format":"ivc-registry-1","env_class_id":"` + strings.Repeat("55", 32) + `","models":{"m":{"kind":"image","calls_per_step":1,"guidance_milli_min":1000,"guidance_milli_max":20000,"specs":[{"width":256,"height":256,"frames":null,"steps":4,"batch_cap":1,"n":1,"work_units":200}]}}}`
	regPath := filepath.Join(t.TempDir(), "registry.json")
	if err := os.WriteFile(regPath, []byte(regJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	regSum := sha256.Sum256([]byte(regJSON))
	registry, err := LoadDiffusionRegistry(regPath, hex.EncodeToString(regSum[:]))
	if err != nil {
		t.Fatal(err)
	}
	regHash, err := imgvid.ModelID(registry.EnvClassID, registry.Models["m"])
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	syncOut := &lockedBufferWriter{mu: &logMu, buf: &logBuf}
	dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
		MM7Loopback: &imgvid.MM7LoopbackClient{
			BaseURL:                        srv.URL,
			Secret:                         testMM7LoopbackSecret,
			GenerateTimeout:                40 * time.Millisecond,
			AllowInsecurePlainHTTPForTests: true,
		},
		Registry:        registry,
		StateDir:        t.TempDir(),
		Operator:        "trueopen1worker",
		Chain:           newMM7FakeV1Chain(),
		GenerateTimeouts: imgvid.GenerateTimeouts{
			Fixed: 40 * time.Millisecond,
		},
		EngineStopLimit: 60 * time.Millisecond,
		EngineIdlePoll:  15 * time.Millisecond,
		Logger:          slog.New(slog.NewTextHandler(syncOut, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dw.CloseEngineGate)

	var intakeClosed atomic.Bool
	dw.GateIntake(func(closed bool) { intakeClosed.Store(closed) })

	// 1. Startup check saw busy=true -> intake must be closed immediately.
	if !intakeClosed.Load() {
		t.Fatal("startup GateIntake did not close intake for a busy engine")
	}
	busy.Store(false)
	waitEngineStopCond(t, 3*time.Second, func() bool { return !intakeClosed.Load() }, "intake did not open once startup busy engine became idle")

	// 2. Generation POST times out on client side while engine remains busy past
	//    EngineStopLimit, with >16 KiB input pre-staged via PutStageInput.
	busy.Store(true)
	timedOutTaskID := strings.Repeat("d4", 32)
	largePrompt := strings.Repeat("a", 18*1024)
	_, genErr := dw.Generator(regHash).GenerateDiffusion(
		worker.WithProcessStop(context.Background()),
		worker.DiffusionTask{
			TaskID:    timedOutTaskID,
			SessionID: strings.Repeat("11", 32),
			Input:     []byte(`{"prompt":"` + largePrompt + `","negative_prompt":"","seed":"1","guidance_milli":7000}`),
			Generation: nodewire.GenerationContext{
				TaskType: 5,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 200},
			},
		},
	)
	if genErr == nil {
		t.Fatal("expected generation failure")
	}
	if _, ok := stagedInputs.Load(timedOutTaskID); !ok {
		t.Fatal("expected large input to be pre-staged via PUT /internal/ivc/stage/<id>/input")
	}
	if !intakeClosed.Load() {
		t.Fatal("intake remained open after engine exceeded EngineStopLimit")
	}
	logMu.Lock()
	logged := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(logged, "ALARM: no new orders are taken: the media engine has not confirmed idle within the stop limit") {
		t.Fatalf("expected ALARM log on stop-limit timeout, got:\n%s", logged)
	}

	// 3. Once the engine finishes, background polling destroys the uncommitted
	//    pre-staged input.bin / stage and reopens intake automatically.
	releaseServerPost()
	busy.Store(false)
	waitEngineStopCond(t, 3*time.Second, func() bool { return !intakeClosed.Load() }, "intake did not reopen after engine confirmed idle")
	if _, deleted := deletedStages.Load(timedOutTaskID); !deleted {
		t.Fatal("uncommitted MM7 stage was leaked after background engine-idle recovery")
	}
}

// Complete non-hung MM7 HTTP status errors (such as 503 verify_backlog_high,
// 503 insufficient_vram, 500 internal_error, or pre-POST PutStageInput failure)
// guarantee run_ivc_blocking is not running that generation, so DiffusionWorker
// must clean any uncommitted stage and return immediately without blocking on
// /healthz busy=true caused by co-resident reference verifiers (r142 G-1).
func TestEngineStopMM7HTTP503BackpressureDoesNotWaitOnVerifierBusyHealthz(t *testing.T) {
	var postStatus atomic.Int32
	var postErrCode atomic.Value
	var putStageFail atomic.Bool
	var stagedInputs sync.Map
	var deletedStages sync.Map

	postStatus.Store(http.StatusServiceUnavailable)
	postErrCode.Store("verify_backlog_high")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/healthz":
			// Co-resident reference verifiers keep WorkerSupervisor._active_jobs > 0
			// (busy=true, queue_depth=0) the entire time.
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "busy": true, "queue_depth": 0})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/") && strings.HasSuffix(r.URL.Path, "/input"):
			if putStageFail.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":{"code":"stage_busy","message":"stage busy"}}`))
				return
			}
			oid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"), "/input")
			stagedInputs.Store(oid, true)
			_ = json.NewEncoder(w).Encode(map[string]any{"order_id": oid, "staged": true})
		case r.Method == http.MethodPost && r.URL.Path == "/images/generations":
			code := postErrCode.Load().(string)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(int(postStatus.Load()))
			_, _ = w.Write([]byte(`{"error":{"code":"` + code + `","message":"` + code + `"}}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"):
			oid := strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/")
			stagedInputs.Delete(oid)
			deletedStages.Store(oid, true)
			_ = json.NewEncoder(w).Encode(map[string]any{"order_id": oid, "destroyed": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	regJSON := `{"format":"ivc-registry-1","env_class_id":"` + strings.Repeat("66", 32) + `","models":{"m":{"kind":"image","calls_per_step":1,"guidance_milli_min":1000,"guidance_milli_max":20000,"specs":[{"width":256,"height":256,"frames":null,"steps":4,"batch_cap":1,"n":1,"work_units":200}]}}}`
	regPath := filepath.Join(t.TempDir(), "registry.json")
	if err := os.WriteFile(regPath, []byte(regJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	regSum := sha256.Sum256([]byte(regJSON))
	registry, err := LoadDiffusionRegistry(regPath, hex.EncodeToString(regSum[:]))
	if err != nil {
		t.Fatal(err)
	}
	regHash, err := imgvid.ModelID(registry.EnvClassID, registry.Models["m"])
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	syncOut := &lockedBufferWriter{mu: &logMu, buf: &logBuf}
	dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
		MM7Loopback: &imgvid.MM7LoopbackClient{
			BaseURL:                        srv.URL,
			Secret:                         testMM7LoopbackSecret,
			AllowInsecurePlainHTTPForTests: true,
		},
		Registry:        registry,
		StateDir:        t.TempDir(),
		Operator:        "trueopen1worker",
		Chain:           newMM7FakeV1Chain(),
		EngineStopLimit: 2 * time.Second,
		EngineIdlePoll:  50 * time.Millisecond,
		Logger:          slog.New(slog.NewTextHandler(syncOut, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dw.CloseEngineGate)

	// Wire intake gate directly (without running startup probe while /healthz is mocked busy).
	var intakeClosed atomic.Bool
	dw.engineGate.mu.Lock()
	dw.engineGate.gate = func(closed bool) { intakeClosed.Store(closed) }
	dw.engineGate.stopChanLocked()
	dw.engineGate.mu.Unlock()

	largePrompt := strings.Repeat("b", 18*1024)
	for _, tc := range []struct {
		name        string
		taskID      string
		status      int32
		errCode     string
		failPut     bool
		wantDeleted bool
	}{
		{name: "verify_backlog_503", taskID: strings.Repeat("e1", 32), status: http.StatusServiceUnavailable, errCode: "verify_backlog_high", wantDeleted: true},
		{name: "insufficient_vram_503", taskID: strings.Repeat("e2", 32), status: http.StatusServiceUnavailable, errCode: "insufficient_vram", wantDeleted: true},
		{name: "internal_error_500", taskID: strings.Repeat("e3", 32), status: http.StatusInternalServerError, errCode: "internal_error", wantDeleted: true},
		{name: "pre_post_put_stage_503", taskID: strings.Repeat("e4", 32), status: http.StatusOK, errCode: "", failPut: true, wantDeleted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			postStatus.Store(tc.status)
			postErrCode.Store(tc.errCode)
			putStageFail.Store(tc.failPut)

			began := time.Now()
			_, genErr := dw.Generator(regHash).GenerateDiffusion(
				worker.WithProcessStop(context.Background()),
				worker.DiffusionTask{
					TaskID:    tc.taskID,
					SessionID: strings.Repeat("11", 32),
					Input:     []byte(`{"prompt":"` + largePrompt + `","negative_prompt":"","seed":"1","guidance_milli":7000}`),
					Generation: nodewire.GenerationContext{
						TaskType: 5,
						Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 200},
					},
				},
			)
			elapsed := time.Since(began)
			if genErr == nil {
				t.Fatal("expected retryable error")
			}
			if elapsed >= 500*time.Millisecond {
				t.Fatalf("%s blocked for %s waiting on verifier /healthz busy (EngineStopLimit=2s)", tc.name, elapsed)
			}
			if intakeClosed.Load() {
				t.Fatalf("%s falsely closed order intake on deterministic HTTP response", tc.name)
			}
			if tc.wantDeleted {
				if _, ok := deletedStages.Load(tc.taskID); !ok {
					t.Fatalf("%s did not clean uncommitted stage via DELETE", tc.name)
				}
			}
		})
	}

	logMu.Lock()
	logged := logBuf.String()
	logMu.Unlock()
	if strings.Contains(logged, "ALARM:") {
		t.Fatalf("unexpected ALARM logged for synchronous MM7 HTTP errors:\n%s", logged)
	}

	// Contrast: an explicit HTTP 503 worker_hung response DOES enter engine-stop
	// gating because the worker thread is hung on the GPU.
	dw.cfg.EngineStopLimit = 40 * time.Millisecond
	dw.cfg.EngineIdlePoll = 10 * time.Millisecond
	postStatus.Store(http.StatusServiceUnavailable)
	postErrCode.Store("worker_hung")
	putStageFail.Store(false)
	hungTaskID := strings.Repeat("e5", 32)
	_, hungErr := dw.Generator(regHash).GenerateDiffusion(
		worker.WithProcessStop(context.Background()),
		worker.DiffusionTask{
			TaskID:    hungTaskID,
			SessionID: strings.Repeat("11", 32),
			Input:     []byte(`{"prompt":"` + largePrompt + `","negative_prompt":"","seed":"1","guidance_milli":7000}`),
			Generation: nodewire.GenerationContext{
				TaskType: 5,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 200},
			},
		},
	)
	if hungErr == nil {
		t.Fatal("expected worker_hung error")
	}
	if !intakeClosed.Load() {
		t.Fatal("expected explicit worker_hung HTTP 503 to close intake after EngineStopLimit")
	}
}

// Service mode (ivcw / ivc /v1/health) honours worker busy/in_flight at startup
// GateIntake and during hadRecord==true waits (where uncommittedTaskID == "" so
// DELETE /v1/order/<id> is not called), and treats HTTP 200 {"ok": false}
// (e.g. CUDA OOM poisoned worker) as non-idle (r142 G-2).
func TestEngineStopServiceHealthBusyNotOKAndRecordedTaskWait(t *testing.T) {
	h := newVideoHarness(t, false, false)
	h.worker.cfg.EngineStopLimit = 80 * time.Millisecond
	h.worker.cfg.EngineIdlePoll = 15 * time.Millisecond
	t.Cleanup(h.worker.CloseEngineGate)

	var healthOK atomic.Bool
	var healthBusy atomic.Bool
	var healthInFlight atomic.Int32
	var genFail503 atomic.Bool
	healthOK.Store(true)
	healthBusy.Store(true)
	healthInFlight.Store(1)

	origHandler := h.srv.Config.Handler
	h.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/health" {
			ok := healthOK.Load()
			resp := map[string]any{
				"ok":           ok,
				"role":         "worker",
				"delete_order": true,
				"busy":         healthBusy.Load(),
				"in_flight":    int(healthInFlight.Load()),
			}
			if !ok {
				resp["error"] = "CUDA out-of-memory poisoned"
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/generate" && genFail503.Load() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"EngineNotStopped"}`))
			return
		}
		origHandler.ServeHTTP(w, r)
	})

	// 1. Startup GateIntake (uncommittedTaskID == "") sees busy=true, in_flight=1 -> closes intake.
	var intakeClosed atomic.Bool
	h.worker.GateIntake(func(closed bool) { intakeClosed.Store(closed) })
	if !intakeClosed.Load() {
		t.Fatal("Service GateIntake did not close intake when /v1/health reported busy=true, in_flight=1")
	}

	// 2. Switching to ok=false (HTTP 200 poisoned) with busy=false MUST keep intake closed!
	healthBusy.Store(false)
	healthInFlight.Store(0)
	healthOK.Store(false)
	time.Sleep(50 * time.Millisecond)
	if !intakeClosed.Load() {
		t.Fatal("Service GateIntake reopened intake while /v1/health reported HTTP 200 ok=false")
	}

	// 3. Restoring ok=true, busy=false, in_flight=0 reopens intake.
	healthOK.Store(true)
	waitEngineStopCond(t, 3*time.Second, func() bool { return !intakeClosed.Load() }, "Service GateIntake did not reopen intake once healthy and idle")

	// 4. First commit h.taskID so hadRecord == true; then clear local file cache so a re-delivery
	//    attempts /v1/generate while /v1/file returns 404, hitting 503 EngineNotStopped with busy=true.
	if _, err := h.worker.Generator(h.registration).GenerateDiffusion(
		worker.WithProcessStop(context.Background()),
		worker.DiffusionTask{
			TaskID:    h.taskID,
			SessionID: strings.Repeat("22", 32),
			Input:     h.input,
			Generation: nodewire.GenerationContext{
				TaskType: 7,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 500},
			},
		},
	); err != nil {
		t.Fatalf("initial commit generation failed: %v", err)
	}
	h.mu.Lock()
	h.fileGone = true
	h.mu.Unlock()
	genFail503.Store(true)
	healthBusy.Store(true)
	healthInFlight.Store(1)
	beforeDeletes := h.deleteHits.Load()

	// Release busy after 35ms (< EngineStopLimit 80ms): GenerateDiffusion must wait for /v1/health
	// to turn idle without ever calling DELETE /v1/order/<id> on the already-recorded task!
	go func() {
		time.Sleep(35 * time.Millisecond)
		healthBusy.Store(false)
		healthInFlight.Store(0)
	}()
	began := time.Now()
	_, err := h.worker.Generator(h.registration).GenerateDiffusion(
		worker.WithProcessStop(context.Background()),
		worker.DiffusionTask{
			TaskID:    h.taskID,
			SessionID: strings.Repeat("22", 32),
			Input:     h.input,
			Generation: nodewire.GenerationContext{
				TaskType: 7,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 500},
			},
		},
	)
	if err == nil {
		t.Fatal("expected 503 EngineNotStopped failure")
	}
	if waited := time.Since(began); waited < 25*time.Millisecond {
		t.Fatalf("hadRecord==true failed order returned in %s without waiting for /v1/health busy->false", waited)
	}
	if h.deleteHits.Load() != beforeDeletes {
		t.Fatal("DELETE /v1/order/<id> must never be called when hadRecord == true")
	}
	if intakeClosed.Load() {
		t.Fatal("intake should stay open when engine became idle within EngineStopLimit")
	}
}

// Process stop aborts an in-flight withdrawn engine wait immediately rather
// than blocking node shutdown.
func TestEngineStopProcessShutdownDoesNotWaitForEngine(t *testing.T) {
	h := newVideoHarness(t, false, false)
	t.Cleanup(h.worker.CloseEngineGate)

	genStarted := make(chan struct{})
	releaseServer := make(chan struct{})
	defer close(releaseServer)
	origHandler := h.srv.Config.Handler
	h.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/generate" {
			close(genStarted)
			<-releaseServer
			return
		}
		origHandler.ServeHTTP(w, r)
	})

	procCtx, stopProcess := context.WithCancel(context.Background())
	execCtx, cancelCause := context.WithCancelCause(worker.WithProcessStop(procCtx))
	done := make(chan error, 1)
	go func() {
		_, err := h.worker.Generator(h.registration).GenerateDiffusion(execCtx, worker.DiffusionTask{
			TaskID:    h.taskID,
			SessionID: strings.Repeat("22", 32),
			Input:     h.input,
			Generation: nodewire.GenerationContext{
				TaskType: 7,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 500},
			},
		})
		done <- err
	}()

	select {
	case <-genStarted:
	case err := <-done:
		t.Fatalf("GenerateDiffusion returned before /v1/generate: %v", err)
	}
	cancelCause(worker.ErrOrderWithdrawn)
	stopProcess()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("process shutdown blocked waiting for engine")
	}
}

type lockedBufferWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedBufferWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func waitEngineStopCond(t *testing.T, limit time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal(msg)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
