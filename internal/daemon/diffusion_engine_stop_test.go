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
		Registry: registry,
		StateDir: t.TempDir(),
		Operator: "trueopen1worker",
		Chain:    newMM7FakeV1Chain(),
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
// /healthz busy=true caused by co-resident reference verifiers.
func TestEngineStopMM7HTTP503BackpressureDoesNotWaitOnVerifierBusyHealthz(t *testing.T) {
	var postStatus atomic.Int32
	var postErrCode atomic.Value
	var putStageFail atomic.Bool
	var overLimit200 atomic.Bool
	var verifierBusy atomic.Bool
	var stagedInputs sync.Map
	var deletedStages sync.Map

	verifierBusy.Store(true)
	postStatus.Store(http.StatusServiceUnavailable)
	postErrCode.Store("verify_backlog_high")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/healthz":
			// Co-resident reference verifiers keep WorkerSupervisor._active_jobs > 0
			// (busy=true, queue_depth=0) unless explicitly cleared for recovery check.
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "busy": verifierBusy.Load(), "queue_depth": 0})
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
			if overLimit200.Load() {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				// Exceed client MaxFileBytes*2+4096 so doRequest returns status=200 with a
				// body size error after run_ivc_blocking has already returned.
				_, _ = w.Write(bytes.Repeat([]byte("x"), 16*1024))
				return
			}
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
			MaxFileBytes:                   2048,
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
		over200     bool
		wantDeleted bool
	}{
		{name: "verify_backlog_503", taskID: strings.Repeat("e1", 32), status: http.StatusServiceUnavailable, errCode: "verify_backlog_high", wantDeleted: true},
		{name: "insufficient_vram_503", taskID: strings.Repeat("e2", 32), status: http.StatusServiceUnavailable, errCode: "insufficient_vram", wantDeleted: true},
		{name: "internal_error_500", taskID: strings.Repeat("e3", 32), status: http.StatusInternalServerError, errCode: "internal_error", wantDeleted: true},
		{name: "pre_post_put_stage_503", taskID: strings.Repeat("e4", 32), status: http.StatusOK, errCode: "", failPut: true, wantDeleted: true},
		{name: "post_200_body_over_limit", taskID: strings.Repeat("e6", 32), status: http.StatusOK, errCode: "", over200: true, wantDeleted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			postStatus.Store(tc.status)
			postErrCode.Store(tc.errCode)
			putStageFail.Store(tc.failPut)
			overLimit200.Store(tc.over200)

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

	// Contrast: HTTP 504 request_timeout (asyncio.wait_for timed out while the
	// underlying GPU worker thread may still be running) and explicit HTTP 503
	// worker_hung DO enter engine-stop gating.
	overLimit200.Store(false)
	dw.cfg.EngineStopLimit = 40 * time.Millisecond
	dw.cfg.EngineIdlePoll = 10 * time.Millisecond
	for _, uncertainCase := range []struct {
		name    string
		taskID  string
		status  int32
		errCode string
	}{
		{name: "gateway_timeout_504", taskID: strings.Repeat("e5", 32), status: http.StatusGatewayTimeout, errCode: "request_timeout"},
		{name: "worker_hung_503", taskID: strings.Repeat("e7", 32), status: http.StatusServiceUnavailable, errCode: "worker_hung"},
	} {
		t.Run(uncertainCase.name, func(t *testing.T) {
			if intakeClosed.Load() {
				verifierBusy.Store(false)
				waitEngineStopCond(t, 2*time.Second, func() bool { return !intakeClosed.Load() }, "expected intake to reopen when /healthz cleared")
			}
			verifierBusy.Store(true)
			postStatus.Store(uncertainCase.status)
			postErrCode.Store(uncertainCase.errCode)
			putStageFail.Store(false)
			_, uErr := dw.Generator(regHash).GenerateDiffusion(
				worker.WithProcessStop(context.Background()),
				worker.DiffusionTask{
					TaskID:    uncertainCase.taskID,
					SessionID: strings.Repeat("11", 32),
					Input:     []byte(`{"prompt":"` + largePrompt + `","negative_prompt":"","seed":"1","guidance_milli":7000}`),
					Generation: nodewire.GenerationContext{
						TaskType: 5,
						Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 200},
					},
				},
			)
			if uErr == nil {
				t.Fatalf("%s: expected error", uncertainCase.name)
			}
			if !intakeClosed.Load() {
				t.Fatalf("%s: expected HTTP %d %s to enter engine-stop gating and close intake", uncertainCase.name, uncertainCase.status, uncertainCase.errCode)
			}
		})
	}
}

// Service mode (ivcw / ivc /v1/health) honours worker busy/in_flight at startup
// GateIntake and during hadRecord==true waits (where uncommittedTaskID == "" so
// DELETE /v1/order/<id> is not called), and treats HTTP 200 {"ok": false}
// (e.g. CUDA OOM poisoned worker) as non-idle.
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

// When Attempt 1 of an accepted order exceeds EngineStopLimit and queues
// background uncommitted cleanup in closeIntakeUntilEngineIdle, and the local
// engine then finishes so TaskRunner's Attempt 2 retries and commits
// d.tasks.putIfAbsent(record) concurrently with the background recovery
// goroutine, the background goroutine MUST NEVER send DELETE /v1/order/<tid>
// or DELETE /internal/ivc/stage/<tid> against the committed order's audit
// material.
func TestEngineStopRetryCommitRacesBackgroundRecoveryWithoutDeletingCommittedMaterial(t *testing.T) {
	for _, preIdleDelay := range []time.Duration{0, 12 * time.Millisecond} {
		t.Run("service_video_delay_"+preIdleDelay.String(), func(t *testing.T) {
			h := newVideoHarness(t, false, false)
			h.worker.cfg.EngineStopLimit = 45 * time.Millisecond
			h.worker.cfg.EngineIdlePoll = 10 * time.Millisecond
			t.Cleanup(h.worker.CloseEngineGate)

			var busy atomic.Bool
			var failGenerate atomic.Bool
			var deleteAfterAttempt2Started atomic.Int32
			var attempt2ActiveOrCommitted atomic.Bool
			busy.Store(false)
			failGenerate.Store(true)

			origHandler := h.srv.Config.Handler
			h.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/v1/health":
					isBusy := busy.Load()
					inFlight := 0
					if isBusy {
						inFlight = 1
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"ok":           true,
						"role":         "worker",
						"delete_order": true,
						"busy":         isBusy,
						"in_flight":    inFlight,
					})
					return
				case r.Method == http.MethodPost && r.URL.Path == "/v1/generate":
					if failGenerate.Load() {
						busy.Store(true)
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusServiceUnavailable)
						_, _ = w.Write([]byte(`{"error":"EngineNotStopped"}`))
						return
					}
					attempt2ActiveOrCommitted.Store(true)
					// Pause briefly mid-generation so background closeIntakeUntilEngineIdle
					// ticks concurrently while Attempt 2 is executing and committing.
					time.Sleep(25 * time.Millisecond)
					origHandler.ServeHTTP(w, r)
					return
				case r.Method == http.MethodDelete && r.URL.Path == "/v1/order/"+h.taskID:
					if busy.Load() {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusConflict)
						_, _ = w.Write([]byte(`{"error":"order is generating"}`))
						return
					}
					if attempt2ActiveOrCommitted.Load() {
						deleteAfterAttempt2Started.Add(1)
					}
					origHandler.ServeHTTP(w, r)
					return
				default:
					origHandler.ServeHTTP(w, r)
				}
			})

			var intakeClosed atomic.Bool
			h.worker.GateIntake(func(closed bool) { intakeClosed.Store(closed) })
			if intakeClosed.Load() {
				t.Fatal("expected intake open initially")
			}

			task := worker.DiffusionTask{
				TaskID:    h.taskID,
				SessionID: strings.Repeat("22", 32),
				Input:     h.input,
				Generation: nodewire.GenerationContext{
					TaskType: 7,
					Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 500},
				},
			}

			// 1. Attempt 1 fails 503 EngineNotStopped and exceeds EngineStopLimit ->
			//    h.taskID is queued in engineGate.pendingTasks and intake closes.
			if _, err := h.worker.Generator(h.registration).GenerateDiffusion(
				worker.WithProcessStop(context.Background()),
				task,
			); err == nil {
				t.Fatal("expected Attempt 1 failure")
			}
			if !intakeClosed.Load() {
				t.Fatal("expected Attempt 1 timeout to close intake")
			}

			// 2. Engine recovers idle right before (or 12ms before, mid-watcher-cycle)
			//    TaskRunner's Attempt 2 runs and commits. Until its request reaches the
			//    engine the order is uncommitted and the background cleanup may still
			//    remove it, so DELETEs are counted from the engine's handler on.
			failGenerate.Store(false)
			busy.Store(false)
			if preIdleDelay > 0 {
				time.Sleep(preIdleDelay)
			}

			if _, err := h.worker.Generator(h.registration).GenerateDiffusion(
				worker.WithProcessStop(context.Background()),
				task,
			); err != nil {
				t.Fatalf("Attempt 2 failed: %v", err)
			}
			if _, err := h.worker.tasks.get(h.taskID); err != nil {
				t.Fatalf("expected committed diffusionTaskRecord after Attempt 2: %v", err)
			}

			// 3. Background watcher must reopen intake AND must have sent 0 DELETEs
			//    once Attempt 2 began/committed.
			waitEngineStopCond(t, 3*time.Second, func() bool { return !intakeClosed.Load() }, "Service intake did not reopen after Attempt 2 & idle recovery")
			time.Sleep(40 * time.Millisecond)
			if got := deleteAfterAttempt2Started.Load(); got != 0 {
				t.Fatalf("committed Service order received %d DELETE /v1/order/<tid> calls from background recovery", got)
			}
		})

		t.Run("mm7_image_delay_"+preIdleDelay.String(), func(t *testing.T) {
			png := buildCanonicalRGB8PNG(32, 32)
			var busy atomic.Bool
			var failAttempt1 atomic.Bool
			var attempt2ActiveOrCommitted atomic.Bool
			var deleteAfterAttempt2Started atomic.Int32
			var stages sync.Map
			busy.Store(false)
			failAttempt1.Store(true)

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/healthz":
					isBusy := busy.Load()
					qd := 0
					if isBusy {
						qd = 1
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "busy": isBusy, "queue_depth": qd})
				case r.Method == http.MethodPost && r.URL.Path == "/images/generations":
					if failAttempt1.Load() {
						busy.Store(true)
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusGatewayTimeout)
						_, _ = w.Write([]byte(`{"error":{"code":"request_timeout","message":"Image generation timed out"}}`))
						return
					}
					attempt2ActiveOrCommitted.Store(true)
					orderID := r.Header.Get(imgvid.HeaderMM7OrderID)
					opening := []byte(`{"schema":"` + imgvid.MM7SchemaIVOv1 + `","hook_version":"v1","order_id":"` + orderID + `","model_id":"m","seed":7,"meta":{}}` + "\n")
					stages.Store(orderID, opening)
					// Pause briefly while stage is populated and before putIfAbsent completes
					// so background recovery ticks concurrently against Attempt 2.
					time.Sleep(25 * time.Millisecond)
					sum := sha256.Sum256(opening)
					w.Header().Set(imgvid.HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
					w.Header().Set(imgvid.HeaderMM7CommitmentBytes, strconv.Itoa(len(opening)))
					_ = json.NewEncoder(w).Encode(map[string]any{
						"data": []map[string]string{{"b64_json": base64.StdEncoding.EncodeToString(png)}},
					})
				case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"):
					oid := strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/")
					val, ok := stages.Load(oid)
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
					oid := strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/")
					if attempt2ActiveOrCommitted.Load() {
						deleteAfterAttempt2Started.Add(1)
					}
					stages.Delete(oid)
					_ = json.NewEncoder(w).Encode(map[string]any{"order_id": oid, "destroyed": true})
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			regJSON := `{"format":"ivc-registry-1","env_class_id":"` + strings.Repeat("88", 32) + `","models":{"m":{"kind":"image","calls_per_step":1,"guidance_milli_min":1000,"guidance_milli_max":20000,"specs":[{"width":256,"height":256,"frames":null,"steps":4,"batch_cap":1,"n":1,"work_units":200}]}}}`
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
				EngineStopLimit: 45 * time.Millisecond,
				EngineIdlePoll:  10 * time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(dw.CloseEngineGate)

			var intakeClosed atomic.Bool
			dw.GateIntake(func(closed bool) { intakeClosed.Store(closed) })

			taskID := strings.Repeat("f8", 32)
			task := worker.DiffusionTask{
				TaskID:    taskID,
				SessionID: strings.Repeat("11", 32),
				Input:     []byte(`{"prompt":"sunrise","negative_prompt":"","seed":"7","guidance_milli":7000}`),
				Generation: nodewire.GenerationContext{
					TaskType: 5,
					Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 200},
				},
			}

			// 1. Attempt 1 returns HTTP 504 request_timeout while engine stays busy past
			//    EngineStopLimit -> queues background DestroyStage callback and closes intake.
			if _, err := dw.Generator(regHash).GenerateDiffusion(
				worker.WithProcessStop(context.Background()),
				task,
			); err == nil {
				t.Fatal("expected Attempt 1 HTTP 504 failure")
			}
			if !intakeClosed.Load() {
				t.Fatal("expected Attempt 1 HTTP 504 timeout to close intake")
			}

			// 2. Engine recovers idle right before (or 12ms before, mid-watcher-cycle)
			//    Attempt 2 retries and commits. Stage DELETEs are counted from the
			//    moment its request reaches the engine, as above.
			failAttempt1.Store(false)
			busy.Store(false)
			if preIdleDelay > 0 {
				time.Sleep(preIdleDelay)
			}

			if _, err := dw.Generator(regHash).GenerateDiffusion(
				worker.WithProcessStop(context.Background()),
				task,
			); err != nil {
				t.Fatalf("MM7 Attempt 2 failed: %v", err)
			}
			if _, err := dw.tasks.get(taskID); err != nil {
				t.Fatalf("expected committed MM7 diffusionTaskRecord after Attempt 2: %v", err)
			}

			// 3. Background watcher reopens intake AND sends 0 stage DELETEs; staged opening remains intact!
			waitEngineStopCond(t, 3*time.Second, func() bool { return !intakeClosed.Load() }, "MM7 intake did not reopen after Attempt 2 & idle recovery")
			time.Sleep(40 * time.Millisecond)
			if got := deleteAfterAttempt2Started.Load(); got != 0 {
				t.Fatalf("committed MM7 order received %d stage DELETE calls from background recovery", got)
			}
			if _, ok := stages.Load(taskID); !ok {
				t.Fatal("committed MM7 staged opening was deleted by background recovery")
			}
		})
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
