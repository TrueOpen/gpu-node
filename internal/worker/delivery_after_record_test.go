package worker

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/TrueOpen/wire/dispatch"
)

// A paused order whose record lands while the model is generating is streamed
// from the next frame on, starting with the frames that waited.
func TestOutputStreamResumesWhenThePauseEndsDuringGeneration(t *testing.T) {
	ctx := context.Background()
	gate := &fakeGate{state: DeliveryState{Paused: true, Reason: "waits for the record"}}
	h := newHarnessWithConfig(t, func(c *Config) { c.Dispatch = gate })
	var sent []string
	h.taskData.Events = &sent
	event := finalizedTask()
	recorder, err := h.worker.newOutputRecorder(ctx, event)
	if err != nil {
		t.Fatal(err)
	}
	send := func(text string) {
		t.Helper()
		if err := recorder.ObserveInferFrame(ctx, textFrame(event, text)); err != nil {
			t.Fatal(err)
		}
		recorder.awaitOpen()
	}
	send("first-frame-text")
	send("second-frame-text")
	if recorder.stream != nil || len(h.taskData.UploadedOutputStreams) != 0 {
		t.Fatal("output left a paused order")
	}
	gate.set(DeliveryState{RecordedHeight: 200, InferDeadlineHeight: 230})
	send("third-frame-text")
	if recorder.stream == nil {
		t.Fatal("the stream was not opened after the record")
	}
	send("fourth-frame-text")
	if len(h.taskData.UploadedOutputStreams) != 1 {
		t.Fatalf("streams opened = %d", len(h.taskData.UploadedOutputStreams))
	}
	if got, want := strings.Count(strings.Join(sent, "\n"), "output_chunk"), len(recorder.frames); got != want || want < 2 {
		t.Fatalf("frames sent = %d of %d", got, want)
	}
	recorder.release()
}

// Nothing of a paused media order leaves the node, the inline copy included.
func TestPausedMediaOrderSendsNoInlineCopy(t *testing.T) {
	png := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0x42}, 1024)...)
	gate := &toggleDispatchGate{state: DeliveryState{Paused: true, Reason: "waits for the record"}}
	dh := newDiffusionHarnessFor(t, diffusionTestGeneration(), png, "image/png")
	dh.generator.delivery.MeasuredAudioDurationMS = 3250
	rec := &d5RecordingTaskData{diffusionTaskData: dh.taskData}
	dh.worker.cfg.TaskData, dh.worker.cfg.Dispatch = rec, gate
	dh.worker.cfg.InlineOutputMaxBytes = dispatch.RecommendedInlineOutputMaxBytes
	dh.worker.cfg.AttachBillingTokenMetadata = true
	if _, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator); !errors.Is(err, ErrDeliveryPaused) {
		t.Fatalf("err = %v", err)
	}
	dh.worker.inlineDeliveries.Wait()
	if len(rec.inlineProofs) != 0 || len(rec.workerMetaProofs) != 0 {
		t.Fatalf("a paused order sent %d files and %d metadata", len(rec.inlineProofs), len(rec.workerMetaProofs))
	}
	gate.mu.Lock()
	gate.state = DeliveryState{RecordedHeight: 200, InferDeadlineHeight: 240}
	gate.mu.Unlock()
	if _, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator); err != nil {
		t.Fatal(err)
	}
	dh.worker.inlineDeliveries.Wait()
	if len(rec.uploadAudioDurMS) == 0 {
		t.Fatal("the file was not delivered after the record")
	}
}
