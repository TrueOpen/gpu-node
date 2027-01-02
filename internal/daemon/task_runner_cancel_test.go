package daemon

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/worker"
)

type blockingInfer struct{ started, cancelled chan struct{} }

func (b *blockingInfer) RunInfer(ctx context.Context, _ codec.Hash, task store.InferTask) (store.InferTask, bool, error) {
	close(b.started)
	<-ctx.Done()
	close(b.cancelled)
	task.Stage = "running"
	return task, false, ctx.Err()
}

// lingeringInfer returns some time after its context is cancelled, as a
// generator does that waits for its engine to stop.
type lingeringInfer struct {
	started, cancelled, engineIdle chan struct{}
	cause                          error
}

func (b *lingeringInfer) RunInfer(ctx context.Context, _ codec.Hash, task store.InferTask) (store.InferTask, bool, error) {
	close(b.started)
	<-ctx.Done()
	b.cause = context.Cause(ctx)
	close(b.cancelled)
	<-b.engineIdle
	task.Stage = "succeeded" // the engine finished the order all the same
	return task, true, nil
}

// AfterInferStopped reports the end of the execution itself, not its cancel,
// and nothing for a task that is not running.
func TestAfterInferStoppedWaitsForTheExecutionToReturn(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	b := &lingeringInfer{started: make(chan struct{}), cancelled: make(chan struct{}), engineIdle: make(chan struct{})}
	r := NewTaskRunner(TaskRunnerConfig{Store: st, InferExecutor: b})
	e := DispatchInferEntry{
		TicketHash: layout.StoredHash{1}, TaskHash: layout.StoredHash{2}, TaskID: strings.Repeat("03", 32), SessionID: strings.Repeat("04", 32),
		OrderSequence: 1, ModelID: hrModelAB, ProfileVersion: 1, InputHash: layout.StoredHash{5}, InputSizeBytes: 10,
		BuilderOperator: hrBuilderA, WorkerAddress: hrCortex, BuilderSetID: "7", BuilderSetHash: bytes.Repeat([]byte{0x15}, 32), ClaimFromHeight: 159,
	}
	if r.AfterInferStopped(e.TaskHash, func() { t.Error("called for a task that never ran") }) {
		t.Fatal("a task that never ran counts as running")
	}
	if err := r.StartDispatchedInfer(ctx, e); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- r.RunOnce(ctx) }()
	wait := func(c <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-c:
		case <-time.After(5 * time.Second):
			t.Fatal(what)
		}
	}
	wait(b.started, "the executor never started")
	if err := r.StopDispatchedInfer(ctx, e.TaskHash, e.TicketHash); err != nil {
		t.Fatal(err)
	}
	returned := make(chan struct{})
	if !r.AfterInferStopped(e.TaskHash, func() { close(returned) }) {
		t.Fatal("the stopped execution is still running")
	}
	wait(b.cancelled, "the stop did not reach the execution")
	if !errors.Is(b.cause, worker.ErrOrderWithdrawn) {
		t.Fatalf("cause of the stop = %v", b.cause)
	}
	select {
	case <-returned:
		t.Fatal("reported stopped while the engine still works")
	case <-time.After(50 * time.Millisecond):
	}
	close(b.engineIdle)
	wait(returned, "the end of the execution was not reported")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := layout.GetInferRecord(ctx, st, e.TaskHash); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the late result of a withdrawn order was kept: %v", err)
	}
}

// The end of the process is not a withdrawn order: an executor must not wait for
// its engine then.
func TestProcessStopIsNotAWithdrawnOrder(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	st, err := store.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	b := &lingeringInfer{started: make(chan struct{}), cancelled: make(chan struct{}), engineIdle: make(chan struct{})}
	close(b.engineIdle)
	r := NewTaskRunner(TaskRunnerConfig{Store: st, InferExecutor: b})
	if err := r.StartDispatchedInfer(ctx, DispatchInferEntry{
		TicketHash: layout.StoredHash{1}, TaskHash: layout.StoredHash{2}, TaskID: strings.Repeat("03", 32), SessionID: strings.Repeat("04", 32),
		OrderSequence: 1, ModelID: hrModelAB, ProfileVersion: 1, InputHash: layout.StoredHash{5}, InputSizeBytes: 10,
		BuilderOperator: hrBuilderA, WorkerAddress: hrCortex, BuilderSetID: "7", BuilderSetHash: bytes.Repeat([]byte{0x15}, 32), ClaimFromHeight: 159,
	}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- r.RunOnce(ctx) }()
	<-b.started
	stop()
	<-done
	if b.cause == nil || errors.Is(b.cause, worker.ErrOrderWithdrawn) {
		t.Fatalf("cause of the process stop = %v", b.cause)
	}
}

func TestStopDispatchedInferCancelsTheRunningExecution(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	b := &blockingInfer{started: make(chan struct{}), cancelled: make(chan struct{})}
	r := NewTaskRunner(TaskRunnerConfig{Store: st, InferExecutor: b})
	e := DispatchInferEntry{
		TicketHash: layout.StoredHash{1}, TaskHash: layout.StoredHash{2}, TaskID: strings.Repeat("03", 32), SessionID: strings.Repeat("04", 32),
		OrderSequence: 1, ModelID: hrModelAB, ProfileVersion: 1, InputHash: layout.StoredHash{5}, InputSizeBytes: 10,
		BuilderOperator: hrBuilderA, WorkerAddress: hrCortex, BuilderSetID: "7", BuilderSetHash: bytes.Repeat([]byte{0x15}, 32), ClaimFromHeight: 159,
	}
	if err := r.StartDispatchedInfer(ctx, e); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- r.RunOnce(ctx) }()
	wait := func(c <-chan struct{}, what string) {
		select {
		case <-c:
		case <-time.After(5 * time.Second):
			t.Fatal(what)
		}
	}
	wait(b.started, "the executor never started")
	if err := r.StopDispatchedInfer(ctx, e.TaskHash, e.TicketHash); err != nil {
		t.Fatal(err)
	}
	wait(b.cancelled, "StopDispatchedInfer left the execution running")
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the pass never finished")
	}
	if _, err := layout.GetInferRecord(ctx, st, e.TaskHash); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the cancelled outcome wrote the record back: %v", err)
	}
	e2 := e
	e2.TicketHash = layout.StoredHash{6}
	if err := r.StartDispatchedInfer(ctx, e2); err != nil {
		t.Fatalf("a new round of the task starts cleanly: %v", err)
	}
}

// engineWaitInfer waits for its engine as a generator does: through the
// withdrawal of the order, not through the end of the process.
type engineWaitInfer struct{ started, withdrawn chan struct{} }

func (b *engineWaitInfer) RunInfer(ctx context.Context, _ codec.Hash, task store.InferTask) (store.InferTask, bool, error) {
	engine, cancel := worker.EngineContext(ctx)
	defer cancel()
	close(b.started)
	<-ctx.Done()
	close(b.withdrawn)
	<-engine.Done() // the engine never answers
	return task, false, ctx.Err()
}

// A withdrawn order whose engine is still at work does not hold up the end of
// the process.
func TestWithdrawnOrderDoesNotHoldUpTheStop(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	st, err := store.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	b := &engineWaitInfer{started: make(chan struct{}), withdrawn: make(chan struct{})}
	r := NewTaskRunner(TaskRunnerConfig{Store: st, InferExecutor: b})
	e := DispatchInferEntry{
		TicketHash: layout.StoredHash{1}, TaskHash: layout.StoredHash{2}, TaskID: strings.Repeat("03", 32), SessionID: strings.Repeat("04", 32),
		OrderSequence: 1, ModelID: hrModelAB, ProfileVersion: 1, InputHash: layout.StoredHash{5}, InputSizeBytes: 10,
		BuilderOperator: hrBuilderA, WorkerAddress: hrCortex, BuilderSetID: "7", BuilderSetHash: bytes.Repeat([]byte{0x15}, 32), ClaimFromHeight: 159,
	}
	if err := r.StartDispatchedInfer(ctx, e); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	<-b.started
	if r.AfterInferStopped(e.TaskHash, func() {}) {
		t.Fatal("an execution that was not stopped counts as one")
	}
	if err := r.StopDispatchedInfer(ctx, e.TaskHash, e.TicketHash); err != nil {
		t.Fatal(err)
	}
	<-b.withdrawn
	select {
	case <-done:
		t.Fatal("the runner ended on its own")
	case <-time.After(50 * time.Millisecond):
	}
	stop()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the withdrawn order held up the end of the process")
	}
}
