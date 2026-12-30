package auditmat

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"
	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// hang makes a Task Builder take connections and never answer, except for the
// paths in answers.
func (b *fakeBuilder) hang(answers ...string) (release func()) {
	next, until := b.srv.Config.Handler, make(chan struct{})
	b.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, path := range answers {
			if r.URL.Path == path {
				next.ServeHTTP(w, r)
				return
			}
		}
		select {
		case <-until:
		case <-r.Context().Done():
		}
	})
	return func() { close(until) }
}

func (f *fixture) sample(fills ...byte) []TaskRef {
	tasks := []TaskRef{f.task}
	f.chain.mu.Lock()
	defer f.chain.mu.Unlock()
	for _, fill := range fills {
		id := testTask(fill)
		v := proto.Clone(f.chain.views[f.task.TaskID]).(*taskv1.V1AuditMaterialViewV1)
		v.TaskId, v.Material.TaskId = id[:], id[:]
		f.chain.views[id] = v
		f.chain.builders[id] = f.chain.builders[f.task.TaskID]
		tasks = append(tasks, TaskRef{TaskID: id, Builder: f.task.Builder})
	}
	return tasks
}

// A Task Builder that takes the commitments and then never answers delays
// nothing: every sampled task is registered while its uploads still hang.
func TestRegistrationsDoNotWaitForAHangingTaskBuilder(t *testing.T) {
	f := newFixture(t).committed()
	release := f.builder.hang("/nexus.v1.AuditMaterialService/SubmitMaterialCommitment")
	defer release()
	tasks := f.sample(0x51, 0x52)
	ctx, cancel := context.WithCancel(context.Background())
	pass := func() {
		t.Helper()
		start := time.Now()
		for _, task := range tasks {
			if _, err := f.svc.Advance(ctx, task); err != nil {
				t.Fatal(err)
			}
		}
		if d := time.Since(start); d > ticketTimeout/2 {
			t.Fatalf("a pass took %v", d)
		}
	}
	pass()
	f.chain.mu.Lock()
	f.chain.head = 208 // half of the window that ends at 315
	f.chain.mu.Unlock()
	pass()
	f.rescuer.mu.Lock()
	got := map[string]bool{}
	for _, m := range f.rescuer.registered {
		got[string(m.GetTaskId())] = true
	}
	f.rescuer.mu.Unlock()
	if len(got) != len(tasks) {
		t.Fatalf("%d of %d tasks registered", len(got), len(tasks))
	}
	cancel()
	f.svc.Wait()
}

// The call that runs out is cut short, the next Task Builder takes the bundle,
// and for a while the slow one is asked last for every task.
func TestSlowTaskBuilderIsAskedLast(t *testing.T) {
	f := newFixture(t)
	second := f.addBuilder(0x24)
	f.chain.builders[f.task.TaskID] = []string{f.builder.operator, second.operator}
	tasks := f.sample(0x51)
	ctx := context.Background()
	err := f.svc.within(ctx, f.builder.operator, time.Millisecond, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if !errors.Is(err, context.DeadlineExceeded) || !f.svc.isSlow(f.builder.operator) {
		t.Fatalf("not noted as slow: %v", err)
	}
	for _, task := range tasks {
		if err := f.svc.Step(ctx, task); err != nil {
			t.Fatal(err)
		}
	}
	first, _ := f.builder.counts()
	if puts, _ := second.counts(); first != 0 || puts != 2 {
		t.Fatalf("puts=%d and %d", first, puts)
	}
	f.advance(slowFor)
	if f.svc.isSlow(f.builder.operator) {
		t.Fatal("slow for ever")
	}
	// The caller giving up says nothing about the Task Builder.
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	_ = f.svc.within(stopped, second.operator, time.Minute, func(ctx context.Context) error { return ctx.Err() })
	if f.svc.isSlow(second.operator) {
		t.Fatal("a cancelled call counted")
	}
}

// One Task Builder's uploads never take every slot of the node.
func TestUploadsToOneTaskBuilderAreBounded(t *testing.T) {
	f := newFixture(t)
	var nested func(left int) error
	nested = func(left int) error {
		return f.svc.withBuilder("a", func() error {
			if left == 1 {
				return f.svc.withBuilder("b", func() error { return nil })
			}
			return nested(left - 1)
		})
	}
	if err := nested(builderParallel); err != nil {
		t.Fatal(err)
	}
	if err := nested(builderParallel + 1); !errors.Is(err, errBuilderBusy) {
		t.Fatalf("one more: %v", err)
	}
	if len(f.svc.inUse) != 0 {
		t.Fatal("slots kept")
	}
}

// An audit that concludes while an upload runs leaves nothing behind.
func TestUploadEndsWithTheAudit(t *testing.T) {
	f := newFixture(t)
	release := f.builder.hang()
	defer release()
	if _, err := f.svc.Advance(context.Background(), f.task); err != nil {
		t.Fatal(err)
	}
	f.chain.mu.Lock()
	f.chain.views[f.task.TaskID].Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS
	f.chain.mu.Unlock()
	start := time.Now()
	if status, err := f.svc.Advance(context.Background(), f.task); err != nil || status != StatusDone {
		t.Fatalf("status %v, %v", status, err)
	}
	f.svc.Wait()
	if time.Since(start) > ticketTimeout/2 || f.keys.Has(f.task.TaskID) {
		t.Fatalf("the upload went on, or left material: %v", f.keys.Has(f.task.TaskID))
	}
}

// A task that found every place of its Task Builder taken is uploaded on the next
// poll, not a retry interval later.
func TestUploadThatFoundNoPlaceGoesOnTheNextPoll(t *testing.T) {
	f := newFixture(t)
	f.svc.mu.Lock()
	f.svc.inUse[f.builder.operator] = builderParallel
	f.svc.mu.Unlock()
	f.advanceStatus()
	if puts, _ := f.builder.counts(); puts != 0 {
		t.Fatal("uploaded without a place")
	}
	f.svc.mu.Lock()
	delete(f.svc.inUse, f.builder.operator)
	f.svc.mu.Unlock()
	f.advance(time.Second)
	f.advanceStatus()
	if puts, _ := f.builder.counts(); puts != 1 {
		t.Fatalf("%d uploads on the next poll", puts)
	}
}

// While one Task Builder has no room and the other refuses the bundle, the bundle goes
// to the one that refuses no more often than its wait allows.
func TestFullTaskBuilderDoesNotHurryTheOther(t *testing.T) {
	f := newFixture(t)
	second := f.addBuilder(0x24)
	second.with(func(b *fakeBuilder) { b.mutate = func(r *taskv1.SignedMaterialReceiptV1) { r.LockedVersionId = "" } })
	f.chain.builders[f.task.TaskID] = []string{f.builder.operator, second.operator}
	f.svc.mu.Lock()
	f.svc.inUse[f.builder.operator] = builderParallel
	f.svc.mu.Unlock()
	for range 30 { // a minute of polls
		f.advanceStatus()
		f.advance(2 * time.Second)
	}
	if puts, _ := second.counts(); puts < 1 || puts > 4 {
		t.Fatalf("%d uploads in a minute", puts)
	}
	// Room again: the wait of the other one does not hold it back for longer.
	f.svc.mu.Lock()
	delete(f.svc.inUse, f.builder.operator)
	f.svc.mu.Unlock()
	f.advance(DefaultRetryInterval)
	f.advanceStatus()
	if puts, _ := f.builder.counts(); puts != 1 {
		t.Fatalf("%d uploads with room", puts)
	}
}

type countingSource struct {
	MaterialSource
	reads atomic.Int32
}

func (s *countingSource) Bundle(ctx context.Context, task TaskRef) (auditmaterial.Bundle, error) {
	s.reads.Add(1)
	return s.MaterialSource.Bundle(ctx, task)
}

// A task that waits for room does not read its bundle.
func TestTaskThatWaitsForRoomReadsNothing(t *testing.T) {
	f := newFixture(t)
	source := &countingSource{MaterialSource: f.svc.source}
	f.svc.source = source
	f.svc.mu.Lock()
	f.svc.inUse[f.builder.operator] = builderParallel
	f.svc.mu.Unlock()
	for range 10 {
		f.advanceStatus()
		f.advance(2 * time.Second)
	}
	if n := source.reads.Load(); n != 0 {
		t.Fatalf("read %d times", n)
	}
	f.svc.mu.Lock()
	delete(f.svc.inUse, f.builder.operator)
	f.svc.mu.Unlock()
	f.advanceStatus()
	if puts, _ := f.builder.counts(); puts != 1 || source.reads.Load() != 1 {
		t.Fatalf("%d uploads, %d reads", puts, source.reads.Load())
	}
}
