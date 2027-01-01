package daemon

import (
	"context"
	"errors"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/worker"
)

const (
	// DefaultEngineStopLimit bounds how long a withdrawn or failed media order
	// keeps waiting for the local engine to confirm idle before new order intake
	// is closed and an ALARM is logged.
	DefaultEngineStopLimit = 5 * time.Minute
	// DefaultEngineIdlePoll spaces idle checks while waiting for a stopped or
	// recovering media engine.
	DefaultEngineIdlePoll = 500 * time.Millisecond
)

var _ intakeGated = (*DiffusionWorker)(nil)

type taskExecLock struct {
	mu   sync.Mutex
	refs int
}

// lockTaskExecution acquires the per-taskID execution lock that serializes an
// active GenerateDiffusion attempt (through d.tasks.putIfAbsent) against any
// background uncommitted-order cleanup in closeIntakeUntilEngineIdle.
//
// Lock ordering invariant: taskExecLock.mu MUST always be acquired outside
// engineGate.mu; callers holding engineGate.mu or taskLocksMu must never call
// lockTaskExecution.
func (d *DiffusionWorker) lockTaskExecution(taskID string) func() {
	if d == nil || taskID == "" {
		return func() {}
	}
	d.taskLocksMu.Lock()
	if d.taskLocks == nil {
		d.taskLocks = make(map[string]*taskExecLock)
	}
	entry, ok := d.taskLocks[taskID]
	if !ok {
		entry = &taskExecLock{}
		d.taskLocks[taskID] = entry
	}
	entry.refs++
	d.taskLocksMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		d.taskLocksMu.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(d.taskLocks, taskID)
		}
		d.taskLocksMu.Unlock()
	}
}

type engineIdleGate struct {
	mu           sync.Mutex
	gate         func(closed bool)
	closed       bool
	watching     bool
	stopped      bool
	stopCh       chan struct{}
	pendingTasks []string
	onIdle       []func(context.Context)
	wg           sync.WaitGroup
}

func (g *engineIdleGate) stopChanLocked() chan struct{} {
	if g.stopCh == nil {
		g.stopCh = make(chan struct{})
	}
	return g.stopCh
}

func (g *engineIdleGate) hasGate() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.gate != nil
}

func (d *DiffusionWorker) engineStopLimit() time.Duration {
	if d != nil && d.cfg.EngineStopLimit > 0 {
		return d.cfg.EngineStopLimit
	}
	return DefaultEngineStopLimit
}

func (d *DiffusionWorker) engineIdlePoll() time.Duration {
	if d != nil && d.cfg.EngineIdlePoll > 0 {
		return d.cfg.EngineIdlePoll
	}
	return DefaultEngineIdlePoll
}

func isOrderWithdrawn(ctx context.Context) bool {
	return ctx != nil && ctx.Err() != nil && errors.Is(context.Cause(ctx), worker.ErrOrderWithdrawn)
}

func isConnectionRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

// newEngineRequestContext builds a context for the outbound engine HTTP call
// that outlives worker.ErrOrderWithdrawn (so the connection stays open until
// the engine finishes, up to EngineStopLimit after withdrawal) while still
// ending immediately when the process stops.
func (d *DiffusionWorker) newEngineRequestContext(ctx context.Context) (context.Context, func() time.Time, context.CancelFunc) {
	engineCtx, cancelBase := worker.EngineContext(ctx)
	var (
		mu       sync.Mutex
		deadline time.Time
		timer    *time.Timer
	)
	limit := d.engineStopLimit()
	stopWatch := context.AfterFunc(ctx, func() {
		if !errors.Is(context.Cause(ctx), worker.ErrOrderWithdrawn) {
			return
		}
		mu.Lock()
		deadline = time.Now().Add(limit)
		timer = time.AfterFunc(limit, cancelBase)
		mu.Unlock()
	})
	deadlineFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		if deadline.IsZero() {
			return time.Now().Add(limit)
		}
		return deadline
	}
	cleanup := func() {
		stopWatch()
		mu.Lock()
		if timer != nil {
			timer.Stop()
		}
		mu.Unlock()
		cancelBase()
	}
	return engineCtx, deadlineFn, cleanup
}

// GateIntake implements intakeGated. On startup, before offers are accepted, it
// checks whether the media engine is confirmed idle; if the engine is busy or
// unreachable (on endpoints that implement health checks), intake is closed and
// reopened automatically once a background check confirms the engine is idle.
func (d *DiffusionWorker) GateIntake(gate func(closed bool)) {
	if d == nil || gate == nil {
		return
	}
	g := &d.engineGate
	g.mu.Lock()
	g.gate = gate
	g.stopChanLocked()
	g.mu.Unlock()

	checkCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	idle, supported, err := d.probeEngineIdle(checkCtx, "")
	cancel()
	if err == nil && (idle || !supported) {
		return
	}
	d.log.Warn("media engine is not confirmed idle at start; intake stays closed until the engine is idle",
		"idle", idle, "error", err)
	d.closeIntakeUntilEngineIdle("")
}

// CloseEngineGate stops any background engine-idle recovery goroutine.
func (d *DiffusionWorker) CloseEngineGate() {
	if d == nil {
		return
	}
	g := &d.engineGate
	g.mu.Lock()
	if !g.stopped {
		g.stopped = true
		close(g.stopChanLocked())
	}
	g.mu.Unlock()
	g.wg.Wait()
}

func (d *DiffusionWorker) probeEngineIdle(ctx context.Context, uncommittedTaskID string) (idle, supported bool, err error) {
	if d == nil {
		return true, false, nil
	}
	if d.isMM7Loopback() {
		return d.cfg.MM7Loopback.Idle(ctx)
	}
	if d.cfg.Service == nil {
		return true, false, nil
	}
	return d.cfg.Service.Idle(ctx, uncommittedTaskID)
}

func (g *engineIdleGate) isStopped() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stopped
}

func (d *DiffusionWorker) removePendingEngineTasks(done ...string) {
	if d == nil || len(done) == 0 {
		return
	}
	g := &d.engineGate
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.pendingTasks) == 0 {
		return
	}
	drop := make(map[string]struct{}, len(done))
	for _, id := range done {
		if id != "" {
			drop[id] = struct{}{}
		}
	}
	kept := g.pendingTasks[:0]
	for _, existing := range g.pendingTasks {
		if _, remove := drop[existing]; !remove {
			kept = append(kept, existing)
		}
	}
	g.pendingTasks = kept
}

func (d *DiffusionWorker) probeUncommittedServiceTaskIdle(tid string) bool {
	if d == nil || tid == "" {
		return true
	}
	unlock := d.lockTaskExecution(tid)
	defer unlock()

	if d.engineGenerations.Load() > 0 {
		return false
	}
	if d.tasks.dir != "" {
		_, recErr := d.tasks.get(tid)
		if !errors.Is(recErr, os.ErrNotExist) {
			if recErr == nil {
				// A subsequent retry of tid already committed its task record:
				// remove tid from pendingTasks and never issue DELETE /v1/order/<tid>.
				d.removePendingEngineTasks(tid)
				return true
			}
			// Fail-closed on transient disk read errors: never issue DELETE.
			return false
		}
	}
	tCtx, tCancel := context.WithTimeout(context.Background(), 5*time.Second)
	tIdle, tSup, tErr := d.probeEngineIdle(tCtx, tid)
	tCancel()
	if tErr != nil || (!tIdle && tSup) {
		return false
	}
	return true
}

func (d *DiffusionWorker) closeIntakeUntilEngineIdle(uncommittedTaskID string, onIdle ...func(context.Context)) {
	g := &d.engineGate
	g.mu.Lock()
	if g.stopped {
		g.mu.Unlock()
		return
	}
	if uncommittedTaskID != "" {
		dup := false
		for _, existing := range g.pendingTasks {
			if existing == uncommittedTaskID {
				dup = true
				break
			}
		}
		if !dup {
			g.pendingTasks = append(g.pendingTasks, uncommittedTaskID)
		}
	}
	for _, fn := range onIdle {
		if fn != nil {
			g.onIdle = append(g.onIdle, fn)
		}
	}
	stopCh := g.stopChanLocked()
	gate := g.gate
	wasClosed := g.closed
	g.closed = true
	startWatcher := !g.watching
	if startWatcher {
		g.watching = true
		g.wg.Add(1)
	}
	g.mu.Unlock()

	if !wasClosed && gate != nil {
		gate(true)
	}
	if !startWatcher {
		return
	}
	poll := d.engineIdlePoll()
	probeAll := func() (bool, []string) {
		if d.engineGenerations.Load() > 0 {
			return false, nil
		}
		g.mu.Lock()
		tasks := append([]string(nil), g.pendingTasks...)
		g.mu.Unlock()

		checkCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		idle, supported, err := d.probeEngineIdle(checkCtx, "")
		cancel()
		if err != nil || (!idle && supported) {
			return false, nil
		}
		for _, tid := range tasks {
			if !d.probeUncommittedServiceTaskIdle(tid) {
				return false, nil
			}
		}
		if d.engineGenerations.Load() > 0 {
			return false, nil
		}
		return true, tasks
	}
	go func() {
		defer g.wg.Done()
		ticker := time.NewTicker(poll)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
			}
			ok1, _ := probeAll()
			if !ok1 {
				continue
			}
			// Require two consecutive idle observations when recovering from an
			// unconfirmed/busy engine, matching ivcw's late-queue safeguard.
			select {
			case <-stopCh:
				return
			case <-time.After(min(poll, 100*time.Millisecond)):
			}
			ok2, verifiedTasks := probeAll()
			if !ok2 {
				continue
			}
			d.removePendingEngineTasks(verifiedTasks...)
			g.mu.Lock()
			callbacks := g.onIdle
			g.onIdle = nil
			g.mu.Unlock()
			for _, cb := range callbacks {
				if g.isStopped() {
					return
				}
				cb(context.Background())
			}
			if d.engineGenerations.Load() > 0 {
				continue
			}
			g.mu.Lock()
			if !g.stopped && (len(g.pendingTasks) > 0 || len(g.onIdle) > 0) {
				g.mu.Unlock()
				continue
			}
			g.watching = false
			wasClosed := g.closed
			g.closed = false
			gateFn := g.gate
			stopped := g.stopped
			g.mu.Unlock()
			if !stopped && wasClosed && gateFn != nil {
				gateFn(false)
				d.log.Info("media engine confirmed idle; new orders are taken again")
			}
			return
		}
	}()
}

// ensureEngineIdleOrGate waits until deadline for the local media engine to
// confirm idle (stopping early only if the process itself stops). If the engine
// has still not confirmed idle by deadline, it closes intake of new orders,
// emits an ALARM log, and continues polling in the background until idle.
func (d *DiffusionWorker) ensureEngineIdleOrGate(
	ctx context.Context,
	uncommittedTaskID, model, reason string,
	deadline time.Time,
	cause error,
	onIdle ...func(context.Context),
) bool {
	waitCtx, cancelWait := worker.EngineContext(ctx)
	defer cancelWait()
	if waitCtx.Err() != nil {
		return false // process is stopping
	}
	g := &d.engineGate
	g.mu.Lock()
	stopped := g.stopped
	stopCh := g.stopChanLocked()
	g.mu.Unlock()
	if stopped {
		return false
	}

	began := time.Now()
	poll := d.engineIdlePoll()
	for {
		checkCtx, cancel := context.WithTimeout(waitCtx, 5*time.Second)
		idle, supported, err := d.probeEngineIdle(checkCtx, uncommittedTaskID)
		cancel()
		if waitCtx.Err() != nil {
			return false
		}
		if err == nil && (idle || !supported) {
			return true
		}
		// A local engine process whose port refuses connections is not running
		// the stopped request on the GPU (readiness gates workload separately).
		if err != nil && isConnectionRefused(err) {
			return true
		}
		if !time.Now().Before(deadline) {
			d.log.Error("ALARM: no new orders are taken: the media engine has not confirmed idle within the stop limit",
				"task_id", uncommittedTaskID,
				"model", model,
				"reason", reason,
				"waited_ms", time.Since(began).Milliseconds(),
				"cause", cause,
				"probe_error", err,
			)
			d.closeIntakeUntilEngineIdle(uncommittedTaskID, onIdle...)
			return false
		}
		wait := poll
		if rem := time.Until(deadline); rem < wait {
			wait = max(rem, time.Millisecond)
		}
		timer := time.NewTimer(wait)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return false
		case <-stopCh:
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
}

func (d *DiffusionWorker) afterWithdrawnServiceOrder(
	ctx context.Context,
	taskID, model string,
	uncommitted bool,
	deadline time.Time,
	genErr error,
) {
	uncommittedID := ""
	if uncommitted {
		uncommittedID = taskID
	}
	if genErr == nil {
		// /v1/generate returned a complete commitment while EngineContext kept
		// the request open: the generation is finished; drop uncommitted files.
		if uncommitted && d.cfg.Service != nil {
			if d.tasks.dir != "" {
				if _, recErr := d.tasks.get(taskID); !errors.Is(recErr, os.ErrNotExist) {
					return
				}
			}
			cleanCtx, cancel := worker.EngineContext(ctx)
			reqCtx, reqCancel := context.WithTimeout(cleanCtx, 5*time.Second)
			_, _, _ = d.cfg.Service.Idle(reqCtx, taskID)
			reqCancel()
			cancel()
		}
		return
	}
	if imgvid.IsServiceRefusal(genErr) {
		return
	}
	d.ensureEngineIdleOrGate(ctx, uncommittedID, model, "order_withdrawn", deadline, genErr)
}

func (d *DiffusionWorker) afterFailedServiceOrder(
	ctx context.Context,
	taskID, model string,
	uncommitted bool,
	genErr error,
) {
	if !d.engineGate.hasGate() {
		return
	}
	uncommittedID := ""
	if uncommitted {
		uncommittedID = taskID
	}
	d.ensureEngineIdleOrGate(ctx, uncommittedID, model, "generation_failed", time.Now().Add(d.engineStopLimit()), genErr)
}

// destroyUncommittedMM7StageLocked deletes an uncommitted MM7 stage when the
// caller already holds lockTaskExecution(taskID) (synchronous cleanup inside
// GenerateDiffusion). It re-verifies d.tasks.get(taskID) fail-closed first.
func (d *DiffusionWorker) destroyUncommittedMM7StageLocked(
	baseCtx context.Context,
	client *imgvid.MM7LoopbackClient,
	taskID string,
	uncommitted bool,
) {
	if !uncommitted || client == nil || taskID == "" {
		return
	}
	if d != nil && d.tasks.dir != "" {
		if _, recErr := d.tasks.get(taskID); !errors.Is(recErr, os.ErrNotExist) {
			return
		}
	}
	cleanCtx, cancel := worker.EngineContext(baseCtx)
	defer cancel()
	if cleanCtx.Err() != nil {
		return
	}
	reqCtx, reqCancel := context.WithTimeout(cleanCtx, 5*time.Second)
	defer reqCancel()
	_, _ = client.DestroyStage(reqCtx, taskID)
}

// backgroundUncommittedMM7StageCleaner builds an onIdle callback for
// closeIntakeUntilEngineIdle that acquires lockTaskExecution(taskID) (strictly
// outside engineGate.mu) and checks d.tasks.get(taskID) is still os.ErrNotExist
// before destroying the stage, so a concurrent Attempt 2 that committed can
// never lose its staged opening.
func (d *DiffusionWorker) backgroundUncommittedMM7StageCleaner(
	client *imgvid.MM7LoopbackClient,
	taskID string,
	uncommitted bool,
) func(context.Context) {
	if !uncommitted || client == nil || taskID == "" {
		return nil
	}
	return func(baseCtx context.Context) {
		unlock := d.lockTaskExecution(taskID)
		defer unlock()
		d.destroyUncommittedMM7StageLocked(baseCtx, client, taskID, true)
	}
}

func (d *DiffusionWorker) afterWithdrawnMM7Order(
	ctx context.Context,
	client *imgvid.MM7LoopbackClient,
	taskID, model string,
	uncommitted bool,
	deadline time.Time,
	genErr error,
) {
	// Shared WorkerSupervisor /healthz reports busy=true while embedded reference
	// verifiers run on the same card. Any complete non-hung HTTP response (or a
	// pre-POST PutStageInput failure) proves run_ivc_blocking has already exited
	// or never started, so never wait on /healthz busy here.
	if !imgvid.IsMM7EngineStateUncertain(genErr) {
		d.destroyUncommittedMM7StageLocked(ctx, client, taskID, uncommitted)
		return
	}
	bgClean := d.backgroundUncommittedMM7StageCleaner(client, taskID, uncommitted)
	if d.ensureEngineIdleOrGate(ctx, "", model, "order_withdrawn", deadline, genErr, bgClean) {
		d.destroyUncommittedMM7StageLocked(ctx, client, taskID, uncommitted)
	}
}

func (d *DiffusionWorker) afterFailedMM7Order(
	ctx context.Context,
	client *imgvid.MM7LoopbackClient,
	taskID, model string,
	uncommitted bool,
	genErr error,
) {
	if !imgvid.IsMM7EngineStateUncertain(genErr) || !d.engineGate.hasGate() {
		d.destroyUncommittedMM7StageLocked(ctx, client, taskID, uncommitted)
		return
	}
	bgClean := d.backgroundUncommittedMM7StageCleaner(client, taskID, uncommitted)
	if d.ensureEngineIdleOrGate(ctx, "", model, "generation_failed", time.Now().Add(d.engineStopLimit()), genErr, bgClean) {
		d.destroyUncommittedMM7StageLocked(ctx, client, taskID, uncommitted)
	}
}
