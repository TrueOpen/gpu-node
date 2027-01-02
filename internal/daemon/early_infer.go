package daemon

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/tasktrace"
	"github.com/TrueOpen/cortex/internal/worker"
)

// Asking the engine for a text order as soon as the order is checked
// (dispatch.early_text_inference).
//
// Without it the engine is asked once the accept is sent, the input is stored
// and the inference is admitted. With it the same request goes to the engine
// when the order has passed every check and holds its slot, beside those
// writes. What the engine answers stays in memory here: no frame is signed or
// sent. The runner admits and starts the inference as it always does, and when
// the Worker then makes its request, it is handed this one and everything it
// has answered so far. So a frame still leaves the node only after the ticket,
// the order, the accept, the input, the admission and the started marker are
// durable and the accept is on the stream.
//
// A request nobody takes over is cancelled: when the order ends in anything
// but a started inference, when it is withdrawn, and after
// earlyInferMaxWait. The Worker then makes its own request, as without this.
// Nothing of it is stored, so a restart finds no trace of it.

// earlyInferMaxWait is how long an answer waits for the Worker.
const earlyInferMaxWait = 10 * time.Second

// earlyInferStarter is the TaskRunner's side of it for the Dispatcher.
type earlyInferStarter interface {
	// BeginEarlyInfer asks the engine for rec's order. input is the order's
	// input, checked against the order. It does nothing when it cannot build
	// the Worker's request from what the node holds in memory, or has no model
	// slot free.
	BeginEarlyInfer(rec layout.DispatchRecord, input []byte)
	// SettleEarlyInfer ends the request for ticket unless its inference has
	// been started (StartDispatchedInfer).
	SettleEarlyInfer(ticket layout.StoredHash)
}

var _ earlyInferStarter = (*TaskRunner)(nil)

// earlyInfers holds the requests made ahead of their Worker, by ticket.
type earlyInfers struct {
	maxWait time.Duration
	trace   *tasktrace.Trace
	mu      sync.Mutex
	runs    map[codec.Hash]*earlyInfer
}

// earlyInfer is one request made ahead. kept and dropped are guarded by
// earlyInfers.mu; resp and err are set once done is closed.
type earlyInfer struct {
	req       modelservice.InferRequest
	startedAt time.Time
	cancel    context.CancelFunc
	timer     *time.Timer
	kept      bool // its inference has been started
	dropped   bool // cancelled before a Worker took it
	answer    earlyAnswer
	done      chan struct{}
	resp      modelservice.InferResponse
	err       error
}

// earlyAnswer holds the frames of a request until a Worker takes it over, and
// passes them on from then on, in order and one at a time.
type earlyAnswer struct {
	mu     sync.Mutex
	frames []modelservice.InferStreamFrame
	ctx    context.Context
	to     modelservice.InferStreamObserver
	err    error
}

// ObserveInferFrame implements modelservice.InferStreamObserver.
func (a *earlyAnswer) ObserveInferFrame(_ context.Context, f modelservice.InferStreamFrame) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.to != nil {
		if a.err == nil {
			a.err = a.to.ObserveInferFrame(a.ctx, f)
		}
		return a.err
	}
	f.TokenIDs = slices.Clone(f.TokenIDs) // the engine client reuses it
	a.frames = append(a.frames, f)
	return nil
}

// passTo hands the frames so far to an observer, and the later ones as they
// come. It returns how many were waiting.
func (a *earlyAnswer) passTo(ctx context.Context, to modelservice.InferStreamObserver) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	waiting := a.frames
	a.ctx, a.to, a.frames = ctx, to, nil
	for _, f := range waiting {
		if a.err = to.ObserveInferFrame(ctx, f); a.err != nil {
			break // as in the engine client: no further frame, the inference goes on
		}
	}
	return len(waiting)
}

// start makes req for ticket unless there is one already.
func (e *earlyInfers) start(ticket codec.Hash, model modelservice.Client, req modelservice.InferRequest) {
	ctx, cancel := context.WithCancel(context.Background())
	run := &earlyInfer{req: req, startedAt: time.Now(), cancel: cancel, done: make(chan struct{})}
	e.mu.Lock()
	if _, ok := e.runs[ticket]; ok {
		e.mu.Unlock()
		cancel()
		return
	}
	if e.runs == nil {
		e.runs = make(map[codec.Hash]*earlyInfer)
	}
	e.runs[ticket] = run
	run.timer = time.AfterFunc(e.maxWait, func() { e.drop(ticket, run, "not taken in time") })
	e.mu.Unlock()
	go func() {
		defer cancel()
		run.resp, run.err = model.Infer(modelservice.WithInferStreamObserver(ctx, &run.answer), req)
		close(run.done)
		e.mu.Lock()
		defer e.mu.Unlock()
		if run.dropped && e.runs[ticket] == run {
			delete(e.runs, ticket)
		}
	}()
	e.trace.Event("early_infer_started", tasktrace.Str("task", req.TaskID), tasktrace.Hash("ticket", ticket))
}

// waiting is the number of requests no Worker has taken over.
func (e *earlyInfers) waiting() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.runs)
}

// keep notes that the inference of ticket has been started.
func (e *earlyInfers) keep(ticket codec.Hash) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if run := e.runs[ticket]; run != nil {
		run.kept = true
	}
}

// settle drops the request for ticket unless it is kept.
func (e *earlyInfers) settle(ticket codec.Hash) {
	e.mu.Lock()
	run := e.runs[ticket]
	kept := run == nil || run.kept
	e.mu.Unlock()
	if !kept {
		e.drop(ticket, run, "the order was not started")
	}
}

// drop cancels run, or with a nil run whatever there is for ticket, if no
// Worker has taken it. It stays listed until the engine client has returned:
// the Worker's own request for the same task waits for that (take).
func (e *earlyInfers) drop(ticket codec.Hash, run *earlyInfer, why string) {
	e.mu.Lock()
	cur := e.runs[ticket]
	if cur == nil || cur.dropped || (run != nil && cur != run) {
		e.mu.Unlock()
		return
	}
	cur.dropped = true
	cur.timer.Stop()
	select {
	case <-cur.done:
		delete(e.runs, ticket)
	default:
	}
	e.mu.Unlock()
	cur.cancel()
	e.trace.Event("early_infer_dropped", tasktrace.Str("task", cur.req.TaskID), tasktrace.Hash("ticket", ticket),
		tasktrace.Str("reason", why), tasktrace.Millis("ran_ms", time.Since(cur.startedAt)))
}

// dropAll drops every request no Worker has taken (shutdown).
func (e *earlyInfers) dropAll() {
	e.mu.Lock()
	tickets := make([]codec.Hash, 0, len(e.runs))
	for t := range e.runs {
		tickets = append(tickets, t)
	}
	e.mu.Unlock()
	for _, t := range tickets {
		e.drop(t, nil, "the node is stopping")
	}
}

// take removes the request for ticket from the list. ok is false when it was
// dropped; it may then still be running.
func (e *earlyInfers) take(ticket codec.Hash) (run *earlyInfer, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	run = e.runs[ticket]
	if run == nil {
		return nil, false
	}
	delete(e.runs, ticket)
	run.timer.Stop()
	return run, !run.dropped
}

// earlyInferClient is the model client of one ticket's Worker. Its Infer takes
// over the request made ahead for the ticket when that is the same request and
// has not failed, and asks the engine otherwise.
type earlyInferClient struct {
	modelservice.Client
	runs   *earlyInfers
	ticket codec.Hash
}

func (c earlyInferClient) Infer(ctx context.Context, req modelservice.InferRequest) (modelservice.InferResponse, error) {
	run, ok := c.runs.take(c.ticket)
	if run == nil {
		return c.Client.Infer(ctx, req)
	}
	why := "dropped"
	to, observed := modelservice.InferStreamObserverFrom(ctx)
	if ok {
		why = ""
		select {
		case <-run.done:
			if run.err != nil || run.resp.Error != nil {
				why = "failed"
			}
		default:
		}
		if !observed || !reflect.DeepEqual(run.req, req) {
			why = "another request"
		}
	}
	if why != "" {
		// Two requests for one task do not run at the same time.
		run.cancel()
		select {
		case <-run.done:
		case <-ctx.Done():
			return modelservice.InferResponse{}, fmt.Errorf("infer: %w", ctx.Err())
		}
		c.runs.trace.Event("early_infer_not_used", tasktrace.Str("task", req.TaskID), tasktrace.Str("reason", why), tasktrace.Err("error", run.err))
		return c.Client.Infer(ctx, req)
	}
	ahead := time.Since(run.startedAt)
	// The Worker's context ends the request from here on, as it does its own.
	stop := context.AfterFunc(ctx, run.cancel)
	defer stop()
	waiting := run.answer.passTo(ctx, to)
	c.runs.trace.Event("early_infer_used", tasktrace.Str("task", req.TaskID), tasktrace.Hash("ticket", c.ticket),
		tasktrace.Millis("ahead_ms", ahead), tasktrace.Int("frames_waiting", waiting))
	<-run.done
	if run.err != nil && ctx.Err() != nil && !errors.Is(run.err, ctx.Err()) {
		return run.resp, fmt.Errorf("infer: %w: %w", ctx.Err(), run.err)
	}
	return run.resp, run.err
}

// BeginEarlyInfer implements earlyInferStarter.
func (r *TaskRunner) BeginEarlyInfer(rec layout.DispatchRecord, input []byte) {
	exec, ok := r.cfg.InferExecutor.(*productionInferExecutor)
	if !ok || exec.early == nil || exec.cfg.Model == nil {
		return
	}
	if len(r.slots)+exec.early.waiting() >= cap(r.slots) {
		return // the engine has as much as it is given; the runner decides
	}
	capability, _ := r.capabilityFor(rec.ModelID, rec.ProfileVersion) // as loadActiveTasks
	req, err := exec.earlyRequest(rec, input, capability)
	if err != nil {
		r.cfg.Trace.Event("early_infer_not_started", tasktrace.Hash("ticket", codec.Hash(rec.TicketHash)), tasktrace.Err("error", err))
		return
	}
	exec.early.start(codec.Hash(rec.TicketHash), exec.cfg.Model, req)
}

// SettleEarlyInfer implements earlyInferStarter.
func (r *TaskRunner) SettleEarlyInfer(ticket layout.StoredHash) {
	if early := r.earlyInfers(); early != nil {
		early.settle(codec.Hash(ticket))
	}
}

func (r *TaskRunner) earlyInfers() *earlyInfers {
	if exec, ok := r.cfg.InferExecutor.(*productionInferExecutor); ok {
		return exec.early
	}
	return nil
}

// earlyRequest is the request the Worker will make for rec's order, built from
// the record and the cached Profile alone.
func (e *productionInferExecutor) earlyRequest(rec layout.DispatchRecord, input []byte, capability string) (modelservice.InferRequest, error) {
	profile, ok := e.cachedModelProfile(rec.ModelID, rec.ProfileVersion)
	if !ok {
		return modelservice.InferRequest{}, errors.New("the model profile is not read yet")
	}
	if profile.Profile.IsDiffusion() {
		return modelservice.InferRequest{}, errors.New("not a text model")
	}
	d, err := dispatchedInferOf(rec)
	if err != nil {
		return modelservice.InferRequest{}, err
	}
	wcfg := worker.Config{ModelServiceID: e.cfg.ModelServiceID, ChainID: e.cfg.ChainID, TaskFacts: d, GenerationReader: d,
		ProfileEvidenceRequirements: inferEvidenceRequirements(profile)}
	if e.cfg.GenerationReader != nil {
		wcfg.GenerationReader = e.cfg.GenerationReader
	}
	return worker.New(wcfg).InferRequest(context.Background(), chainclient.AssignmentFinalized{
		TaskID: d.taskID(), ModelID: rec.ModelID, ProfileVersion: rec.ProfileVersion, Capability: capability, Input: input,
	})
}

// workerModel is the model client of the Worker of ticket.
func (e *productionInferExecutor) workerModel(ticket codec.Hash) modelservice.Client {
	if e.early == nil || e.cfg.Model == nil {
		return e.cfg.Model
	}
	return earlyInferClient{Client: e.cfg.Model, runs: e.early, ticket: ticket}
}

// beginEarlyInfer asks the engine for the text order of rec, which has passed
// every check and holds its slot. The caller settles it (settleEarlyInfer).
func (d *Dispatcher) beginEarlyInfer(rec layout.DispatchRecord, input []byte) {
	if s, ok := d.cfg.Infer.(earlyInferStarter); ok && d.cfg.EarlyTextInference {
		s.BeginEarlyInfer(rec, input)
	}
}

// settleEarlyInfer ends the request made ahead for ticket unless its inference
// was started. An offer whose input check or input commit is still running is
// settled when that ends.
func (d *Dispatcher) settleEarlyInfer(ticket layout.StoredHash) {
	s, ok := d.cfg.Infer.(earlyInferStarter)
	if !ok || !d.cfg.EarlyTextInference {
		return
	}
	d.offerMu.Lock()
	_, committing := d.inputCommits[ticket]
	check := d.offerChecks[ticket]
	running := committing || (check != nil && !check.done)
	d.offerMu.Unlock()
	if !running {
		s.SettleEarlyInfer(ticket)
	}
}
