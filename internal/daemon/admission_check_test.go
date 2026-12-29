package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/txclient"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

const (
	checkPending = hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_PENDING
	checkTesting = hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_TESTING
	checkPassed  = hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_PASSED
	checkFailed  = hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_FAILED
)

type fakeAdmissionChain struct {
	mu         sync.Mutex
	rule       uint32
	views      map[string]chainclient.AdmissionCheckView // by model hex
	awaited    bool
	refusal    string
	refusalErr error
	err        error
	reads      int
	poolReads  int
	poolModels []string
}

func (f *fakeAdmissionChain) CommittedHeight(context.Context) (uint64, error) { return 500, nil }

func (f *fakeAdmissionChain) AdmissionCheck(_ context.Context, operator string, model []byte) (chainclient.AdmissionCheckView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	v := f.views[hex.EncodeToString(model)]
	v.Rule = f.rule
	return v, f.err
}

func (f *fakeAdmissionChain) AdmissionCheckRefusal(context.Context, string, []byte) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.refusal, f.refusalErr
}

func (f *fakeAdmissionChain) AwaitedAdmission(_ context.Context, _ []byte, _ string, model []byte, _ uint32) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.poolReads++
	f.poolModels = append(f.poolModels, hex.EncodeToString(model))
	return f.awaited, f.err
}

func (f *fakeAdmissionChain) set(model string, status hubv1.AdmissionCheckStatus, retry bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.views == nil {
		f.views = map[string]chainclient.AdmissionCheckView{}
	}
	f.views[model] = chainclient.AdmissionCheckView{State: &hubv1.AdmissionCheckState{Status: status}, Retry: retry}
}

func admissionChecks(t *testing.T, chain AdmissionChain, tweak func(*AdmissionConfig)) *AdmissionChecks {
	t.Helper()
	cfg := AdmissionConfig{Operator: hrCortex, Profiles: hrProfileRefs(), Chain: chain}
	if tweak != nil {
		tweak(&cfg)
	}
	a, err := NewAdmissionChecks(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAdmissionCheckIsAskedForOncePerModel(t *testing.T) {
	ctx := context.Background()
	chain, tx, now := &fakeAdmissionChain{rule: 1}, &omTx{}, time.Unix(1_800_000_000, 0)
	active := false
	a := admissionChecks(t, chain, func(c *AdmissionConfig) {
		c.Now = func() time.Time { return now }
		c.Submitter = func() (txclient.Client, string) {
			if !active {
				return nil, ""
			}
			return tx, omService
		}
	})
	if a.sweep(ctx) || len(tx.requests()) != 0 {
		t.Fatal("an inactive workload asks for nothing")
	}
	active = true
	tx.setLand(func(r txclient.Request) {
		var m hubv1.MsgRequestAdmissionCheck
		if r.Kind != txclient.MsgRequestAdmissionCheck || protojson.Unmarshal(r.Payload, &m) != nil || m.SubmitterAddress != omService || m.OperatorAddress != hrCortex {
			t.Errorf("request = %+v", r)
		}
		chain.set(hex.EncodeToString(m.ModelId), checkPending, false)
	})
	// Three profiles of two models.
	for range 3 {
		if a.sweep(ctx) {
			t.Fatal("a waiting node is not settled")
		}
	}
	if len(tx.requests()) != 2 {
		t.Fatalf("%d requests for two models", len(tx.requests()))
	}
	chain.set(hrModelAB, checkPassed, false)
	chain.set(hrModelCD, checkFailed, false)
	if a.sweep(ctx) || len(tx.requests()) != 2 {
		t.Fatal("a failed check is asked for again only when it is due")
	}
	chain.set(hrModelCD, checkFailed, true)
	if a.sweep(ctx); len(tx.requests()) != 3 {
		t.Fatal("a failed check that is due was not asked for again")
	}
	chain.set(hrModelCD, checkPassed, false)
	if !a.sweep(ctx) || len(tx.requests()) != 3 {
		t.Fatal("a node with every check passed has nothing left to ask")
	}
	ids := map[string]bool{}
	for _, r := range tx.requests()[:2] {
		ids[r.TaskID] = true
	}
	if len(ids) != 2 {
		t.Fatal("two requests share one local record")
	}
}

func TestARefusedAdmissionRequestIsSpaced(t *testing.T) {
	ctx := context.Background()
	chain, tx, now := &fakeAdmissionChain{rule: 1}, &omTx{}, time.Unix(1_800_000_000, 0)
	tx.setReject("the operator does not serve the model")
	a := admissionChecks(t, chain, func(c *AdmissionConfig) {
		c.Profiles = hrProfileRefs()[:1]
		c.Now = func() time.Time { return now }
		c.Submitter = func() (txclient.Client, string) { return tx, omService }
	})
	for range int(time.Hour / admissionPoll) {
		if a.sweep(ctx) {
			t.Fatal("settled without a check")
		}
		now = now.Add(admissionPoll)
	}
	if n := len(tx.requests()); n < 8 || n > 12 {
		t.Fatalf("%d requests in an hour", n)
	}
}

// Whatever the chain would refuse is not sent: a reference node never asks, and a node that is
// being set up asks as soon as the chain would take it.
func TestNoRequestThatTheChainWouldRefuse(t *testing.T) {
	ctx := context.Background()
	chain, tx, now := &fakeAdmissionChain{rule: 1}, &omTx{}, time.Unix(1_800_000_000, 0)
	a := admissionChecks(t, chain, func(c *AdmissionConfig) {
		c.Profiles = hrProfileRefs()[:1]
		c.Now = func() time.Time { return now }
		c.Submitter = func() (txclient.Client, string) { return tx, omService }
	})
	day := func() {
		for range int(24 * time.Hour / admissionIdlePoll) {
			a.sweep(ctx)
			now = now.Add(admissionIdlePoll)
		}
	}
	chain.refusal = "the operator is locked to the Verifier role and takes no order"
	day()
	chain.refusal, chain.refusalErr = "", errors.New("rpc down")
	day()
	if n := len(tx.requests()); n != 0 {
		t.Fatalf("%d requests that the chain would refuse", n)
	}
	chain.refusalErr = nil
	if a.sweep(ctx); len(tx.requests()) != 1 {
		t.Fatalf("%d requests once the chain would take one", len(tx.requests()))
	}
}

func TestAChainWithoutTheRuleAsksForNothing(t *testing.T) {
	ctx := context.Background()
	chain, tx := &fakeAdmissionChain{}, &omTx{}
	a := admissionChecks(t, chain, func(c *AdmissionConfig) {
		c.Submitter = func() (txclient.Client, string) { return tx, omService }
	})
	if !a.sweep(ctx) || len(tx.requests()) != 0 {
		t.Fatal("no rule, no request")
	}
	reads := chain.reads
	if err := a.Refusal(ctx, hrModelAB); err != nil || chain.reads != reads {
		t.Fatalf("an offer reads the chain although no check is needed: %v", err)
	}
	var none *AdmissionChecks
	if awaited, err := none.Awaited(ctx, omSnapshot, omTask[:], 1); awaited || err != nil || none.Refusal(ctx, hrModelAB) != nil {
		t.Fatal("nil is a chain without the rule")
	}
}

func TestOffersOfAnUnadmittedNode(t *testing.T) {
	for name, c := range map[string]struct {
		rule    uint32
		status  hubv1.AdmissionCheckStatus
		err     error
		refused bool
	}{
		"no rule":                {},
		"passed":                 {rule: 1, status: checkPassed},
		"its check order":        {rule: 1, status: checkPending},
		"a check already runs":   {rule: 1, status: checkTesting, refused: true},
		"failed":                 {rule: 1, status: checkFailed, refused: true},
		"not asked for":          {rule: 1, refused: true},
		"the chain does not say": {rule: 1, err: errors.New("rpc down")},
	} {
		t.Run(name, func(t *testing.T) {
			chain := &fakeAdmissionChain{rule: c.rule, err: c.err}
			x := newDispatchHarness(t, 2, nil)
			if c.status != 0 {
				chain.set(hex.EncodeToString(x.fx.offer().GetSignedOrder().GetOrder().GetModelId()), c.status, false)
			}
			x.reconfigure(func(d *DispatcherConfig) { d.Admission = admissionChecks(t, chain, nil) })
			if err := x.handle(context.Background()); err != nil {
				t.Fatal(err)
			}
			rec := x.record(t)
			if c.refused != (rec.State == layout.DispatchRejected) || (c.refused && rec.RejectClass != classAdmissionCheck) {
				t.Fatalf("state %s, class %s", rec.State, rec.RejectClass)
			}
		})
	}
}

func TestACheckOrderWithoutARecordIsNotClaimed(t *testing.T) {
	x, tx := claimHarness(t)
	chain := &fakeAdmissionChain{awaited: true, err: errors.New("rpc down")}
	tweak := x.tweak
	x.reconfigure(func(c *DispatcherConfig) { tweak(c); c.Admission = admissionChecks(t, chain, nil) })
	x.landClaims(tx)
	rec := x.committed(t)
	x.chain.with(func(f *fakeDispatchChain) { f.height = rec.ClaimFromHeight })
	if err := x.d.Sweep(context.Background()); err == nil {
		t.Fatal("a failed read decides nothing")
	}
	if got := x.record(t); got.State != layout.DispatchAccepted {
		t.Fatalf("state %s after a failed read", got.State)
	}
	chain.mu.Lock()
	chain.err = nil
	chain.mu.Unlock()
	x.atHeight(t, rec.ClaimFromHeight+1)
	if got := x.record(t); got.State != layout.DispatchNotClaimable || !strings.Contains(got.StateReason, "check order") || x.leaseHeld(t) || len(tx.requests()) != 0 {
		t.Fatalf("record = %+v, %d requests", got, len(tx.requests()))
	}

	y, ytx := claimHarness(t)
	ytweak := y.tweak
	y.reconfigure(func(c *DispatcherConfig) {
		ytweak(c)
		c.Admission = admissionChecks(t, &fakeAdmissionChain{rule: 1}, nil)
	})
	yrec := y.offerAdmitted(t)
	y.landClaims(ytx)
	y.atHeight(t, yrec.ClaimFromHeight)
	if len(ytx.requests()) != 1 {
		t.Fatal("an ordinary ticket is claimed as before")
	}
}

// The members of an old snapshot are pruned before the snapshot is. A node that comes back
// after that must not hold its tickets until the snapshot goes too.
func TestATicketOfAPrunedSnapshotIsOrdinary(t *testing.T) {
	for _, gone := range []error{chainclient.ErrFailedPrecondition, chainclient.ErrNotFound} {
		x, tx := claimHarness(t)
		chain := &fakeAdmissionChain{awaited: true, err: fmt.Errorf("%w: the snapshot is pruned", gone)}
		tweak := x.tweak
		x.reconfigure(func(c *DispatcherConfig) { tweak(c); c.Admission = admissionChecks(t, chain, nil) })
		x.landClaims(tx)
		rec := x.committed(t)
		x.atHeight(t, rec.ClaimFromHeight)
		if len(tx.requests()) != 1 || chain.poolReads == 0 {
			t.Fatalf("%v: record = %+v, %d requests", gone, x.record(t), len(tx.requests()))
		}
	}
}

// offerAdmitted is committed for a node whose check is passed.
func (x *dispatchHarness) offerAdmitted(t *testing.T) layout.DispatchRecord {
	t.Helper()
	x.d.cfg.Admission.cfg.Chain.(*fakeAdmissionChain).set(hex.EncodeToString(x.fx.offer().GetSignedOrder().GetOrder().GetModelId()), checkPassed, false)
	return x.committed(t)
}

func TestACheckOrderFollowsNoDraw(t *testing.T) {
	x := newDraw(t, []uint32{2}) // passed over two waiting members
	x.chain.record.Record.AdmissionCheck = true
	x.see()
	if err := x.sweeps(201, 222); err != nil {
		t.Fatal(err)
	}
	x.wantQuiet("a check order")
	if x.open() || len(x.rosters.askedBuilders()) != 0 {
		t.Fatal("a check order is judged at once and without a roster")
	}
}

func TestNoOmissionBeforeAdmission(t *testing.T) {
	quiet := func(t *testing.T, x *omFixture) {
		t.Helper()
		if c := x.state(); c.State != layout.OmissionClear || len(x.tx.requests()) != 0 || len(x.rosters.askedBuilders()) != 0 {
			t.Fatalf("case = %+v, %d requests", c, len(x.tx.requests()))
		}
	}
	t.Run("check order of another node", func(t *testing.T) {
		x := newOmission(t, omLeaf(2, 250, "m"))
		x.chain.record.Record = &taskv1.DispatchRecordState{AdmissionCheck: true}
		x.observe()
		x.sweepAt(201)
		quiet(t, x)
	})
	t.Run("this node waited", func(t *testing.T) {
		x := newOmission(t, omLeaf(2, 250, "m"))
		chain := &fakeAdmissionChain{awaited: true, err: errors.New("rpc down")}
		x.w.cfg.Admission = admissionChecks(t, chain, func(c *AdmissionConfig) { c.Profiles = []config.ModelProfileRef{} })
		x.observe()
		x.chain.mu.Lock()
		x.chain.height = 201
		x.chain.mu.Unlock()
		if err := x.w.Sweep(context.Background()); err == nil || !x.state().State.Open() {
			t.Fatalf("a failed read decides nothing: %v", err)
		}
		chain.mu.Lock()
		chain.err = nil
		chain.mu.Unlock()
		x.sweepAt(202)
		quiet(t, x)
		reads := chain.poolReads
		if _, err := x.w.cfg.Admission.Awaited(context.Background(), omSnapshot, omModel("m"), 1); err != nil || chain.poolReads != reads {
			t.Fatal("the frozen answer is read once")
		}
	})
	t.Run("this node was admitted", func(t *testing.T) {
		x := newOmission(t, omLeaf(2, 250, "m"))
		x.w.cfg.Admission = admissionChecks(t, &fakeAdmissionChain{rule: 1}, nil)
		x.observe()
		x.sweepAt(201)
		if len(x.tx.requests()) != 1 {
			t.Fatal("an omission of an admitted node is challenged as before")
		}
	})
}
