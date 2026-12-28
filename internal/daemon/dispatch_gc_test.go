package daemon

import (
	"context"
	"errors"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
)

func TestSettledTicketsAreCollectedAfterTheirRetention(t *testing.T) {
	ctx := context.Background()
	x, _ := claimHarness(t) // span = max(20+10, 30+5) + 40 = 75
	if err := x.handle(ctx); err != nil {
		t.Fatal(err)
	}
	if err := x.d.HandleRevoke(ctx, hrBuilderA, dpRevoke(t, x, nexusv1.DispatchRevokeReasonV1_DISPATCH_REVOKE_REASON_V1_RBF)); err != nil {
		t.Fatal(err)
	}
	rec := x.record(t)
	scope := codec.Hash(layout.DispatchEvidenceScope(rec.TaskHash, rec.TicketHash))
	if _, err := x.ev.Write(ctx, evidence.WriteRequest{TaskHash: scope, TaskID: "t", Kind: "worker-output-fin", Data: []byte("fin")}); err != nil {
		t.Fatal(err)
	}
	tomb := layout.StoredHash{0x99}
	if _, err := layout.PutDispatchRevoke(ctx, x.st, tomb, layout.StoredHash{0x98}, hrBuilderA, []byte("revoke")); err != nil {
		t.Fatal(err)
	}
	until := rec.ClaimFromHeight + 75
	x.atHeight(t, until-1)
	if _, err := layout.GetDispatchRecord(ctx, x.st, rec.TicketHash); err != nil {
		t.Fatal("kept until retention ends")
	}
	x.atHeight(t, until)
	if _, err := layout.GetDispatchRecord(ctx, x.st, rec.TicketHash); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("collected: %v", err)
	}
	if recs, _ := layout.DispatchRecordsForTask(ctx, x.st, rec.TaskID); len(recs) != 0 {
		t.Fatal("task index collected")
	}
	if _, err := x.ev.ReadTaskKind(ctx, scope, "worker-output-fin"); err == nil {
		t.Fatal("a never-recorded ticket's evidence scope is retired")
	}
	tr, err := layout.GetDispatchRecord(ctx, x.st, tomb)
	if err != nil || tr.GCFromHeight == 0 {
		t.Fatalf("a tombstone is anchored at the first GC pass that sees it: %+v, %v", tr, err)
	}
	x.atHeight(t, tr.GCFromHeight+74)
	if _, err := layout.GetDispatchRecord(ctx, x.st, tomb); err != nil {
		t.Fatal("tombstone kept")
	}
	x.atHeight(t, tr.GCFromHeight+75)
	if _, err := layout.GetDispatchRecord(ctx, x.st, tomb); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("tombstone collected")
	}
}

// A revoke whose stop failed is written before the stop (the revoke is
// stored first); the GC pass retries the stop and the lease release until
// they succeed, long before the record itself is collected.
func TestGCFinishesTheStopOfARevokedTicket(t *testing.T) {
	ctx := context.Background()
	x, _ := claimHarness(t)
	if err := x.handle(ctx); err != nil {
		t.Fatal(err)
	}
	x.infer.setErrs(nil, errors.New("runner busy"))
	if err := x.d.HandleRevoke(ctx, hrBuilderA, dpRevoke(t, x, nexusv1.DispatchRevokeReasonV1_DISPATCH_REVOKE_REASON_V1_RBF)); err == nil {
		t.Fatal("a failed stop is reported")
	}
	rec := x.record(t)
	if rec.State != layout.DispatchRevoked || !x.leaseHeld(t) {
		t.Fatalf("state %s, lease %v: the revoke is stored, the stop and release are owed", rec.State, x.leaseHeld(t))
	}
	x.infer.setErrs(nil, nil)
	x.atHeight(t, rec.ClaimFromHeight+1)
	if !x.infer.stopped(rec.TicketHash) || x.leaseHeld(t) {
		t.Fatal("the GC pass finished the stop and gave the lease back")
	}
	if _, err := layout.GetDispatchRecord(ctx, x.st, rec.TicketHash); err != nil {
		t.Fatal("the record itself waits for its retention")
	}
}

// The input of a ticket that was never recorded goes with the ticket's record,
// not before; the input stays while the task may have used it here.
func TestUnusedInputIsCollectedWithItsTicket(t *testing.T) {
	ctx := context.Background()
	ownRecord := chainclient.DispatchRecordSnapshot{TaskID: []byte{1}, Winner: hrCortex}
	otherRecord := chainclient.DispatchRecordSnapshot{TaskID: []byte{1}, Winner: "someone else"}
	for name, tc := range map[string]struct {
		setup func(t *testing.T, x *dispatchHarness, rec layout.DispatchRecord)
		keep  bool
	}{
		"no record":           {setup: func(*testing.T, *dispatchHarness, layout.DispatchRecord) {}},
		"recorded for others": {setup: func(_ *testing.T, x *dispatchHarness, _ layout.DispatchRecord) { x.chain.record = otherRecord }},
		"recorded here":       {keep: true, setup: func(_ *testing.T, x *dispatchHarness, _ layout.DispatchRecord) { x.chain.record = ownRecord }},
		"verified here": {keep: true, setup: func(t *testing.T, x *dispatchHarness, rec layout.DispatchRecord) {
			if err := layout.MergeVerify(ctx, x.st, rec.TaskHash, layout.VerifyRecord{TaskID: rec.TaskID.String(), Stage: layout.StageQueued}); err != nil {
				t.Fatal(err)
			}
		}},
		"other objects": {keep: true, setup: func(t *testing.T, x *dispatchHarness, rec layout.DispatchRecord) {
			if _, err := x.ev.Write(ctx, evidence.WriteRequest{TaskHash: codec.Hash(rec.TaskHash), TaskID: rec.TaskID.String(), Kind: "worker-output-fin", Data: []byte("fin")}); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			x, _ := claimHarness(t) // span 75
			if err := x.handle(ctx); err != nil {
				t.Fatal(err)
			}
			if err := x.d.HandleInputResponse(ctx, hrBuilderA, x.fx.inputResponse(0, 1, x.fx.input)); err != nil {
				t.Fatal(err)
			}
			if err := x.d.HandleRevoke(ctx, hrBuilderA, dpRevoke(t, x, nexusv1.DispatchRevokeReasonV1_DISPATCH_REVOKE_REASON_V1_RBF)); err != nil {
				t.Fatal(err)
			}
			rec := x.record(t)
			tc.setup(t, x, rec)
			stored := func() bool {
				_, err := x.ev.ReadTaskKind(ctx, codec.Hash(rec.TaskHash), string(layout.ArtifactTaskInput))
				return err == nil
			}
			until := rec.ClaimFromHeight + 75
			x.atHeight(t, until-1)
			if !stored() {
				t.Fatal("the input went before the retention ended")
			}
			x.atHeight(t, until)
			x.d.trashWG.Wait()
			if _, err := layout.GetDispatchRecord(ctx, x.st, rec.TicketHash); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("collected: %v", err)
			}
			if stored() != tc.keep {
				t.Fatalf("stored = %v, want %v", stored(), tc.keep)
			}
		})
	}
}

// Two tickets of one task share its input: only the last one collected takes it.
// A chain that cannot be read keeps the ticket and the input for a later pass.
func TestUnusedInputWaitsForTheLastTicketAndTheChain(t *testing.T) {
	ctx := context.Background()
	x, _ := claimHarness(t)
	if err := x.handle(ctx); err != nil {
		t.Fatal(err)
	}
	if err := x.d.HandleInputResponse(ctx, hrBuilderA, x.fx.inputResponse(0, 1, x.fx.input)); err != nil {
		t.Fatal(err)
	}
	first := x.record(t)
	x.fx.ticket.DispatchRound++
	x.fx.signTicket(hrBuilderKey)
	if err := x.handle(ctx); err != nil {
		t.Fatal(err)
	}
	second := x.record(t)
	if first.TicketHash == second.TicketHash {
		t.Fatal("one ticket")
	}
	stored := func() bool {
		_, err := x.ev.ReadTaskKind(ctx, codec.Hash(first.TaskHash), string(layout.ArtifactTaskInput))
		return err == nil
	}
	if err := x.d.dropUnusedInput(ctx, first); err != nil || !stored() {
		t.Fatalf("the input went while another ticket of the task is kept: %v", err)
	}
	if err := layout.DeleteDispatchRecord(ctx, x.st, first.TicketHash); err != nil {
		t.Fatal(err)
	}
	x.chain.with(func(f *fakeDispatchChain) { f.recordErr = errors.New("unreachable") })
	if err := x.d.dropUnusedInput(ctx, second); err == nil || !stored() {
		t.Fatalf("the input went without an answer from the chain: %v", err)
	}
	x.chain.with(func(f *fakeDispatchChain) { f.recordErr = nil })
	if err := x.d.dropUnusedInput(ctx, second); err != nil || stored() {
		t.Fatalf("the input is still there: %v", err)
	}
}

// One pass reads the chain for a few tickets only; the next height goes on
// where it stopped, until all are collected.
func TestUnusedInputsAreCollectedAFewAtATime(t *testing.T) {
	ctx := context.Background()
	x, _ := claimHarness(t)
	x.d.cfg.GCEveryBlocks = 10
	if err := x.handle(ctx); err != nil {
		t.Fatal(err)
	}
	if err := x.d.HandleRevoke(ctx, hrBuilderA, dpRevoke(t, x, nexusv1.DispatchRevokeReasonV1_DISPATCH_REVOKE_REASON_V1_RBF)); err != nil {
		t.Fatal(err)
	}
	rec := x.record(t)
	if err := layout.DeleteDispatchRecord(ctx, x.st, rec.TicketHash); err != nil {
		t.Fatal(err)
	}
	total := 2*gcChainReads + 1
	for i := range total {
		c := rec
		c.TicketHash, c.TaskID, c.TaskHash = layout.StoredHash{1, byte(i)}, layout.StoredHash{2, byte(i)}, layout.StoredHash{3, byte(i)}
		c.Revoke = nil
		if _, _, err := layout.PutDispatchOffer(ctx, x.st, c); err != nil {
			t.Fatal(err)
		}
		if _, err := layout.PutDispatchRevoke(ctx, x.st, c.TicketHash, c.TaskID, c.Builder, rec.Revoke); err != nil {
			t.Fatal(err)
		}
		if _, err := x.ev.Write(ctx, evidence.WriteRequest{TaskHash: codec.Hash(c.TaskHash), TaskID: c.TaskID.String(), Kind: string(layout.ArtifactTaskInput), Data: []byte("input")}); err != nil {
			t.Fatal(err)
		}
	}
	until := rec.ClaimFromHeight + 75
	for pass, want := range []int{total - gcChainReads, total - 2*gcChainReads, 0} {
		x.atHeight(t, until+uint64(pass))
		left, err := layout.CollectableDispatchTickets(ctx, x.st, layout.StoredHash{}, total)
		if err != nil || len(left) != want {
			t.Fatalf("after pass %d %d tickets are left, want %d: %v", pass+1, len(left), want, err)
		}
	}
}
