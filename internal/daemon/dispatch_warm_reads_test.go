package daemon

import (
	"context"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

func (x *dispatchHarness) at(height uint64) {
	x.chain.with(func(f *fakeDispatchChain) { f.height = height })
	x.d.warmOnce(context.Background())
}

func (x *dispatchHarness) builderKeyReads(t *testing.T, builder string) int {
	t.Helper()
	return x.chain.callCount("CurrentServiceKey:" + builder)
}

// A node whose intake is closed reads nothing ahead, and does not answer the
// first offer after it opens from what it held before.
func TestDispatchWarmReadsNothingWhileIntakeIsClosed(t *testing.T) {
	x, slow := newWarmHarness(t)
	x.at(150)
	if x.d.warmHeight() != 150 {
		t.Fatal("open: the set is held")
	}
	x.local.with(func(l *fakeHandraiseLocal) { l.drain = true })
	before := slow.readCount()
	heights, _ := x.chain.reads()
	for h := uint64(151); h < 200; h++ {
		x.at(h)
	}
	if got := slow.readCount(); got != before {
		t.Fatalf("%d reads while intake is closed", got-before)
	}
	if got, _ := x.chain.reads(); got != heights {
		t.Fatalf("%d height reads while intake is closed", got-heights)
	}
	x.local.with(func(l *fakeHandraiseLocal) { l.drain = false })
	if h := x.d.warmHeight(); h != 0 {
		t.Fatalf("the set of height %d still answers offers after intake was closed", h)
	}
	x.at(200)
	if x.d.warmHeight() != 200 {
		t.Fatal("open again: the set is held again")
	}
}

// Every other fact is read at each height; a Builder's service key once every
// builderKeyHoldBlocks.
func TestDispatchWarmHoldsTheBuilderKey(t *testing.T) {
	x, slow := newWarmHarness(t)
	x.at(150)
	base := x.builderKeyReads(t, hrBuilderA)
	perBlock := slow.readCount()
	for h := uint64(151); h < 150+builderKeyHoldBlocks; h++ {
		x.at(h)
		if x.d.warmHeight() != h {
			t.Fatalf("no set held at %d", h)
		}
	}
	if got := x.builderKeyReads(t, hrBuilderA) - base; got != 0 {
		t.Fatalf("%d reads of the key within the hold", got)
	}
	t.Logf("%d reads for the first block, %.1f for each of the next", perBlock, float64(slow.readCount()-perBlock)/(builderKeyHoldBlocks-1))
	x.at(150 + builderKeyHoldBlocks)
	if got := x.builderKeyReads(t, hrBuilderA) - base; got != 1 {
		t.Fatalf("%d reads of the key after the hold, want 1", got)
	}
	// An offer is still accepted from the held set.
	if err := x.handle(context.Background()); err != nil {
		t.Fatal(err)
	}
	x.lastIsAccept(t)
}

// A Builder key replaced while the old one is held: the held set decides
// accepts only, so the ticket is checked again with the chain's key.
func TestDispatchWarmReplacedBuilderKeyIsReadAgainForTheOffer(t *testing.T) {
	x, _ := newWarmHarness(t)
	var current chainclient.ServiceKeySnapshot
	x.chain.with(func(f *fakeDispatchChain) {
		current = f.builderKeys[hrBuilderA]
		old := current
		old.ServicePubkey = f.cortexKey.ServicePubkey // not the key that signs the fixture's ticket
		old.ServiceAddress = f.cortexKey.ServiceAddress
		f.builderKeys[hrBuilderA] = old
	})
	x.at(150)
	x.chain.with(func(f *fakeDispatchChain) { f.builderKeys[hrBuilderA] = current })
	x.at(151)
	if err := x.handle(context.Background()); err != nil {
		t.Fatal(err)
	}
	x.lastIsAccept(t)
}

// A revoked Builder key is accepted for builderKeyHoldBlocks at most, and one
// that is not ACTIVE or is being rotated is never held.
func TestDispatchWarmRevokedBuilderKeyIsNotHeldOn(t *testing.T) {
	x, _ := newWarmHarness(t)
	x.at(150)
	x.chain.with(func(f *fakeDispatchChain) {
		k := f.builderKeys[hrBuilderA]
		k.Status = "REVOKED"
		f.builderKeys[hrBuilderA] = k
	})
	x.at(150 + builderKeyHoldBlocks)
	_ = x.handle(context.Background())
	if n := len(x.infer.starts()); n != 0 {
		t.Fatal("an order of a revoked Builder key was started")
	}
	for _, m := range x.a.messages() {
		if _, ok := m.(*taskv1.DispatchAcceptV1); ok {
			t.Fatal("an order of a revoked Builder key was accepted")
		}
	}
	before := x.builderKeyReads(t, hrBuilderA)
	x.at(151 + builderKeyHoldBlocks)
	if x.builderKeyReads(t, hrBuilderA) == before {
		t.Fatal("a key that is not ACTIVE must be read at every height")
	}
}

// A configured Builder that left the BuilderSet costs no reads; it is read
// again from the block after the one that shows it back.
func TestDispatchWarmSkipsABuilderOutsideTheSet(t *testing.T) {
	x, _ := newWarmHarness(t)
	members := func(b ...string) {
		x.chain.with(func(f *fakeDispatchChain) { f.set.Builders = b })
	}
	members(hrBuilderB)
	x.at(150) // the set is learned here
	before := x.builderKeyReads(t, hrBuilderA)
	for h := uint64(151); h < 151+3*builderKeyHoldBlocks; h++ {
		x.at(h)
	}
	if got := x.builderKeyReads(t, hrBuilderA) - before; got != 0 {
		t.Fatalf("%d key reads for a Builder outside the set", got)
	}
	members(hrBuilderA, hrBuilderB)
	x.at(200)
	x.at(201)
	if got := x.builderKeyReads(t, hrBuilderA) - before; got != 1 {
		t.Fatalf("%d key reads after it came back, want 1", got)
	}
}
