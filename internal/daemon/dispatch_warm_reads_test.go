package daemon

import (
	"context"
	"testing"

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

// A Builder's service key is read ahead at every height, so an offer signed with
// a key that was revoked is not accepted from the next one on.
func TestDispatchWarmReadsTheBuilderKeyAtEveryHeight(t *testing.T) {
	x, _ := newWarmHarness(t)
	x.at(150)
	before := x.builderKeyReads(t, hrBuilderA)
	for h := uint64(151); h <= 160; h++ {
		x.at(h)
	}
	if got := x.builderKeyReads(t, hrBuilderA) - before; got != 10 {
		t.Fatalf("%d reads of the key in 10 blocks", got)
	}
	x.chain.with(func(f *fakeDispatchChain) {
		k := f.builderKeys[hrBuilderA]
		k.Status = "REVOKED"
		f.builderKeys[hrBuilderA] = k
	})
	x.at(161)
	_ = x.handle(context.Background())
	if n := len(x.infer.starts()); n != 0 {
		t.Fatal("an order of a revoked Builder key was started")
	}
	for _, m := range x.a.messages() {
		if _, ok := m.(*taskv1.DispatchAcceptV1); ok {
			t.Fatal("an order of a revoked Builder key was accepted")
		}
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
	for h := uint64(151); h < 181; h++ {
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
