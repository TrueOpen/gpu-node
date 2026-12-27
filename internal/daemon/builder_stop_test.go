package daemon

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/store/layout"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// stopChain is a chain view that knows the stops of Builders.
type stopChain struct {
	DispatchChainView
	mu    sync.Mutex
	since uint64
	err   error
	reads int
}

func (c *stopChain) GatewayStoppedSinceAt(context.Context, string, uint64) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	return c.since, c.err
}

func newStopHarness(t *testing.T, since uint64, err error) (*dispatchHarness, *stopChain) {
	t.Helper()
	chain := &stopChain{since: since, err: err}
	x := newDispatchHarness(t, 2, func(cfg *DispatcherConfig) {
		chain.DispatchChainView = cfg.Chain
		cfg.Chain = chain
	})
	return x, chain
}

func (x *dispatchHarness) readStops(t *testing.T, height uint64) {
	t.Helper()
	x.d.refreshBuilderStops(context.Background(), height)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		x.d.stops.mu.Lock()
		asking := x.d.stops.asking
		x.d.stops.mu.Unlock()
		if !asking {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the stops were not read")
		}
	}
}

// Only an order that the chain is known to refuse is refused here.
func TestOfferOfAStoppedBuilder(t *testing.T) {
	order := newDispatchHarness(t, 2, nil).fx.order.Order.EarliestSubmitHeight
	for name, c := range map[string]struct {
		since   uint64
		err     error
		readAt  uint64 // 0: never read
		refused bool
	}{
		"never read":                         {since: 1},
		"not stopped":                        {readAt: 150},
		"the read failed":                    {since: 1, err: errors.New("unknown query path"), readAt: 150},
		"stopped, the order is in the grace": {since: order - builderStopGraceBlocks, readAt: 150},
		"stopped, the order is after it":     {since: order - builderStopGraceBlocks - 1, readAt: 150, refused: true},
		"the answer is as old as it may be":  {since: 1, readAt: 150 - builderStopKeepBlocks, refused: true},
		"the answer is too old to be used":   {since: 1, readAt: 150 - builderStopKeepBlocks - 1},
	} {
		t.Run(name, func(t *testing.T) {
			x, _ := newStopHarness(t, c.since, c.err)
			if c.readAt != 0 {
				x.readStops(t, c.readAt)
			}
			if err := x.handle(context.Background()); err != nil {
				t.Fatal(err)
			}
			if !c.refused {
				x.lastIsAccept(t)
				return
			}
			reject, ok := x.a.messages()[0].(*taskv1.DispatchRejectV1)
			if !ok || reject.GetRejectReason() != reasonNoCapacity {
				t.Fatalf("answer = %v", x.a.messages()[0])
			}
			if rec := x.record(t); rec.State != layout.DispatchRejected || rec.RejectClass != classBuilderStopped || !rec.RejectBuilderSide {
				t.Fatalf("record = %+v", rec)
			}
		})
	}
}

// The stops are read every few blocks, and a failed read keeps the last answer until it is too old.
func TestBuilderStopsAreReadByHeight(t *testing.T) {
	x, chain := newStopHarness(t, 90, nil)
	per := len(x.d.cfg.Builders)
	x.readStops(t, 100)
	x.readStops(t, 100+builderStopReadBlocks-1)
	if chain.reads != per {
		t.Fatalf("%d reads, want %d", chain.reads, per)
	}
	chain.err = errors.New("down")
	x.readStops(t, 100+builderStopReadBlocks)
	if chain.reads != 2*per {
		t.Fatalf("%d reads, want %d", chain.reads, 2*per)
	}
	if got := x.d.stops.last[hrBuilderA]; got != (builderStop{since: 90, readAt: 100}) {
		t.Fatalf("kept %+v", got)
	}
	chain.err, chain.since = nil, 0
	x.readStops(t, 100+2*builderStopReadBlocks)
	if got := x.d.stops.last[hrBuilderA]; got.since != 0 {
		t.Fatalf("still stopped: %+v", got)
	}
}
