package daemon

import (
	"context"
	"sync"
	"time"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// A penalty can stop a Builder. The chain then refuses the records of its
// orders whose earliest_submit_height is more than builderStopGraceBlocks above
// the height of the stop, so this node would work on them for nothing.
//
// What the chain says is read beside the offers, never for one: an offer is not
// delayed by it. With a read every builderStopReadBlocks the last answer is at
// most a few blocks old, and an order that a newer one would refuse is at most
// one block ahead of the chain, which is inside the grace.
//
// Not knowing is not a reason to refuse: without an answer, or with one older
// than builderStopKeepBlocks, the offer is judged as before.
const (
	builderStopGraceBlocks = 10
	builderStopReadBlocks  = 5
	builderStopKeepBlocks  = 50
	builderStopReadTimeout = 5 * time.Second
)

// builderStopReader is implemented by a chain view that can read the stop.
type builderStopReader interface {
	GatewayStoppedSinceAt(ctx context.Context, builder string, height uint64) (uint64, error)
}

type builderStop struct{ since, readAt uint64 }

// builderStops holds the last answer for each Builder.
type builderStops struct {
	mu      sync.Mutex
	last    map[string]builderStop
	askedAt uint64
	asking  bool
}

// refreshBuilderStops reads the stops of the configured Builders at height in
// the background, one round at a time.
func (d *Dispatcher) refreshBuilderStops(ctx context.Context, height uint64) {
	reader, ok := d.cfg.Chain.(builderStopReader)
	if !ok {
		return
	}
	s := &d.stops
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.asking || s.askedAt != 0 && height < s.askedAt+builderStopReadBlocks {
		return
	}
	s.asking, s.askedAt = true, height
	go func() {
		ctx, cancel := context.WithTimeout(ctx, builderStopReadTimeout)
		defer cancel()
		for builder := range d.cfg.Builders {
			since, err := reader.GatewayStoppedSinceAt(ctx, builder, height)
			if err != nil {
				d.cfg.Logger.Debug("whether a penalty stopped the Builder was not read", "builder", builder, "height", height, "err", err)
				continue
			}
			s.set(builder, builderStop{since: since, readAt: height})
		}
		s.mu.Lock()
		s.asking = false
		s.mu.Unlock()
	}()
}

func (s *builderStops) set(builder string, stop builderStop) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		s.last = map[string]builderStop{}
	}
	s.last[builder] = stop
}

// builderStopped refuses an order that the chain is known not to record.
func (d *Dispatcher) builderStopped(builder string, o *taskv1.TaskOrderV3, height uint64) *verdict {
	d.stops.mu.Lock()
	stop := d.stops.last[builder]
	d.stops.mu.Unlock()
	if stop.since == 0 || height > stop.readAt+builderStopKeepBlocks || o.GetEarliestSubmitHeight() <= stop.since+builderStopGraceBlocks {
		return nil
	}
	v := refuse(reasonNoCapacity, classBuilderStopped, "a penalty stopped Builder %s at %d; order earliest_submit_height %d is not recorded",
		builder, stop.since, o.GetEarliestSubmitHeight())
	v.builderSide = true
	return v
}
