package daemon

import (
	"context"
	"sync"
	"time"
)

// heldAnswerRefreshes is how many refresh intervals an answer may be old and
// still be used while the next one is read. The standing handraise asks twice a
// second, so a held answer is normally at most one interval and one read old;
// three intervals ride out two slow or lost reads and no more.
const heldAnswerRefreshes = 3

// heldAnswer keeps the last answer of one chain read, so that evaluating an
// offer does not wait for that read. It starts no loop of its own: a read is
// made only when somebody asks, at most one at a time and at most one per
// refresh interval, as if every caller waited for it.
//
//   - Younger than refresh: the held answer.
//   - Older, but younger than heldAnswerRefreshes intervals: the held answer at
//     once, and a read in the background for the next caller.
//   - Older than that, or never answered: the caller waits for the read.
//
// A failed read keeps the previous answer and does not make it younger.
type heldAnswer[T any] struct {
	read    func(context.Context) (T, error)
	settle  func(got T, err error) // called with every outcome, before callers see it; may be nil
	refresh time.Duration
	timeout time.Duration
	now     func() time.Time

	mu       sync.Mutex
	last     T
	known    bool
	askedAt  time.Time // when the last read began
	goodAt   time.Time // when the read behind last began
	notUntil time.Time // no read before this (hold)
	reading  chan struct{}
}

// get is the answer to act on. known is false while there is none: the chain
// never answered, or forget was called.
func (h *heldAnswer[T]) get(ctx context.Context) (last T, known bool) {
	h.mu.Lock()
	now := h.now()
	usable := h.known && now.Sub(h.goodAt) < heldAnswerRefreshes*h.refresh
	if wait := h.reading; wait != nil {
		if usable {
			defer h.mu.Unlock()
			return h.last, true
		}
		h.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.last, h.known
	}
	if now.Before(h.notUntil) || (!h.askedAt.IsZero() && now.Sub(h.askedAt) < h.refresh) {
		defer h.mu.Unlock()
		return h.last, h.known
	}
	h.askedAt = now
	done := make(chan struct{})
	h.reading = done
	if usable {
		defer h.mu.Unlock()
		// The read outlives the offer that found it due.
		go h.ask(context.WithoutCancel(ctx), now, done)
		return h.last, true
	}
	h.mu.Unlock()
	h.ask(ctx, now, done)
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.last, h.known
}

func (h *heldAnswer[T]) ask(ctx context.Context, began time.Time, done chan struct{}) {
	ctx, cancel := context.WithTimeout(ctx, h.timeout)
	got, err := h.read(ctx)
	cancel()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reading = nil
	close(done)
	if h.settle != nil {
		h.settle(got, err)
	}
	if err == nil {
		h.last, h.known, h.goodAt = got, true, began
	}
}

// forget drops the answer and asks nothing for d. Only settle calls it.
func (h *heldAnswer[T]) forget(d time.Duration) {
	var none T
	h.last, h.known, h.notUntil = none, false, h.askedAt.Add(d)
}
