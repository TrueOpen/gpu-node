package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
)

// chainAnswer is one chain read of 100 ms whose answer and failure a test sets.
type chainAnswer struct {
	mu    sync.Mutex
	value int
	err   error
	reads int
}

func (c *chainAnswer) set(value int, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.value, c.err = value, err
}

func (c *chainAnswer) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reads
}

func (c *chainAnswer) read(ctx context.Context) (int, error) {
	c.mu.Lock()
	c.reads++
	value, err := c.value, c.err
	c.mu.Unlock()
	select {
	case <-time.After(100 * time.Millisecond):
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	return value, err
}

func newHeldAnswerForTest(c *chainAnswer) *heldAnswer[int] {
	return &heldAnswer[int]{read: c.read, refresh: time.Second, timeout: 3 * time.Second, now: time.Now,
		log: slog.New(slog.DiscardHandler), what: "test"}
}

func TestHeldAnswerRefreshesBehindTheCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &chainAnswer{value: 1}
		h := newHeldAnswerForTest(c)
		get := func(want int, wait time.Duration) {
			t.Helper()
			start := time.Now()
			got, known := h.get(context.Background())
			if !known || got != want || time.Since(start) != wait {
				t.Fatalf("got %d known %v after %v; want %d after %v", got, known, time.Since(start), want, wait)
			}
		}
		get(1, 100*time.Millisecond) // nothing held yet
		c.set(2, nil)
		time.Sleep(1500 * time.Millisecond)
		get(1, 0) // due: the held answer, and a read behind it
		time.Sleep(200 * time.Millisecond)
		get(2, 0)
		if got := c.count(); got != 2 {
			t.Fatalf("%d reads, want 2", got)
		}
		// Nobody asked for longer than an answer may be old: it is not used.
		c.set(3, nil)
		time.Sleep(heldAnswerRefreshes * time.Second)
		get(3, 100*time.Millisecond)
	})
}

// A failed read keeps the answer but does not make it younger: once it is too
// old every due caller waits for the chain again.
func TestHeldAnswerFailedReadsDoNotKeepItYoung(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &chainAnswer{value: 1}
		h := newHeldAnswerForTest(c)
		h.get(context.Background())
		c.set(0, errors.New("connection refused"))
		for range 6 { // half a second apart, as the handraise loop asks
			time.Sleep(500 * time.Millisecond)
			if got, known := h.get(context.Background()); !known || got != 1 {
				t.Fatalf("got %d known %v; a failed read keeps the answer", got, known)
			}
		}
		c.set(2, nil)
		time.Sleep(time.Second)
		start := time.Now()
		if got, _ := h.get(context.Background()); got != 2 || time.Since(start) != 100*time.Millisecond {
			t.Fatalf("got %d after %v; want the chain's own answer, waited for", got, time.Since(start))
		}
	})
}

// Reads that keep failing are logged once after heldAnswerFailingWarn, and once
// more when the chain answers again. A chain without the query is no failure.
func TestHeldAnswerWarnsWhenReadsKeepFailing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		c := &chainAnswer{value: 1}
		h := newHeldAnswerForTest(c)
		h.log = slog.New(slog.NewTextHandler(&out, nil))
		ask := func(d time.Duration) {
			for range d / (500 * time.Millisecond) {
				h.get(context.Background())
				time.Sleep(500 * time.Millisecond)
			}
		}
		lines := func(want int, level string) {
			t.Helper()
			if got := strings.Count(out.String(), "level="+level); got != want {
				t.Fatalf("%d %s lines, want %d:\n%s", got, level, want, out.String())
			}
		}
		ask(2 * time.Second)
		c.set(0, errors.New("connection refused"))
		ask(heldAnswerFailingWarn - 5*time.Second)
		lines(0, "WARN")
		ask(3 * heldAnswerFailingWarn)
		lines(1, "WARN")
		c.set(2, nil)
		ask(5 * time.Second)
		lines(1, "INFO")
		c.set(0, chainclient.ErrQueryUnsupported)
		ask(3 * heldAnswerFailingWarn)
		lines(1, "WARN")
	})
}

// However many offers ask, the chain is read once per refresh interval, which
// is what the callers that waited for the read made.
func TestHeldAnswerReadsNoMoreThanOncePerInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &chainAnswer{value: 1}
		h := newHeldAnswerForTest(c)
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				for range 600 {
					h.get(context.Background())
					time.Sleep(50 * time.Millisecond)
				}
			})
		}
		wg.Wait()
		if got := c.count(); got < 25 || got > 31 {
			t.Fatalf("%d reads in 30 s at one per second", got)
		}
	})
}

// A pause of the chain reaches offers within one refresh interval, the read and
// one pass of the handraise loop; the quota numbers never refuse by themselves.
func TestChainPauseShowsWithinOneRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := &slowQuota{}
		p := NewChainPause(q, "op", 0, nil, nil)
		p.Refusal(context.Background())
		q.set(pausedSnapshot(chainclient.PauseReasonLateSubmission), nil)
		paused := time.Now()
		for p.Refusal(context.Background()) == nil {
			if time.Since(paused) > DefaultChainPauseRefresh+time.Second {
				t.Fatal("the pause does not show")
			}
			time.Sleep(500 * time.Millisecond)
		}
		q.set(chainclient.WorkerQuotaSnapshot{Enforced: true}, nil)
		time.Sleep(heldAnswerRefreshes * DefaultChainPauseRefresh)
		if err := p.Refusal(context.Background()); err != nil {
			t.Fatalf("a used-up quota is no pause: %v", err)
		}
	})
}

// v1_protocol_enabled turned off by governance shows within one refresh, and a
// chain that cannot be reached afterwards does not turn it on again.
func TestV1ProtocolOffShowsWithinOneRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		chain := &slowFlagChain{mm7FakeV1Chain: newMM7FakeV1Chain()}
		d := &DiffusionWorker{cfg: DiffusionWorkerConfig{Chain: chain}, log: slog.New(slog.DiscardHandler)}
		if d.v1ProtocolOff() {
			t.Fatal("on")
		}
		chain.mu.Lock()
		chain.v1ProtocolEnabled = false
		chain.mu.Unlock()
		time.Sleep(v1FlagRefresh)
		d.v1ProtocolOff()
		time.Sleep(2 * precheckReadDelay)
		if !d.v1ProtocolOff() {
			t.Fatal("the flag is off on chain")
		}
	})
}
