package daemon

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/imgvid"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// envClassWarmEvery is how often RunWarm asks for the answers to be kept.
const envClassWarmEvery = 200 * time.Millisecond

var envClassModel = [32]byte{0x99}

func newEnvClassWorker() (*slowFlagChain, *DiffusionWorker) {
	chain := &slowFlagChain{mm7FakeV1Chain: newMM7FakeV1Chain()}
	return chain, &DiffusionWorker{log: slog.New(slog.DiscardHandler),
		cfg: DiffusionWorkerConfig{Chain: chain, Operator: hrCortex, Registry: imgvid.Registry{EnvClassID: precheckEnvClass}}}
}

func askEnvClass(chain *slowFlagChain, d *DiffusionWorker) error {
	return d.operatorEnvClassProblem(chain, hrCortex, envClassModel)
}

// envClassChanges are the ways the chain can stop holding the node's class.
var envClassChanges = map[string]func() (*taskv1.QueryOperatorEnvClassResponse, error){
	"another class declared": func() (*taskv1.QueryOperatorEnvClassResponse, error) {
		return envClassAnswered(strings.Repeat("ee", 32), true)
	},
	"no class declared": func() (*taskv1.QueryOperatorEnvClassResponse, error) {
		return &taskv1.QueryOperatorEnvClassResponse{}, nil
	},
	"class taken off the model list": func() (*taskv1.QueryOperatorEnvClassResponse, error) {
		return envClassAnswered(precheckEnvClass, false)
	},
}

// An offer asks twice; on a node that never read the class that is one read.
func TestEnvClassIsReadOnceForAColdOffer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		chain, d := newEnvClassWorker()
		for range 2 {
			if err := askEnvClass(chain, d); err != nil {
				t.Fatal(err)
			}
		}
		if got := chain.envReads.Load(); got != 1 {
			t.Fatalf("%d reads, want 1", got)
		}
	})
}

// While the read-ahead loop runs nobody waits for the class, however long no
// offer came, and the chain is read at most once per interval.
func TestEnvClassIsNotWaitedForWhileItIsKept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		chain, d := newEnvClassWorker()
		if err := askEnvClass(chain, d); err != nil {
			t.Fatal(err)
		}
		began := time.Now()
		for i := range 300 {
			d.KeepChainAnswers(context.Background())
			if i%7 == 0 {
				start := time.Now()
				if err := askEnvClass(chain, d); err != nil || time.Since(start) != 0 {
					t.Fatalf("after %v: %v, waited %v", time.Since(began), err, time.Since(start))
				}
			}
			time.Sleep(envClassWarmEvery)
		}
		if got, most := chain.envReads.Load(), int64(time.Since(began)/envClassRefresh)+1; got > most {
			t.Fatalf("%d reads in %v, want at most %d", got, time.Since(began), most)
		}
	})
}

// With the loop running a change shows after one interval, one tick of the loop
// and the read.
func TestEnvClassChangeShowsWithinOneRefresh(t *testing.T) {
	for name, change := range envClassChanges {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				chain, d := newEnvClassWorker()
				if err := askEnvClass(chain, d); err != nil {
					t.Fatal(err)
				}
				showsWithin := func(want string, done func(error) bool) {
					t.Helper()
					for began := time.Now(); !done(askEnvClass(chain, d)); time.Sleep(envClassWarmEvery) {
						if time.Since(began) > envClassRefresh+2*envClassWarmEvery+precheckReadDelay {
							t.Fatalf("%s does not show after %v", want, time.Since(began))
						}
						d.KeepChainAnswers(context.Background())
					}
				}
				chain.setEnv(change, 0)
				showsWithin("the change", func(err error) bool {
					var mismatch *chainclient.EnvClassMismatchError
					return errors.As(err, &mismatch)
				})
				chain.setEnv(nil, 0)
				showsWithin("the class coming back", func(err error) bool { return err == nil })
			})
		})
	}
}

// An answer nobody kept fresh is not used: the first caller waits for the chain
// and gets its present answer. The 2.5 s are written out: a longer limit needs
// the reasons at envClassMaxAge looked at again.
func TestEnvClassOldAnswerIsNotUsed(t *testing.T) {
	for name, change := range envClassChanges {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				chain, d := newEnvClassWorker()
				began := time.Now()
				if err := askEnvClass(chain, d); err != nil {
					t.Fatal(err)
				}
				chain.setEnv(change, 0)
				time.Sleep(2500*time.Millisecond - time.Since(began))
				start := time.Now()
				var mismatch *chainclient.EnvClassMismatchError
				if err := askEnvClass(chain, d); !errors.As(err, &mismatch) || time.Since(start) != precheckReadDelay {
					t.Fatalf("got %v after %v; want the chain's own answer, waited for", err, time.Since(start))
				}
			})
		})
	}
}

// Reads that fail or hang do not stretch the last answer: it serves until it is
// envClassMaxAge old, then the node refuses and says why, until a read succeeds.
func TestEnvClassReadFailures(t *testing.T) {
	down := errors.New("connection refused")
	for name, tc := range map[string]struct {
		env  func() (*taskv1.QueryOperatorEnvClassResponse, error)
		gap  time.Duration
		want error
	}{
		"refused": {func() (*taskv1.QueryOperatorEnvClassResponse, error) { return nil, down }, 0, down},
		"hanging": {nil, time.Hour, context.DeadlineExceeded},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				chain, d := newEnvClassWorker()
				began := time.Now()
				if err := askEnvClass(chain, d); err != nil {
					t.Fatal(err)
				}
				chain.setEnv(tc.env, tc.gap)
				for time.Since(began) < 30*time.Second {
					asked := time.Since(began)
					d.KeepChainAnswers(context.Background())
					switch err := askEnvClass(chain, d); {
					case asked < envClassMaxAge && err != nil:
						t.Fatalf("refused %v after the last answer: %v", asked, err)
					case asked >= envClassMaxAge && !errors.Is(err, tc.want):
						t.Fatalf("%v after the last answer: got %v, want %v", asked, err, tc.want)
					}
					time.Sleep(envClassWarmEvery / 2)
				}
				chain.setEnv(nil, 0)
				time.Sleep(envClassMaxAge) // a read that hangs ends first
				if err := askEnvClass(chain, d); err != nil {
					t.Fatalf("the chain answers again: %v", err)
				}
			})
		})
	}
}

// A class that was never read is not taken for a good one.
func TestEnvClassNeverReadRefuses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		chain, d := newEnvClassWorker()
		chain.setEnv(func() (*taskv1.QueryOperatorEnvClassResponse, error) { return nil, chainclient.ErrQueryUnsupported }, 0)
		for range 20 {
			if err := askEnvClass(chain, d); !errors.Is(err, chainclient.ErrQueryUnsupported) {
				t.Fatalf("got %v", err)
			}
			time.Sleep(envClassWarmEvery)
		}
	})
}

// Many offers at once: nobody is told yes once the chain has said no for
// envClassMaxAge.
func TestEnvClassConcurrentOffers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		chain, d := newEnvClassWorker()
		var mu sync.Mutex
		var changed time.Time // zero while the class is good
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				for range 400 {
					asked := time.Now()
					err := askEnvClass(chain, d)
					mu.Lock()
					if err == nil && !changed.IsZero() && asked.Sub(changed) >= envClassMaxAge {
						t.Errorf("taken %v after the class changed", asked.Sub(changed))
					}
					mu.Unlock()
					time.Sleep(50 * time.Millisecond)
				}
			})
		}
		wg.Go(func() {
			for range 100 {
				d.KeepChainAnswers(context.Background())
				time.Sleep(envClassWarmEvery)
			}
		})
		wg.Go(func() {
			for range 3 {
				time.Sleep(3 * time.Second)
				mu.Lock()
				changed = time.Now()
				chain.setEnv(envClassChanges["another class declared"], 0)
				mu.Unlock()
				time.Sleep(4 * time.Second)
				mu.Lock()
				changed = time.Time{}
				chain.setEnv(nil, 0)
				mu.Unlock()
			}
		})
		wg.Wait()
	})
}

// A whole image offer on a warm node, from HandleOffer to the input request it
// answers with, makes no chain read at all; once the chain says another class,
// the next offer is refused.
func TestImageOfferOnAWarmNodeReadsNothing(t *testing.T) {
	ctx := context.Background()
	flags, _, x, check := newPrecheckHarness(t, false)
	slow := &slowDispatchChain{DispatchChainView: x.d.chain.DispatchChainView}
	x.d.chain = newDispatchFacts(slow)
	o := x.fx.order.Order
	o.TaskType, o.GenerationParams.MaxOutputTokens = sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 500
	x.fx.seal()
	if v, err := check(); v != nil || err != nil { // reads both held answers once
		t.Fatalf("verdict %+v, err %v", v, err)
	}
	x.d.noteSession(o.GetSessionId())
	x.d.warmOnce(ctx)

	// Nothing falls due from here on, so every read is one an offer waited for.
	dw := x.d.cfg.Diffusion
	now := time.Now()
	dw.envClassMu.Lock()
	for _, held := range dw.envClasses {
		held.mu.Lock()
		held.now = func() time.Time { return now }
		held.goodAt, held.askedAt = now, now
		held.mu.Unlock()
	}
	dw.envClassMu.Unlock()
	envReads, flagReads, reads := flags.envReads.Load(), flags.reads.Load(), slow.readCount()
	if err := x.handle(ctx); err != nil {
		t.Fatal(err)
	}
	if e, f, r := flags.envReads.Load()-envReads, flags.reads.Load()-flagReads, slow.readCount()-reads; e != 0 || f != 0 || r != 0 {
		t.Fatalf("the offer made %d environment class, %d flag and %d other reads; want none", e, f, r)
	}
	got := x.a.messages()
	if len(got) != 1 {
		t.Fatalf("answered with %v, want the offer-stage input request", got)
	}
	if _, ok := got[0].(*nexusv1.DispatchInputRequestV1); !ok {
		t.Fatalf("answered with %v, want the offer-stage input request", got)
	}

	flags.setEnv(envClassChanges["another class declared"], 0)
	dw.envClassMu.Lock()
	for _, held := range dw.envClasses {
		held.mu.Lock()
		held.now = func() time.Time { return now.Add(envClassMaxAge) }
		held.mu.Unlock()
	}
	dw.envClassMu.Unlock()
	x.nextOffer(2)
	if err := x.handle(ctx); err != nil {
		t.Fatal(err)
	}
	msgs := x.a.messages()
	reject, ok := msgs[len(msgs)-1].(*taskv1.DispatchRejectV1)
	if !ok || reject.GetRejectReason() != reasonProfile {
		t.Fatalf("answered with %v, want a PROFILE_UNAVAILABLE reject", msgs[len(msgs)-1])
	}
}
