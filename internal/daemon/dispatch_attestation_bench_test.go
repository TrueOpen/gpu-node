package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
)

// BenchmarkHoldInput reports how long an accept waits for its input to be
// stored: the evidence files and, as before every accept, one WAL sync. orders
// is how many orders store theirs at the same time.
func BenchmarkHoldInput(b *testing.B) {
	for _, size := range []int{4 << 10, 256 << 10, 8 << 20} {
		for _, orders := range []int{1, 4, 16} {
			b.Run(fmt.Sprintf("%dKiB/%dorders", size>>10, orders), func(b *testing.B) {
				ctx := context.Background()
				st, err := store.Open(ctx, b.TempDir())
				if err != nil {
					b.Fatal(err)
				}
				defer func() { _ = st.Close() }()
				ev, err := evidence.NewStore(b.TempDir(), st)
				if err != nil {
					b.Fatal(err)
				}
				d := &Dispatcher{cfg: DispatcherConfig{Inputs: ev, Store: st, Logger: slog.New(slog.DiscardHandler)}}
				took := make([]time.Duration, b.N)
				var next atomic.Int64
				var wg sync.WaitGroup
				for range orders {
					wg.Add(1)
					go func() {
						defer wg.Done()
						for i := next.Add(1) - 1; i < int64(b.N); i = next.Add(1) - 1 {
							input := make([]byte, size)
							binary.LittleEndian.PutUint64(input, uint64(i))
							rec := layout.DispatchRecord{TaskHash: sha256.Sum256(input[:8]), TaskID: sha256.Sum256(input[:9])}
							start := time.Now()
							if !d.holdInput(ctx, rec, input) {
								b.Error("not stored")
								return
							}
							if err := st.SyncWAL(ctx); err != nil {
								b.Error(err)
								return
							}
							took[i] = time.Since(start)
						}
					}()
				}
				wg.Wait()
				slices.Sort(took)
				b.ReportMetric(float64(took[len(took)/2].Microseconds()), "p50-us")
				b.ReportMetric(float64(took[len(took)*99/100].Microseconds()), "p99-us")
			})
		}
	}
}

// TestAttestedAcceptTimings compares, for bursts of inline offers, the time from
// the push of an offer to its accept at the Builder and to the start of its
// inference: without the attestation, with it, and with the input stored before
// the accept. "off" is measured twice: the two differ by chance only. CORTEX_ATTESTATION_TIMING is the number of orders per figure. The
// kinds take turns burst by burst, starting with another one each time, so that
// load on the machine falls on all alike. The loops run at their default pace and
// a ticket is closed after its burst, so a sweep has no more to read than on a
// node with that many orders. The Builder is a stub on loopback and the executor only records its
// start; the stream, the Dispatcher, the task runner and the synced stores are
// the real ones. The figures are logged, not compared.
func TestAttestedAcceptTimings(t *testing.T) {
	orders, _ := strconv.Atoi(os.Getenv("CORTEX_ATTESTATION_TIMING"))
	if orders <= 0 {
		t.Skip("set CORTEX_ATTESTATION_TIMING to the number of orders per figure")
	}
	for _, size := range []int{4 << 10, 256 << 10} {
		for _, n := range []int{1, 8} {
			t.Run(fmt.Sprintf("%dKiB/bursts of %d", size>>10, n), func(t *testing.T) { attestedAcceptTimings(t, orders, size, n) })
		}
	}
}

func attestedAcceptTimings(t *testing.T, orders, size, n int) {
	ctx := context.Background()
	srv := startLatencyBuilderServer(t)
	srv.attests.Store(true)
	w := startBenchWorkerNode(t, srv, srv.srv.URL, dispatch.RecommendedInlineInputMaxBytes,
		func(c *DispatchPlaneConfig) { c.EvalEvery, c.SweepEvery = 0, 0 })
	conn := srv.nextOperator(t, hrCortex)
	w.bootstrapHandraise(t, conn)
	d := w.plane.dispatcher
	d.attestation.Store(&attestationSchedule{rows: []dispatch.InputAttestationRow{modeRow(1)}, at: time.Now().Add(24 * time.Hour)})

	kinds := []string{"off", "on", "on, stored first", "off again"}
	seq := uint64(1)
	burst := func(kind string) (accept, start []time.Duration) {
		on := kind == kinds[1] || kind == kinds[2]
		// Nothing is in flight between bursts.
		d.cfg.StoreInputBeforeAccept = kind == kinds[2]
		var offers []*nexusv1.DispatchOfferV1
		var tickets [][32]byte
		for range n {
			seq++
			w.fx.ticket.IssueHeight, w.fx.ticket.AnswerByMs = 0, 0
			if on {
				w.fx.ticket.IssueHeight, w.fx.ticket.AnswerByMs = 150, uint64(time.Now().Add(20*time.Second).UnixMilli())
			}
			offer, ticket := w.buildSignedOffer(t, seq, benchPayload(size, seq), true)
			offers, tickets = append(offers, offer), append(tickets, ticket)
		}
		pushed := map[[32]byte]time.Time{}
		for i, offer := range offers {
			pushed[tickets[i]] = time.Now()
			conn.push(t, offer)
		}
		for len(accept) < n {
			f, ok := conn.tryRecv(20 * time.Second)
			if !ok {
				t.Fatalf("%s: %d of %d accepts", kind, len(accept), n)
			}
			if f.GetReject() != nil || f.GetInputRequest() != nil {
				t.Fatalf("%s: unexpected answer %v", kind, f)
			}
			if a := f.GetAccept(); a != nil {
				if a.GetInputHeld() != on {
					t.Fatalf("%s: input_held = %v", kind, a.GetInputHeld())
				}
				accept = append(accept, time.Since(pushed[[32]byte(a.GetDispatchTicketHash())]))
			}
		}
		for _, ticket := range tickets {
			start = append(start, w.infer.waitStart(t, ticket).Sub(pushed[ticket]))
		}
		d.waitInputCommits()
		if err := d.lock(ctx); err != nil {
			t.Fatal(err)
		}
		defer d.unlock()
		for _, ticket := range tickets { // the next burst finds every slot free
			rec, err := layout.GetDispatchRecord(ctx, d.cfg.Store, ticket)
			if err == nil {
				err = d.release(ctx, rec, layout.DispatchAcceptUnsent, "end of burst")
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		return accept, start
	}
	at := func(v []time.Duration, pct int) float64 { return float64(v[(len(v)-1)*pct/100].Microseconds()) / 1000 }
	burst(kinds[0]) // warm
	accept, start := map[string][]time.Duration{}, map[string][]time.Duration{}
	for round := 0; round*n < orders; round++ {
		for i := range kinds {
			kind := kinds[(round+i)%len(kinds)]
			a, s := burst(kind)
			accept[kind], start[kind] = append(accept[kind], a...), append(start[kind], s...)
		}
	}
	for _, kind := range kinds {
		a, s := accept[kind], start[kind]
		slices.Sort(a)
		slices.Sort(s)
		t.Logf("[TIMING %d KiB, bursts of %d, %s] n=%d accept p50=%.1f p95=%.1f p99=%.1f ms | start p50=%.1f p95=%.1f p99=%.1f ms",
			size>>10, n, kind, len(a), at(a, 50), at(a, 95), at(a, 99), at(s, 50), at(s, 95), at(s, 99))
	}
}
