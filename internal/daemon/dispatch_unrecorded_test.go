package daemon

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type unrecordedHarness struct {
	t   *testing.T
	st  *store.Store
	now time.Time
	l   *unrecordedLimit
	n   uint64

	limits UnrecordedLimits
}

func newUnrecordedHarness(t *testing.T) *unrecordedHarness {
	t.Helper()
	st, err := store.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	h := &unrecordedHarness{t: t, st: st, now: time.Unix(1_000_000_000, 0)}
	h.reopen()
	return h
}

func (h *unrecordedHarness) reopen() {
	h.t.Helper()
	l, err := openUnrecordedLimit(context.Background(), h.st, func() time.Time { return h.now }, slog.New(slog.DiscardHandler), h.limits)
	if err != nil {
		h.t.Fatal(err)
	}
	h.l = l
}

// order is one whose price is its max_fee.
func (h *unrecordedHarness) order(builder string, kind sharedv1.TaskType, fee uint64) layout.DispatchRecord {
	return h.priced(builder, kind, fee, fee)
}

func (h *unrecordedHarness) priced(builder string, kind sharedv1.TaskType, fee, price uint64) layout.DispatchRecord {
	h.t.Helper()
	raw, err := proto.Marshal(&taskv1.SignedOrderV2{Order: &taskv1.TaskOrderV3{TaskType: kind, MaxFee: &sharedv1.Amount{AtomicUnits: fmt.Sprint(fee)},
		PriceBid: &sharedv1.Amount{AtomicUnits: fmt.Sprint(price)}, GenerationParams: &taskv1.GenerationParamsV1{MaxOutputTokens: 1_000_000}}})
	if err != nil {
		h.t.Fatal(err)
	}
	h.n++
	rec := layout.DispatchRecord{Builder: builder, SignedOrder: raw}
	binary.BigEndian.PutUint64(rec.TicketHash[:], h.n)
	return rec
}

const (
	unrecText  = sharedv1.TaskType_TASK_TYPE_CHAT
	unrecImage = sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION
	unrecVideo = sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION
)

// admitted offers n orders and returns those delivered ahead of the record.
func (h *unrecordedHarness) admitted(builder string, kind sharedv1.TaskType, fee uint64, n int) (out []layout.DispatchRecord) {
	h.t.Helper()
	for range n {
		if rec := h.order(builder, kind, fee); h.l.admit(rec) {
			out = append(out, rec)
		}
	}
	return out
}

func (h *unrecordedHarness) income(builder string, amount uint64) {
	h.n++
	h.l.settled(context.Background(), builder, chainclient.EventPosition{Height: h.n}, amount)
}

// The start: text orders by number, media orders by value.
func TestUnrecordedStartCountsTextAndValuesMedia(t *testing.T) {
	for _, c := range []struct {
		name       string
		kind       sharedv1.TaskType
		fee        uint64
		own, total int // delivered ahead of the record for one Builder and for four
	}{
		{"text", unrecText, 1000, 16, 32},
		{"dear text", unrecText, 1_000_000, 16, 32},
		{"image", unrecImage, 2_500, 8, 16},
		{"image at a third of the amount and one unit", unrecImage, 6_667, 2, 5},
		{"video of 480p", unrecVideo, 19_000, 1, 2},
		{"the whole amount", unrecVideo, 20_000, 1, 2},
		{"one unit above the amount", unrecVideo, 20_001, 0, 0},
		{"video of 720p", unrecVideo, 45_000, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newUnrecordedHarness(t)
			own := len(h.admitted("a", c.kind, c.fee, 40))
			total := own
			for _, b := range []string{"b", "c", "d"} {
				total += len(h.admitted(b, c.kind, c.fee, 40))
			}
			if own != c.own || total != c.total {
				t.Fatalf("%d for one Builder and %d for four, want %d and %d", own, total, c.own, c.total)
			}
		})
	}
}

// An order counts with its max_fee or its price, whichever is more, against the start
// and against the share of income, whatever its kind.
func TestUnrecordedValueIsThePriceOrTheMaxFee(t *testing.T) {
	ahead := func(h *unrecordedHarness, kind sharedv1.TaskType, fee, price uint64) (n int) {
		for range 100 {
			if h.l.admit(h.priced("a", kind, fee, price)) {
				n++
			}
		}
		return n
	}
	for _, c := range []struct {
		kind               sharedv1.TaskType
		fee, price, income uint64
		want               int
	}{
		{unrecImage, 2_500, 2_500, 0, 8},
		{unrecImage, 2_600, 2_500, 0, 7},
		{unrecImage, 1, 2_500, 0, 8},
		{unrecVideo, 1, 45_000, 0, 0},
		{unrecVideo, 45_000, 1, 0, 0},
		{unrecVideo, 1, 45_000, 10_000_000, 2},
		{unrecText, 1, 4_000, 10_000_000, 25},
		{unrecText, 1, 4_000, 0, 16},
	} {
		h := newUnrecordedHarness(t)
		h.income("a", c.income)
		if got := ahead(h, c.kind, c.fee, c.price); got != c.want {
			t.Errorf("type %v, max_fee %d, price %d, income %d: %d ahead of the record, want %d", c.kind, c.fee, c.price, c.income, got, c.want)
		}
	}
	// An order that states no amount of work has no value to count: it waits.
	h := newUnrecordedHarness(t)
	raw, err := proto.Marshal(&taskv1.SignedOrderV2{Order: &taskv1.TaskOrderV3{TaskType: unrecText, MaxFee: &sharedv1.Amount{AtomicUnits: "5"}, PriceBid: &sharedv1.Amount{AtomicUnits: "5"}}})
	if err != nil {
		t.Fatal(err)
	}
	if h.l.admit(layout.DispatchRecord{Builder: "a", TicketHash: layout.StoredHash{1}, SignedOrder: raw}) {
		t.Error("an order without max_output_tokens went ahead of its record")
	}
}

// Neither kind takes from the other's start, and the amounts can be set.
func TestUnrecordedKindsHaveTheirOwnStart(t *testing.T) {
	h := newUnrecordedHarness(t)
	if text, media := len(h.admitted("a", unrecText, 1_000_000, 40)), len(h.admitted("a", unrecImage, 2_500, 40)); text != 16 || media != 8 {
		t.Fatalf("%d text and %d image orders, want 16 and 8", text, media)
	}
	h.limits = UnrecordedLimits{MediaAmount: 5_000, MediaAmountAll: 7_500, IncomeBPS: 1_000}
	h.l.pending = nil
	h.reopen()
	if a, b := len(h.admitted("a", unrecImage, 2_500, 40)), len(h.admitted("b", unrecImage, 2_500, 40)); a != 2 || b != 1 {
		t.Fatalf("with set amounts %d and %d, want 2 and 1", a, b)
	}
	h.income("c", 1_000_000)
	if got := len(h.admitted("c", unrecImage, 50_000, 5)); got != 1 {
		t.Fatalf("with a tenth of the income %d, want 1", got) // 100,000 in all less the 7,500 that are out
	}
}

// A dear order goes ahead of its record on the share of income, and that share is
// one for both kinds.
func TestUnrecordedDearMediaNeedsIncome(t *testing.T) {
	h := newUnrecordedHarness(t)
	h.income("a", 10_000_000)
	if got := len(h.admitted("a", unrecVideo, 45_000, 5)); got != 2 {
		t.Fatalf("on 10 USDC a day %d, want 2", got)
	}
	h = newUnrecordedHarness(t)
	h.income("a", 10_000_000)
	h.admitted("a", unrecText, 4_000, 16) // within their start
	if got := len(h.admitted("a", unrecVideo, 45_000, 5)); got != 0 {
		t.Fatalf("the share of income is one for both kinds: %d video orders beside the text orders, want 0", got)
	}
}

// A missed media order does not come back with time. Records on time and the
// income for its value forgive it.
func TestUnrecordedMissedMediaIsNotForgivenByTime(t *testing.T) {
	ctx := context.Background()
	h := newUnrecordedHarness(t)
	for _, rec := range h.admitted("a", unrecImage, 2_500, 8) {
		h.l.missed(ctx, rec)
	}
	text := h.admitted("a", unrecText, 1_000, 2)
	for _, rec := range text {
		h.l.missed(ctx, rec)
	}
	h.now = h.now.Add(30 * 24 * time.Hour)
	h.reopen()
	if got := len(h.admitted("a", unrecImage, 2_500, 1)); got != 0 {
		t.Fatal("a missed media order was forgiven by time")
	}
	if left := h.l.state.Builders["a"].Missed; len(left) != 8 || slices.ContainsFunc(left, unrecordedOrder.text) {
		t.Fatalf("left after a month: %+v; want the media orders alone", left)
	}
	for range unrecordedForgiveStreak {
		h.l.recorded(ctx, h.order("a", unrecImage, 2_500))
	}
	h.income("a", 25_000)
	if got := len(h.admitted("a", unrecImage, 2_500, 3)); got != 1 {
		t.Fatalf("after one streak with its income %d, want 1", got)
	}
	// Another Builder is not held back by it the day after.
	if got := len(h.admitted("b", unrecImage, 2_500, 20)); got != 8 {
		t.Fatalf("another Builder has %d, want 8", got)
	}
}

func TestUnrecordedOnTimeRecordsNeverHoldABusyBuilder(t *testing.T) {
	ctx := context.Background()
	h := newUnrecordedHarness(t)
	for i := range 500 {
		recs := h.admitted("a", unrecText, 1000, 10)
		if len(recs) != 10 {
			t.Fatalf("round %d: %d of 10 delivered at once", i, len(recs))
		}
		for _, rec := range recs {
			h.l.recorded(ctx, rec)
		}
	}
	// 1% of the settled income: 200 orders of 1000 in flight.
	h.income("a", 20_000_000)
	if got := len(h.admitted("a", unrecText, 1000, 300)); got != 200 {
		t.Fatalf("in flight on income = %d", got)
	}
	h.now = h.now.Add(26 * time.Hour)
	if got := len(h.admitted("a", unrecText, 1000, 1)); got != 0 {
		t.Fatal("income older than 24 hours still counts")
	}
}

func TestUnrecordedMissesAreForgivenByRecordsAndByTime(t *testing.T) {
	ctx := context.Background()
	h := newUnrecordedHarness(t)
	for _, rec := range h.admitted("a", unrecText, 1000, 16) {
		h.l.missed(ctx, rec)
	}
	h.reopen() // the misses survive a restart
	if got := len(h.admitted("a", unrecText, 1000, 1)); got != 0 {
		t.Fatal("a Builder at the bound still gets output ahead of the record")
	}
	// Orders that waited for their record count as on time.
	for range unrecordedForgiveStreak {
		h.l.recorded(ctx, h.order("a", unrecText, 1000))
	}
	h.income("a", 10_000)
	recs := h.admitted("a", unrecText, 1000, 2)
	if len(recs) != 1 {
		t.Fatalf("after one streak: %d", len(recs))
	}
	h.l.recorded(ctx, recs[0])
	h.now = h.now.Add(3 * 24 * time.Hour)
	if got := len(h.admitted("a", unrecText, 1000, 10)); got != 4 {
		t.Fatalf("after three more days: %d", got)
	}
}

// Records on time forgive a missed order only together with the income that
// makes up for its value, in whichever order the two arrive.
func TestUnrecordedForgivenessNeedsIncomeForTheOrdersValue(t *testing.T) {
	ctx := context.Background()
	h := newUnrecordedHarness(t)
	h.l.missed(ctx, h.admitted("a", unrecText, 1_000_000, 1)[0])
	left := func() int { return len(h.l.state.Builders["a"].Missed) }
	for range 5 * unrecordedForgiveStreak { // small orders
		h.l.recorded(ctx, h.order("a", unrecText, 10))
		h.income("a", 10)
	}
	if left() != 1 {
		t.Fatal("small orders forgave a large one")
	}
	h.reopen() // what was earned survives a restart
	h.income("a", 10_000_000-1000-1)
	h.income("b", 10_000_000) // another Builder's income does not count
	if left() != 1 {
		t.Fatal("forgiven below the income asked for")
	}
	h.income("a", 1)
	if left() != 0 {
		t.Fatal("not forgiven with both conditions met")
	}
	// Another miss starts both over.
	h.l.missed(ctx, h.admitted("a", unrecText, 100, 1)[0])
	h.income("a", 5000)
	for range unrecordedForgiveStreak - 1 {
		h.l.recorded(ctx, h.order("a", unrecText, 100))
	}
	h.l.missed(ctx, h.admitted("a", unrecText, 100, 1)[0])
	h.l.recorded(ctx, h.order("a", unrecText, 100))
	if left() != 2 {
		t.Fatalf("missed = %d", left())
	}
}

// One Builder's old misses must not hold back the others.
func TestUnrecordedOldMissesDoNotHoldOtherBuilders(t *testing.T) {
	ctx := context.Background()
	h := newUnrecordedHarness(t)
	for _, b := range []string{"a", "b"} {
		for _, rec := range h.admitted(b, unrecText, 1000, 16) {
			h.l.missed(ctx, rec)
		}
	}
	if got := len(h.admitted("c", unrecText, 1000, 1)); got != 0 {
		t.Fatal("the bound over all Builders does not apply")
	}
	h.now = h.now.Add(25 * time.Hour)
	if got := len(h.admitted("c", unrecText, 1000, 20)); got != 16 {
		t.Fatalf("a day later an uninvolved Builder has %d", got)
	}
	if got := len(h.admitted("a", unrecText, 1000, 20)); got != 1 {
		t.Fatalf("the Builder's own misses clear one a day: %d", got)
	}
}

func TestUnrecordedStateIsCountedOnce(t *testing.T) {
	ctx := context.Background()
	h := newUnrecordedHarness(t)
	rec := h.admitted("a", unrecText, 1000, 1)[0]
	if !h.l.admit(rec) || len(h.l.pending) != 1 {
		t.Fatal("a redelivered order is counted twice")
	}
	h.l.missed(ctx, rec)
	h.l.missed(ctx, rec)
	h.l.pending[rec.TicketHash] = unrecordedOrder{Ticket: rec.TicketHash.String(), Units: 1} // rebuilt by a restart
	h.l.missed(ctx, rec)
	if n := len(h.l.state.Builders["a"].Missed); n != 1 {
		t.Fatalf("missed = %d", n)
	}
	h.l.recorded(ctx, rec) // it landed after all
	if n := len(h.l.state.Builders["a"].Missed); n != 0 {
		t.Fatalf("missed after a late record = %d", n)
	}
	at := chainclient.EventPosition{Height: 9, TxIndex: 1}
	h.l.settled(ctx, "a", at, 7)
	h.reopen()
	h.l.settled(ctx, "a", at, 7)
	if got := h.l.state.Builders["a"].income(h.now); got != 7 {
		t.Fatalf("income = %d", got)
	}
}

func TestWorkerIncomeCountsOnlyThisWorkersInference(t *testing.T) {
	items := `[{"kind":"SETTLEMENT_ITEM_KIND_V1_WORKER_INFERENCE","beneficiary":"me","amount":{"atomic_units":"700"},"held_for_batch":true},
		{"kind":"SETTLEMENT_ITEM_KIND_V1_VERIFIER_FEE","beneficiary":"me","amount":{"atomic_units":"5"}},
		{"kind":"SETTLEMENT_ITEM_KIND_V1_WORKER_INFERENCE","beneficiary":"other","amount":{"atomic_units":"9"}}]`
	if got, err := workerIncome(items, "me"); err != nil || got != 700 {
		t.Fatalf("income = %d, %v", got, err)
	}
	if _, err := workerIncome(`{`, "me"); err == nil {
		t.Fatal("unreadable items are not an amount")
	}
}

// An order above the bound is accepted, waits for its record and is then
// delivered; the decision survives a restart.
func TestAcceptAboveTheUnrecordedBoundWaitsForTheRecord(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, nil)
	for i := range unrecordedStartText {
		x.d.unrecorded.pending[layout.StoredHash{0xee, byte(i)}] = unrecordedOrder{Builder: hrBuilderA, Units: 1, Amount: 1000}
	}
	rec := x.committed(t)
	if rec.State != layout.DispatchAccepted || !rec.DeliverAfterRecord {
		t.Fatalf("state %s, deliver_after_record %v", rec.State, rec.DeliverAfterRecord)
	}
	x.open()
	gate := dispatchGate{st: x.st}
	if s, err := gate.DeliveryState(ctx, codec.Hash(rec.TicketHash)); err != nil || !s.Paused {
		t.Fatalf("delivery state = %+v, %v", s, err)
	}
	if n := len(x.d.unrecorded.pending); n != 0 {
		t.Fatalf("an order that waits is not output ahead of a record: %d", n)
	}
	x.chainRecords(t, x.fx.ticketHash(), hrCortex, 200, 230)
	if err := x.d.ObserveDispatchRecorded(ctx, x.fact(200, 230)); err != nil {
		t.Fatal(err)
	}
	if s, err := gate.DeliveryState(ctx, codec.Hash(rec.TicketHash)); err != nil || s.Paused || s.InferDeadlineHeight != 230 {
		t.Fatalf("delivery state after the record = %+v, %v", s, err)
	}
}

func TestDeadlineWithoutARecordCountsAsMissed(t *testing.T) {
	x, _ := claimHarness(t)
	rec := x.committed(t)
	if rec.DeliverAfterRecord || len(x.d.unrecorded.pending) != 1 {
		t.Fatal("the first order of a Builder is delivered as it is generated")
	}
	x.open() // counted again from the store
	x.atHeight(t, rec.ClaimFromHeight)
	if b := x.d.unrecorded.state.Builders[hrBuilderA]; b == nil || len(b.Missed) != 1 || b.Missed[0].Amount != 1000 || len(x.d.unrecorded.pending) != 0 {
		t.Fatalf("missed = %+v", b)
	}
}

// A ticket the chain itself refused to this node is not the Builder's miss.
func TestIneligibleWinnerIsNotAMiss(t *testing.T) {
	x, _ := claimHarness(t)
	rec := x.committed(t)
	x.chain.with(func(f *fakeDispatchChain) {
		f.ineligible = map[[32]byte]chainclient.DispatchWinnerIneligibleSnapshot{rec.TicketHash: {Reason: taskv1.DispatchWinnerIneligibleReasonV1_DISPATCH_WINNER_INELIGIBLE_REASON_V1_BOND_INSUFFICIENT, RejectedHeight: 1}}
	})
	x.atHeight(t, rec.ClaimFromHeight)
	if b := x.d.unrecorded.state.Builders[hrBuilderA]; b != nil && len(b.Missed) != 0 {
		t.Fatalf("missed = %+v", b)
	}
	if len(x.d.unrecorded.pending) != 0 {
		t.Fatal("the released ticket is still counted")
	}
}
