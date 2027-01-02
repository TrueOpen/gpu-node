package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// Output goes to the dispatching Builder before the order's record is on
// chain, because the record takes a few blocks and the user should not wait
// for it. An order whose record never lands is never paid, so the amount of
// output a node hands out ahead of the chain is bounded here.
//
// The bound applies when an order is accepted. An order inside it is delivered
// as it is generated. An order above it is accepted and generated the same
// way, and its output stays local until the chain has recorded it: nothing is
// refused, the user waits for the record instead of for nothing.
//
// Two amounts are compared with the bound, each per Builder and over all
// Builders:
//
//   - pending: orders being delivered ahead of a record that may still land;
//   - missed: delivered orders whose record did not land by the deadline.
//
// Either of two conditions is enough. One is a small fixed start, so that a node
// with no income yet serves its first orders normally: a number of text orders,
// and for image, video and speech orders, whose prices lie far apart, a sum of
// their values (unrecordedOrderOf). Neither kind takes from the other's start. The other condition is
// a share of what settled for this node in the last 24 hours (a busy Builder is
// bounded by the business it brings); there is one such share, and the orders of
// both kinds together have to be within it.
//
// A media order worth more than the start is never within it and has the share alone.
// It waits for its record like any order above the bound. That costs the user
// nothing as a rule: the dear orders are the videos, which take tens of seconds to
// generate, and a record takes a few blocks.
const (
	// unrecordedStartText is the start of text orders per Builder, and
	// unrecordedStartTextAll over all Builders.
	unrecordedStartText    = 16
	unrecordedStartTextAll = 32
	// The start of image, video and speech orders in atomic units of the fee
	// denom, 0.02 and 0.04 USDC (UnrecordedLimits).
	defaultUnrecordedMediaAmount    = 20_000
	defaultUnrecordedMediaAmountAll = 40_000
	// defaultUnrecordedIncomeBPS is the share of the last 24 hours' settled income.
	defaultUnrecordedIncomeBPS = 100
	// unrecordedTextUnits and unrecordedMediaUnits tell the two kinds apart in the
	// stored state.
	unrecordedTextUnits  = 1
	unrecordedMediaUnits = 8
	// A missed record is forgiven, oldest first, after this many consecutive
	// records on time from the same Builder, once what settled for this node
	// through that Builder meanwhile is this many times the missed order's value
	// (many small orders do not make up for a large one). A text order is also
	// forgiven after this long; a media order is forgiven by records and income
	// alone.
	unrecordedForgiveStreak = 20
	unrecordedForgiveIncome = 10
	unrecordedForgiveEvery  = 24 * time.Hour
	unrecordedWindow        = 24 * time.Hour
	unrecordedBucket        = time.Hour
	unrecordedMaxMissed     = 4096
)

// unrecordedHoldReason is the pause reason of an order above the bound.
const unrecordedHoldReason = "delivery waits for the order's record on chain: too much is already delivered ahead of its record"

const eventTaskSettled = "task.v1.EventTaskSettled"

// UnrecordedLimits are the amounts of the bound that an operator can set; zero is
// the default.
type UnrecordedLimits struct {
	// MediaAmount and MediaAmountAll are the start of image, video and speech
	// orders per Builder and over all Builders, by value in atomic units.
	MediaAmount, MediaAmountAll uint64
	// IncomeBPS is the share of the last 24 hours' settled income.
	IncomeBPS uint64
}

func (u UnrecordedLimits) withDefaults() UnrecordedLimits {
	if u.MediaAmount == 0 {
		u.MediaAmount = defaultUnrecordedMediaAmount
	}
	if u.MediaAmountAll == 0 {
		u.MediaAmountAll = defaultUnrecordedMediaAmountAll
	}
	if u.IncomeBPS == 0 {
		u.IncomeBPS = defaultUnrecordedIncomeBPS
	}
	return u
}

var unrecordedStateKey = []byte("dispatch-unrecorded/v1")

type unrecordedOrder struct {
	Ticket  string `json:"ticket"`
	Builder string `json:"builder,omitempty"`
	Units   int    `json:"units"`
	Amount  uint64 `json:"amount"`
	AtUnix  int64  `json:"at"`
}

func (o unrecordedOrder) text() bool { return o.Units == unrecordedTextUnits }

type incomeBucket struct {
	StartUnix int64  `json:"start"`
	Amount    uint64 `json:"amount"`
}

type unrecordedBuilder struct {
	Missed []unrecordedOrder `json:"missed,omitempty"`
	Streak int               `json:"streak,omitempty"`
	// Earned is what settled through this Builder since Streak started.
	Earned uint64 `json:"earned,omitempty"`
	// ForgivenUnix is when the last missed text order was forgiven by time, or
	// when one was added while none was missed.
	ForgivenUnix int64          `json:"forgiven,omitempty"`
	Income       []incomeBucket `json:"income,omitempty"`
}

type unrecordedState struct {
	Builders map[string]*unrecordedBuilder `json:"builders"`
	// LastIncome is the position of the last settlement counted, so that a
	// page of events read again after a restart is not counted twice.
	LastIncome chainclient.EventPosition `json:"last_income"`
}

// unrecordedLimit decides which accepted orders are delivered before their
// record. All methods are safe on a nil receiver (the bound is off).
type unrecordedLimit struct {
	limits  UnrecordedLimits
	mu      sync.Mutex
	st      *store.Store
	now     func() time.Time
	log     *slog.Logger
	state   unrecordedState
	pending map[layout.StoredHash]unrecordedOrder
}

func openUnrecordedLimit(ctx context.Context, st *store.Store, now func() time.Time, log *slog.Logger, limits UnrecordedLimits) (*unrecordedLimit, error) {
	l := &unrecordedLimit{limits: limits.withDefaults(), st: st, now: now, log: log, pending: map[layout.StoredHash]unrecordedOrder{}}
	raw, err := st.GetRaw(ctx, unrecordedStateKey)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return nil, fmt.Errorf("read the unrecorded delivery state: %w", err)
	default:
		if err := json.Unmarshal(raw, &l.state); err != nil {
			return nil, fmt.Errorf("decode the unrecorded delivery state: %w", err)
		}
	}
	if l.state.Builders == nil {
		l.state.Builders = map[string]*unrecordedBuilder{}
	}
	recs, err := layout.AwaitingRecordDispatches(ctx, st)
	if err != nil {
		return nil, err
	}
	for _, rec := range recs {
		if rec.DeliverAfterRecord || (rec.State != layout.DispatchAccepted && rec.State != layout.DispatchPendingClaim) {
			continue
		}
		o, err := unrecordedOrderOf(rec)
		if err != nil {
			log.Warn("an accepted order is not counted against the unrecorded delivery bound", "ticket", rec.TicketHash.String(), "error", err)
			continue
		}
		l.pending[rec.TicketHash] = o
	}
	return l, nil
}

// unrecordedOrderOf values an order at its max_fee or at its price for all the
// work it allows, whichever is more.
func unrecordedOrderOf(rec layout.DispatchRecord) (unrecordedOrder, error) {
	so := &taskv1.SignedOrderV2{}
	if err := proto.Unmarshal(rec.SignedOrder, so); err != nil {
		return unrecordedOrder{}, fmt.Errorf("stored order: %w", err)
	}
	o := so.GetOrder()
	fee, ok := new(big.Int).SetString(o.GetMaxFee().GetAtomicUnits(), 10)
	if !ok || !fee.IsUint64() {
		return unrecordedOrder{}, fmt.Errorf("max_fee %q is not an amount", o.GetMaxFee().GetAtomicUnits())
	}
	price, ok := new(big.Int).SetString(o.GetPriceBid().GetAtomicUnits(), 10)
	if !ok || !price.IsUint64() {
		return unrecordedOrder{}, fmt.Errorf("price_bid %q is not an amount", o.GetPriceBid().GetAtomicUnits())
	}
	work := o.GetGenerationParams().GetMaxOutputTokens()
	if work == 0 {
		return unrecordedOrder{}, errors.New("max_output_tokens is not set")
	}
	amount := price.Mul(price, new(big.Int).SetUint64(work))
	amount.Add(amount, big.NewInt(999_999)).Quo(amount, big.NewInt(1_000_000))
	if fee.Cmp(amount) > 0 {
		amount = fee
	}
	if !amount.IsUint64() {
		return unrecordedOrder{}, errors.New("price_bid times max_output_tokens is not an amount")
	}
	units := unrecordedMediaUnits
	switch o.GetTaskType() {
	case sharedv1.TaskType_TASK_TYPE_TEXT_GENERATION, sharedv1.TaskType_TASK_TYPE_CHAT:
		units = unrecordedTextUnits
	}
	return unrecordedOrder{Ticket: rec.TicketHash.String(), Builder: rec.Builder, Units: units, Amount: amount.Uint64()}, nil
}

// admit counts the order as delivered ahead of its record and returns true, or
// returns false when it is above the bound and must wait for the record.
func (l *unrecordedLimit) admit(rec layout.DispatchRecord) bool {
	if l == nil {
		return true
	}
	o, err := unrecordedOrderOf(rec)
	if err != nil {
		l.log.Warn("delivery waits for the record: the order's value is unreadable", "ticket", rec.TicketHash.String(), "error", err)
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.pending[rec.TicketHash]; ok {
		return true
	}
	now := l.now()
	since := now.Add(-unrecordedWindow).Unix()
	var own, all exposure
	own.add(o)
	all.add(o)
	for _, p := range l.pending {
		all.add(p)
		if p.Builder == rec.Builder {
			own.add(p)
		}
	}
	var ownIncome, allIncome uint64
	for name, b := range l.state.Builders {
		l.forgiveByTime(b, now)
		income := b.income(now)
		allIncome = hrAddSat(allIncome, income)
		if name == rec.Builder {
			ownIncome = income
		}
		for _, m := range b.Missed {
			// Over all Builders only the last 24 hours count: an old miss of
			// one Builder must not hold back the others.
			if m.AtUnix >= since {
				all.add(m)
			}
			if name == rec.Builder {
				own.add(m)
			}
		}
	}
	if !own.within(o, unrecordedStartText, l.limits.MediaAmount, ownIncome, l.limits.IncomeBPS) ||
		!all.within(o, unrecordedStartTextAll, l.limits.MediaAmountAll, allIncome, l.limits.IncomeBPS) {
		return false
	}
	l.pending[rec.TicketHash] = o
	return true
}

// exposure is what is out ahead of its record: text orders by number, media orders
// by value, and both by value.
type exposure struct {
	texts         int
	media, amount uint64
}

func (e *exposure) add(o unrecordedOrder) {
	if o.text() {
		e.texts++
	} else {
		e.media = hrAddSat(e.media, o.Amount)
	}
	e.amount = hrAddSat(e.amount, o.Amount)
}

// within reports whether e, which has o in it, is within the start of o's kind or
// within the share of income.
func (e exposure) within(o unrecordedOrder, startText int, startMedia, income, bps uint64) bool {
	if o.text() && e.texts <= startText || !o.text() && e.media <= startMedia {
		return true
	}
	return e.amount <= income/10_000*bps+income%10_000*bps/10_000
}

// recorded settles a ticket whose record is on chain.
func (l *unrecordedLimit) recorded(ctx context.Context, rec layout.DispatchRecord) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.pending, rec.TicketHash)
	b := l.state.Builders[rec.Builder]
	if b == nil || len(b.Missed) == 0 {
		return
	}
	// A record that landed after it was counted as missed is not missed.
	ticket := rec.TicketHash.String()
	if i := slices.IndexFunc(b.Missed, func(m unrecordedOrder) bool { return m.Ticket == ticket }); i >= 0 {
		b.Missed = slices.Delete(b.Missed, i, i+1)
	} else {
		b.Streak++
		b.forgiveByRecords()
	}
	l.save(ctx)
}

// missed settles a ticket whose record did not land. Only an order that was
// delivered ahead of its record counts.
func (l *unrecordedLimit) missed(ctx context.Context, rec layout.DispatchRecord) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	o, ok := l.pending[rec.TicketHash]
	if !ok {
		return
	}
	delete(l.pending, rec.TicketHash)
	b := l.builder(rec.Builder)
	now := l.now()
	if slices.ContainsFunc(b.Missed, func(m unrecordedOrder) bool { return m.Ticket == o.Ticket }) {
		return // counted before a restart
	}
	o.Builder, o.AtUnix = "", now.Unix()
	if o.text() && !slices.ContainsFunc(b.Missed, unrecordedOrder.text) {
		b.ForgivenUnix = now.Unix()
	}
	b.Missed, b.Streak, b.Earned = append(b.Missed, o), 0, 0
	if n := len(b.Missed) - unrecordedMaxMissed; n > 0 {
		b.Missed = b.Missed[n:]
	}
	l.log.Warn("an order delivered ahead of its record was not recorded", "alert", "dispatch_unrecorded_delivery",
		"builder", rec.Builder, "ticket", rec.TicketHash.String(), "missed", len(b.Missed))
	l.save(ctx)
}

// drop forgets a ticket that ended for a reason of this node's own.
func (l *unrecordedLimit) drop(ticket layout.StoredHash) {
	if l == nil {
		return
	}
	l.mu.Lock()
	delete(l.pending, ticket)
	l.mu.Unlock()
}

// settled adds income that arrived with one settlement event.
func (l *unrecordedLimit) settled(ctx context.Context, builder string, at chainclient.EventPosition, amount uint64) {
	if l == nil || amount == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !positionAfter(at, l.state.LastIncome) {
		return
	}
	l.state.LastIncome = at
	b, now := l.builder(builder), l.now()
	b.income(now) // drops the buckets that are out of the window
	start := now.Truncate(unrecordedBucket).Unix()
	if n := len(b.Income); n > 0 && b.Income[n-1].StartUnix == start {
		b.Income[n-1].Amount = hrAddSat(b.Income[n-1].Amount, amount)
	} else {
		b.Income = append(b.Income, incomeBucket{StartUnix: start, Amount: amount})
	}
	if len(b.Missed) > 0 {
		b.Earned = hrAddSat(b.Earned, amount)
		b.forgiveByRecords()
	}
	l.save(ctx)
}

func positionAfter(a, b chainclient.EventPosition) bool {
	switch {
	case a.Height != b.Height:
		return a.Height > b.Height
	case a.TxIndex != b.TxIndex:
		return a.TxIndex > b.TxIndex
	case a.MsgIndex != b.MsgIndex:
		return a.MsgIndex > b.MsgIndex
	}
	return a.EventIndex > b.EventIndex
}

func (l *unrecordedLimit) builder(name string) *unrecordedBuilder {
	b := l.state.Builders[name]
	if b == nil {
		b = &unrecordedBuilder{}
		l.state.Builders[name] = b
	}
	return b
}

// forgiveByRecords forgives the oldest missed record when both the records on
// time and the income since the last change are enough.
func (b *unrecordedBuilder) forgiveByRecords() {
	if len(b.Missed) == 0 || b.Streak < unrecordedForgiveStreak || b.Earned/unrecordedForgiveIncome < b.Missed[0].Amount {
		return
	}
	b.Streak, b.Earned, b.Missed = 0, 0, b.Missed[1:]
}

func (l *unrecordedLimit) forgiveByTime(b *unrecordedBuilder, now time.Time) {
	for now.Sub(time.Unix(b.ForgivenUnix, 0)) >= unrecordedForgiveEvery {
		i := slices.IndexFunc(b.Missed, unrecordedOrder.text)
		if i < 0 {
			return
		}
		b.Missed = slices.Delete(b.Missed, i, i+1)
		b.ForgivenUnix += int64(unrecordedForgiveEvery / time.Second)
	}
}

func (b *unrecordedBuilder) income(now time.Time) uint64 {
	since := now.Add(-unrecordedWindow).Unix()
	b.Income = slices.DeleteFunc(b.Income, func(x incomeBucket) bool { return x.StartUnix < since })
	var sum uint64
	for _, x := range b.Income {
		sum = hrAddSat(sum, x.Amount)
	}
	return sum
}

// save keeps the state. A failed write only loses history: the bound in this
// process is unchanged, and no order is refused for it.
func (l *unrecordedLimit) save(ctx context.Context) {
	raw, err := json.Marshal(l.state)
	if err == nil {
		err = l.st.PutRaw(ctx, unrecordedStateKey, raw)
	}
	if err != nil {
		l.log.Error("the unrecorded delivery state was not saved", "error", err)
	}
}

// ObserveSettled counts what a settlement pays this Worker for inference. It
// never fails the event page: income that cannot be read is not counted, which
// only keeps the bound lower.
func (d *Dispatcher) ObserveSettled(ctx context.Context, event chainclient.KeeperEvent) error {
	if d.unrecorded == nil || event.RawType != eventTaskSettled {
		return nil
	}
	amount, err := workerIncome(event.Attributes["items"], d.cfg.Operator)
	if err != nil {
		d.cfg.Logger.Warn("settled income is not counted", "position", event.Position.String(), "error", err)
		return nil
	}
	if amount == 0 {
		return nil
	}
	taskID, ok := eventTaskID(event)
	if !ok {
		return nil
	}
	recs, err := layout.DispatchRecordsForTask(ctx, d.cfg.Store, layout.StoredHash(taskID))
	if err != nil || len(recs) == 0 {
		return nil // no longer kept: the Builder that brought it is unknown
	}
	for _, rec := range recs {
		if rec.State == layout.DispatchRecorded {
			d.unrecorded.settled(ctx, rec.Builder, event.Position, amount)
			return nil
		}
	}
	return nil
}

func workerIncome(items, operator string) (uint64, error) {
	if items == "" {
		return 0, nil
	}
	var list []struct {
		Kind        string `json:"kind"`
		Beneficiary string `json:"beneficiary"`
		Amount      struct {
			AtomicUnits string `json:"atomic_units"`
		} `json:"amount"`
	}
	if err := json.Unmarshal([]byte(items), &list); err != nil {
		return 0, fmt.Errorf("settlement items: %w", err)
	}
	var sum uint64
	for _, it := range list {
		if it.Beneficiary != operator || it.Kind != taskv1.SettlementItemKindV1_SETTLEMENT_ITEM_KIND_V1_WORKER_INFERENCE.String() {
			continue
		}
		v, ok := new(big.Int).SetString(it.Amount.AtomicUnits, 10)
		if !ok || !v.IsUint64() {
			return 0, fmt.Errorf("settlement amount %q", it.Amount.AtomicUnits)
		}
		sum = hrAddSat(sum, v.Uint64())
	}
	return sum, nil
}
