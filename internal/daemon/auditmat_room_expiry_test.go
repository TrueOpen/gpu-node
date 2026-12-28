package daemon

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/txclient"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
	"github.com/TrueOpen/wire/auditmaterial"
)

const (
	receiptWaits     = taskv1.ReceiptConfirmationV1_RECEIPT_CONFIRMATION_V1_PENDING
	receiptConfirmed = taskv1.ReceiptConfirmationV1_RECEIPT_CONFIRMATION_V1_CONFIRMED
)

func (k *planeKeeper) set(height uint64, id [32]byte, status taskv1.ReceiptConfirmationV1, due uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.height = height
	if k.billing == nil {
		k.billing = map[[32]byte]*taskv1.QueryTaskBillingAttestationResponse{}
	}
	k.billing[id] = &taskv1.QueryTaskBillingAttestationResponse{TaskId: id[:], ReceiptConfirmation: status, CheckDueHeight: due}
}

// reserveMarked holds room for an order whose receipt this node submitted itself.
func (p *AuditMaterialPlane) reserveMarked(t *testing.T, id [32]byte, bytes int64, expires uint64) {
	t.Helper()
	if err := p.keys.Reserve(id, bytes, expires); err != nil {
		t.Fatal(err)
	}
	if err := p.keys.MarkReceiptMayWait(id); err != nil {
		t.Fatal(err)
	}
}

func roomPlane(t *testing.T, dir string, maxBytes int64) (*AuditMaterialPlane, *planeKeeper) {
	t.Helper()
	keeper := &planeKeeper{height: 100}
	return newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{Keeper: keeper, KeyDir: dir,
		Limits: auditmat.Limits{MaxBytes: maxBytes, MaxTasks: 100}}), keeper
}

func (p *AuditMaterialPlane) wantHeld(t *testing.T, id [32]byte, held bool, when string) {
	t.Helper()
	p.expireRoom(context.Background())
	p.decideWaitingRoom(context.Background())
	if p.keys.HasReservation(id) != held {
		t.Fatalf("%s: reservation held %v, want %v", when, !held, held)
	}
}

// The room of a waiting receipt is kept past the usual blocks, follows its due
// height, survives a restart, and takes the material once the task is sampled,
// in a directory that has no room left.
func TestRoomIsKeptWhileTheReceiptWaits(t *testing.T) {
	const mib = int64(1 << 20)
	dir, id, other := filepath.Join(t.TempDir(), "keys"), [32]byte{1}, [32]byte{2}
	p, keeper := roomPlane(t, dir, 3*mib)
	p.reserveMarked(t, id, 2*mib, 1_100)
	keeper.set(1_101, id, receiptWaits, 9_100)
	p.wantHeld(t, id, true, "waiting")
	if r, _ := p.keys.Reservation(id); r.ExpiresHeight != 10_100 || !r.ReceiptMayWait {
		t.Fatalf("reservation %+v", r)
	}
	// A chain halt moves the due height.
	keeper.set(9_000, id, receiptWaits, 23_500)
	p.wantHeld(t, id, true, "due later")
	keeper.set(23_400, id, receiptWaits, 23_500)
	p.wantHeld(t, id, true, "long after the usual blocks")

	p, keeper = roomPlane(t, dir, 3*mib)
	keeper.set(23_450, id, receiptConfirmed, 0)
	p.wantHeld(t, id, true, "checked")
	if r, _ := p.keys.Reservation(id); r.ExpiresHeight != 24_450 || r.ReceiptMayWait || r.Bytes != 2*mib {
		t.Fatalf("reservation %+v", r)
	}
	if err := p.keys.Reserve(other, 2*mib, 90_000); !errors.Is(err, auditmat.ErrCapacity) {
		t.Fatalf("another order took the room: %v", err)
	}
	key, err := auditmaterial.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.keys.PreparePhase("c", id, "upload", key, make([]byte, 2*mib)); err != nil {
		t.Fatalf("the material found no room: %v", err)
	}
	if p.keys.HasReservation(id) {
		t.Fatal("the material did not take the room")
	}
}

// Checked and not sampled: the room goes back after the usual blocks.
func TestRoomGoesBackAfterTheCheck(t *testing.T) {
	id := [32]byte{1}
	p, keeper := roomPlane(t, "", 1<<30)
	p.reserveMarked(t, id, 1<<20, 1_100)
	keeper.set(1_101, id, receiptWaits, 9_100)
	p.wantHeld(t, id, true, "waiting")
	keeper.set(5_000, id, receiptConfirmed, 0)
	p.wantHeld(t, id, true, "checked")
	keeper.set(6_000, id, receiptConfirmed, 0)
	p.wantHeld(t, id, true, "last block")
	keeper.set(6_001, id, receiptConfirmed, 0)
	p.wantHeld(t, id, false, "not sampled")
}

// A refund without the check ends the wait: nothing can be sampled any more.
func TestRoomGoesBackWithTheRefund(t *testing.T) {
	for _, status := range []taskv1.ReceiptConfirmationV1{
		taskv1.ReceiptConfirmationV1_RECEIPT_CONFIRMATION_V1_NOT_RECEIVED, taskv1.ReceiptConfirmationV1_RECEIPT_CONFIRMATION_V1_LAPSED,
	} {
		id := [32]byte{1}
		p, keeper := roomPlane(t, "", 1<<30)
		p.reserveMarked(t, id, 1<<20, 1_100)
		keeper.set(1_101, id, receiptWaits, 9_100)
		p.wantHeld(t, id, true, "waiting")
		keeper.set(1_200, id, status, 0)
		p.wantHeld(t, id, false, status.String())

		// Refunded before the chain was ever asked, the reservation's height still to come.
		p.reserveMarked(t, id, 1<<20, 9_000)
		p.wantHeld(t, id, false, status.String()+" early")
	}
}

// A receipt this node submitted that never waited, or never came, ends at its
// height; a task that cannot be read keeps its room.
func TestRoomOfAReceiptThatDidNotWaitEndsAtItsHeight(t *testing.T) {
	ordinary, absent := [32]byte{1}, [32]byte{2}
	p, keeper := roomPlane(t, "", 1<<30)
	p.reserveMarked(t, ordinary, 1<<20, 1_100)
	p.reserveMarked(t, absent, 1<<20, 1_100)
	keeper.set(1_100, ordinary, taskv1.ReceiptConfirmationV1_RECEIPT_CONFIRMATION_V1_UNSPECIFIED, 0)
	p.wantHeld(t, ordinary, true, "at its height")
	keeper.set(1_101, ordinary, taskv1.ReceiptConfirmationV1_RECEIPT_CONFIRMATION_V1_UNSPECIFIED, 0)
	keeper.billingErr = errors.New("no route")
	p.wantHeld(t, ordinary, true, "unreadable")
	keeper.billingErr = nil
	p.wantHeld(t, ordinary, false, "past its height")
	if p.keys.HasReservation(absent) {
		t.Fatal("room held for a task without a receipt")
	}
}

// Every other order ends at its height, all of them in one pass and without a query.
func TestRoomOfOtherOrdersEndsAtItsHeight(t *testing.T) {
	keeper := &planeKeeper{height: 100}
	p := newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{Keeper: keeper, Limits: auditmat.Limits{MaxBytes: 1 << 30, MaxTasks: 4 * roomQueriesPerPass}})
	for i := range 2 * roomQueriesPerPass {
		if err := p.keys.Reserve([32]byte{1, byte(i), byte(i >> 8)}, 1<<10, 1_100); err != nil {
			t.Fatal(err)
		}
	}
	keeper.height = 1_100
	p.wantHeld(t, [32]byte{1}, true, "at its height")
	keeper.height = 1_101
	p.wantHeld(t, [32]byte{1}, false, "past its height")
	if n := len(p.keys.Reserved()); n != 0 || keeper.asked != 0 {
		t.Fatalf("%d left, %d queries", n, keeper.asked)
	}
}

// Tasks that cannot be read do not keep the others from being asked about.
func TestRoomQueriesTakeTurns(t *testing.T) {
	p, keeper := roomPlane(t, "", 1<<30)
	for i := range 10 {
		p.reserveMarked(t, [32]byte{byte(i + 1)}, 1<<10, 50)
	}
	keeper.billingErr = errors.New("no route")
	for range 3 {
		p.decideWaitingRoom(context.Background())
	}
	if keeper.asked != 9 || len(p.roomAsked) != 10 {
		t.Fatalf("asked %d", keeper.asked)
	}
	seen := 0
	for _, pass := range p.roomAsked {
		if pass != 0 {
			seen++
		}
	}
	if seen != 9 {
		t.Fatalf("%d tasks had their turn", seen)
	}
}

// markSeenTx reads the mark at the moment the receipt leaves.
type markSeenTx struct {
	fakeRescueTx
	seen func() bool
	at   bool
}

func (m *markSeenTx) Submit(ctx context.Context, r txclient.Request) (txclient.Observation, error) {
	m.at = m.seen()
	return m.fakeRescueTx.Submit(ctx, r)
}

// The mark is on disk before a receipt that may wait is sent, and a receipt
// that cannot wait is not marked.
func TestASelfSubmittedReceiptMarksItsRoomFirst(t *testing.T) {
	for _, c := range []struct {
		name  string
		waits bool
		err   error
		want  bool
	}{{"may wait", true, nil, true}, {"does not wait", false, nil, false}, {"unreadable parameters", false, errors.New("no answer"), true}} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			dir, tx := t.TempDir(), &markSeenTx{}
			x, _, _ := seedDispatchedInferWith(t, func(cfg *DispatcherConfig) {
				cfg.Tx, cfg.ServiceAddress, cfg.ReceiptRescueMarginBlocks = tx, hrCortex, 20
				cfg.Chain = waitingChain{DispatchChainView: cfg.Chain, waits: c.waits, err: c.err}
			})
			keys := openRoomKeys(t, dir, 1<<30)
			room := &AuditMaterialRoom{}
			room.Bind(keys)
			x.d.cfg.AuditMaterial, x.d.cfg.MaterialRoom, x.d.cfg.MaterialReservationGraceBlocks = true, room, 1000
			rec := x.record(t)
			if err := room.Reserve(rec.TaskID, 1<<20, 9000); err != nil {
				t.Fatal(err)
			}
			// What a process started now would read.
			tx.seen = func() bool {
				r, ok := openRoomKeys(t, dir, 1<<30).Reservation([32]byte(rec.TaskID))
				if !ok || r.Bytes != 1<<20 || r.ExpiresHeight != 9000 {
					t.Errorf("reservation %+v %v", r, ok)
				}
				return r.ReceiptMayWait
			}
			if err := (dispatchGate{st: x.st}).ReceiptSigned(ctx, codec.Hash(rec.TicketHash), dpSignedReceipt(t, rec)); err != nil {
				t.Fatal(err)
			}
			x.chain.with(func(f *fakeDispatchChain) { f.height = 140 })
			if err := x.d.Sweep(ctx); err != nil {
				t.Fatal(err)
			}
			if len(tx.requests()) != 1 || tx.at != c.want {
				t.Fatalf("%d sent, marked %v, want %v", len(tx.requests()), tx.at, c.want)
			}
		})
	}
}
