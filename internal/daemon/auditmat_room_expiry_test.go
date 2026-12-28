package daemon

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/TrueOpen/cortex/internal/auditmat"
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

func roomPlane(t *testing.T, dir string, maxBytes int64) (*AuditMaterialPlane, *planeKeeper) {
	t.Helper()
	keeper := &planeKeeper{height: 100}
	return newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{Keeper: keeper, KeyDir: dir,
		Limits: auditmat.Limits{MaxBytes: maxBytes, MaxTasks: 100}}), keeper
}

func (p *AuditMaterialPlane) wantHeld(t *testing.T, id [32]byte, held bool, when string) {
	t.Helper()
	p.expireRoom(context.Background())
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
	if err := p.keys.Reserve(id, 2*mib, 1_100); err != nil {
		t.Fatal(err)
	}
	p.expireRoom(context.Background())
	if keeper.asked != 0 {
		t.Fatal("asked before the reservation ends")
	}
	keeper.set(1_101, id, receiptWaits, 9_100)
	p.wantHeld(t, id, true, "waiting")
	if r, _ := p.keys.Reservation(id); r.ExpiresHeight != 10_100 || !r.ReceiptWaits {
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
	if r, _ := p.keys.Reservation(id); r.ExpiresHeight != 24_450 || !r.ReceiptChecked || r.ReceiptWaits || r.Bytes != 2*mib {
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
	if err := p.keys.Reserve(id, 1<<20, 1_100); err != nil {
		t.Fatal(err)
	}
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
		if err := p.keys.Reserve(id, 1<<20, 1_100); err != nil {
			t.Fatal(err)
		}
		keeper.set(1_101, id, receiptWaits, 9_100)
		p.wantHeld(t, id, true, "waiting")
		keeper.set(1_200, id, status, 0)
		p.wantHeld(t, id, false, status.String())
	}
}

// Orders whose receipt never waited, or never came, end as before; a task that
// cannot be read keeps its room.
func TestRoomOfOtherOrdersEndsAtItsHeight(t *testing.T) {
	ordinary, absent := [32]byte{1}, [32]byte{2}
	p, keeper := roomPlane(t, "", 1<<30)
	for _, id := range [][32]byte{ordinary, absent} {
		if err := p.keys.Reserve(id, 1<<20, 1_100); err != nil {
			t.Fatal(err)
		}
	}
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

// Tasks that cannot be read do not keep the others from being asked about.
func TestRoomQueriesTakeTurns(t *testing.T) {
	p, keeper := roomPlane(t, "", 1<<30)
	for i := range 10 {
		if err := p.keys.Reserve([32]byte{byte(i + 1)}, 1<<10, 50); err != nil {
			t.Fatal(err)
		}
	}
	keeper.billingErr = errors.New("no route")
	for range 3 {
		p.expireRoom(context.Background())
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
