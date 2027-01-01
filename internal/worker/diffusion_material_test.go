package worker

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/modelservice"
)

type savingGenerator struct {
	DiffusionGenerator
	await func(context.Context) error
	off   bool
}

func (g savingGenerator) SavesMaterialFirst() bool { return !g.off }

func (g savingGenerator) AwaitMaterialSaved(ctx context.Context, _ string) error { return g.await(ctx) }

func materialHarness(t *testing.T) (diffusionHarness, *d5RecordingTaskData) {
	t.Helper()
	old := materialSavedWait
	materialSavedWait = 50 * time.Millisecond
	t.Cleanup(func() { materialSavedWait = old })
	dh, rec := inlineHarness(t, append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0x17}, 4096)...), "image/png", 5)
	rec.inlineForward = func(ctx context.Context, d builderclient.InlineMediaDelivery) error { return d.Release(ctx) }
	return dh, rec
}

func signedReceipt(t *testing.T, dh diffusionHarness) []byte {
	t.Helper()
	raw, _ := dh.persistence.ReadArtifact(context.Background(), finalizedTask().TaskID, "worker-infer-receipt")
	return raw
}

// Until the audit material is saved no receipt is signed; the next attempt goes on
// from there.
func TestReceiptWaitsForTheAuditMaterial(t *testing.T) {
	dh, _ := materialHarness(t)
	blocked := savingGenerator{DiffusionGenerator: dh.generator, await: func(ctx context.Context) error {
		<-ctx.Done()
		return ErrMaterialNotSaved
	}}
	shortInlineDeadline(t, 100*time.Millisecond, 10*time.Millisecond)
	dh.worker.cfg.InlineUploadMax = 100 * time.Millisecond
	if _, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), blocked); !errors.Is(err, ErrMaterialNotSaved) {
		t.Fatalf("got %v, want ErrMaterialNotSaved", err)
	}
	if raw := signedReceipt(t, dh); len(raw) != 0 {
		t.Fatal("a receipt was signed before the material was saved")
	}
	dh.worker.inlineDeliveries.Wait()
	saved := savingGenerator{DiffusionGenerator: dh.generator, await: func(context.Context) error { return nil }}
	if _, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), saved); err != nil {
		t.Fatal(err)
	}
	if len(signedReceipt(t, dh)) == 0 {
		t.Fatal("no receipt once the material is saved")
	}
	// A signed receipt does not wait again.
	if _, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), blocked); err != nil {
		t.Fatal(err)
	}
}

// An order whose audit material is lost fails for good, with no receipt.
func TestLostAuditMaterialEndsTheTask(t *testing.T) {
	dh, _ := materialHarness(t)
	_, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(),
		savingGenerator{DiffusionGenerator: dh.generator, await: func(context.Context) error { return ErrMaterialLost }})
	dh.worker.inlineDeliveries.Wait()
	if !errors.Is(err, ErrMaterialLost) || modelservice.ClassOf(err) != modelservice.FaultDeterministic {
		t.Fatalf("got %v (%v)", err, modelservice.ClassOf(err))
	}
	if len(signedReceipt(t, dh)) != 0 {
		t.Fatal("a receipt was signed")
	}
}

// With the switch off nothing asks about the material: the whole file goes out and
// the receipt is signed.
func TestDeliveryDoesNotWaitWithTheSwitchOff(t *testing.T) {
	dh, rec := materialHarness(t)
	var held atomic.Bool
	rec.inlineForward = func(_ context.Context, d builderclient.InlineMediaDelivery) error {
		held.Store(d.Release != nil)
		return nil
	}
	_, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), savingGenerator{
		DiffusionGenerator: dh.generator, off: true, await: func(context.Context) error {
			t.Error("asked about the material")
			return ErrMaterialLost
		}})
	dh.worker.inlineDeliveries.Wait()
	if err != nil || held.Load() || len(signedReceipt(t, dh)) == 0 || len(rec.inlineCalls()) != 1 {
		t.Fatalf("err %v, end held back %v, receipt %d bytes, %d uploads", err, held.Load(), len(signedReceipt(t, dh)), len(rec.inlineCalls()))
	}
}
