package v1verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// workerFetcher is a fakeFetcher that can also ask the Worker.
type workerFetcher struct {
	*fakeFetcher
	fromWorker *Download
	asked      int
}

func (w *workerFetcher) FetchFromWorker(_ context.Context, worker string, _ [32]byte, size uint64) (Download, error) {
	w.asked++
	if w.fromWorker == nil || uint64(len(w.fromWorker.Envelope)) != size {
		return Download{}, errors.New("Worker " + worker + " does not serve it")
	}
	return Download{Envelope: bytes.Clone(w.fromWorker.Envelope), Key: w.fromWorker.Key}, nil
}

// committedFixture is newFixture under material_lock_rule 1.
func committedFixture(t *testing.T) (*fixture, *workerFetcher) {
	f := newFixture(t)
	f.chain.view.Worker = addr(t, 0xC1)
	f.chain.view.Material.HolderBuilders = []string{f.holder}
	f.chain.view.Panel.Judge = &taskv1.V1JudgeSnapshotV1{MaterialCheckVersion: 1}
	w := &workerFetcher{fakeFetcher: f.fetch}
	f.engine.fetch = w
	return f, w
}

func (f *fixture) until(from, to uint64) {
	for h := from; h <= to; h++ {
		f.chain.set(func(c *fakeChain) { c.height = h })
		_ = f.engine.Step(context.Background(), f.taskHex)
	}
}

func (f *fixture) openSources(height uint64) {
	f.t.Helper()
	f.chain.set(func(c *fakeChain) {
		c.height, c.view.Material.SourcesOpenHeight = height, height
		c.view.Panel.PrimaryCommitDeadlineHeight, c.view.Panel.VerifyDeadlineHeight = height+100, height+200
	})
	if err := f.engine.ObserveEvent(context.Background(), chainclient.KeeperEvent{RawType: EventV1MaterialSourcesOpened, TaskID: f.taskHex, Height: height}); err != nil {
		f.t.Fatal(err)
	}
}

func TestWorkerIsASourceOnceTheChainOpensThem(t *testing.T) {
	f, w := committedFixture(t)
	f.fetch.serve = nil
	w.fromWorker = &f.download
	f.track()
	f.until(110, 140)
	if w.asked != 0 || !slices.Equal(f.tx.reports, []uint32{ReasonBuilderUnavailable}) {
		t.Fatalf("asked the Worker %d times, reports %v", w.asked, f.tx.reports)
	}
	f.openSources(150)
	f.step()
	if len(f.tx.commits) != 1 || f.engine.Stats().WorkerDownloads != 1 {
		t.Fatalf("commits=%d stats=%+v", len(f.tx.commits), f.engine.Stats())
	}
}

// Whoever serves other bytes than the locked ones does not have the material.
func TestOtherBytesNeverCountAgainstTheWorker(t *testing.T) {
	f, w := committedFixture(t)
	other := f.download
	other.Envelope = bytes.Clone(other.Envelope)
	other.Envelope[9] ^= 1
	f.fetch.serve = map[string]Download{f.holder: other}
	w.fromWorker = &other
	f.openSources(120)
	f.track()
	f.until(121, 200)
	if !slices.Equal(f.tx.reports, []uint32{ReasonBuilderUnavailable}) {
		t.Fatalf("reports %v", f.tx.reports)
	}
}

// The locked bytes themselves fail a check: reported as the Worker's, also
// after a report that they could not be had.
func TestInvalidCommittedBundleIsReported(t *testing.T) {
	f, w := committedFixture(t)
	wrong := sha256.Sum256([]byte("another input"))
	f.chain.facts.AcceptedInputHash = wrong[:]
	f.fetch.serve = nil
	w.fromWorker = &f.download
	f.track()
	f.until(110, 140)
	f.openSources(150)
	f.step()
	f.step()
	if !slices.Equal(f.tx.reports, []uint32{ReasonBuilderUnavailable, ReasonWorkerEvidenceInvalid}) || len(f.tx.commits) != 0 {
		t.Fatalf("reports=%v commits=%d", f.tx.reports, len(f.tx.commits))
	}
	if w.asked != 1 {
		t.Fatalf("fetched %d times", w.asked)
	}
}

// A seat given up while its report stands is taken up again when the chain
// gives it back.
func TestSeatComesBackWithTheSources(t *testing.T) {
	f, w := committedFixture(t)
	f.fetch.serve = nil
	w.fromWorker = &f.download
	f.track()
	f.until(110, 200)
	seats := slices.Clone(f.chain.view.Panel.SeatOccupants)
	f.chain.set(func(c *fakeChain) { c.height, c.view.Panel.SeatOccupants = 201, []string{seats[0], "", seats[2]} })
	f.step()
	if f.record().Stage.Terminal() {
		t.Fatal("closed while the report stands")
	}
	f.chain.set(func(c *fakeChain) { c.view.Panel.SeatOccupants = seats })
	f.openSources(210)
	f.step()
	if len(f.tx.commits) != 1 {
		t.Fatalf("commits=%d", len(f.tx.commits))
	}
}

func TestNewerCheckVersionGivesTheSeatUp(t *testing.T) {
	f, _ := committedFixture(t)
	f.chain.view.Panel.Judge.MaterialCheckVersion = SupportedMaterialCheckVersion + 1
	f.track()
	f.until(110, 115)
	if !slices.Equal(f.tx.reports, []uint32{ReasonCheckVersionUnsupported}) || len(f.fetch.calls) != 0 || len(f.tx.commits) != 0 {
		t.Fatalf("reports=%v calls=%v", f.tx.reports, f.fetch.calls)
	}
}
