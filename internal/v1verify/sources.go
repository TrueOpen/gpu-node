package v1verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// TaskBuilderLister is the optional chain query of a task's selected Task
// Builders. Any of them may keep a copy of the locked material, and every copy
// proves itself against MaterialLockState (bundle_hash, size_bytes,
// key_fingerprint), so the seat needs no trust in who served it. Without it
// only the holder is asked.
type TaskBuilderLister interface {
	SelectedTaskBuilders(ctx context.Context, taskID [32]byte) ([]string, error)
}

// DefaultSourceHedgeAfter is Config.SourceHedgeAfter when unset.
const DefaultSourceHedgeAfter = 30 * time.Second

// otherBuilders are the task's selected Task Builders without the holder, in
// the chain's order; none when the chain cannot name them.
func (e *Engine) otherBuilders(ctx context.Context, id [32]byte, holder string) []string {
	lister, ok := e.chain.(TaskBuilderLister)
	if !ok {
		return nil
	}
	all, err := lister.SelectedTaskBuilders(ctx, id)
	if err != nil {
		e.log.Warn("cannot read the task's Task Builders: only the holder is asked for the V1 material", "task", hex.EncodeToString(id[:]), "error", err)
		return nil
	}
	seen := map[string]bool{holder: true, "": true}
	var out []string
	for _, b := range all {
		if !seen[b] {
			seen[b] = true
			out = append(out, b)
		}
	}
	return out
}

type sourceResult struct {
	index    int
	download Download
	err      error
}

// downloadAny gets the locked material from the holder or, when the holder
// fails or has not finished within SourceHedgeAfter, from the task's other
// Task Builders. The first envelope and key that match the chain's lock win.
//
// Only the holder's own answer is ever held against the holder: a copy that
// does not match the lock is dropped as that source's failure, and when no
// source serves the material the holder's result (a mismatching download or its
// error) is returned, to be classified as before. A download still running at
// the holder is not cut when another source starts: it is waited for until
// every source ended, so an envelope this node's socket took in full is never
// reported as missing.
func (e *Engine) downloadAny(ctx context.Context, id [32]byte, lock *taskv1.MaterialLockState) (Download, error) {
	holder := lock.GetHolderBuilder()
	others := e.otherBuilders(ctx, id, holder)
	if len(others) == 0 {
		return e.downloadInSlot(ctx, id, holder)
	}
	sources := append([]string{holder}, others...)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan sourceResult, len(sources))
	started := 0
	start := func() {
		if started == len(sources) {
			return
		}
		i := started
		started++
		go func() {
			r := sourceResult{index: i}
			if i == 0 {
				r.download, r.err = e.downloadInSlot(runCtx, id, sources[i])
			} else {
				r.download, r.err = e.fetchInSlot(runCtx, id, sources[i])
			}
			results <- r
		}()
	}
	start()
	hedge := time.NewTicker(e.cfg.SourceHedgeAfter)
	defer hedge.Stop()
	var ofHolder sourceResult
	var failures []string
	for done := 0; done < len(sources); {
		select {
		case <-hedge.C:
			start()
			continue
		case r := <-results:
			done++
			if r.err == nil {
				r.err = matchesLock(e.cfg.ChainID, id, lock, r.download)
				if r.err == nil {
					ofHolder.download.Key.Zero()
					go discardResults(results, started-done)
					if r.index > 0 {
						e.count(func(s *Stats) { s.ReplicaDownloads++ })
						e.log.Warn("V1 material served by another Task Builder of the task", "task", hex.EncodeToString(id[:]), "holder", holder, "served_by", sources[r.index], "failures", strings.Join(failures, "; "))
					}
					return r.download, nil
				}
				if r.index == 0 {
					// Kept for CheckMaterial, which classifies it.
					ofHolder = r
					ofHolder.err = nil
				} else {
					r.download.Key.Zero()
				}
			} else if r.index == 0 {
				ofHolder = r
			}
			failures = append(failures, fmt.Sprintf("%s: %v", sources[r.index], r.err))
			if ctx.Err() != nil {
				// The attempt ended: no further source is asked, the running
				// ones drain.
				if done == started {
					return holderFailure(ofHolder, failures)
				}
				sources = sources[:started]
				continue
			}
			start()
		}
	}
	return holderFailure(ofHolder, failures)
}

// holderFailure is what downloadAny returns when no source served: the
// holder's own mismatching download, or its error (still matching
// ErrLocalFault and NotHolderError) with the other sources' failures as text.
func holderFailure(h sourceResult, failures []string) (Download, error) {
	if h.err == nil {
		return h.download, nil
	}
	if len(failures) < 2 {
		return Download{}, h.err
	}
	return Download{}, fmt.Errorf("%w (every Task Builder of the task was asked: %s)", h.err, strings.Join(failures, "; "))
}

func discardResults(results <-chan sourceResult, n int) {
	for ; n > 0; n-- {
		r := <-results
		r.download.Key.Zero()
	}
}

// matchesLock is the self-proof of a copy: the locked length and SHA-256, and
// the key of the locked fingerprint.
func matchesLock(chainID string, id [32]byte, lock *taskv1.MaterialLockState, d Download) error {
	if uint64(len(d.Envelope)) != lock.GetSizeBytes() {
		return fmt.Errorf("served %d bytes, the chain locked %d", len(d.Envelope), lock.GetSizeBytes())
	}
	if sum := sha256.Sum256(d.Envelope); !bytes.Equal(sum[:], lock.GetBundleHash()) {
		return errors.New("the served envelope is not the one the chain locked")
	}
	if fp := auditmaterial.Fingerprint(chainID, id, d.Key); !bytes.Equal(fp[:], lock.GetKeyFingerprint()) {
		return errors.New("the served key is not the one of the locked fingerprint")
	}
	return nil
}

// CommittedByWorker reports a task whose bundle the Worker committed to
// (material_lock_rule 1): the chain sets the check version on its panel.
func CommittedByWorker(view *taskv1.V1AuditMaterialViewV1) bool {
	return view.GetPanel().GetJudge().GetMaterialCheckVersion() != 0
}

// WorkerFetcher is implemented by a Fetcher that can also download the locked
// bundle, of the given size, from the task's Worker.
type WorkerFetcher interface {
	FetchFromWorker(ctx context.Context, worker string, taskID [32]byte, size uint64) (Download, error)
}

type materialSource struct {
	name   string
	worker bool
	fetch  func(ctx context.Context) (Download, error)
}

// committedSources are the sources of a committed bundle in the order they are
// asked: the Worker once the chain opened the sources, the Task Builders the
// chain lists as holders, then the task's others.
func (e *Engine) committedSources(ctx context.Context, id [32]byte, view *taskv1.V1AuditMaterialViewV1) []materialSource {
	lock := view.GetMaterial()
	var out []materialSource
	if w, ok := e.fetch.(WorkerFetcher); ok && lock.GetSourcesOpenHeight() != 0 && view.GetWorker() != "" {
		out = append(out, materialSource{name: view.GetWorker(), worker: true, fetch: func(ctx context.Context) (Download, error) {
			return e.inSlot(ctx, view.GetWorker(), func() (Download, error) { return w.FetchFromWorker(ctx, view.GetWorker(), id, lock.GetSizeBytes()) })
		}})
	}
	seen := map[string]bool{"": true}
	for _, b := range append(append([]string{lock.GetHolderBuilder()}, lock.GetHolderBuilders()...), e.otherBuilders(ctx, id, lock.GetHolderBuilder())...) {
		if !seen[b] {
			seen[b] = true
			out = append(out, materialSource{name: b, fetch: func(ctx context.Context) (Download, error) { return e.fetchInSlot(ctx, id, b) }})
		}
	}
	return out
}

// obtainMaterial downloads the locked material. For a committed bundle every
// source is equal: only the locked bytes and key are taken, from whoever serves
// them, and anything else means that source does not have the material. A source
// that fails is followed at once by the next, one that takes longer than
// SourceHedgeAfter is joined by it.
func (e *Engine) obtainMaterial(ctx context.Context, id [32]byte, view *taskv1.V1AuditMaterialViewV1) (Download, error) {
	lock := view.GetMaterial()
	if !CommittedByWorker(view) {
		return e.downloadAny(ctx, id, lock)
	}
	sources := e.committedSources(ctx, id, view)
	if len(sources) == 0 {
		return Download{}, errors.New("no source of the committed material is known")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan sourceResult, len(sources))
	started, done := 0, 0
	start := func() {
		if started < len(sources) && ctx.Err() == nil {
			i := started
			started++
			go func() {
				d, err := sources[i].fetch(ctx)
				if err == nil {
					if err = matchesLock(e.cfg.ChainID, id, lock, d); err != nil {
						d.Key.Zero()
						d = Download{}
					}
				}
				results <- sourceResult{index: i, download: d, err: err}
			}()
		}
	}
	start()
	if started == 0 {
		return Download{}, ctx.Err()
	}
	hedge := time.NewTicker(e.cfg.SourceHedgeAfter)
	defer hedge.Stop()
	var failures []string
	local := true
	for done < started {
		select {
		case <-hedge.C:
			start()
		case r := <-results:
			done++
			from := sources[r.index]
			if r.err == nil {
				go discardResults(results, started-done)
				if from.worker {
					e.count(func(s *Stats) { s.WorkerDownloads++ })
				} else if from.name != lock.GetHolderBuilder() {
					e.count(func(s *Stats) { s.ReplicaDownloads++ })
				}
				if len(failures) > 0 {
					e.log.Warn("V1 material served after other sources failed", "task", hex.EncodeToString(id[:]), "served_by", from.name, "failures", strings.Join(failures, "; "))
				}
				return r.download, nil
			}
			local = local && errors.Is(r.err, ErrLocalFault)
			failures = append(failures, fmt.Sprintf("%s: %v", from.name, r.err))
			start()
		}
	}
	err := fmt.Errorf("no source served the committed material: %s", strings.Join(failures, "; "))
	if local {
		// Nobody could even be asked: this node's own fault.
		err = fmt.Errorf("%w: %w", ErrLocalFault, err)
	}
	return Download{}, err
}
