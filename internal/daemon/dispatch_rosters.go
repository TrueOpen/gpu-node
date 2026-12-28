package daemon

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/store/layout"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
)

// rosterFetcher reads the committed rosters of a recorded order from the
// configured Builders and binds them to the chain's record.
type rosterFetcher struct {
	chainID, operator string
	builders          []string
	source            DispatchRosterSource
	sign              dispatchwire.DigestSigner
	now               func() time.Time
	ttlBlocks         uint64
	timeout           time.Duration // of one Builder's answer; 0: the source's own
	mu                sync.Mutex
	nonce             uint64
}

// fetch asks the dispatching Builder first, then the other configured
// Builders, until every round of the record has a roster that hashes to the
// record's roster_hash and handraise_root_digest. rounds holds the ones found.
// miss joins the Builder-side failures (transport, NotFound, a missing or
// mismatching roster) when a round is still without one; err is a local
// failure (signing, cancellation), which is never a roster miss.
func (f *rosterFetcher) fetch(ctx context.Context, builder string, session layout.StoredHash, rec chainclient.DispatchRecordSnapshot, height uint64) (rounds map[uint32]*nexusv1.DispatchRosterRoundV1, miss, err error) {
	order := append([]string{builder}, slices.DeleteFunc(slices.Clone(f.builders), func(b string) bool { return b == builder })...)
	rounds = map[uint32]*nexusv1.DispatchRosterRoundV1{}
	var misses []error
	for _, b := range order {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		req, err := f.request(ctx, b, session, rec.TaskID, height)
		if err != nil {
			return nil, nil, err
		}
		resp, err := f.ask(ctx, b, req)
		if ctxErr := ctx.Err(); err != nil && ctxErr != nil {
			return nil, nil, ctxErr
		}
		if errors.Is(err, ErrRosterSourceLocal) {
			return nil, nil, err // this node's failure: never a roster miss
		}
		if err == nil {
			err = f.check(resp, rec, rounds)
		}
		if len(rounds) == len(rec.Rounds) {
			return rounds, nil, nil
		}
		misses = append(misses, fmt.Errorf("%s: %w", b, err))
	}
	return rounds, errors.Join(misses...), nil
}

func (f *rosterFetcher) ask(ctx context.Context, builder string, req *nexusv1.GetDispatchRosterRequest) (*nexusv1.GetDispatchRosterResponse, error) {
	if f.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, f.timeout)
		defer cancel()
	}
	return f.source.GetDispatchRoster(ctx, builder, req)
}

// check binds a GetDispatchRoster response to the chain and adds the rounds it
// proves to into; the error names the ones it does not. The response
// is not run through dispatch.ValidateMessage: the connect client hands over
// decoded messages, not the raw bytes, and wire has no table for the response
// itself. Every part this node relies on is bound instead: each round's roster
// must hash (dispatchwire.RosterHash, over its canonical encoding) to the
// record's roster_hash, and its handraise root must digest to the round's
// bound root. Anything else in the response is ignored.
func (f *rosterFetcher) check(resp *nexusv1.GetDispatchRosterResponse, rec chainclient.DispatchRecordSnapshot, into map[uint32]*nexusv1.DispatchRosterRoundV1) error {
	if len(resp.GetDispatchRecordHash()) != 0 && !bytes.Equal(resp.GetDispatchRecordHash(), rec.RecordHash) {
		return fmt.Errorf("roster answers another record")
	}
	byRound := map[uint32]*nexusv1.DispatchRosterRoundV1{}
	for _, r := range resp.GetRounds() {
		byRound[r.GetDispatchRound()] = r
	}
	var errs []error
	for _, want := range rec.Rounds {
		if _, ok := into[want.Round]; ok {
			continue
		}
		got, ok := byRound[want.Round]
		if !ok {
			errs = append(errs, fmt.Errorf("round %d missing", want.Round))
			continue
		}
		h, err := dispatchwire.RosterHash(f.chainID, got.GetRoster())
		if err != nil || !bytes.Equal(h[:], want.RosterHash) {
			errs = append(errs, fmt.Errorf("round %d roster does not hash to roster_hash", want.Round))
			continue
		}
		d, err := dispatchwire.Digest(got.GetHandraiseRoot())
		if err != nil || !bytes.Equal(d[:], want.HandraiseRootDigest) {
			errs = append(errs, fmt.Errorf("round %d root is not the bound root", want.Round))
			continue
		}
		into[want.Round] = got
	}
	return errors.Join(errs...)
}

// request signs a roster request for builder (S8 Q5). The nonce is
// max(last+1, wall clock in ns): it stays strictly increasing within this
// process, and across restarts only as long as the wall clock does not step
// back past the last nonce issued (nothing persists it).
func (f *rosterFetcher) request(ctx context.Context, builder string, session layout.StoredHash, task []byte, height uint64) (*nexusv1.GetDispatchRosterRequest, error) {
	f.mu.Lock()
	f.nonce = max(f.nonce+1, uint64(f.now().UnixNano()))
	nonce := f.nonce
	f.mu.Unlock()
	m := &nexusv1.DispatchRosterRequestV1{TaskId: bytes.Clone(task), Requester: f.operator, Nonce: nonce,
		ExpiryHeight: hrAddSat(height, f.ttlBlocks), ChainId: f.chainID, BuilderOperator: builder}
	if err := dispatchwire.SignRosterRequest(ctx, m, f.sign); err != nil {
		return nil, builderclient.Retryable(err)
	}
	return &nexusv1.GetDispatchRosterRequest{SessionId: builderclient.ToIngressHash32(hex.EncodeToString(session[:])),
		TaskId:         builderclient.ToIngressHash32(hex.EncodeToString(task)),
		Authentication: &nexusv1.GetDispatchRosterRequest_RosterRequest{RosterRequest: m}}, nil
}
