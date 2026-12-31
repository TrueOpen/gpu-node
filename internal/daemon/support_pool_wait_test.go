package daemon

import (
	"context"
	"errors"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"
)

// perModelReader is a static reader with the support of each model on its own.
type perModelReader struct {
	staticKeeperIdentityReader
	freshUntil map[string]uint64
	reads      int
	failAfter  int
}

func (r *perModelReader) ModelSupport(ctx context.Context, operator, model string) (chainclient.ModelSupportSnapshot, error) {
	r.reads++
	if r.failAfter > 0 && r.reads > r.failAfter {
		return chainclient.ModelSupportSnapshot{}, errors.New("no answer")
	}
	support, err := r.staticKeeperIdentityReader.ModelSupport(ctx, operator, model)
	support.SupportFreshUntilEpoch = chainclient.NewUint64String(r.freshUntil[model])
	return support, err
}

const (
	poolModelA = "c2e5065e9dda862ec6970d2c54765ad9414f22fe7ae82cf94dae6825828129c1"
	poolModelB = "d2e5065e9dda862ec6970d2c54765ad9414f22fe7ae82cf94dae6825828129c1"
)

// poolRenewer is a renewer whose support is due, on a chain with epochs of length blocks.
func poolRenewer(length, lead uint64, height *uint64, freshA, freshB uint64) (*SupportRenewer, *renewalConfirmer, *perModelReader) {
	reader := &perModelReader{staticKeeperIdentityReader: readyKeeperIdentityReader(), freshUntil: map[string]uint64{poolModelA: freshA, poolModelB: freshB}}
	reader.params.EpochLengthBlocks = chainclient.NewUint64String(length)
	reader.params.CandidatePoolBuildLeadBlocks = chainclient.NewUint64String(lead)
	reader.params.DailySupportWindowBlocks = chainclient.NewUint64String(length * 60)
	reader.support.LastRefreshHeight = chainclient.NewUint64String(1)
	identity := readyLocalIdentity()
	identity.SupportedModelProfiles = []string{poolModelA + "@1=llm_text_v1", poolModelB + "@1=llm_text_v1"}
	confirmer := &renewalConfirmer{}
	return NewSupportRenewer(SupportRenewerConfig{Identity: identity, Keeper: reader, Confirmer: confirmer,
		Height: func(context.Context) (uint64, error) { return *height, nil }}), confirmer, reader
}

// A renewal waits while a candidate pool is open, by the parameters of the chain.
func TestSupportRenewerWaitsWhileThePoolIsOpen(t *testing.T) {
	for _, tc := range []struct{ length, lead uint64 }{{600, 10}, {4_500, 100}, {4_500, 1_000}} {
		start := 100 * tc.length // the first block of epoch 100
		opens := start + tc.length - tc.lead
		for height, sent := range map[uint64]bool{
			start - 2:                          false,
			start - 1:                          false, // runs in the first block of the epoch
			start:                              true,
			start + tc.length/2:                true,
			opens - supportInclusionBlocks - 2: true,
			opens - supportInclusionBlocks - 1: false,
			opens - 1:                          false,
			opens:                              false,
		} {
			renewer, confirmer, _ := poolRenewer(tc.length, tc.lead, &height, 110, 110)
			renewer.RunOnce(context.Background())
			if (len(confirmer.calls) == 1) != sent {
				t.Fatalf("epoch of %d, lead %d: at %d sent %v, want %t", tc.length, tc.lead, height, confirmer.calls, sent)
			}
		}
	}
}

// It does not wait when that could use up the support of any model, or when it cannot tell.
func TestSupportRenewerDoesNotWaitForItsLastEpochs(t *testing.T) {
	height := uint64(100*600 + 595) // epoch 100, the pool of 101 is open
	for name, tc := range map[string]struct {
		a, b uint64
		lead uint64
		fail int
		sent bool
	}{
		"time enough":                {103, 103, 10, 0, false},
		"the epoch after the next":   {102, 110, 10, 0, true},
		"last epoch":                 {101, 101, 10, 0, true},
		"last epoch of the second":   {110, 101, 10, 0, true},
		"expired":                    {100, 100, 10, 0, true},
		"unknown":                    {0, 0, 10, 0, true},
		"always an open pool":        {110, 110, 600, 0, true},
		"the second read is refused": {110, 110, 10, 1, true},
	} {
		renewer, confirmer, reader := poolRenewer(600, tc.lead, &height, tc.a, tc.b)
		reader.failAfter = tc.fail
		renewer.RunOnce(context.Background())
		if (len(confirmer.calls) == 1) != tc.sent {
			t.Fatalf("%s: sent %v, want %t", name, confirmer.calls, tc.sent)
		}
	}
}

// Whatever happens while it waits, the renewal is sent before the support ends: the node starts
// again and the chain stands still, for each height at which it can become due.
func TestSupportRenewerNeverWaitsPastTheEnd(t *testing.T) {
	const length, lead = 40, 10
	for fresh := uint64(101); fresh <= 104; fresh++ {
		for first := uint64(100 * length); first < fresh*length; first++ {
			height, sentAt := first, uint64(0)
			renewer, confirmer, _ := poolRenewer(length, lead, &height, fresh, fresh)
			for ; height < fresh*length; height++ {
				if height%7 == 0 { // the node starts again
					renewer, confirmer, _ = poolRenewer(length, lead, &height, fresh, fresh)
				}
				for range 1 + 5*(height%3/2) { // now and then the chain stands still
					renewer.RunOnce(context.Background())
				}
				if len(confirmer.calls) > 0 {
					sentAt = height
					break
				}
			}
			if sentAt == 0 || sentAt+1 >= fresh*length && first+1 < fresh*length {
				t.Fatalf("support until epoch %d, due at %d: sent at %d", fresh, first, sentAt)
			}
			if waited := sentAt - first; waited > lead+supportInclusionBlocks+1 {
				t.Fatalf("support until epoch %d, due at %d: waited %d blocks", fresh, first, waited)
			}
		}
	}
}
