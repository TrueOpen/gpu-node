package v1verify

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"

	"github.com/TrueOpen/cortex/internal/chainclient"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
)

// Size limits of a step-sampled task's material. A Worker of this program stays well below them: it
// builds no opening above the profile's max_encoded_size_bytes, and no bundle above 256 MiB.
const (
	// openingSizeMargin is applied to the profile's max_encoded_size_bytes.
	openingSizeMargin = 2
	// maxOrderInputBytes is above any order input a Task Builder takes (64 MiB).
	maxOrderInputBytes = 64 << 20
	// materialOverheadBytes covers the container, its tags and the small files.
	materialOverheadBytes = 16 << 20
)

// maxDeliveredBytes is the most a delivered file of the task type may hold. It is far above what the
// registered sizes and lengths come to.
func maxDeliveredBytes(t sharedv1.TaskType) uint64 {
	if t == sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION {
		return 128 << 20
	}
	return 64 << 20
}

// SizeJudge is implemented by a Computer that can judge a material by the size the Worker committed to,
// before it is downloaded.
type SizeJudge interface {
	// JudgeSize returns a sample when a material of size bytes is above what the task's model allows.
	JudgeSize(ctx context.Context, in ComputeInput, size uint64) (*Sample, error)
}

func (c StepComputer) profileOf(ctx context.Context, f Facts) (chainclient.CurrentProfileSnapshot, error) {
	p, err := c.Profiles.CurrentModelProfile(ctx, hex.EncodeToString(f.ModelID), strconv.FormatUint(uint64(f.ProfileVersion), 10))
	if err != nil {
		return chainclient.CurrentProfileSnapshot{}, fmt.Errorf("locked profile: %w", err)
	}
	return p.Profile, nil
}

// maxOpeningBytes is the largest opening judged further, 0 when the profile states no limit.
func maxOpeningBytes(p chainclient.CurrentProfileSnapshot) uint64 {
	r := p.VerificationProfile.EvidenceSchema.RequiredInferEvidence
	if len(r) != 1 || r[0].MaxEncodedSizeBytes.Uint64() > 1<<40 {
		return 0
	}
	return openingSizeMargin * r[0].MaxEncodedSizeBytes.Uint64()
}

// JudgeSize implements SizeJudge for the tasks the step computer judges.
func (r Router) JudgeSize(ctx context.Context, in ComputeInput, size uint64) (*Sample, error) {
	if judge, ok := r.Step.(SizeJudge); ok && IsStepSampled(in.View) {
		return judge.JudgeSize(ctx, in, size)
	}
	return nil, nil
}

// JudgeSize implements SizeJudge.
func (c StepComputer) JudgeSize(ctx context.Context, in ComputeInput, size uint64) (*Sample, error) {
	if !IsMediaOutput(in.Facts.TaskType) || !IsStepSampled(in.View) {
		return nil, nil
	}
	p, err := c.profileOf(ctx, in.Facts)
	if err != nil {
		return nil, err
	}
	opening := maxOpeningBytes(p)
	if opening == 0 || size <= opening+maxDeliveredBytes(in.Facts.TaskType)+maxOrderInputBytes+materialOverheadBytes {
		return nil, nil
	}
	work, err := c.workUnits(ctx, in)
	if err != nil {
		return nil, err
	}
	s, err := rejectedSteps(in, work)
	return &s, err
}

// rejectedSteps is the sample of a task whose every step slot is a REJECT.
func rejectedSteps(in ComputeInput, work uint64) (Sample, error) {
	values := make([]uint32, len(in.View.GetPanel().GetJudge().GetStepPassMaxFp_1E6()))
	for i := range values {
		values[i] = StepSlotReject
	}
	return stepSample(in, work, values)
}
