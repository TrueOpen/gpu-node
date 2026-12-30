package v1verify

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/imgvid"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// sizedProfiles is stepProfiles with a max_encoded_size_bytes.
type sizedProfiles struct {
	max uint64
	err error
}

func (s sizedProfiles) CurrentModelProfile(ctx context.Context, m, v string) (chainclient.CurrentModelProfileSnapshot, error) {
	p, _ := stepProfiles{}.CurrentModelProfile(ctx, m, v)
	p.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence[0].MaxEncodedSizeBytes = chainclient.NewUint64String(s.max)
	return p, s.err
}

func sizedComputer(max uint64, asked *int) StepComputer {
	return StepComputer{Profiles: sizedProfiles{max: max}, Seed: seedFixed,
		WorkUnits: func(context.Context, [32]byte) (uint64, error) { return 420, nil },
		Decide: func(_ context.Context, task imgvid.PanelTask, _ imgvid.Material) (imgvid.Vote, error) {
			*asked++
			return imgvid.Vote{Verdict: imgvid.Passed, Positions: []imgvid.PositionVerdict{
				{Position: task.Positions[0], Verdict: imgvid.Passed}, {Position: task.Positions[1], Verdict: imgvid.Passed}}}, nil
		}}
}

// The registered limit on an image task's files together: 72 MiB, with every file within its own limit.
func TestStepComputerKeepsTheRegisteredBundleLimit(t *testing.T) {
	const image, video = sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION
	entry := imgvid.Entry{MaxStageBundleBytes: 72 << 20}
	for _, c := range []struct {
		name                      string
		task                      sharedv1.TaskType
		input, opening, delivered int
		reject                    bool
	}{
		{"73 MiB together", image, 1 << 20, 40 << 20, 32 << 20, true},
		{"at the limit", image, 1 << 20, 40 << 20, 31 << 20, false},
		{"one byte above the limit", image, 1<<20 + 1, 40 << 20, 31 << 20, true},
		{"the largest registered image", image, 1 << 20, 15466508, 7080039, false},
		{"a video has no such limit", video, 1 << 20, 40 << 20, 32 << 20, false},
	} {
		asked := 0
		in := stepInput(t, addr(t, 0xA1), c.task)
		in.Bundle.Files[0].Data, in.Bundle.Files[1].Data, in.Bundle.Files[2].Data = make([]byte, c.input), make([]byte, c.delivered), make([]byte, c.opening)
		step := sizedComputer(48<<20, &asked)
		step.AboveBundleLimit = func(registration string, sizes ...int) bool {
			return registration != "" && entry.AboveBundleLimit(imgvid.ImageGeneration, sizes...)
		}
		s, err := step.Compute(context.Background(), in)
		want, calls := []uint32{StepSlotPass, StepSlotPass}, 1
		if c.reject {
			want, calls = []uint32{StepSlotReject, StepSlotReject}, 0
		}
		if err != nil || !slices.Equal(s.PrimaryMetrics, want) || asked != calls || s.Forged {
			t.Errorf("%s: %+v, checker asked %d times, %v", c.name, s, asked, err)
		}
	}
}

// A file above the model's limit is a REJECT; one at the limit is checked.
func TestStepComputerRejectsAFileAboveTheLimit(t *testing.T) {
	const image, video, speech = sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION, sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION
	for _, c := range []struct {
		name               string
		task               sharedv1.TaskType
		max                uint64
		opening, delivered int
		reject             bool
	}{
		{"opening at the profile's limit", image, 1 << 10, 1 << 10, 3, false},
		{"opening at the margin", image, 1 << 10, 2 << 10, 3, false},
		{"opening above the margin", image, 1 << 10, 2<<10 + 1, 3, true},
		{"no limit in the profile", image, 0, 2<<10 + 1, 3, false},
		{"image file at the limit", image, 1 << 10, 7, 64 << 20, false},
		{"image file above the limit", image, 1 << 10, 7, 64<<20 + 1, true},
		{"speech file above the limit", speech, 1 << 10, 7, 64<<20 + 1, true},
		{"video file above an image's limit", video, 1 << 10, 7, 64<<20 + 1, false},
		{"video file above the limit", video, 1 << 10, 7, 128<<20 + 1, true},
	} {
		asked := 0
		in := stepInput(t, addr(t, 0xA1), c.task)
		in.Bundle.Files[1].Data, in.Bundle.Files[2].Data = make([]byte, c.delivered), make([]byte, c.opening)
		s, err := sizedComputer(c.max, &asked).Compute(context.Background(), in)
		want, calls := []uint32{StepSlotPass, StepSlotPass}, 1
		if c.reject {
			want, calls = []uint32{StepSlotReject, StepSlotReject}, 0
		}
		if err != nil || !slices.Equal(s.PrimaryMetrics, want) || asked != calls || s.Forged {
			t.Fatalf("%s: %+v, checker asked %d times, %v", c.name, s, asked, err)
		}
	}
}

func sizeFixture(t *testing.T, size uint64, committed bool, profiles ProfileReader) (*fixture, *int) {
	f, _ := committedFixture(t)
	judge := &taskv1.V1JudgeSnapshotV1{StepPassMaxFp_1E6: []uint32{500000, 500000}, StepHardRejectMinFp_1E6: []uint32{1000000, 1000000}}
	if committed {
		judge.MaterialCheckVersion = 1
	}
	f.chain.view.Panel.Judge, f.chain.view.Panel.StepSeedHeight, f.chain.view.Panel.StepSeed = judge, 102, bytes.Repeat([]byte{5}, 32)
	f.chain.view.Material.SizeBytes = size
	asked := new(int)
	c := sizedComputer(1<<20, asked)
	c.Profiles = profiles
	f.engine.compute = Router{Step: c}
	f.track()
	return f, asked
}

// A committed size above the model's limit is a REJECT.
func TestCommittedSizeAboveTheLimitIsRejected(t *testing.T) {
	const limit = 2<<20 + 64<<20 + 64<<20 + 16<<20
	for _, size := range []uint64{limit + 1, 2 << 30, 1 << 40} {
		f, asked := sizeFixture(t, size, true, sizedProfiles{max: 1 << 20})
		f.step()
		rec, err := f.engine.records.Get(context.Background(), f.taskHex)
		if err != nil || rec.Sample == nil || !slices.Equal(rec.Sample.PrimaryMetrics, []uint32{StepSlotReject, StepSlotReject}) {
			t.Fatalf("size %d: record %+v, %v", size, rec, err)
		}
		if len(f.tx.commits) != 1 || len(f.tx.reports) != 0 || len(f.fetch.calls) != 0 || *asked != 0 {
			t.Fatalf("size %d: commits=%d reports=%v downloads=%d checker=%d", size, len(f.tx.commits), f.tx.reports, len(f.fetch.calls), *asked)
		}
	}
	// At the limit it is downloaded like any other.
	f, _ := sizeFixture(t, limit, true, sizedProfiles{max: 1 << 20})
	_ = f.engine.Step(context.Background(), f.taskHex)
	if len(f.fetch.calls) == 0 {
		t.Fatal("a material at the limit was not downloaded")
	}
}

// The size limit needs the Worker's commitment and the profile.
func TestSizeIsNotJudgedWithoutTheCommitmentOrTheProfile(t *testing.T) {
	f, _ := sizeFixture(t, 1<<40, false, sizedProfiles{max: 1 << 20})
	_ = f.engine.Step(context.Background(), f.taskHex)
	if len(f.tx.commits) != 0 || len(f.fetch.calls) == 0 {
		t.Fatalf("uncommitted size: commits=%d downloads=%d", len(f.tx.commits), len(f.fetch.calls))
	}
	f, _ = sizeFixture(t, 1<<40, true, sizedProfiles{max: 1 << 20, err: errors.New("no answer")})
	if err := f.engine.Step(context.Background(), f.taskHex); err == nil {
		t.Fatal("the profile could not be read, and nothing was said")
	}
	if len(f.tx.commits) != 0 || len(f.tx.reports) != 0 {
		t.Fatalf("no profile: commits=%d reports=%v", len(f.tx.commits), f.tx.reports)
	}
}
