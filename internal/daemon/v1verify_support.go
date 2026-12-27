package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/modelmanifest"
	"github.com/TrueOpen/cortex/internal/v1verify"
)

// V1UndecidedLimit is how long a model may stay undecided (its judge fails for
// a reason that says nothing about the model) before the daily confirmation is
// sent without it. One confirmation renews every configured model, so until then
// the undecided one holds up the others.
const V1UndecidedLimit = 10 * time.Minute

// V1TemplateAbsentLimit is how long a model's chat template file may be missing
// before this node counts as unable to judge the model. Support that was
// withdrawn is not declared again on its own, and a disk mounted late or a
// download in progress misses the file for a moment only.
const V1TemplateAbsentLimit = 5 * time.Minute

// V1SupportJudge is V1Judge.Model for the support renewer and the daily
// confirmation. It remembers since when each model has been undecided.
type V1SupportJudge struct {
	Judge func(ctx context.Context, modelID string) error
	Now   func() time.Time // nil: time.Now
	Log   *slog.Logger

	mu        sync.Mutex
	undecided map[string]*undecidedModel
	absent    map[string]time.Time // since when the template file is missing
}

type undecidedModel struct {
	since    time.Time
	reported bool
}

// Model is the judge's answer for the model.
func (j *V1SupportJudge) Model(ctx context.Context, modelID string) error {
	_, err := j.ask(ctx, modelID)
	return err
}

// Excluded names the models a daily confirmation leaves out: those this node
// cannot judge and those undecided for V1UndecidedLimit. A model undecided for
// less refuses the confirmation. A model that is only left out keeps its
// support until it lapses, and is confirmed again once it can be decided.
func (j *V1SupportJudge) Excluded(ctx context.Context, models []string) (map[string]bool, error) {
	out := map[string]bool{}
	var undecided error
	for _, m := range models {
		long, err := j.ask(ctx, m)
		switch {
		case err == nil:
		case long || errors.Is(err, v1verify.ErrNotJudgeable):
			out[m] = true
		default:
			undecided = errors.Join(undecided, err)
		}
	}
	if undecided != nil {
		return nil, undecided
	}
	return out, nil
}

// ask returns the judge's answer and whether the model has been undecided for
// V1UndecidedLimit.
func (j *V1SupportJudge) ask(ctx context.Context, modelID string) (long bool, err error) {
	err = j.Judge(ctx, modelID)
	if ctx.Err() != nil {
		return false, err // the caller ended the read
	}
	now := time.Now
	if j.Now != nil {
		now = j.Now
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if !errors.Is(err, modelmanifest.ErrChatTemplateAbsent) {
		delete(j.absent, modelID)
	} else if since, ok := j.absent[modelID]; !ok {
		if j.absent == nil {
			j.absent = map[string]time.Time{}
		}
		j.absent[modelID] = now()
	} else if now().Sub(since) >= V1TemplateAbsentLimit {
		err = fmt.Errorf("%w: missing since %s: %w", v1verify.ErrNotJudgeable, since.UTC().Format(time.RFC3339), err)
	}
	if err == nil || errors.Is(err, v1verify.ErrNotJudgeable) {
		delete(j.undecided, modelID)
		return false, err
	}
	if j.undecided == nil {
		j.undecided = map[string]*undecidedModel{}
	}
	u := j.undecided[modelID]
	if u == nil {
		u = &undecidedModel{since: now()}
		j.undecided[modelID] = u
	}
	long = now().Sub(u.since) >= V1UndecidedLimit
	if long && !u.reported {
		u.reported = true
		if j.Log != nil {
			j.Log.Error("this node still cannot decide whether it can judge a model; its support is not confirmed and lapses unless this is repaired",
				"alert", "v1_judge_undecided", "model_id", modelID, "since", u.since.UTC(), "error", err)
		}
	}
	return long, err
}
