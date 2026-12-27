package daemon

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/v1verify"
)

func TestAModelUndecidedForLongIsLeftOutOfTheConfirmation(t *testing.T) {
	ctx, now := context.Background(), time.Unix(1_000_000, 0)
	answers := map[string]error{"b": errors.New("connection refused"), "c": v1verify.ErrNotJudgeable}
	j := &V1SupportJudge{Judge: func(_ context.Context, m string) error { return answers[m] }, Now: func() time.Time { return now }}
	models := []string{"a", "b", "c"}
	if _, err := j.Excluded(ctx, models); err == nil {
		t.Fatal("a model undecided for a moment does not hold the confirmation back")
	}
	// The renewer's ticks count too, and a read that ended with its caller does not.
	now = now.Add(V1UndecidedLimit)
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if long, _ := j.ask(ended, "b"); long {
		t.Fatal("a cancelled read decided something")
	}
	if err := j.Model(ctx, "b"); err == nil || errors.Is(err, v1verify.ErrNotJudgeable) {
		t.Fatalf("a model undecided for long is withdrawn: %v", err)
	}
	out, err := j.Excluded(ctx, models)
	if err != nil || len(out) != 2 || !out["b"] || !out["c"] {
		t.Fatalf("excluded = %v, %v", out, err)
	}
	// One answer starts the time over.
	answers["b"] = nil
	if out, err := j.Excluded(ctx, models); err != nil || out["b"] {
		t.Fatalf("a model that can be judged again: %v, %v", out, err)
	}
	answers["b"] = errors.New("connection refused")
	if _, err := j.Excluded(ctx, models); err == nil {
		t.Fatal("the time did not start over")
	}
}
