package worker

import (
	"context"
	"errors"
	"testing"
	"time"
)

// An engine request outlives the withdrawal of its order, and nothing else.
func TestEngineContextOutlivesOnlyAWithdrawal(t *testing.T) {
	type key struct{}
	process, stop := context.WithCancel(context.WithValue(context.Background(), key{}, "v"))
	exec, withdraw := context.WithCancelCause(WithProcessStop(process))
	engine, cancel := EngineContext(exec)
	defer cancel()
	if engine.Value(key{}) != "v" {
		t.Fatal("the values of the execution are lost")
	}
	withdraw(ErrOrderWithdrawn)
	select {
	case <-engine.Done():
		t.Fatal("the withdrawal closed the engine request")
	case <-time.After(50 * time.Millisecond):
	}
	stop()
	select {
	case <-engine.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the end of the process left the engine request open")
	}

	exec, end := context.WithCancelCause(WithProcessStop(context.Background()))
	engine, cancel = EngineContext(exec)
	defer cancel()
	end(nil)
	select {
	case <-engine.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("another cancel left the engine request open")
	}
	if errors.Is(context.Cause(engine), ErrOrderWithdrawn) {
		t.Fatal("another cancel reads as a withdrawal")
	}
}
