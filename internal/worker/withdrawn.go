package worker

import (
	"context"
	"errors"
)

// ErrOrderWithdrawn is the cause (context.Cause) of the cancel of an execution
// whose order was taken back. Its result is dropped. An executor whose engine
// goes on after the request is closed waits for the engine to finish before it
// returns, because the slot is offered again when it does (EngineContext). A
// cancel without this cause, the end of the process above all, is not waited
// for.
var ErrOrderWithdrawn = errors.New("the order was withdrawn")

type processStopKey struct{}

// WithProcessStop marks ctx as the context that ends with the process, for
// EngineContext on the execution contexts derived from it.
func WithProcessStop(ctx context.Context) context.Context {
	return context.WithValue(ctx, processStopKey{}, ctx)
}

// EngineContext is the context of an engine request made for the execution of
// ctx. It has ctx's values and outlives the withdrawal of the order, so the
// request stays open until the engine answers; it ends with any other cancel of
// ctx and, withdrawn or not, with the process. It carries no deadline: the
// caller sets the bound of the request.
func EngineContext(ctx context.Context) (context.Context, context.CancelFunc) {
	engine, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	stopped := func(of context.Context) func() { return func() { cancel(context.Cause(of)) } }
	stops := []func() bool{context.AfterFunc(ctx, func() {
		if !errors.Is(context.Cause(ctx), ErrOrderWithdrawn) {
			stopped(ctx)()
		}
	})}
	if process, ok := ctx.Value(processStopKey{}).(context.Context); ok {
		stops = append(stops, context.AfterFunc(process, stopped(process)))
	}
	return engine, func() {
		for _, stop := range stops {
			stop()
		}
		cancel(nil)
	}
}
