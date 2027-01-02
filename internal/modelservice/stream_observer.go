package modelservice

import "context"

type inferStreamObserverKey struct{}

// WithInferStreamObserver scopes an observer to one inference request. Concurrent
// tasks sharing LocalService must not replace each other's process-wide sink.
func WithInferStreamObserver(ctx context.Context, observer InferStreamObserver) context.Context {
	return context.WithValue(ctx, inferStreamObserverKey{}, observer)
}

// InferStreamObserverFrom returns the observer ctx carries
// (WithInferStreamObserver).
func InferStreamObserverFrom(ctx context.Context) (InferStreamObserver, bool) {
	observer, ok := ctx.Value(inferStreamObserverKey{}).(InferStreamObserver)
	return observer, ok
}

func (s *LocalService) observerForRequest(ctx context.Context) InferStreamObserver {
	if observer, ok := InferStreamObserverFrom(ctx); ok {
		return observer
	}
	return s.inferObserver()
}
