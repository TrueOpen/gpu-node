package daemon

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
)

const (
	// uploadConnectionInterval spaces the requests that keep one connection
	// open: two a minute to each Builder. The transport drops a connection
	// that was idle for 90 s, a Builder commonly after 60 s.
	uploadConnectionInterval = 30 * time.Second
	// uploadConnectionTimeout bounds one resolve and one request.
	uploadConnectionTimeout = 5 * time.Second
)

// uploadConnections keeps one connection to each configured Builder open
// between orders (diffusion.keep_upload_connection), so an upload finds it in
// the pool. Without it the first order after 90 quiet seconds opens a new one
// (worker.warmInlineDelivery, beside the generation).
//
// It only keeps connections while this node takes orders: not while it drains
// or the chain pauses dispatch to it, and it runs with the workload, so not
// while the node is unready. It never closes one: when it stops asking, the
// transport drops the idle connection after 90 s, and a connection an upload
// is using is never touched. Every round resolves the Builder again, so a
// Builder that published another endpoint or key gets a connection there and
// the old one goes idle.
//
// Nothing waits for it and nothing reads its result: a failure is logged and
// tried again in the next round, and an order resolves and dials as before.
type uploadConnections struct {
	warmer    builderclient.ConnectionWarmer
	endpoints BuilderEndpointResolver
	builders  []string
	local     HandraiseLocal
	pause     *ChainPause
	interval  time.Duration
	timeout   time.Duration
	log       *slog.Logger
}

func (u *uploadConnections) takesOrders(ctx context.Context) bool {
	if !u.local.WorkloadReady(ctx) {
		return false
	}
	if drain, _ := u.local.Draining(); drain {
		return false
	}
	return u.pause.Refusal(ctx) == nil
}

// Run keeps the connections until ctx ends. Each Builder has its own loop: one
// that does not answer does not delay the others.
func (u *uploadConnections) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	for _, builder := range u.builders {
		wg.Add(1)
		go func() {
			defer wg.Done()
			u.keep(ctx, builder)
		}()
	}
	wg.Wait()
	<-ctx.Done()
	return ctx.Err()
}

func (u *uploadConnections) keep(ctx context.Context, builder string) {
	tick := time.NewTicker(u.interval)
	defer tick.Stop()
	for failed := false; ; {
		if u.takesOrders(ctx) {
			err := u.warm(ctx, builder)
			switch {
			case ctx.Err() != nil:
				return
			case err != nil && !failed:
				failed = true
				u.log.Warn("cannot keep a connection to a configured Builder open; orders open their own", "builder", builder, "error", err)
			case err == nil && failed:
				failed = false
				u.log.Info("the connection to a configured Builder is kept open again", "builder", builder)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (u *uploadConnections) warm(ctx context.Context, builder string) error {
	ctx, cancel := context.WithTimeout(ctx, u.timeout)
	defer cancel()
	endpoint, err := u.endpoints.ResolveBuilderEndpoint(ctx, builder)
	if err != nil {
		return err
	}
	return u.warmer.WarmConnection(builderclient.WithTLSPubkeyHash(ctx, endpoint.TLSPubkeyHash), endpoint.Endpoint)
}
