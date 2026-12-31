package daemon

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
)

// warmGateway is a Builder that counts connections and requests.
type warmGateway struct {
	*httptest.Server
	mu              sync.Mutex
	conns, requests int
	hang            bool
}

func newWarmGateway(t *testing.T) *warmGateway {
	t.Helper()
	g := &warmGateway{}
	g.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.requests++
		hang := g.hang
		g.mu.Unlock()
		if r.Method != http.MethodHead || r.Header.Get("Authorization") != "" || r.ContentLength > 0 {
			t.Errorf("a kept connection asked for something: %s %s", r.Method, r.URL)
		}
		if hang {
			<-r.Context().Done()
			return
		}
		http.NotFound(w, r)
	}))
	g.EnableHTTP2 = true
	g.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			g.mu.Lock()
			g.conns++
			g.mu.Unlock()
		}
	}
	g.StartTLS()
	t.Cleanup(g.Close)
	return g
}

func (g *warmGateway) counts() (conns, requests int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.conns, g.requests
}

type warmEndpoints struct {
	mu sync.Mutex
	at map[string]*warmGateway
}

func (e *warmEndpoints) set(builder string, g *warmGateway) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.at[builder] = g
}

func (e *warmEndpoints) ResolveBuilderEndpoint(_ context.Context, builder string) (BuilderEndpoint, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	g := e.at[builder]
	if g == nil {
		return BuilderEndpoint{}, errors.New("not published")
	}
	return BuilderEndpoint{OperatorAddress: builder, Endpoint: g.URL, TLSPubkeyHash: builderclient.TLSPubkeyHash(g.Certificate())}, nil
}

func startUploadConnections(t *testing.T, e *warmEndpoints, local HandraiseLocal, pause *ChainPause, builders ...string) (stop func()) {
	t.Helper()
	u := &uploadConnections{warmer: builderclient.NewConnectTaskDataClientWithDefaults("secret", builderclient.TaskDataTransport{}), endpoints: e,
		builders: builders, local: local, pause: pause, interval: 10 * time.Millisecond, timeout: 200 * time.Millisecond, log: slog.New(slog.DiscardHandler)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- u.Run(ctx) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("Run = %v, want the context's error", err)
				}
			case <-time.After(5 * time.Second):
				t.Error("Run did not end with its context")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

func waitRequests(t *testing.T, g *warmGateway, more int) {
	t.Helper()
	_, from := g.counts()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if _, n := g.counts(); n >= from+more {
			return
		}
	}
	t.Fatalf("no %d further requests arrived", more)
}

// quiet fails when g is still asked after the round under way has ended.
func quiet(t *testing.T, g *warmGateway, why string) {
	t.Helper()
	time.Sleep(50 * time.Millisecond)
	_, from := g.counts()
	time.Sleep(100 * time.Millisecond)
	if _, n := g.counts(); n != from {
		t.Fatalf("%s: %d further requests", why, n-from)
	}
}

func TestUploadConnectionsKeepOneWhileOrdersAreTaken(t *testing.T) {
	g := newWarmGateway(t)
	e := &warmEndpoints{at: map[string]*warmGateway{"b": g}}
	local := &fakeHandraiseLocal{ready: true}
	quota := &fakeQuota{}
	stop := startUploadConnections(t, e, local, NewChainPause(quota, "op", time.Nanosecond, nil, nil), "b")
	waitRequests(t, g, 5)

	local.with(func(l *fakeHandraiseLocal) { l.drain = true })
	quiet(t, g, "draining")
	local.with(func(l *fakeHandraiseLocal) { l.drain = false })
	waitRequests(t, g, 2)

	local.with(func(l *fakeHandraiseLocal) { l.ready = false })
	quiet(t, g, "not ready")
	local.with(func(l *fakeHandraiseLocal) { l.ready = true })
	waitRequests(t, g, 2)

	quota.set(pausedSnapshot(chainclient.PauseReasonLateSubmission), nil)
	quiet(t, g, "paused by the chain")
	quota.set(chainclient.WorkerQuotaSnapshot{}, nil)
	waitRequests(t, g, 2)

	if conns, _ := g.counts(); conns != 1 {
		t.Fatalf("%d connections were opened, want one kept", conns)
	}
	stop()
	quiet(t, g, "stopped")
}

// A Builder that hangs or cannot be resolved costs the others nothing, and one
// that moves gets its connection at the new place.
func TestUploadConnectionsAreIndependentAndFollowTheEndpoint(t *testing.T) {
	good, hung, moved := newWarmGateway(t), newWarmGateway(t), newWarmGateway(t)
	hung.hang = true
	e := &warmEndpoints{at: map[string]*warmGateway{"good": good, "hung": hung}}
	stop := startUploadConnections(t, e, &fakeHandraiseLocal{ready: true}, nil, "hung", "unpublished", "good")
	waitRequests(t, hung, 1)
	waitRequests(t, good, 5)

	e.set("good", moved)
	waitRequests(t, moved, 3)
	quiet(t, good, "after the Builder moved")
	e.set("unpublished", good)
	waitRequests(t, good, 2)
	stop() // also while hung's request is under way
}

func TestUploadConnectionsRunOnlyWhenAsked(t *testing.T) {
	on := DispatchPlaneConfig{UploadWarmer: builderclient.NewConnectTaskDataClientWithDefaults("", builderclient.TaskDataTransport{}), Endpoints: &warmEndpoints{},
		Dispatch: config.DispatchConfig{Builders: []string{"b"}, RetiringBuilders: []string{"old"}}, Logger: slog.New(slog.DiscardHandler)}
	u := (&DispatchPlane{cfg: on}).uploadConnections()
	if u == nil || len(u.builders) != 1 || u.builders[0] != "b" || u.interval != 30*time.Second {
		t.Fatalf("got %+v, want the one Builder that is not retiring, every 30 s", u)
	}
	for name, change := range map[string]func(*DispatchPlaneConfig){
		"not configured": func(c *DispatchPlaneConfig) { c.UploadWarmer = nil },
		"audit only":     func(c *DispatchPlaneConfig) { c.AuditOnly = true },
		"no Builders":    func(c *DispatchPlaneConfig) { c.Dispatch.Builders = nil },
	} {
		off := on
		change(&off)
		if (&DispatchPlane{cfg: off}).uploadConnections() != nil {
			t.Errorf("%s: it runs", name)
		}
	}
}
