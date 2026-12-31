package builderclient

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Every pool a Builder is reached through carries the probe, the per-pin ones
// included.
func TestNexusTransportsProbeTheirConnections(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	base := newNexusHTTPClient(nil, nexusDataTimeout)
	for name, client := range map[string]*http.Client{
		"data":     base,
		"output":   newOutputHTTPClient(base).(*http.Client),
		"dispatch": NewDispatchStreamHTTPClient(),
	} {
		router := client.Transport.(*pinRouter)
		for kind, transport := range map[string]*http.Transport{"base": router.base, "pinned": router.transportFor(pin)} {
			got := transport.HTTP2
			if got == nil || got.SendPingTimeout != nexusHTTP2SendPingTimeout || got.PingTimeout != nexusHTTP2PingTimeout {
				t.Errorf("%s, %s: HTTP2 = %+v, want a ping after %v and %v for its answer", name, kind, got, nexusHTTP2SendPingTimeout, nexusHTTP2PingTimeout)
			}
		}
	}
}

// probePath stands between a client and a server. It can lose the connections
// it carries without closing them, and it can carry the client's bytes slowly.
type probePath struct {
	net.Listener
	target string
	rate   int // client bytes a second, 0 for no limit

	mu    sync.Mutex
	conns []*atomic.Bool // one per connection, true once it is lost
}

func newProbePath(t *testing.T, target string, rate int) *probePath {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &probePath{Listener: listener, target: target, rate: rate}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				_ = client.Close()
				return
			}
			lost := new(atomic.Bool)
			p.mu.Lock()
			p.conns = append(p.conns, lost)
			p.mu.Unlock()
			go p.carry(server, client, lost, rate)
			go p.carry(client, server, lost, 0)
		}
	}()
	return p
}

func (p *probePath) carry(to, from net.Conn, lost *atomic.Bool, rate int) {
	defer to.Close()
	defer from.Close()
	buffer := make([]byte, 16<<10)
	for {
		n, err := from.Read(buffer)
		if err != nil {
			return
		}
		if rate > 0 {
			time.Sleep(time.Duration(n) * time.Second / time.Duration(rate))
		}
		if lost.Load() {
			continue // swallowed: neither end hears of it
		}
		if _, err := to.Write(buffer[:n]); err != nil {
			return
		}
	}
}

func (p *probePath) loseAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, lost := range p.conns {
		lost.Store(true)
	}
}

func (p *probePath) carried() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns)
}

func newProbeServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			http.Error(w, "want HTTP/2", http.StatusHTTPVersionNotSupported)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func newProbeClient(t *testing.T, sendPing, ping time.Duration) *http.Client {
	t.Helper()
	client := newNexusHTTPClient(nil, nexusDataTimeout)
	config := client.Transport.(*pinRouter).base.HTTP2
	config.SendPingTimeout, config.PingTimeout = sendPing, ping
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func probeUpload(server *httptest.Server, path *probePath, client *http.Client, size int, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(WithTLSPubkeyHash(context.Background(), TLSPubkeyHash(server.Certificate())), limit)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+path.Addr().String(), bytes.NewReader(make([]byte, size)))
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if err == nil && response.StatusCode != http.StatusOK {
		err = &http.ProtocolError{ErrorString: response.Status}
	}
	return err
}

// A connection the path lost silently is given up, idle or in use, and the
// next upload goes out on a new one.
func TestNexusClientLeavesASilentlyLostConnection(t *testing.T) {
	const sendPing, ping = 200 * time.Millisecond, 200 * time.Millisecond
	for _, tc := range []struct {
		name string
		wait time.Duration // from the loss to the next upload
	}{
		{"found while idle", 2 * time.Second},
		{"found by the upload that meets it", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := newProbeServer(t)
			path := newProbePath(t, server.Listener.Addr().String(), 0)
			client := newProbeClient(t, sendPing, ping)
			if err := probeUpload(server, path, client, 100_000, 10*time.Second); err != nil {
				t.Fatal(err)
			}
			path.loseAll()
			time.Sleep(tc.wait)
			lost := time.Now()
			err := probeUpload(server, path, client, 100_000, 20*time.Second)
			if tc.wait == 0 {
				if err == nil {
					// net/http may replay the request on a new connection itself.
					t.Log("the upload that met the lost connection was replayed")
				}
				err = probeUpload(server, path, client, 100_000, 20*time.Second)
			}
			if err != nil {
				t.Fatalf("the upload after the loss failed: %v", err)
			}
			if took := time.Since(lost); took > 10*time.Second {
				t.Errorf("the uploads after the loss took %v", took)
			}
			if got := path.carried(); got != 2 {
				t.Errorf("connections = %d, want the lost one and one new", got)
			}
		})
	}
}

// An upload longer than both waits together stays on its connection as long as
// it moves.
func TestNexusClientProbeLeavesASlowUploadAlone(t *testing.T) {
	server := newProbeServer(t)
	path := newProbePath(t, server.Listener.Addr().String(), 512<<10)
	client := newProbeClient(t, 2*time.Second, time.Second)
	start := time.Now()
	if err := probeUpload(server, path, client, 4<<20, 50*time.Second); err != nil {
		t.Fatalf("the upload failed after %v: %v", time.Since(start), err)
	}
	if took := time.Since(start); took < 6*time.Second {
		t.Fatalf("the upload took %v, the path was not slow", took)
	}
	if got := path.carried(); got != 1 {
		t.Errorf("connections = %d, want 1", got)
	}
}
