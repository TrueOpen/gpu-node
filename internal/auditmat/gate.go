package auditmat

import (
	"net"
	"sync"
)

// peerGate counts what runs at once, in all and per address. The endpoint is
// open to the internet: one address must not take it all.
type peerGate struct {
	total, perPeer int

	mu    sync.Mutex
	used  int
	peers map[string]int
}

// enter takes a place for the peer; the returned function gives it back once.
func (g *peerGate) enter(peer string) (func(), bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.used >= g.total || g.peers[peer] >= g.perPeer {
		return nil, false
	}
	if g.peers == nil {
		g.peers = map[string]int{}
	}
	g.used++
	g.peers[peer]++
	return sync.OnceFunc(func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.used--
		if g.peers[peer]--; g.peers[peer] <= 0 {
			delete(g.peers, peer)
		}
	}), true
}

func peerHost(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

const (
	endpointConns        = 512
	endpointConnsPerPeer = 64
)

// LimitConns closes the connections above the endpoint's bounds as they arrive.
func LimitConns(l net.Listener) net.Listener {
	return &limitedListener{Listener: l, gate: peerGate{total: endpointConns, perPeer: endpointConnsPerPeer}}
}

type limitedListener struct {
	net.Listener
	gate peerGate
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		leave, ok := l.gate.enter(peerHost(c.RemoteAddr().String()))
		if ok {
			return &limitedConn{Conn: c, leave: leave}, nil
		}
		_ = c.Close()
	}
}

type limitedConn struct {
	net.Conn
	leave func()
}

func (c *limitedConn) Close() error {
	defer c.leave()
	return c.Conn.Close()
}
