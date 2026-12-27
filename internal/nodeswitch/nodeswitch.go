// Package nodeswitch lets one process read from and submit to several chain
// nodes, one at a time. It is an http.RoundTripper under every client that
// talks to the chain node: the clients keep addressing the first node, and the
// Switch sends their requests to the one in use.
//
// Only one node is in use at any moment, so queries, broadcasts and the account
// sequence behind them come from the same view of the chain. The Switch leaves
// a node that stops answering or falls more than MaxLag blocks behind the best
// configured node, and goes back to the first one after it has kept up for
// ReturnAfter. It moves only to a node that has every block the node in use is
// known to have, so a reader does not see the chain go back; when the chain
// stands still, a node at the same height will do. It does not move to a node
// that had another state at the last height of the one in use. When no node is
// better, it stays: what the process does about a chain node that is behind
// (it stops taking work) is unchanged.
package nodeswitch

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultInterval    = 2 * time.Second
	defaultReturnAfter = 2 * time.Minute
	maxReturnAfter     = 30 * time.Minute
	// quickLeave is how soon after a return a new departure counts as the
	// first node not being well yet: the wait before the next return doubles.
	quickLeave   = 10 * time.Minute
	probeTimeout = 1500 * time.Millisecond
	// badPolls is how many polls in a row must find the node in use bad.
	badPolls = 3
	// failedPause spaces the tries after a change that failed.
	failedPause = 10 * time.Second
	// closeLag is how close to the best node another must be to be moved to.
	closeLag = 3
	// identityEvery spaces the chain id checks of a node that keeps answering.
	identityEvery = 30 * time.Second
	// A move holds new requests while the old node's answers come in
	// (drainWait) and the new node reaches the old one's height (catchUpWait).
	drainWait   = time.Second
	catchUpWait = 2 * time.Second
	// unseenBlocks is added to the last height read from a node that no longer
	// answers: it may have served a few more blocks after that reading.
	unseenBlocks = 5
	// stillAfter is how long a node must have stayed at one height, and the one
	// in use must have been silent, before no later block is taken to exist.
	// Then nothing unseen is allowed for: a chain that has stopped would
	// otherwise hold every reader on a dead node.
	stillAfter = 15 * time.Second
	// stateRetry is the wait before a state query is asked again that met the
	// moment in which a block is being committed.
	stateRetry = 150 * time.Millisecond
	// statePath is a small query of the committed state. A node that was
	// restarted while the chain stands still answers /abci_info but no state
	// query until its next block.
	statePath = "/cosmos/auth/v1beta1/params"
)

// Node is one chain node: its CometBFT RPC and Cosmos REST base URLs and the
// transport that trusts its certificate (nil: http.DefaultTransport).
type Node struct {
	RPC, REST string
	Transport http.RoundTripper
}

// Config is the nodes, the first being the preferred one, and the limits.
type Config struct {
	ChainID string
	Nodes   []Node
	// MaxLag is how many blocks behind the best node the one in use may be.
	MaxLag uint64
	// Interval spaces the polls and ReturnAfter is how long the first node
	// must keep up before it is used again; zero is 2 s and 2 min.
	Interval, ReturnAfter time.Duration
	Logger                *slog.Logger
	Now                   func() time.Time
}

// ErrNodeChanged ends a read whose node was left while it was out.
var ErrNodeChanged = errors.New("the chain node in use changed while the request was out")

type node struct {
	Node
	// left ends when the node stops being the one in use; leave ends it.
	left       context.Context
	leave      context.CancelFunc
	rpc, rest  *url.URL
	inflight   atomic.Int64
	height     uint64    // last height read from it
	hash       string    // application hash at that height
	since      time.Time // when that height was first read
	readAt     time.Time
	answered   bool // the last poll got a height
	identityAt time.Time
	err        error
	// served is the greatest height this process had an answer from.
	served atomic.Uint64
}

// answeredAt notes the height an answer of n was given at: the one the
// application names in its response header or in the answer to a state query
// over RPC, or the block that was asked for.
func (n *node) answeredAt(resp *http.Response, u *url.URL, body []byte) {
	if resp.StatusCode != http.StatusOK {
		return
	}
	var state struct {
		Result struct {
			Response struct {
				Height string `json:"height"`
			} `json:"response"`
		} `json:"result"`
	}
	if strings.HasSuffix(u.Path, "/abci_query") {
		_ = json.Unmarshal(body, &state)
	}
	for _, v := range []string{resp.Header.Get("X-Cosmos-Block-Height"), state.Result.Response.Height, strings.Trim(u.Query().Get("height"), `"`)} {
		if h, err := strconv.ParseUint(v, 10, 64); err == nil {
			n.sawHeight(h)
		}
	}
}

func (n *node) sawHeight(h uint64) {
	for {
		if seen := n.served.Load(); h <= seen || n.served.CompareAndSwap(seen, h) {
			return
		}
	}
}

// Switch is the RoundTripper. Run must be running for it to move.
type Switch struct {
	cfg   Config
	nodes []*node

	// gate is held shared to pick the node of a request, exclusively to move.
	// current is written under both gate and mu.
	gate    sync.RWMutex
	current int

	// The rest belongs to Run; mu guards what State reads.
	mu          sync.Mutex
	bad         int
	goodSince   time.Time
	returnedAt  time.Time
	returnAfter time.Duration
	moves       uint64
	failed      uint64
	retryAt     time.Time // no change is tried before it, after one that failed
}

// New returns the Switch of cfg, which must name at least two nodes.
func New(cfg Config) (*Switch, error) {
	if len(cfg.Nodes) < 2 {
		return nil, errors.New("chain node switch: at least two nodes are needed")
	}
	if cfg.ChainID == "" || cfg.MaxLag == 0 {
		return nil, errors.New("chain node switch: chain id and max lag are required")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = defaultInterval
	}
	if cfg.ReturnAfter <= 0 {
		cfg.ReturnAfter = defaultReturnAfter
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &Switch{cfg: cfg, returnAfter: cfg.ReturnAfter}
	for i, n := range cfg.Nodes {
		rpc, err := baseURL(n.RPC)
		if err != nil {
			return nil, fmt.Errorf("chain node %d rpc endpoint: %w", i, err)
		}
		rest, err := baseURL(n.REST)
		if err != nil {
			return nil, fmt.Errorf("chain node %d rest endpoint: %w", i, err)
		}
		if n.Transport == nil {
			n.Transport = http.DefaultTransport
		}
		added := &node{Node: n, rpc: rpc, rest: rest}
		added.left, added.leave = context.WithCancel(context.Background())
		s.nodes = append(s.nodes, added)
	}
	return s, nil
}

func baseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil {
		return nil, err
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%q is not an absolute URL", raw)
	}
	return u, nil
}

// under reports the path of u below base.
func under(base, u *url.URL) (string, bool) {
	if !strings.EqualFold(base.Scheme, u.Scheme) || !strings.EqualFold(base.Host, u.Host) {
		return "", false
	}
	rest, ok := strings.CutPrefix(u.EscapedPath(), base.EscapedPath())
	return rest, ok && (rest == "" || strings.HasPrefix(rest, "/"))
}

func (s *Switch) take() (*node, context.Context) {
	s.gate.RLock()
	defer s.gate.RUnlock()
	n := s.nodes[s.current]
	n.inflight.Add(1)
	return n, n.left
}

// Hold is for a read that does not go through RoundTrip because it has its own
// connection to each node. It returns the index of the node in use, which the
// read must go to, and a context that ends when that node is left, which must
// end the read. done is called once the read is over, with the height it was
// answered at (0: no answer).
func (s *Switch) Hold() (index int, left context.Context, done func(height uint64)) {
	n, left := s.take()
	return slices.Index(s.nodes, n), left, func(height uint64) {
		n.sawHeight(height)
		n.inflight.Add(-1)
	}
}

// RoundTrip sends a request addressed to the first node to the node in use and
// reads the whole answer, so that an answer is never half from a node that was
// left. A read still out when its node is left fails with ErrNodeChanged; a
// submission is waited for, since it may have been taken.
func (s *Switch) RoundTrip(req *http.Request) (*http.Response, error) {
	n, left := s.take()
	defer n.inflight.Add(-1)

	out, err := s.rewrite(req, n)
	if err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	if req.Method == http.MethodGet {
		defer context.AfterFunc(left, cancel)()
	}
	var body []byte
	resp, err := n.Transport.RoundTrip(out.WithContext(ctx))
	if err == nil {
		body, err = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		resp.Body, resp.Request = io.NopCloser(bytes.NewReader(body)), req
	}
	if err != nil {
		if req.Method == http.MethodGet && left.Err() != nil && req.Context().Err() == nil {
			return nil, ErrNodeChanged
		}
		return nil, err
	}
	n.answeredAt(resp, req.URL, body)
	return resp, nil
}

func (s *Switch) rewrite(req *http.Request, n *node) (*http.Request, error) {
	first := s.nodes[0]
	if n == first {
		return req, nil
	}
	type route struct{ from, to *url.URL }
	routes := []route{{first.rpc, n.rpc}, {first.rest, n.rest}}
	// Both services may share a host and differ in path: the longer one wins.
	if len(first.rest.Path) > len(first.rpc.Path) {
		routes[0], routes[1] = routes[1], routes[0]
	}
	for _, r := range routes {
		path, ok := under(r.from, req.URL)
		if !ok {
			continue
		}
		target, err := url.Parse(r.to.Scheme + "://" + r.to.Host + r.to.EscapedPath() + path)
		if err != nil {
			return nil, fmt.Errorf("chain node switch: %w", err)
		}
		target.RawQuery = req.URL.RawQuery
		out := req.Clone(req.Context())
		out.URL, out.Host = target, ""
		return out, nil
	}
	return nil, fmt.Errorf("chain node switch: %s is not an address of the configured chain node", req.URL.Redacted())
}

// Start reads every node once and picks the first that is not behind, so a
// process does not start on a node that is down. With no answer it keeps the
// first one.
func (s *Switch) Start(ctx context.Context) {
	best := s.readAll(ctx)
	for i, n := range s.nodes {
		if near(n, best) {
			if i != 0 {
				s.gate.Lock()
				s.moved(i, n.height, fmt.Sprintf("at start the first node is not well (answers %v, %d blocks behind)", s.nodes[0].answered, best-min(best, s.nodes[0].height)))
				s.gate.Unlock()
			}
			return
		}
	}
}

// Run polls the nodes and moves between them until ctx ends.
func (s *Switch) Run(ctx context.Context) error {
	t := time.NewTicker(s.cfg.Interval)
	defer t.Stop()
	for {
		s.poll(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// readAll reads every node and returns the greatest height.
func (s *Switch) readAll(ctx context.Context) uint64 {
	var wg sync.WaitGroup
	for _, n := range s.nodes {
		wg.Add(1)
		go func() { defer wg.Done(); s.read(ctx, n) }()
	}
	wg.Wait()
	var best uint64
	for _, n := range s.nodes {
		if n.answered {
			best = max(best, n.height)
		}
	}
	return best
}

func (s *Switch) poll(ctx context.Context) {
	best := s.readAll(ctx)
	if ctx.Err() != nil {
		return
	}
	now := s.cfg.Now()
	cur := s.nodes[s.current]
	why := ""
	switch {
	case !cur.answered:
		why = fmt.Sprintf("it does not answer: %v", cur.err)
	case best-cur.height > s.cfg.MaxLag:
		why = fmt.Sprintf("it is %d blocks behind", best-cur.height)
	}
	s.mu.Lock()
	if why == "" {
		s.bad = 0
	} else {
		s.bad++
	}
	bad := s.bad
	first := s.nodes[0]
	if s.current == 0 || !near(first, best) {
		s.goodSince = time.Time{}
	} else if s.goodSince.IsZero() {
		s.goodSince = now
	}
	wellFor := time.Duration(0)
	if !s.goodSince.IsZero() {
		wellFor = now.Sub(s.goodSince)
	}
	returnAfter := s.returnAfter
	s.mu.Unlock()

	if now.Before(s.retryAt) {
		return
	}
	if bad >= badPolls {
		for i, n := range s.nodes {
			if i != s.current && near(n, best) && s.move(ctx, i, why) {
				return
			}
		}
		if bad == badPolls {
			s.cfg.Logger.Warn("chain node in use is not well and no other configured node is better; staying", "component", "chain_node_switch",
				"node", s.current, "rpc", cur.rpc.Redacted(), "why", why)
		}
		return
	}
	if s.current != 0 && why == "" && wellFor >= returnAfter {
		s.move(ctx, 0, fmt.Sprintf("the first node has kept up for %s", wellFor.Round(time.Second)))
	}
}

func near(n *node, best uint64) bool { return n.answered && best-n.height <= closeLag }

// read updates n's height. A node of another chain, without a transaction index
// or unable to serve its state counts as not answering.
func (s *Switch) read(ctx context.Context, n *node) {
	h, hash, err := s.height(ctx, n)
	now := s.cfg.Now()
	if err == nil && (!n.answered || h < n.height || now.Sub(n.identityAt) >= identityEvery) {
		if err = s.identify(ctx, n); err == nil {
			n.identityAt = now
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil && n.err == nil && ctx.Err() == nil {
		s.cfg.Logger.Warn("chain node cannot be used", "component", "chain_node_switch", "alert", "chain_node_unusable",
			"rpc", n.rpc.Redacted(), "in_use", n == s.nodes[s.current], "err", err)
	}
	n.answered, n.err = err == nil, err
	if err == nil {
		if h != n.height {
			n.since = now
		}
		if h < n.height { // the node's chain went back
			n.served.Store(h)
		}
		n.height, n.hash, n.readAt = h, hash, now
	}
}

// move makes node to the one in use, holding new requests meanwhile. It gives
// up, changing nothing, when to does not reach the height of the node in use.
func (s *Switch) move(ctx context.Context, to int, why string) bool {
	s.gate.Lock()
	defer s.gate.Unlock()
	from, target := s.nodes[s.current], s.nodes[to]
	for end := time.Now().Add(drainWait); from.inflight.Load() > 0 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	last, lastHash, now := from.height, from.hash, s.cfg.Now()
	floor := max(last, from.served.Load())
	if h, hash, err := s.height(ctx, from); err == nil {
		last, lastHash = h, hash
		floor = max(floor, h)
	} else if target.since.IsZero() || now.Sub(target.since) < stillAfter || now.Sub(from.readAt) < stillAfter {
		floor = max(floor, last+unseenBlocks)
	}
	for end := time.Now().Add(catchUpWait); ; time.Sleep(50 * time.Millisecond) {
		h, hash, err := s.height(ctx, target)
		if err == nil && h >= floor && s.differs(ctx, target, h, hash, last, lastHash) {
			s.cfg.Logger.Error("chain node not changed: the other node has another state of the chain than the one in use", "component", "chain_node_switch",
				"from", s.current, "to", to, "height", last, "hash", lastHash, "alert", "chain_node_state_differs", "failed_changes", s.gaveUp())
			return false
		}
		if err == nil && h >= floor {
			s.moved(to, h, why)
			return true
		}
		if ctx.Err() != nil || !time.Now().Before(end) {
			s.cfg.Logger.Warn("chain node not changed: the other node did not reach the height of the one in use", "component", "chain_node_switch",
				"from", s.current, "to", to, "needed_height", floor, "height", h, "err", err, "alert", "chain_node_change_failed", "failed_changes", s.gaveUp())
			return false
		}
	}
}

// differs reports that n, which has committed height h with hash, had another
// application state than wantHash at height want. The state at an earlier
// height is in the header of the block after it; without an answer about it,
// nothing is known to differ.
func (s *Switch) differs(ctx context.Context, n *node, h uint64, hash string, want uint64, wantHash string) bool {
	if h > want {
		var r struct {
			Result struct {
				Header struct {
					AppHash string `json:"app_hash"`
				} `json:"header"`
			} `json:"result"`
		}
		if err := get(ctx, n, fmt.Sprintf("/header?height=%d", want+1), &r); err != nil {
			return false
		}
		hash = strings.ToUpper(r.Result.Header.AppHash)
	}
	return h >= want && hash != "" && wantHash != "" && hash != wantHash
}

// gaveUp counts a change that failed and spaces the next try: every try holds
// new requests.
func (s *Switch) gaveUp() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failed++
	s.retryAt = s.cfg.Now().Add(failedPause)
	return s.failed
}

func (s *Switch) moved(to int, height uint64, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, from := s.cfg.Now(), s.current
	if from == 0 {
		if !s.returnedAt.IsZero() && now.Sub(s.returnedAt) < quickLeave {
			s.returnAfter = min(2*s.returnAfter, maxReturnAfter)
		} else {
			s.returnAfter = s.cfg.ReturnAfter
		}
	}
	if to == 0 {
		s.returnedAt = now
	}
	s.nodes[from].leave()
	s.nodes[to].left, s.nodes[to].leave = context.WithCancel(context.Background())
	s.current, s.bad, s.goodSince = to, 0, time.Time{}
	s.moves++
	s.cfg.Logger.Warn("chain node changed", "component", "chain_node_switch", "alert", "chain_node_changed", "from", from, "to", to,
		"rpc", s.nodes[to].rpc.Redacted(), "height", height, "why", why, "changes", s.moves)
}

// NodeState is one node as last polled.
type NodeState struct {
	InUse, Answered bool
	Height          uint64
}

// State returns the nodes in configuration order and the changes since start.
func (s *Switch) State() ([]NodeState, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]NodeState, len(s.nodes))
	for i, n := range s.nodes {
		out[i] = NodeState{InUse: i == s.current, Answered: n.answered, Height: n.height}
	}
	return out, s.moves
}

// Failed is how many changes were tried and given up since start.
func (s *Switch) Failed() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failed
}

// height is the height n's application has committed and its hash (/abci_info; /status
// loads the validator set and is much dearer).
func (s *Switch) height(ctx context.Context, n *node) (uint64, string, error) {
	var r struct {
		Result struct {
			Response struct {
				LastBlockHeight  string `json:"last_block_height"`
				LastBlockAppHash []byte `json:"last_block_app_hash"`
			} `json:"response"`
		} `json:"result"`
	}
	if err := get(ctx, n, "/abci_info", &r); err != nil {
		return 0, "", err
	}
	h, err := strconv.ParseUint(r.Result.Response.LastBlockHeight, 10, 64)
	if err != nil || h == 0 {
		return 0, "", fmt.Errorf("no committed height in /abci_info")
	}
	return h, strings.ToUpper(hex.EncodeToString(r.Result.Response.LastBlockAppHash)), nil
}

func (s *Switch) identify(ctx context.Context, n *node) error {
	var r struct {
		Result struct {
			NodeInfo struct {
				Network string `json:"network"`
				Other   struct {
					TxIndex string `json:"tx_index"`
				} `json:"other"`
			} `json:"node_info"`
		} `json:"result"`
	}
	if err := get(ctx, n, "/status", &r); err != nil {
		return err
	}
	if got := r.Result.NodeInfo.Network; got != s.cfg.ChainID {
		return fmt.Errorf("it serves chain %q, not %q", got, s.cfg.ChainID)
	}
	if got := r.Result.NodeInfo.Other.TxIndex; got != "on" {
		return fmt.Errorf("it does not index transactions (tx_index is %q, not \"on\"), so the result of a submission cannot be read from it", got)
	}
	var state struct{}
	err := getFrom(ctx, n, n.rest, statePath, &state)
	if err != nil && n.err == nil && strings.Contains(err.Error(), "invalid height") {
		time.Sleep(stateRetry)
		err = getFrom(ctx, n, n.rest, statePath, &state)
	}
	if err != nil {
		return fmt.Errorf("it does not answer a query of its state: %w", err)
	}
	return nil
}

func get(ctx context.Context, n *node, path string, out any) error {
	return getFrom(ctx, n, n.rpc, path, out)
}

func getFrom(ctx context.Context, n *node, base *url.URL, path string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String()+path, nil)
	if err != nil {
		return err
	}
	resp, err := n.Transport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s: %.200s", path, resp.Status, body)
	}
	return json.Unmarshal(body, out)
}
