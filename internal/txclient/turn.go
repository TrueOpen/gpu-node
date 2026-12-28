package txclient

import (
	"context"
	"strings"
	"sync"
	"time"
)

// maxTurn is how long one Submit keeps the others of its account waiting. A
// transaction not decided by then no longer holds them up: some of them have a
// window that closes.
const maxTurn = 15 * time.Second

// accountTurns lets one Submit per account run at a time. The node answers the
// committed sequence, so a second transaction signed before the first is in a
// block would carry the same sequence and be refused. The turns are the
// process's, not a Broadcaster's: two Broadcasters may sign as one account.
var accountTurns = struct {
	sync.Mutex
	m map[string]chan struct{}
}{m: map[string]chan struct{}{}}

// takeTurn waits until this account's earlier Submits are over, in the order
// they asked, or until ctx ends. The returned function ends the turn.
func takeTurn(ctx context.Context, chainID, address string, longest time.Duration) (func(), error) {
	key := chainID + "/" + strings.ToLower(strings.TrimSpace(address))
	accountTurns.Lock()
	turn := accountTurns.m[key]
	if turn == nil {
		turn = make(chan struct{}, 1)
		accountTurns.m[key] = turn
	}
	accountTurns.Unlock()
	select {
	case turn <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	end := sync.OnceFunc(func() { <-turn })
	timer := time.AfterFunc(longest, end)
	return func() { timer.Stop(); end() }, nil
}
