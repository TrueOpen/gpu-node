package txclient

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestTurnsOfAnAccount(t *testing.T) {
	ctx := context.Background()
	try := func(address string) (func(), error) {
		short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		return takeTurn(short, "turns", address, time.Minute)
	}
	end, err := takeTurn(ctx, "turns", "a", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := try("A"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a second turn of the account: %v", err)
	}
	other, err := try("b")
	if err != nil {
		t.Fatalf("another account waited: %v", err)
	}
	other()
	end()
	end() // ends its own turn only
	next, err := takeTurn(ctx, "turns", "a", 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	// A turn that takes too long is over; ending it later leaves the next alone.
	after, err := takeTurn(ctx, "turns", "a", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	next()
	if _, err := try("a"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a late end gave away another's turn: %v", err)
	}
	after()
}
