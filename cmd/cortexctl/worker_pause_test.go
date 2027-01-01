package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/txclient"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type fakePayloadSender struct {
	obs     txclient.Observation
	err     error
	kind    txclient.Kind
	payload []byte
}

func (f *fakePayloadSender) SubmitPayload(_ context.Context, kind txclient.Kind, payload []byte) (txclient.Observation, error) {
	f.kind, f.payload = kind, payload
	return f.obs, f.err
}

func TestSetWorkerPauseSendsWhatWasAsked(t *testing.T) {
	for _, paused := range []bool{true, false} {
		tx := &fakePayloadSender{obs: txclient.Observation{Accepted: true, TxHash: "AB", IncludedHeight: 9}}
		var out bytes.Buffer
		if err := setWorkerPause(context.Background(), &out, tx, "trueopen1service", "trueopen1op", paused); err != nil {
			t.Fatal(err)
		}
		var got taskv1.MsgSetWorkerServicePause
		if err := protojson.Unmarshal(tx.payload, &got); err != nil {
			t.Fatal(err)
		}
		if tx.kind != txclient.MsgSetWorkerServicePause || got.GetPaused() != paused || got.GetSenderAddress() != "trueopen1service" || got.GetOperatorAddress() != "trueopen1op" {
			t.Fatalf("sent %s %v", tx.kind, &got)
		}
		if !strings.Contains(out.String(), "accepted tx=AB height=9") {
			t.Fatalf("output %q", out.String())
		}
	}
}

func TestSetWorkerPauseShowsTheReasonOfTheChain(t *testing.T) {
	reason := "failed to execute message; message index: 0: rpc error: code = FailedPrecondition desc = a Worker cannot stop its orders while its pay is frozen"
	for name, tx := range map[string]*fakePayloadSender{
		"before it is sent": {err: &daemon.RefusedError{Reason: reason}},
		"in a block":        {obs: txclient.Observation{Rejected: true, RejectReason: reason}},
	} {
		var out bytes.Buffer
		err := setWorkerPause(context.Background(), &out, tx, "s", "o", true)
		if err == nil || !strings.HasSuffix(err.Error(), reason) || out.Len() != 0 {
			t.Fatalf("%s: got %v, output %q", name, err, out.String())
		}
	}
	unreachable := errors.New("node unreachable")
	if err := setWorkerPause(context.Background(), &bytes.Buffer{}, &fakePayloadSender{err: unreachable}, "s", "o", true); !errors.Is(err, unreachable) {
		t.Fatalf("got %v", err)
	}
}

func TestSetWorkerPauseNeedsTrueOrFalse(t *testing.T) {
	if err := run([]string{"operator", "set-worker-pause", "maybe"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "true or false") {
		t.Fatalf("got %v", err)
	}
}
