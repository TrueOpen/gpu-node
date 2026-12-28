package chainclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

func testTx(t *testing.T, messages ...proto.Message) string {
	t.Helper()
	field := func(b []byte, n protowire.Number, v []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(b, n, protowire.BytesType), v)
	}
	var body []byte
	for _, m := range messages {
		raw, err := proto.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		body = field(body, 1, field(field(nil, 1, []byte("/"+string(m.ProtoReflect().Descriptor().FullName()))), 2, raw))
	}
	body = protowire.AppendVarint(protowire.AppendTag(body, 3, protowire.VarintType), 99) // timeout_height
	return base64.StdEncoding.EncodeToString(field(field(field(nil, 1, body), 2, []byte("auth")), 3, []byte("sig")))
}

func TestDispatchRosterAnswerReadsTheBuildersTransaction(t *testing.T) {
	id, other := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32)
	roster := &taskv1.DispatchRosterV1{TaskId: bytes.Repeat([]byte{3}, 32), ReferenceHeight: 84}
	answer := func(id []byte) *taskv1.MsgRespondDispatchChallenge {
		return &taskv1.MsgRespondDispatchChallenge{ChallengeId: id, ResponderAddress: "b", Response: &taskv1.MsgRespondDispatchChallenge_Roster{Roster: roster}}
	}
	txs := []string{base64.StdEncoding.EncodeToString([]byte("not a transaction")), testTx(t, answer(other)),
		testTx(t, &taskv1.MsgReportDispatchRosterUnavailable{TaskId: id}, answer(id))}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/block" {
			t.Errorf("path %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": -1, "result": map[string]any{
			"block": map[string]any{"header": map[string]any{"height": "120"}, "data": map[string]any{"txs": txs}}}})
	}))
	defer server.Close()
	c := NewKeeperABCIClient(server.URL)
	got, err := c.DispatchRosterAnswer(context.Background(), id, 120)
	if err != nil || !proto.Equal(got, roster) {
		t.Fatalf("roster = %v, %v", got, err)
	}
	if _, err := c.DispatchRosterAnswer(context.Background(), bytes.Repeat([]byte{9}, 32), 120); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no answer: %v", err)
	}
	if _, err := c.DispatchRosterAnswer(context.Background(), id, 121); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("another block than asked for: %v", err)
	}
}
