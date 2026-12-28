package chainclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

const msgRespondDispatchChallengeURL = "/task.v1.MsgRespondDispatchChallenge"

// DispatchRosterAnswer returns the roster a Builder put on the chain to answer
// roster-unavailable challenge id, read from the transactions of the block that
// resolved the challenge. The chain keeps no roster in its state. The caller
// binds the roster to the record's roster_hash. ErrNotFound: no transaction of
// the block answers id with a roster.
func (c *KeeperABCIClient) DispatchRosterAnswer(ctx context.Context, id []byte, height uint64) (*taskv1.DispatchRosterV1, error) {
	if len(id) != 32 || height == 0 {
		return nil, errors.New("challenge_id and the height that resolved it are required")
	}
	var rpc cometRPCResponse
	if err := c.getRPC(ctx, "/block", url.Values{"height": []string{strconv.FormatUint(height, 10)}}, &rpc); err != nil {
		return nil, err
	}
	if rpc.Error != nil {
		return nil, fmt.Errorf("Keeper block RPC error %d: %s", rpc.Error.Code, rpc.Error.Message)
	}
	var result struct {
		Block struct {
			Header struct {
				Height string `json:"height"`
			} `json:"header"`
			Data struct {
				Txs []string `json:"txs"`
			} `json:"data"`
		} `json:"block"`
	}
	if err := json.Unmarshal(rpc.Result, &result); err != nil {
		return nil, fmt.Errorf("decode Keeper block result: %w", err)
	}
	if result.Block.Header.Height != strconv.FormatUint(height, 10) {
		return nil, fmt.Errorf("Keeper answered with block %q, want %d", result.Block.Header.Height, height)
	}
	for _, encoded := range result.Block.Data.Txs {
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("decode transaction of block %d: %w", height, err)
		}
		if roster := rosterAnswerIn(raw, id); roster != nil {
			return roster, nil
		}
	}
	return nil, ErrNotFound
}

// rosterAnswerIn looks for the answer in TxRaw{body_bytes = 1}, TxBody{messages
// = 1}, Any{type_url = 1, value = 2}. Bytes that are no such transaction hold
// no answer.
func rosterAnswerIn(tx, id []byte) *taskv1.DispatchRosterV1 {
	for _, body := range lengthDelimited(tx, 1) {
		for _, message := range lengthDelimited(body, 1) {
			kind, value := lengthDelimited(message, 1), lengthDelimited(message, 2)
			if len(kind) != 1 || len(value) != 1 || string(kind[0]) != msgRespondDispatchChallengeURL {
				continue
			}
			var m taskv1.MsgRespondDispatchChallenge
			if proto.Unmarshal(value[0], &m) == nil && bytes.Equal(m.GetChallengeId(), id) && m.GetRoster() != nil {
				return m.GetRoster()
			}
		}
	}
	return nil
}

// lengthDelimited returns the values of the length-delimited field number in
// message, or nil when message is not well formed.
func lengthDelimited(message []byte, number protowire.Number) [][]byte {
	var out [][]byte
	for len(message) > 0 {
		n, kind, size := protowire.ConsumeTag(message)
		if size < 0 {
			return nil
		}
		message = message[size:]
		if kind == protowire.BytesType && n == number {
			v, size := protowire.ConsumeBytes(message)
			if size < 0 {
				return nil
			}
			out, message = append(out, v), message[size:]
			continue
		}
		if size = protowire.ConsumeFieldValue(n, kind, message); size < 0 {
			return nil
		}
		message = message[size:]
	}
	return out
}
