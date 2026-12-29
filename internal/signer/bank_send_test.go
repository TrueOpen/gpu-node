package signer

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

func TestBankSendEncoding(t *testing.T) {
	raw, err := encodeChainMsg(CosmosMessage{TypeURL: BankSendTypeURL,
		Value: json.RawMessage(`{"from_address":"a","to_address":"b","amount":[{"denom":"uusdc","amount":"12"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	// MsgSend{from_address=1, to_address=2, amount=3: Coin{denom=1, amount=2}}
	want := []byte{0x0a, 1, 'a', 0x12, 1, 'b', 0x1a, 11, 0x0a, 5, 'u', 'u', 's', 'd', 'c', 0x12, 2, '1', '2'}
	if string(raw) != string(want) {
		t.Fatalf("%x, want %x", raw, want)
	}
	if _, _, n := protowire.ConsumeTag(raw); n < 0 {
		t.Fatal(protowire.ParseError(n))
	}
	for name, bad := range map[string]string{
		"to itself":     `{"from_address":"a","to_address":"a","amount":[{"denom":"uusdc","amount":"12"}]}`,
		"zero":          `{"from_address":"a","to_address":"b","amount":[{"denom":"uusdc","amount":"0"}]}`,
		"negative":      `{"from_address":"a","to_address":"b","amount":[{"denom":"uusdc","amount":"-1"}]}`,
		"two coins":     `{"from_address":"a","to_address":"b","amount":[{"denom":"x","amount":"1"},{"denom":"y","amount":"1"}]}`,
		"unknown field": `{"from_address":"a","to_address":"b","memo":"x","amount":[{"denom":"uusdc","amount":"1"}]}`,
	} {
		if _, err := encodeChainMsg(CosmosMessage{TypeURL: BankSendTypeURL, Value: json.RawMessage(bad)}); !errors.Is(err, ErrRejected) {
			t.Errorf("%s: error %v", name, err)
		}
	}
}

func TestOnlyAnAllowedSignerSignsTransfers(t *testing.T) {
	key, err := GenerateServiceKey("trueopen")
	if err != nil {
		t.Fatal(err)
	}
	private, err := parsePrivateKeyHex(key.PrivateKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	s := &LocalSigner{hrp: "trueopen", keys: map[string]*Key{"k": {Ref: "k", private: private}}}
	req := CosmosTxRequest{KeyRef: "k", ExpectedSignerAddress: key.Address, ChainID: "c", GasLimit: 1, FeeDenom: "uusdc", FeePayer: key.Address,
		Messages: []CosmosMessage{{TypeURL: BankSendTypeURL, Value: json.RawMessage(`{"from_address":"` + key.Address + `","to_address":"b","amount":[{"denom":"uusdc","amount":"1"}]}`)}}}
	if _, err := s.SignCosmosTx(context.Background(), req); !errors.Is(err, ErrRejected) {
		t.Fatalf("error %v, want a refusal", err)
	}
	s.allowBankSend = true
	if _, err := s.SignCosmosTx(context.Background(), req); err != nil {
		t.Fatal(err)
	}
}
