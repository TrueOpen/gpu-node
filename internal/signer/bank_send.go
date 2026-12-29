package signer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
)

// BankSendTypeURL is a plain transfer. Cortex carries no bank bindings, so the
// message is encoded by hand, for a signer opened with AllowBankSend only.
const BankSendTypeURL = "/cosmos.bank.v1beta1.MsgSend"

// BankSend is cosmos.bank.v1beta1.MsgSend with one coin.
type BankSend struct {
	FromAddress string     `json:"from_address"`
	ToAddress   string     `json:"to_address"`
	Amount      []BankCoin `json:"amount"`
}

type BankCoin struct {
	Denom  string `json:"denom"`
	Amount string `json:"amount"`
}

// ParseBankSend reads and checks a BankSend payload.
func ParseBankSend(raw []byte) (BankSend, error) {
	var m BankSend
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&m); err != nil {
		return BankSend{}, fmt.Errorf("decode transfer: %w", err)
	}
	if m.FromAddress == "" || m.ToAddress == "" || m.FromAddress == m.ToAddress || len(m.Amount) != 1 || m.Amount[0].Denom == "" {
		return BankSend{}, fmt.Errorf("a transfer needs two different addresses and one coin")
	}
	if n, err := strconv.ParseUint(m.Amount[0].Amount, 10, 64); err != nil || n == 0 || strconv.FormatUint(n, 10) != m.Amount[0].Amount {
		return BankSend{}, fmt.Errorf("a transfer needs a positive whole amount")
	}
	return m, nil
}

func encodeBankSend(raw []byte) ([]byte, error) {
	m, err := ParseBankSend(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRejected, err)
	}
	var coin, out []byte
	coin = appendStringField(coin, 1, m.Amount[0].Denom)
	coin = appendStringField(coin, 2, m.Amount[0].Amount)
	out = appendStringField(out, 1, m.FromAddress)
	out = appendStringField(out, 2, m.ToAddress)
	return appendBytesField(out, 3, coin), nil
}
