package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/txclient"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
)

// A message the chain would fail is refused before anything is broadcast.
func TestOperatorTxSimulatesFirst(t *testing.T) {
	key, err := signer.GenerateServiceKey("trueopen")
	if err != nil {
		t.Fatal(err)
	}
	document, err := signer.EncryptKeystoreV3(key.PrivateKeyHex, []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	password := filepath.Join(dir, "password")
	if err := errors.Join(os.WriteFile(filepath.Join(dir, "operator.json"), document, 0o600), os.WriteFile(password, []byte("hunter2"), 0o600)); err != nil {
		t.Fatal(err)
	}
	account, broadcasts, runs, code := true, 0, false, 0
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cosmos/auth/v1beta1/accounts/" + key.Address:
			if !account {
				http.Error(w, `{"code":5,"message":"account not found"}`, http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`{"account":{"address":"` + key.Address + `","account_number":"7","sequence":"0"}}`))
		case "/cosmos/base/node/v1beta1/config":
			_, _ = w.Write([]byte(`{"minimum_gas_price":"0.004uusdc"}`))
		case "/cosmos/tx/v1beta1/simulate":
			var req struct {
				Tx []byte `json:"tx_bytes"`
			}
			// 200000 gas at 0.004, as Coin.amount (field 2) in the transaction.
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !runs && !bytes.Contains(req.Tx, []byte("\x12\x03800")) {
				t.Errorf("simulated without the fee: %v", err)
			}
			if runs {
				_, _ = w.Write([]byte(`{"gas_info":{"gas_used":"90000"}}`))
				return
			}
			http.Error(w, `{"code":2,"message":"failed to execute message; message index: 0: valid positive amount is required"}`, http.StatusInternalServerError)
		case "/cosmos/tx/v1beta1/txs":
			broadcasts++
			if code < 0 { // no answer
				http.Error(w, "{}", http.StatusBadGateway)
				return
			}
			var req struct {
				Tx []byte `json:"tx_bytes"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			_, _ = fmt.Fprintf(w, `{"tx_response":{"code":%d,"txhash":"%X","raw_log":"refused"}}`, code, sha256.Sum256(req.Tx))
		default:
			http.NotFound(w, r)
		}
	}))
	defer api.Close()
	cfg := config.Config{ChainID: "chain-1"}
	cfg.Node.RPCEndpoint, cfg.Node.RESTEndpoint = api.URL, api.URL
	cfg.Signer.URI, cfg.Signer.PasswordFile = "file://"+dir, password
	cfg.LocalIdentity.OperatorAddress = key.Address
	cfg.Tx.MaxFeeAmount, cfg.Tx.FeeDenom, cfg.Tx.GasLimit = 1000, "uusdc", 200000
	cfg.Tx.MaxAttempts, cfg.Tx.PollAttempts = 2, 1
	tx, err := NewOperatorTx(cfg, "operator.json", signer.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := txclient.MarshalDispatchMessage(txclient.MsgSwitchServiceRoleLock,
		&hubv1.MsgSwitchServiceRoleLock{OperatorAddress: key.Address, NewRole: hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_WORKER})
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.SubmitPayload(context.Background(), txclient.MsgSwitchServiceRoleLock, payload)
	var refused *RefusedError
	if !errors.As(err, &refused) || broadcasts != 0 {
		t.Fatalf("error %v after %d broadcasts", err, broadcasts)
	}
	// What the node answers to a broadcast reaches the caller.
	runs = true
	for _, code = range []int{19, 32} {
		obs, err := tx.SubmitPayload(context.Background(), txclient.MsgSwitchServiceRoleLock, payload)
		if err != nil || !obs.Rejected || obs.Code != uint32(code) || obs.IncludedHeight != 0 {
			t.Fatalf("code %d: %v %+v", code, err, obs)
		}
	}
	code = -1
	var unanswered *txclient.UnansweredError
	if _, err := tx.SubmitPayload(context.Background(), txclient.MsgSwitchServiceRoleLock, payload); !errors.As(err, &unanswered) || len(unanswered.TxHash) != 64 {
		t.Fatalf("error %v, want an UnansweredError with the hash", err)
	}
	account = false
	if _, err := tx.SubmitPayload(context.Background(), txclient.MsgSwitchServiceRoleLock, payload); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("error %v, want ErrNoAccount", err)
	}
}

func TestOwnMaterialEndpoint(t *testing.T) {
	ctx := context.Background()
	var cfg config.Config
	if _, err := OwnMaterialEndpoint(ctx, cfg); !errors.Is(err, ErrMaterialOff) {
		t.Fatalf("error %v", err)
	}
	cfg.Artifacts.Root = t.TempDir()
	cfg.AuditMaterial.Enabled, cfg.AuditMaterial.KeyServiceEndpoint = true, "https://127.0.0.1:18464"
	if _, err := OwnMaterialEndpoint(ctx, cfg); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("error %v, want no certificate yet", err)
	}
	served, err := auditmat.LoadKeyServiceTLS(filepath.Join(cfg.Artifacts.Root, "audit-tls"), cfg.AuditMaterial.KeyServiceEndpoint, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OwnMaterialEndpoint(ctx, cfg); !errors.Is(err, ErrNotPublic) {
		t.Fatalf("error %v, want a refusal of 127.0.0.1", err)
	}
	cfg.V1Verify.AllowPrivateDownloadHosts = true
	e, err := OwnMaterialEndpoint(ctx, cfg)
	if err != nil || [32]byte(e.GetTlsPubkeyHash()) != served.SPKISHA256 || e.GetProtocolVersion() != materialProtocolV2 {
		t.Fatalf("%v %v", err, e)
	}
	cfg.Diffusion.MM7Loopback = true
	if _, err := OwnMaterialEndpoint(ctx, cfg); !errors.Is(err, ErrMaterialVersion) {
		t.Fatalf("error %v", err)
	}
	cfg.AuditMaterial.MemoryOnly = true
	if e, err = OwnMaterialEndpoint(ctx, cfg); err != nil || e.GetProtocolVersion() != materialProtocolV1 {
		t.Fatalf("%v %v", err, e)
	}
}
