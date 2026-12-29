package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/txclient"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

const (
	joinTestChain    = "trueopen-fixture-1"
	joinTestRegistry = "testdata/registry-video-pro6000s.json"
	joinTestCard     = "NVIDIA RTX PRO 6000 Blackwell Server Edition"
	joinTestEnv      = "df8b488f7b0a1a05bfbdd5770f8bdcb175e10f9671adffa4bdaf728044386095"
)

var joinTestModel = strings.Repeat("ab", 32)

// joinFakeChain is a chain that applies what it is sent.
type joinFakeChain struct {
	t           *testing.T
	node        *chainclient.CortexNodeSnapshot
	bondStatus  string
	role        hubv1.ServiceRoleLockV1
	envClass    string
	notAllowed  bool
	live        bool
	check       chainclient.AdmissionCheckView
	checkErr    error
	descriptor  []chainclient.ServiceEndpointSnapshot
	claimable   uint64
	balance     int64
	fee         int64
	readErr     error
	submitErr   map[txclient.Kind]error
	submitLater map[txclient.Kind]bool
	answer      map[txclient.Kind]txclient.Observation
	sent        []txclient.Kind
	payloads    map[txclient.Kind][]byte
}

func (c *joinFakeChain) CortexNode(context.Context, string) (chainclient.CortexNodeSnapshot, error) {
	if c.readErr != nil {
		return chainclient.CortexNodeSnapshot{}, c.readErr
	}
	if c.node == nil {
		return chainclient.CortexNodeSnapshot{}, chainclient.ErrNotFound
	}
	return *c.node, nil
}

func (c *joinFakeChain) ServiceBond(context.Context, string) (chainclient.ServiceBondSnapshot, error) {
	return chainclient.ServiceBondSnapshot{Status: c.bondStatus}, c.readErr
}

func (c *joinFakeChain) ServiceRoleLock(context.Context, string) (hubv1.ServiceRoleLockV1, error) {
	return c.role, c.readErr
}

func (c *joinFakeChain) OperatorEnvClass(context.Context, string, []byte) (*taskv1.QueryOperatorEnvClassResponse, error) {
	if c.envClass == "" {
		return &taskv1.QueryOperatorEnvClassResponse{}, nil
	}
	return &taskv1.QueryOperatorEnvClassResponse{Declared: true, AllowedForModel: !c.notAllowed, State: &taskv1.OperatorEnvClassState{EnvClassId: c.envClass}}, nil
}

func (c *joinFakeChain) ModelSupportLive(context.Context, string, string, bool) (bool, error) {
	return c.live, c.readErr
}

func (c *joinFakeChain) AdmissionCheck(context.Context, string, []byte) (chainclient.AdmissionCheckView, error) {
	return c.check, c.checkErr
}

func (c *joinFakeChain) ServiceDescriptor(_ context.Context, participant, operator string, _ uint64) (chainclient.ServiceDescriptorSnapshot, error) {
	return chainclient.NewServiceDescriptorSnapshot(participant, operator, c.node.CurrentDescriptorVersion.Uint64(), chainclient.HexHash{1}, 5, uint32(len(c.descriptor)), c.descriptor)
}

func (c *joinFakeChain) ClaimableTaskFee(context.Context, string) (uint64, error) {
	return c.claimable, c.readErr
}

func (c *joinFakeChain) Balance(context.Context, string, string) (*big.Int, error) {
	return big.NewInt(c.balance), c.readErr
}

func (c *joinFakeChain) FullFee(context.Context) (uint64, txclient.Coin, error) {
	return 400000, txclient.Coin{Amount: 2000, Denom: "uusdc"}, nil
}

func (c *joinFakeChain) SubmitPayload(_ context.Context, kind txclient.Kind, payload []byte) (txclient.Observation, error) {
	if err := txclient.ValidateMessagePayload(kind, payload); err != nil {
		c.t.Fatalf("%s: %v", kind, err)
	}
	if err := c.submitErr[kind]; err != nil {
		return txclient.Observation{}, err
	}
	if obs, ok := c.answer[kind]; ok {
		return obs, nil
	}
	c.sent = append(c.sent, kind)
	if c.payloads == nil {
		c.payloads = map[txclient.Kind][]byte{}
	}
	c.payloads[kind] = payload
	c.balance -= c.fee
	switch kind {
	case txclient.MsgStakeService:
		c.bondStatus = "REGISTERED"
	case txclient.MsgClaimEarnings:
		c.balance += int64(c.claimable)
		c.claimable = 0
	case txclient.MsgBankSend:
		m, _ := signer.ParseBankSend(payload)
		n, _ := strconv.ParseInt(m.Amount[0].Amount, 10, 64)
		c.balance -= n
	}
	if c.submitLater[kind] {
		return txclient.Observation{TxHash: "AB"}, txclient.ErrInclusionTimeout
	}
	return txclient.Observation{Accepted: true, TxHash: "AB", IncludedHeight: 9}, nil
}

func privateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// newJoinTest is a machine with keys and a fake chain.
func newJoinTest(t *testing.T) (*joinRun, *joinFakeChain) {
	t.Helper()
	dir, password := privateDir(t), passwordFile(t, "hunter2")
	payout, err := signer.GenerateServiceKey("trueopen")
	if err != nil {
		t.Fatal(err)
	}
	res := &joinResult{}
	if err := joinKeys(joinKeysOptions{chainID: joinTestChain, hrp: "trueopen", keyDir: dir, passwordFile: password,
		payout: joinPayout{Address: payout.Address, MinAmount: 1_000_000, Reserve: 1_000_000, IntervalSeconds: 600}}, res); err != nil {
		t.Fatal(err)
	}
	account, err := readJoinAccount(dir)
	if err != nil {
		t.Fatal(err)
	}
	var cfg config.Config
	cfg.ChainID, cfg.Signer.URI, cfg.Signer.PasswordFile, cfg.Tx.FeeDenom = joinTestChain, "file://"+dir, password, "uusdc"
	chain := &joinFakeChain{t: t, submitErr: map[txclient.Kind]error{}, submitLater: map[txclient.Kind]bool{}}
	return &joinRun{cfg: cfg, account: account, chain: chain, tx: chain, res: &joinResult{},
		gpuNames: func(context.Context) ([]string, error) { return []string{joinTestCard}, nil },
		dial:     func(context.Context, *hubv1.ServiceEndpointV1) error { return nil }}, chain
}

func (c *joinFakeChain) register(service string, version uint64) {
	c.node = &chainclient.CortexNodeSnapshot{CurrentServiceAddress: service, CurrentDescriptorVersion: chainclient.Uint64String(version)}
	c.bondStatus = "ACTIVE"
}

// again finishes the step and returns its result, leaving a fresh one behind.
func (j *joinRun) again(err error) *joinResult {
	res := j.res
	res.finish(err)
	j.res = &joinResult{}
	return res
}

func wantResult(t *testing.T, res *joinResult, state, code string) {
	t.Helper()
	if res.State != state || res.Code != code {
		t.Fatalf("state %q code %q (%s), want %q %q", res.State, res.Code, res.MessageEN, state, code)
	}
}

func TestJoinKeys(t *testing.T) {
	payout, err := signer.GenerateServiceKey("trueopen")
	if err != nil {
		t.Fatal(err)
	}
	other, err := signer.GenerateServiceKey("trueopen")
	if err != nil {
		t.Fatal(err)
	}
	dir, password := privateDir(t), passwordFile(t, "hunter2")
	args := []string{"join", "keys", "--chain-id", joinTestChain, "--key-dir", dir, "--password-file", password}
	call := func(extra ...string) (*joinResult, error) {
		var out bytes.Buffer
		err := run(append(slices.Clone(args), extra...), &out)
		if strings.Contains(out.String(), "hunter2") || strings.Contains(out.String(), "ciphertext") {
			t.Fatal("the output holds a secret")
		}
		var res joinResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("%v: %s", err, out.String())
		}
		return &res, err
	}

	res, err := call()
	var exit *joinExit
	if !errors.As(err, &exit) || exit.code != 20 {
		t.Fatalf("error %v, want exit code 20", err)
	}
	wantResult(t, res, stateRefused, "PAYOUT_ADDRESS_REQUIRED")
	res, _ = call("--payout-address", payout.Address[:len(payout.Address)-1]+"b")
	wantResult(t, res, stateRefused, "PAYOUT_ADDRESS_INVALID")
	if files, _ := os.ReadDir(dir); len(files) != 0 {
		t.Fatalf("a refused run left files: %v", files)
	}

	first, err := call("--payout-address", payout.Address)
	if err != nil || !first.Changed || first.OperatorAddress == first.ServiceAddress {
		t.Fatalf("first run: %v %+v", err, first)
	}
	for _, name := range []string{operatorKeyFile, serviceKeyFile, joinAccountFile} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, info, err)
		}
	}
	second, err := call("--payout-address", payout.Address)
	if err != nil || second.Changed || second.OperatorAddress != first.OperatorAddress || second.ServiceAddress != first.ServiceAddress {
		t.Fatalf("second run: %v %+v", err, second)
	}
	res, _ = call("--payout-address", first.OperatorAddress, "--replace-payout")
	wantResult(t, res, stateRefused, "PAYOUT_ADDRESS_INVALID")
	res, _ = call("--payout-address", other.Address)
	wantResult(t, res, stateRefused, "PAYOUT_MISMATCH")
	if res, err = call("--payout-address", other.Address, "--replace-payout"); err != nil || res.PayoutAddress != other.Address {
		t.Fatalf("replace: %v %+v", err, res)
	}
	res, _ = call("--operator", payout.Address)
	wantResult(t, res, stateRefused, "KEY_MISMATCH")

	// A lost key file is never made again: the chain knows the old one.
	if err := os.Remove(filepath.Join(dir, serviceKeyFile)); err != nil {
		t.Fatal(err)
	}
	res, _ = call("--payout-address", other.Address)
	wantResult(t, res, stateRefused, "KEYS_MISSING")
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	res, _ = call("--payout-address", other.Address)
	wantResult(t, res, stateRefused, "FILE_MODE")
}

func TestJoinKeysWithTheOperatorKeyElsewhere(t *testing.T) {
	dir := privateDir(t)
	res := &joinResult{}
	if err := joinKeys(joinKeysOptions{chainID: joinTestChain, keyDir: dir, passwordFile: passwordFile(t, "hunter2"), operator: onboardTestOperator}, res); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, operatorKeyFile)); !os.IsNotExist(err) {
		t.Fatalf("an operator key was made: %v", err)
	}
	a, err := readJoinAccount(dir)
	if err != nil || a.OperatorAddress != onboardTestOperator || a.OperatorKeyRef != "" || a.Payout != nil {
		t.Fatalf("%v %+v", err, a)
	}
}

func TestJoinRegister(t *testing.T) {
	j, chain := newJoinTest(t)
	ctx := context.Background()
	res := j.again(j.register(ctx, 0))
	wantResult(t, res, stateDone, "")
	if !res.Changed || !slices.Equal(chain.sent, []txclient.Kind{txclient.MsgStakeService, txclient.MsgSwitchServiceRoleLock}) {
		t.Fatalf("sent %v", chain.sent)
	}
	var msg hubv1.MsgStakeService
	if err := protojson.Unmarshal(chain.payloads[txclient.MsgStakeService], &msg); err != nil {
		t.Fatal(err)
	}
	if got := msg.GetAction().GetRegister().GetAmount().GetAtomicUnits(); got != "0" {
		t.Fatalf("amount %q", got)
	}

	// Run again: nothing is sent.
	chain.register(j.account.ServiceAddress, 0)
	chain.role, chain.sent = hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_WORKER, nil
	if res = j.again(j.register(ctx, 0)); res.State != stateDone || res.Changed || len(chain.sent) != 0 {
		t.Fatalf("%+v sent %v", res, chain.sent)
	}
	// Interrupted between the two: only the role lock is missing.
	chain.role = hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_UNSPECIFIED
	j.again(j.register(ctx, 0))
	if !slices.Equal(chain.sent, []txclient.Kind{txclient.MsgSwitchServiceRoleLock}) {
		t.Fatalf("sent %v", chain.sent)
	}
	chain.sent, chain.role = nil, hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_VERIFIER
	wantResult(t, j.again(j.register(ctx, 0)), stateRefused, "ROLE_LOCKED")
	chain.bondStatus = "UNBONDING"
	wantResult(t, j.again(j.register(ctx, 0)), stateRefused, "SERVICE_ENDED")
	chain.register("trueopen1another", 0)
	wantResult(t, j.again(j.register(ctx, 0)), stateRefused, "KEY_MISMATCH")
	chain.readErr = errors.New("no answer")
	if res = j.again(j.register(ctx, 0)); res.Code != "CHAIN_UNREACHABLE" || !res.Retryable || len(chain.sent) != 0 {
		t.Fatalf("%+v sent %v", res, chain.sent)
	}
}

func TestJoinRegisterRefusals(t *testing.T) {
	j, chain := newJoinTest(t)
	for reason, code := range map[string]string{
		"failed to execute message; message index: 0: valid positive amount is required": "BOND_REQUIRED",
		"spendable balance 0uusdc is smaller than 5uusdc: insufficient funds":            "INSUFFICIENT_FUNDS",
		"something else": "CHAIN_REJECTED",
	} {
		chain.submitErr[txclient.MsgStakeService] = &daemon.RefusedError{Reason: reason}
		wantResult(t, j.again(j.register(context.Background(), 0)), stateRefused, code)
	}
	chain.submitErr[txclient.MsgStakeService] = daemon.ErrNoAccount
	wantResult(t, j.again(j.register(context.Background(), 0)), stateRefused, "ACCOUNT_NOT_FOUND")
	delete(chain.submitErr, txclient.MsgStakeService)
	chain.submitLater[txclient.MsgStakeService] = true
	res := j.again(j.register(context.Background(), 0))
	wantResult(t, res, stateSubmitted, "NOT_CONFIRMED")
	if len(res.Txs) != 1 || len(chain.sent) != 1 {
		t.Fatalf("an unconfirmed registration was followed by another message: %v", chain.sent)
	}
}

// A transaction of an earlier run that is still waiting is no refusal.
func TestJoinRegisterWhileAnEarlierTransactionWaits(t *testing.T) {
	j, chain := newJoinTest(t)
	for code, want := range map[uint32][2]string{
		txclient.CodeTxInMempoolCache: {stateSubmitted, "NOT_CONFIRMED"},
		txclient.CodeWrongSequence:    {stateError, "CHAIN_BUSY"},
		txclient.CodeMempoolFull:      {stateError, "CHAIN_BUSY"},
	} {
		chain.answer = map[txclient.Kind]txclient.Observation{txclient.MsgStakeService: {Rejected: true, Code: code, TxHash: "AB", RejectReason: "x"}}
		res := j.again(j.register(context.Background(), 0))
		wantResult(t, res, want[0], want[1])
		if !res.Retryable || (len(res.Txs) == 1) != (code == txclient.CodeTxInMempoolCache) {
			t.Fatalf("code %d: %+v", code, res)
		}
	}
}

func TestJoinMessagesHideURLs(t *testing.T) {
	res := &joinResult{}
	res.finish(chainErr(errors.New(`Post "https://user:pw@node.example:26657/key123?token=t": EOF`)))
	if !strings.Contains(res.MessageEN, "https://node.example:26657") || strings.Contains(res.MessageEN, "key123") || strings.Contains(res.MessageZH, "pw") {
		t.Fatal(res.MessageEN)
	}
}

// Interrupted before join.json: the next run keeps the keys that are there.
func TestJoinKeysAfterAnInterruption(t *testing.T) {
	j, _ := newJoinTest(t)
	dir, err := joinKeyDir(j.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Remove(filepath.Join(dir, joinAccountFile)), os.Remove(filepath.Join(dir, serviceKeyFile))); err != nil {
		t.Fatal(err)
	}
	res := &joinResult{}
	o := joinKeysOptions{chainID: joinTestChain, hrp: "trueopen", keyDir: dir, passwordFile: j.cfg.Signer.PasswordFile, payout: *j.account.Payout}
	if err := joinKeys(o, res); err != nil || res.OperatorAddress != j.account.OperatorAddress {
		t.Fatalf("%v %+v", err, res)
	}
	o.keyDir = "keys"
	wantResult(t, j.again(joinKeys(o, res)), stateRefused, "KEY_DIR_INVALID")
}

func TestJoinDeclare(t *testing.T) {
	j, chain := newJoinTest(t)
	ctx := context.Background()
	declare := func() *joinResult { return j.again(j.declare(ctx, "0x"+joinTestModel, joinTestRegistry)) }
	wantResult(t, declare(), stateRefused, "NOT_REGISTERED")
	chain.register(j.account.ServiceAddress, 0)
	res := declare()
	wantResult(t, res, stateDone, "")
	if res.EnvClassID != joinTestEnv || !slices.Equal(chain.sent, []txclient.Kind{txclient.MsgDeclareOperatorEnvClass, txclient.MsgDeclareModelSupport}) {
		t.Fatalf("%+v sent %v", res, chain.sent)
	}
	// A text node declares verification too, a node of image or audio models does not.
	wantVerification := func(want bool) {
		t.Helper()
		var msg txclient.DeclareModelSupportMessage
		if err := json.Unmarshal(chain.payloads[txclient.MsgDeclareModelSupport], &msg); err != nil {
			t.Fatal(err)
		}
		if !msg.InferenceCapability || msg.VerificationCapability != want {
			t.Fatalf("declared %+v", msg)
		}
	}
	wantVerification(true)
	chain.sent, chain.envClass, chain.live = nil, joinTestEnv, true
	if res = declare(); res.State != stateDone || res.Changed || len(chain.sent) != 0 {
		t.Fatalf("%+v sent %v", res, chain.sent)
	}
	chain.live = false // expired
	j.cfg.Diffusion.ServiceURL = "http://127.0.0.1:8090"
	declare()
	wantVerification(false)
	if !slices.Equal(chain.sent, []txclient.Kind{txclient.MsgDeclareModelSupport}) {
		t.Fatalf("sent %v", chain.sent)
	}
	chain.sent, chain.notAllowed = nil, true
	wantResult(t, declare(), stateRefused, "ENV_CLASS_NOT_ALLOWED")
	chain.envClass = strings.Repeat("0", 64)
	wantResult(t, declare(), stateRefused, "ENV_CLASS_CONFLICT")
	j.gpuNames = func(context.Context) ([]string, error) {
		return []string{"NVIDIA RTX PRO 6000 Blackwell Workstation Edition"}, nil
	}
	wantResult(t, declare(), stateRefused, "CARD_NOT_SUPPORTED")
	if len(chain.sent) != 0 {
		t.Fatalf("sent %v", chain.sent)
	}
	wantResult(t, j.again(j.declare(ctx, "12", joinTestRegistry)), stateRefused, "MODEL_ID_INVALID")
}

func TestRegisteredCardRefusesAnEditedFile(t *testing.T) {
	raw, err := os.ReadFile(joinTestRegistry)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "registry.json")
	if err := os.WriteFile(path, bytes.Replace(raw, []byte(joinTestCard), []byte("NVIDIA GeForce RTX 4090"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = registeredCard(path)
	var j *joinError
	if !errors.As(err, &j) || j.Code != "REGISTRY_INVALID" {
		t.Fatalf("error %v", err)
	}
}

func TestJoinPublishEndpoint(t *testing.T) {
	j, chain := newJoinTest(t)
	ctx := context.Background()
	own := &hubv1.ServiceEndpointV1{EndpointKind: hubv1.ServiceEndpointKind_SERVICE_ENDPOINT_KIND_WORKER_MATERIAL,
		Uri: "https://203.0.113.5:18464", ProtocolVersion: "v2", TlsPubkeyHash: bytes.Repeat([]byte{7}, 32)}
	endpointErr := fmt.Errorf("key service TLS: %w", os.ErrNotExist)
	j.endpoint = func(context.Context, config.Config) (*hubv1.ServiceEndpointV1, error) { return own, endpointErr }
	wantResult(t, j.again(j.publishEndpoint(ctx)), stateRefused, "NODE_NOT_STARTED")
	endpointErr = daemon.ErrNotPublic
	wantResult(t, j.again(j.publishEndpoint(ctx)), stateRefused, "ENDPOINT_NOT_PUBLIC")
	endpointErr = nil
	wantResult(t, j.again(j.publishEndpoint(ctx)), stateRefused, "NOT_REGISTERED")

	chain.register(j.account.ServiceAddress, 0)
	j.dial = func(context.Context, *hubv1.ServiceEndpointV1) error { return daemon.ErrOtherServer }
	wantResult(t, j.again(j.publishEndpoint(ctx)), stateRefused, "ENDPOINT_OTHER_SERVER")
	j.dial = func(context.Context, *hubv1.ServiceEndpointV1) error { return errors.New("no route") }
	res := j.again(j.publishEndpoint(ctx))
	wantResult(t, res, stateDone, "")
	if !slices.Equal(res.Warnings, []string{"ENDPOINT_NOT_VERIFIED"}) || len(chain.sent) != 1 {
		t.Fatalf("%+v sent %v", res, chain.sent)
	}

	// The endpoints of other kinds stay; an old address of this one goes.
	health := chainclient.ServiceEndpointSnapshot{Kind: chainclient.EndpointKindHealthHTTPS, URI: "https://203.0.113.5:1", ProtocolVersion: "v1"}
	material := chainclient.ServiceEndpointSnapshot{Kind: chainclient.EndpointKindWorkerMaterial, URI: "https://203.0.113.9:18464", ProtocolVersion: "v2",
		TLSPubkeyHash: chainclient.NewOptionalHash32(chainclient.HexHash(own.TlsPubkeyHash))}
	chain.register(j.account.ServiceAddress, 3)
	chain.descriptor = []chainclient.ServiceEndpointSnapshot{health, material}
	j.again(j.publishEndpoint(ctx))
	var msg hubv1.MsgUpdateServiceDescriptor
	if err := protojson.Unmarshal(chain.payloads[txclient.MsgUpdateServiceDescriptor], &msg); err != nil {
		t.Fatal(err)
	}
	if e := msg.GetDescriptor_().GetEndpoints(); msg.GetExpectedDescriptorVersion() != 3 || len(e) != 2 || e[0].GetUri() != health.URI || e[1].GetUri() != own.Uri {
		t.Fatalf("message %v", &msg)
	}
	material.URI = own.Uri
	chain.descriptor, chain.sent = []chainclient.ServiceEndpointSnapshot{health, material}, nil
	if res = j.again(j.publishEndpoint(ctx)); res.State != stateDone || res.Changed || len(chain.sent) != 0 {
		t.Fatalf("%+v sent %v", res, chain.sent)
	}
}

func TestJoinUnsigned(t *testing.T) {
	j, chain := newJoinTest(t)
	j.tx, j.out = nil, filepath.Join(t.TempDir(), "unsigned")
	res := j.again(j.register(context.Background(), 0))
	wantResult(t, res, stateNeedsSignature, "")
	if res.Changed || len(chain.sent) != 0 || len(res.UnsignedFiles) != 2 {
		t.Fatalf("%+v", res)
	}
	raw, err := os.ReadFile(res.UnsignedFiles[0])
	if err != nil {
		t.Fatal(err)
	}
	var tx struct {
		Body struct {
			Messages []map[string]any `json:"messages"`
		} `json:"body"`
		AuthInfo struct {
			Fee struct {
				Amount   []map[string]string `json:"amount"`
				GasLimit string              `json:"gas_limit"`
			} `json:"fee"`
		} `json:"auth_info"`
	}
	if err := json.Unmarshal(raw, &tx); err != nil {
		t.Fatal(err)
	}
	if tx.Body.Messages[0]["@type"] != "/hub.v1.MsgStakeService" || tx.AuthInfo.Fee.GasLimit != "400000" || tx.AuthInfo.Fee.Amount[0]["amount"] != "2000" {
		t.Fatalf("%s", raw)
	}
}

func TestJoinPayout(t *testing.T) {
	j, chain := newJoinTest(t)
	ctx := context.Background()
	chain.fee = 500

	// 1 USDC stays for fees and less than 1 USDC is not worth a transfer.
	chain.balance, chain.claimable = 1_200_000, 700_000
	if res := j.again(j.payout(ctx)); res.State != stateDone || res.Changed || len(chain.sent) != 0 {
		t.Fatalf("%+v sent %v", res, chain.sent)
	}
	chain.claimable = 5_000_000
	res := j.again(j.payout(ctx))
	wantResult(t, res, stateDone, "")
	if want := "5199500"; res.PaidOut != want { // less the claim's fee
		t.Fatalf("paid %s, want %s", res.PaidOut, want)
	}
	m, err := signer.ParseBankSend(chain.payloads[txclient.MsgBankSend])
	if err != nil || m.ToAddress != j.account.Payout.Address || m.FromAddress != j.account.OperatorAddress {
		t.Fatalf("%v %+v", err, m)
	}
	if chain.balance != 1_000_000-500 {
		t.Fatalf("balance %d", chain.balance)
	}

	// Claimed, then interrupted: the next run sends what lies there.
	chain.balance, chain.sent = 4_000_000, nil
	if res = j.again(j.payout(ctx)); res.PaidOut != "3000000" || !slices.Equal(chain.sent, []txclient.Kind{txclient.MsgBankSend}) {
		t.Fatalf("%+v sent %v", res, chain.sent)
	}
	// An unconfirmed claim is not followed by a transfer.
	chain.claimable, chain.sent, chain.submitLater[txclient.MsgClaimEarnings] = 5_000_000, nil, true
	wantResult(t, j.again(j.payout(ctx)), stateSubmitted, "NOT_CONFIRMED")
	if len(chain.sent) != 1 {
		t.Fatalf("sent %v", chain.sent)
	}
	delete(chain.submitLater, txclient.MsgClaimEarnings)

	// A claim the chain refuses does not hold back what lies on the address.
	chain.claimable, chain.balance, chain.sent = 1, 4_000_000, nil
	chain.submitErr[txclient.MsgClaimEarnings] = &daemon.RefusedError{Reason: "below min_claim_amount"}
	if res = j.again(j.payout(ctx)); res.PaidOut != "3000000" || !slices.Equal(res.Warnings, []string{"CLAIM_REFUSED"}) {
		t.Fatalf("%+v", res)
	}
	// Without a reserve the transfer still leaves its own fee.
	j.account.Payout.Reserve, chain.claimable, chain.balance = 0, 0, 4_000_000
	if res = j.again(j.payout(ctx)); res.PaidOut != "3998000" {
		t.Fatalf("%+v", res)
	}
	j.account.Payout.Address = j.account.ServiceAddress
	wantResult(t, j.again(j.payout(ctx)), stateRefused, "PAYOUT_ADDRESS_INVALID")
}

func TestJoinStatusAndRequestCheck(t *testing.T) {
	j, chain := newJoinTest(t)
	ctx := context.Background()
	j.submitter = j.account.ServiceAddress // the operator key is elsewhere
	own := &hubv1.ServiceEndpointV1{EndpointKind: hubv1.ServiceEndpointKind_SERVICE_ENDPOINT_KIND_WORKER_MATERIAL,
		Uri: "https://203.0.113.5:18464", ProtocolVersion: "v2", TlsPubkeyHash: bytes.Repeat([]byte{7}, 32)}
	j.endpoint = func(context.Context, config.Config) (*hubv1.ServiceEndpointV1, error) { return own, nil }
	status := func() *joinResult { return j.again(j.status(ctx, []string{joinTestModel})) }
	request := func() *joinResult {
		return j.again(j.requestCheck(ctx, joinTestModel))
	}
	wantStep := func(step string) {
		t.Helper()
		res := status()
		wantResult(t, res, stateIncomplete, "STEP_MISSING")
		if res.NextStep != step {
			t.Fatalf("next step %q, want %q", res.NextStep, step)
		}
	}
	set := func(s hubv1.AdmissionCheckStatus) {
		chain.check = chainclient.AdmissionCheckView{Rule: 1, State: &hubv1.AdmissionCheckState{Status: s, RetryHeight: 77,
			Reason: hubv1.AdmissionCheckReason_ADMISSION_CHECK_REASON_NO_RESULT}}
	}

	wantStep("register")
	chain.register(j.account.ServiceAddress, 0)
	wantStep("register") // the role lock
	chain.role = hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_WORKER
	wantStep("declare")
	chain.check.Rule = 1
	wantResult(t, request(), stateRefused, "NOT_DECLARED")
	chain.envClass, chain.live = joinTestEnv, true
	wantStep("publish-endpoint")
	chain.register(j.account.ServiceAddress, 1)
	chain.descriptor = []chainclient.ServiceEndpointSnapshot{{Kind: chainclient.EndpointKindWorkerMaterial, URI: own.Uri, ProtocolVersion: "v2",
		TLSPubkeyHash: chainclient.NewOptionalHash32(chainclient.HexHash(own.TlsPubkeyHash))}}

	wantResult(t, status(), stateWaiting, "CHECK_NOT_REQUESTED")
	if len(chain.sent) != 0 {
		t.Fatalf("status sent %v", chain.sent)
	}
	wantResult(t, request(), stateWaiting, "CHECK_RUNNING")
	var msg hubv1.MsgRequestAdmissionCheck
	if err := protojson.Unmarshal(chain.payloads[txclient.MsgRequestAdmissionCheck], &msg); err != nil {
		t.Fatal(err)
	}
	if msg.GetSubmitterAddress() != j.account.ServiceAddress || msg.GetOperatorAddress() != j.account.OperatorAddress {
		t.Fatalf("message %v", &msg)
	}

	// While a check runs, has passed or may not be repeated yet, nothing is sent.
	chain.sent = nil
	set(hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_TESTING)
	wantResult(t, status(), stateWaiting, "CHECK_RUNNING")
	wantResult(t, request(), stateWaiting, "CHECK_RUNNING")
	set(hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_FAILED)
	res := status()
	wantResult(t, res, stateRefused, "CHECK_FAILED")
	if m := res.Models[0]; m.Reason != "no_result" || m.RetryHeight != 77 || m.TakesOrders {
		t.Fatalf("%+v", m)
	}
	wantResult(t, request(), stateRefused, "CHECK_FAILED")
	set(hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_PASSED)
	wantResult(t, request(), stateDone, "")
	if res = status(); res.State != stateDone || res.Models[0].TakesOrders {
		t.Fatalf("passed in this epoch: %+v", res)
	}
	chain.check.InForce = true
	if res = status(); res.State != stateDone || !res.Models[0].TakesOrders {
		t.Fatalf("%+v", res)
	}
	set(99)
	wantResult(t, status(), stateWaiting, "CHECK_RUNNING")
	chain.check = chainclient.AdmissionCheckView{}
	if res = request(); res.State != stateDone || len(chain.sent) != 0 {
		t.Fatalf("%+v sent %v", res, chain.sent)
	}
	if res = status(); res.State != stateDone || !res.Models[0].TakesOrders {
		t.Fatalf("%+v", res)
	}
	// Not read is not passed.
	chain.checkErr = errors.New("no answer")
	if res = status(); res.State != stateWaiting || res.Models[0].Admission != admissionUnknown || res.Models[0].TakesOrders {
		t.Fatalf("%+v", res)
	}
	chain.checkErr = nil
	set(hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_FAILED)
	chain.check.Retry = true
	if res = status(); res.Code != "CHECK_FAILED" || res.NextStep != "request-check" {
		t.Fatalf("%+v", res)
	}
	wantResult(t, request(), stateWaiting, "CHECK_RUNNING")
	if len(chain.sent) != 1 {
		t.Fatalf("sent %v", chain.sent)
	}

	// Written for another machine, nothing is sent.
	j.tx, j.out = nil, t.TempDir()
	if res = request(); res.State != stateNeedsSignature || len(res.UnsignedFiles) != 1 || len(chain.sent) != 1 {
		t.Fatalf("%+v sent %v", res, chain.sent)
	}
	j.tx = chain
	chain.submitErr[txclient.MsgRequestAdmissionCheck] = daemon.ErrNoAccount
	if res = request(); res.Code != "ACCOUNT_NOT_FOUND" || !strings.Contains(res.MessageEN, "--unsigned-out") {
		t.Fatalf("%+v", res)
	}
	chain.submitErr[txclient.MsgRequestAdmissionCheck] = &daemon.RefusedError{Reason: "refused"}
	wantResult(t, request(), stateRefused, "CHAIN_REJECTED")

	j.endpoint = func(context.Context, config.Config) (*hubv1.ServiceEndpointV1, error) {
		return nil, errors.New("unread")
	}
	chain.check = chainclient.AdmissionCheckView{}
	if res = status(); res.State != stateDone || !slices.Equal(res.Warnings, []string{"ENDPOINT_NOT_COMPARED"}) {
		t.Fatalf("%+v", res)
	}
}
