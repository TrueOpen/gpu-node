package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/txclient"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
)

// joinFormat names the JSON every join command prints on stdout, one object per
// run. Fields are added, never changed.
const joinFormat = "trueopen-join-v1"

const (
	stateDone           = "done"
	stateSubmitted      = "submitted"
	stateNeedsSignature = "needs_signature"
	stateWaiting        = "waiting"
	stateIncomplete     = "incomplete"
	stateRefused        = "refused"
	stateError          = "error"
)

// joinExitCodes are the process's exit codes. 1 is a wrong command line, which
// prints no JSON.
var joinExitCodes = map[string]int{stateDone: 0, stateSubmitted: 10, stateNeedsSignature: 11, stateWaiting: 12, stateIncomplete: 13, stateRefused: 20, stateError: 30}

type joinTxRecord struct {
	Type   string `json:"type"`
	Hash   string `json:"hash"`
	Height uint64 `json:"height"`
}

type joinResult struct {
	Format          string         `json:"format"`
	Step            string         `json:"step"`
	State           string         `json:"state"`
	Changed         bool           `json:"changed"`
	OperatorAddress string         `json:"operator_address"`
	ServiceAddress  string         `json:"service_address"`
	PayoutAddress   string         `json:"payout_address,omitempty"`
	ModelID         string         `json:"model_id,omitempty"`
	EnvClassID      string         `json:"env_class_id,omitempty"`
	PaidOut         string         `json:"paid_out,omitempty"`
	Models          []joinModel    `json:"models,omitempty"`
	NextStep        string         `json:"next_step,omitempty"`
	Txs             []joinTxRecord `json:"txs"`
	UnsignedFiles   []string       `json:"unsigned_files"`
	Warnings        []string       `json:"warnings"`
	Code            string         `json:"code"`
	MessageZH       string         `json:"message_zh"`
	MessageEN       string         `json:"message_en"`
	Retryable       bool           `json:"retryable"`
}

// joinError ends a step. Err, when set, is added to both messages.
type joinError struct {
	State, Code string
	ZH, EN      string
	Retryable   bool
	Err         error
}

func (e *joinError) Error() string { return e.Code + ": " + e.EN }

func refused(code, zh, en string) error {
	return &joinError{State: stateRefused, Code: code, ZH: zh, EN: en}
}

// joinExit carries a join command's exit code to main; its result is printed.
type joinExit struct{ code int }

func (e *joinExit) Error() string { return fmt.Sprintf("join ended with exit code %d", e.code) }

func (r *joinResult) finish(err error) {
	if err == nil {
		if r.State == "" {
			r.State = stateDone
		}
		return
	}
	r.State, r.Code, r.Retryable = stateError, "LOCAL_ERROR", false
	r.MessageZH, r.MessageEN = "出错", "Failed"
	var j *joinError
	var chain *daemon.RefusedError
	switch {
	case errors.As(err, &j):
		r.State, r.Code, r.Retryable = j.State, j.Code, j.Retryable
		r.MessageZH, r.MessageEN = j.ZH, j.EN
		if j.Err == nil {
			return
		}
		err = j.Err
	case errors.Is(err, daemon.ErrNoAccount):
		r.State, r.Code = stateRefused, "ACCOUNT_NOT_FOUND"
		r.MessageZH = "操作者地址在链上还没有账户，先转入少量 USDC"
		r.MessageEN = "The operator address has no account on chain; send it a small amount of USDC first"
		return
	case errors.As(err, &chain):
		r.chainRefused(chain.Reason)
		return
	case errors.Is(err, txclient.ErrRetryableCosmos), errors.Is(err, context.DeadlineExceeded):
		r.Code, r.Retryable = "CHAIN_UNREACHABLE", true
		r.MessageZH, r.MessageEN = "链接口没有应答", "The chain node did not answer"
	}
	reason := hideURLs(err.Error())
	r.MessageZH += "：" + reason
	r.MessageEN += ": " + reason
}

var urlPattern = regexp.MustCompile(`https?://[^\s"']+`)

// hideURLs cuts every URL to its host: a node's address may hold an access key.
func hideURLs(text string) string {
	return urlPattern.ReplaceAllStringFunc(text, func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil {
			return "(URL)"
		}
		return u.Scheme + "://" + u.Host
	})
}

// chainRefused names the refusals an operator can act on.
func (r *joinResult) chainRefused(reason string) {
	r.State, r.Retryable, reason = stateRefused, false, hideURLs(reason)
	switch {
	case strings.Contains(reason, "insufficient fund"):
		r.Code, r.MessageZH, r.MessageEN = "INSUFFICIENT_FUNDS", "签名地址余额不足", "The signing address does not have enough funds"
	case strings.Contains(reason, "valid positive amount is required"):
		r.Code, r.MessageZH, r.MessageEN = "BOND_REQUIRED", "这条链登记时需要保证金", "This chain needs a bond to register"
	case strings.Contains(reason, "does not allow the environment class"):
		r.Code, r.MessageZH, r.MessageEN = "ENV_CLASS_NOT_ALLOWED", "模型不允许这个环境类", "The model does not allow this environment class"
	default:
		r.Code, r.MessageZH, r.MessageEN = "CHAIN_REJECTED", "链拒绝了交易", "The chain refused the transaction"
	}
	r.MessageZH += "：" + reason
	r.MessageEN += ": " + reason
}

func (r *joinResult) print(stdout io.Writer, indent bool) error {
	for _, list := range []*[]string{&r.UnsignedFiles, &r.Warnings} {
		if *list == nil {
			*list = []string{}
		}
	}
	if r.Txs == nil {
		r.Txs = []joinTxRecord{}
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	if indent {
		encoder.SetIndent("", "  ")
	}
	return encoder.Encode(r)
}

func (r *joinResult) end(stdout io.Writer, err error) error {
	r.finish(err)
	if err := r.print(stdout, true); err != nil {
		return err
	}
	if code := joinExitCodes[r.State]; code != 0 {
		return &joinExit{code: code}
	}
	return nil
}

type joinChain interface {
	joinReader
	FullFee(ctx context.Context) (uint64, txclient.Coin, error)
}

type joinSender interface {
	SubmitPayload(ctx context.Context, kind txclient.Kind, payload []byte) (txclient.Observation, error)
}

// joinRun is one step against the chain.
type joinRun struct {
	cfg     config.Config
	account joinAccount
	chain   joinChain
	// submitter is the address that signs with tx.
	submitter string
	tx        joinSender // nil: the transactions are written to unsignedOut
	out       string
	res       *joinResult

	gpuNames func(context.Context) ([]string, error)
	endpoint func(context.Context, config.Config) (*hubv1.ServiceEndpointV1, error)
	dial     func(context.Context, *hubv1.ServiceEndpointV1) error
}

type joinFlags struct {
	config, unsignedOut string
	timeout             time.Duration
}

func (f *joinFlags) add(cmd *cobra.Command, unsigned bool) {
	cmd.Flags().StringVar(&f.config, "config", "", "cortexd configuration (required)")
	cmd.Flags().DurationVar(&f.timeout, "timeout", 2*time.Minute, "how long to wait for the transactions")
	if unsigned {
		cmd.Flags().StringVar(&f.unsignedOut, "unsigned-out", "", "write unsigned transactions to this directory and send nothing")
	}
}

// joinKey is the key a step signs with.
type joinKey int

const (
	keyNone     joinKey = iota // it only reads
	keyOperator                // the operator's
	keyTransfer                // the operator's, also for bank transfers
	keyEither                  // the operator's if it is here, else the service key
)

// openJoinRun loads the configuration, the account written by `join keys` and,
// unless the transactions are only written, the operator key.
func openJoinRun(f joinFlags, res *joinResult, key joinKey) (*joinRun, error) {
	cfg, err := config.LoadFileWithOverrides(f.config, nil)
	if err != nil {
		return nil, err
	}
	dir, err := joinKeyDir(cfg)
	if err != nil {
		return nil, err
	}
	account, err := readJoinAccount(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, refused("KEYS_MISSING", "还没有生成密钥，先运行 cortexctl join keys", "There are no keys yet; run cortexctl join keys first")
	}
	if err != nil {
		return nil, err
	}
	res.OperatorAddress, res.ServiceAddress = account.OperatorAddress, account.ServiceAddress
	if account.ChainID != cfg.ChainID || account.OperatorAddress != cfg.LocalIdentity.OperatorAddress || account.ServiceKeyRef != cfg.LocalIdentity.ServiceKeyRef {
		return nil, refused("KEY_MISMATCH", "密钥目录和节点配置的链、操作者地址或服务密钥不一致",
			"The key directory and the node configuration differ in the chain, the operator address or the service key")
	}
	run := &joinRun{cfg: cfg, account: account, submitter: account.OperatorAddress, out: f.unsignedOut, res: res,
		gpuNames: nvidiaGPUNames, endpoint: daemon.OwnMaterialEndpoint, dial: daemon.DialMaterialEndpoint}
	for _, ref := range []string{account.OperatorKeyRef, account.ServiceKeyRef} {
		if ref == "" {
			continue
		}
		if err := keyFilePresent(filepath.Join(dir, ref)); err != nil {
			return nil, err
		}
	}
	if key != keyNone && f.unsignedOut == "" {
		ref, address := account.OperatorKeyRef, account.OperatorAddress
		if ref == "" && key == keyEither {
			ref, address = account.ServiceKeyRef, account.ServiceAddress
		}
		if ref == "" && key == keyTransfer {
			return nil, refused("NO_LOCAL_OPERATOR_KEY", "操作者密钥不在本机，无法在这里领取和转出；到保管密钥的电脑上用 noded tx hub claim-earnings <操作者地址> all 领取",
				"The operator key is not on this machine, so nothing can be claimed or sent here; claim where the key is kept, with noded tx hub claim-earnings <operator address> all")
		}
		if ref == "" {
			return nil, refused("NO_LOCAL_OPERATOR_KEY", "操作者密钥不在本机，请加 --unsigned-out，再到保管密钥的电脑上签名",
				"The operator key is not on this machine; pass --unsigned-out and sign where the key is kept")
		}
		if !cfg.Tx.Enabled {
			return nil, refused("TX_DISABLED", "节点配置没有启用交易", "tx.enabled is off in the node configuration")
		}
		operator, err := daemon.NewOperatorTx(cfg, ref, signer.OpenOptions{AllowBankSend: key == keyTransfer})
		if err != nil {
			return nil, err
		}
		if operator.Address != address {
			return nil, refused("KEY_MISMATCH", "密钥文件和 join.json 记录的地址不一致", "The key file does not match the address in join.json")
		}
		run.tx, run.submitter = operator, address
	}
	if run.chain, err = daemon.NewJoinChain(cfg); err != nil {
		return nil, err
	}
	return run, nil
}

// send submits the message, or writes it when it is to be signed elsewhere.
func (j *joinRun) send(ctx context.Context, name string, kind txclient.Kind, payload []byte) error {
	if j.tx == nil {
		path, err := j.writeUnsigned(ctx, name, kind, payload)
		if err != nil {
			return err
		}
		j.res.UnsignedFiles = append(j.res.UnsignedFiles, path)
		j.res.State = stateNeedsSignature
		j.res.MessageZH = "未签名交易已写好，请在保管操作者密钥的电脑上按顺序签名并发出，再重跑本命令确认"
		j.res.MessageEN = "The unsigned transactions are written; sign and send them in order where the operator key is kept, then run this command again to confirm"
		return nil
	}
	obs, err := j.tx.SubmitPayload(ctx, kind, payload)
	var unanswered *txclient.UnansweredError
	if errors.As(err, &unanswered) {
		obs.TxHash = unanswered.TxHash
	}
	held := obs.Rejected && obs.IncludedHeight == 0 && obs.Code == txclient.CodeTxInMempoolCache // sent by an earlier run
	if held {
		obs.Rejected, err = false, errors.New(obs.RejectReason)
	}
	// The hash of a transaction the node did not take is of no use.
	if obs.TxHash != "" && (!obs.Rejected || obs.IncludedHeight != 0) {
		j.res.Txs = append(j.res.Txs, joinTxRecord{Type: string(kind), Hash: obs.TxHash, Height: obs.IncludedHeight})
	}
	if obs.Rejected && obs.IncludedHeight == 0 {
		switch obs.Code {
		case txclient.CodeOK, txclient.CodeWrongSequence, txclient.CodeMempoolRejected, txclient.CodeMempoolFull:
			// Nothing is wrong with the message: the node is busy, or another
			// transaction of this address is not in a block yet.
			return &joinError{State: stateError, Code: "CHAIN_BUSY", Retryable: true, Err: errors.New(obs.RejectReason),
				ZH: "这个地址还有交易没有上链，或节点正忙，请稍后重跑本命令", EN: "Another transaction of this address is not in a block yet, or the node is busy; run this command again later"}
		}
	}
	if obs.Rejected {
		return &daemon.RefusedError{Reason: obs.RejectReason}
	}
	if err != nil && obs.TxHash != "" {
		return &joinError{State: stateSubmitted, Code: "NOT_CONFIRMED", Retryable: true, Err: err,
			ZH: "交易已发出，还没有看到结果，请重跑本命令", EN: "The transaction was sent and its result is not known yet; run this command again"}
	}
	if err != nil {
		return err
	}
	j.res.Changed = true
	return nil
}

func nvidiaGPUNames(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "nvidia-smi", "--query-gpu=name", "--format=csv,noheader").Output()
	if err != nil {
		return nil, fmt.Errorf("nvidia-smi: %w", err)
	}
	var names []string
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			names = append(names, line)
		}
	}
	return names, nil
}

// newJoinCommand registers a GPU node step by step. Every command can be run
// again: it reads the chain first and sends only what is missing.
func newJoinCommand(stdout io.Writer) *cobra.Command {
	cmd := helpOnEmpty("join", "Register this GPU node on chain, one step per command, with JSON results")
	step := func(use, short string, unsigned bool, key joinKey, setup func(*cobra.Command), do func(context.Context, *joinRun) error) {
		var f joinFlags
		c := &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs}
		f.add(c, unsigned)
		_ = c.MarkFlagRequired("config")
		if setup != nil {
			setup(c)
		}
		c.RunE = func(c *cobra.Command, _ []string) error {
			res := &joinResult{Format: joinFormat, Step: use}
			ctx, cancel := context.WithTimeout(c.Context(), f.timeout)
			defer cancel()
			run, err := openJoinRun(f, res, key)
			if err == nil {
				err = do(ctx, run)
			}
			return res.end(stdout, err)
		}
		cmd.AddCommand(c)
	}

	cmd.AddCommand(newJoinKeysCommand(stdout))

	var amount uint64
	step("register", "Register the node and lock it to the inference role", true, keyOperator, func(c *cobra.Command) {
		c.Flags().Uint64Var(&amount, "amount", 0, "bond in millionths of a USDC; 0 where the chain asks for none")
	}, func(ctx context.Context, j *joinRun) error { return j.register(ctx, amount) })

	var model, registry string
	step("declare", "Declare the environment class of this machine's card and the support of one model", true, keyOperator, func(c *cobra.Command) {
		c.Flags().StringVar(&model, "model", "", "model id on chain, 32 bytes of hex (required)")
		c.Flags().StringVar(&registry, "registry", "", "the model's public registration file (required)")
		_ = c.MarkFlagRequired("model")
		_ = c.MarkFlagRequired("registry")
	}, func(ctx context.Context, j *joinRun) error { return j.declare(ctx, model, registry) })

	step("publish-endpoint", "Publish the address where Verifiers fetch this node's audit material", true, keyOperator, nil,
		func(ctx context.Context, j *joinRun) error { return j.publishEndpoint(ctx) })

	var checkModel string
	step("request-check", "Ask for the admission check of one model; the node does so by itself too", true, keyEither, func(c *cobra.Command) {
		c.Flags().StringVar(&checkModel, "model", "", "model id on chain, 32 bytes of hex (required)")
		_ = c.MarkFlagRequired("model")
	}, func(ctx context.Context, j *joinRun) error { return j.requestCheck(ctx, checkModel) })

	var models []string
	step("status", "Show how far the registration is; changes nothing", false, keyNone, func(c *cobra.Command) {
		c.Flags().StringSliceVar(&models, "model", nil, "model ids on chain; default: the models of the configuration")
	}, func(ctx context.Context, j *joinRun) error {
		if len(models) == 0 {
			profiles, err := j.cfg.LocalIdentity.ModelProfiles()
			if err != nil {
				return err
			}
			for _, p := range profiles {
				if !slices.Contains(models, p.ModelID) {
					models = append(models, p.ModelID)
				}
			}
		}
		return j.status(ctx, models)
	})

	cmd.AddCommand(newJoinPayoutCommand(stdout))
	return cmd
}
