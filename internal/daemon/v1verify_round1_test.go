package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/TrueOpen/cortex/internal/builderdirectory"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/v1verify"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type urlDownloadClient struct {
	url  string
	size uint64
}

func (u urlDownloadClient) GetAuditDownloadURL(context.Context, *connect.Request[nexusv1.AuditDownloadRequestV1]) (*connect.Response[nexusv1.AuditDownloadResponseV1], error) {
	return connect.NewResponse(&nexusv1.AuditDownloadResponseV1{GetUrl: u.url, LockedVersionId: "v1", AuditKey: make([]byte, 44),
		BundleSizeBytes: u.size}), nil
}

type slowDownloadClient struct{ deadline atomic.Bool }

func (s *slowDownloadClient) GetAuditDownloadURL(ctx context.Context, _ *connect.Request[nexusv1.AuditDownloadRequestV1]) (*connect.Response[nexusv1.AuditDownloadResponseV1], error) {
	_, has := ctx.Deadline()
	s.deadline.Store(has)
	<-ctx.Done()
	return nil, ctx.Err()
}

type failingDialer struct{}

func (failingDialer) AuditMaterialClient(context.Context, string) (AuditMaterialDownloadClient, error) {
	return nil, errors.New("no service descriptor for the holder")
}

func v1Fetcher(t *testing.T) V1VerifyFetcher {
	op, err := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{7}, 20))
	if err != nil {
		t.Fatal(err)
	}
	return V1VerifyFetcher{ChainID: "c", Operator: op, Keeper: v1Keeper{},
		Sign: func(context.Context, [32]byte) ([]byte, error) { return make([]byte, 64), nil }}
}

// Round 1 问题 9: signing and resolving the holder are this node's faults;
// 问题 6: the RPC has its own short timeout; 问题 19: the presigned address
// is limited to the allowed hosts.
func TestFetcherFaultClassesTimeoutAndHosts(t *testing.T) {
	ctx := context.Background()
	f := v1Fetcher(t)
	f.Sign = func(context.Context, [32]byte) ([]byte, error) { return nil, errors.New("signer offline") }
	f.Builders = fakeDialer{c: fakeDownloadClient{}}
	if _, err := f.Fetch(ctx, "trueopen1holder", [32]byte{1}); !errors.Is(err, v1verify.ErrLocalFault) {
		t.Fatalf("a signing failure is this node's: %v", err)
	}
	f = v1Fetcher(t)
	f.Builders = failingDialer{}
	if _, err := f.Fetch(ctx, "trueopen1holder", [32]byte{1}); !errors.Is(err, v1verify.ErrLocalFault) {
		t.Fatalf("resolving the holder is this node's step: %v", err)
	}
	f = v1Fetcher(t)
	slow := &slowDownloadClient{}
	f.Builders, f.RPCTimeout = fakeDialer{c: slow}, 50*time.Millisecond
	start := time.Now()
	_, err := f.Fetch(ctx, "trueopen1holder", [32]byte{1})
	if err == nil || errors.Is(err, v1verify.ErrLocalFault) || !slow.deadline.Load() || time.Since(start) > 5*time.Second {
		t.Fatalf("a stalled RPC: %v deadline=%v after %v", err, slow.deadline.Load(), time.Since(start))
	}

	served := atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { served.Add(1); _, _ = w.Write([]byte("x")) }))
	defer srv.Close()
	f = v1Fetcher(t)
	f.Builders = fakeDialer{c: urlDownloadClient{url: srv.URL + "/bucket/obj", size: 1}}
	if _, err := f.Fetch(ctx, "trueopen1holder", [32]byte{1}); err == nil || errors.Is(err, v1verify.ErrLocalFault) || served.Load() != 0 {
		t.Fatalf("a loopback address from the holder must be refused (the holder's fault): %v served=%d", err, served.Load())
	}
	f.DownloadHosts = []string{"storage.example.com"}
	if _, err := f.Fetch(ctx, "trueopen1holder", [32]byte{1}); err == nil || served.Load() != 0 {
		t.Fatalf("a host outside download_hosts must be refused: %v", err)
	}
	f.DownloadHosts, f.AllowPrivateHosts = nil, true
	if _, err := f.Fetch(ctx, "trueopen1holder", [32]byte{1}); err != nil || served.Load() != 1 {
		t.Fatalf("a dev stack may allow private hosts: %v served=%d", err, served.Load())
	}
	for raw, ok := range map[string]bool{
		"https://s3.example.com/b/o": true, "http://169.254.169.254/latest": false, "https://10.0.0.5/x": false,
		"file:///etc/passwd": false, "https://localhost/x": false,
	} {
		g := V1VerifyFetcher{}
		if err := g.checkDownloadHost(raw); (err == nil) != ok {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	g := V1VerifyFetcher{DownloadHosts: []string{".store.example.com"}}
	if g.checkDownloadHost("https://dc1.store.example.com/o") != nil || g.checkDownloadHost("https://evilstore.example.com/o") == nil {
		t.Fatal("a .suffix allows subdomains only")
	}

	// Above this node's own smaller limit but within the protocol's: local.
	f = v1Fetcher(t)
	f.MaxBytes = 10
	f.Builders = fakeDialer{c: urlDownloadClient{url: "https://s3.example.com/o", size: 1 << 20}}
	if _, err := f.Fetch(ctx, "trueopen1holder", [32]byte{1}); !errors.Is(err, v1verify.ErrLocalFault) {
		t.Fatalf("a local size limit is this node's: %v", err)
	}
	f.MaxBytes = 0
	f.Builders = fakeDialer{c: urlDownloadClient{url: "https://s3.example.com/o", size: 2 << 30}}
	if _, err := f.Fetch(ctx, "trueopen1holder", [32]byte{1}); err == nil || errors.Is(err, v1verify.ErrLocalFault) {
		t.Fatalf("an envelope above the protocol limit is the holder's: %v", err)
	}
}

// revokedEndpoints answers for a Builder whose service key the chain records as
// revoked.
type revokedEndpoints struct{}

func (revokedEndpoints) ResolveBuilderEndpoint(_ context.Context, operator string) (BuilderEndpoint, error) {
	return BuilderEndpoint{}, fmt.Errorf("Builder %s: %w at height 7", operator, builderdirectory.ErrServiceKeyRevoked)
}

// A holder with a revoked service key cannot serve the material and every node
// reads that from the chain: the seat counts it as unavailable, and so reports
// it, instead of taking it for its own fault and being charged a miss.
func TestFetcherCountsARevokedHolderAsUnavailable(t *testing.T) {
	f := v1Fetcher(t)
	f.Builders = auditMaterialDownloadDialer{b: auditMaterialBuilders{endpoints: revokedEndpoints{}}}
	_, err := f.Fetch(context.Background(), "trueopen1holder", [32]byte{1})
	if !errors.Is(err, builderdirectory.ErrServiceKeyRevoked) || errors.Is(err, v1verify.ErrLocalFault) {
		t.Fatalf("a revoked holder is the holder's state, not this node's fault: %v", err)
	}
}

type billingKeeper struct {
	v1Keeper
	enabled, declared bool
}

func (k billingKeeper) V1TaskFacts(context.Context, []byte) (*taskv1.TaskCoreState, *taskv1.InferReceiptState, error) {
	return &taskv1.TaskCoreState{}, &taskv1.InferReceiptState{}, nil
}
func (k billingKeeper) TaskBillingAttestation(context.Context, []byte) (*taskv1.QueryTaskBillingAttestationResponse, error) {
	return nil, chainclient.ErrBillingQueryMissing
}
func (k billingKeeper) BillingCheckDeclared(context.Context) (bool, bool, error) {
	return k.enabled, k.declared, nil
}

// Round 1 问题 13: a missing billing query means "no billing record" only on
// a chain whose params declare the billing check off.
func TestMissingBillingQueryOnlyWhereDeclaredOff(t *testing.T) {
	ctx := context.Background()
	if _, err := (V1VerifyChain{Keeper: billingKeeper{declared: true, enabled: false}}).Facts(ctx, [32]byte{1}); err != nil {
		t.Fatalf("declared off: %v", err)
	}
	for _, k := range []billingKeeper{{declared: false}, {declared: true, enabled: true}} {
		if _, err := (V1VerifyChain{Keeper: k}).Facts(ctx, [32]byte{1}); !errors.Is(err, v1verify.ErrLocalFault) {
			t.Fatalf("%+v: a missing billing query must not read as no record: %v", k, err)
		}
	}
}

type serialProbe struct {
	in, max atomic.Int32
}

func (s *serialProbe) Submit(context.Context, txclient.Request) (txclient.Observation, error) {
	n := s.in.Add(1)
	if m := s.max.Load(); n > m {
		s.max.Store(n)
	}
	time.Sleep(10 * time.Millisecond)
	s.in.Add(-1)
	return txclient.Observation{Accepted: true}, nil
}

// Round 1 问题 11: one signer's transactions go one at a time.
func TestV1TransactionsAreSerialisedPerSigner(t *testing.T) {
	op, _ := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{8}, 20))
	probe := &serialProbe{}
	rt := &Runtime{cfg: config.Config{Tx: config.TxConfig{MaxFeeAmount: 1000, FeeDenom: "uusdc"}}}
	rt.WorkloadTx, rt.ServiceAddress = probe, op
	tx := V1VerifyTx{Runtime: rt, WorkloadSerial: &sync.Mutex{}}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = tx.SubmitReport(context.Background(), [32]byte{byte(i)}, v1verify.ReasonBuilderUnavailable, 50)
		}(i)
	}
	wg.Wait()
	if probe.max.Load() != 1 {
		t.Fatalf("%d transactions of one signer in flight at once", probe.max.Load())
	}
}

// With tx.shared_sequences the Broadcaster orders them: one transaction's wait does not hold the
// others back.
func TestV1TransactionsAreNotSerialisedWithSharedSequences(t *testing.T) {
	op, _ := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{8}, 20))
	both, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	gate := &gateProbe{ctx: both, want: 2, open: make(chan struct{})}
	rt := &Runtime{cfg: config.Config{Tx: config.TxConfig{MaxFeeAmount: 1000, FeeDenom: "uusdc", SharedSequences: true}}}
	rt.WorkloadTx, rt.ServiceAddress = gate, op
	tx := V1VerifyTx{Runtime: rt, WorkloadSerial: &sync.Mutex{}}
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := tx.SubmitReport(both, [32]byte{byte(i)}, v1verify.ReasonBuilderUnavailable, 50); err != nil {
				t.Errorf("report %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
}

// brokeSigner refuses the reports, which the chain wants a fee for its signer cannot pay, and takes
// everything else free. Like the Broadcaster it waits out such a refusal unless the caller retries.
type brokeSigner struct{}

func (brokeSigner) Submit(ctx context.Context, req txclient.Request) (txclient.Observation, error) {
	if req.Kind != txclient.MsgReportDataUnavailable {
		return txclient.Observation{Accepted: true}, nil
	}
	if !req.CallerRetries {
		<-ctx.Done()
		return txclient.Observation{}, ctx.Err()
	}
	return txclient.Observation{Rejected: true, RejectReason: "insufficient funds"}, nil
}

// A transaction its signer cannot pay for does not hold up the free ones behind it.
func TestV1TransactionThatCannotPayLetsTheOthersPass(t *testing.T) {
	op, _ := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{8}, 20))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rt := &Runtime{cfg: config.Config{Tx: config.TxConfig{MaxFeeAmount: 1000, FeeDenom: "uusdc"}}}
	rt.WorkloadTx, rt.ServiceAddress = brokeSigner{}, op
	tx := V1VerifyTx{Runtime: rt, WorkloadSerial: &sync.Mutex{}}
	if out, err := tx.SubmitReport(ctx, [32]byte{1}, v1verify.ReasonBuilderUnavailable, 50); err != nil || out.Accepted {
		t.Fatalf("report: %+v, %v", out, err)
	}
	if out, err := tx.SubmitCommit(ctx, nodewire.VerifyCommitV1{SchemaVersion: nodewire.VerifyCommitSchemaVersionV1, ChainID: "c", TaskID: bytes.Repeat([]byte{1}, 32),
		VerifyRound: 1, VerifierOperatorAddress: op, ServiceAuthorizationNonce: 1, CommitHash: bytes.Repeat([]byte{2}, 32), ExpiryHeight: 50, ServiceSignature: bytes.Repeat([]byte{3}, 64)}, 50); err != nil || !out.Accepted {
		t.Fatalf("commit: %+v, %v", out, err)
	}
}

// gateProbe answers once want submissions are in flight at the same time.
type gateProbe struct {
	ctx  context.Context
	want int32
	in   atomic.Int32
	open chan struct{}
}

func (g *gateProbe) Submit(context.Context, txclient.Request) (txclient.Observation, error) {
	if g.in.Add(1) == g.want {
		close(g.open)
	}
	select {
	case <-g.open:
		return txclient.Observation{Accepted: true}, nil
	case <-g.ctx.Done():
		return txclient.Observation{}, g.ctx.Err()
	}
}

// Round 1 问题 14: every request of this node's broadcasters carries a fee
// cap (the receipt self-rescue, omission challenge, compensation claim and
// the Worker's receipt-only rescue set none themselves).
func TestRuntimeBroadcastersFillTheFeeCap(t *testing.T) {
	capture := &captureTx{}
	c := withConfiguredFeeCap(config.Config{Tx: config.TxConfig{MaxFeeAmount: 900, FeeDenom: "uusdc"}}, capture)
	for _, kind := range []txclient.Kind{txclient.MsgSubmitInferReceipt, txclient.MsgClaimDispatchCompensation} {
		if _, err := c.Submit(context.Background(), txclient.Request{Kind: kind}); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range capture.reqs {
		if r.FeeCap.Amount != 900 || r.FeeCap.Denom != "uusdc" {
			t.Fatalf("request without the configured fee cap: %+v", r)
		}
	}
}

type bankFake struct{ have int64 }

func (b bankFake) Balance(context.Context, string, string) (*big.Int, error) {
	return big.NewInt(b.have), nil
}

// priceFake is the chain's gas price, or a price that cannot be read.
type priceFake struct{ price *big.Rat }

func (p priceFake) ChainGasPrice(context.Context, string) (*big.Rat, bool) {
	return p.price, p.price != nil
}

// Round 1 问题 21: the balance alarm fires below what 20 paid transactions cost
// at the gas price, whatever the fee cap is.
func TestV1VerifyLowBalance(t *testing.T) {
	op, _ := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{8}, 20))
	tx := config.TxConfig{MaxFeeAmount: 2_000_000, FeeDenom: "uusdc", GasLimit: 2_000_000}
	alarm := func(price *big.Rat, have int64) (bool, error) {
		rt := &Runtime{cfg: config.Config{Tx: tx}}
		rt.WorkloadTx, rt.ServiceAddress = &captureTx{}, op
		rt.paidTxFee = func(ctx context.Context) (txclient.Coin, error) { return fullFee(ctx, priceFake{price}, tx) }
		_, low, err := V1VerifyLowBalance(rt, bankFake{have: have})(context.Background())
		return low, err
	}
	price := big.NewRat(5, 1000) // 10,000 uusdc a transaction
	for _, c := range []struct {
		name  string
		price *big.Rat
		have  int64
		low   bool
	}{
		{"one below 20 transactions", price, 199_999, true},
		{"20 transactions", price, 200_000, false},
		{"far below 20 fee caps, enough to pay", price, 997_476, false},
		{"empty", price, 0, true},
		{"a chain that charges nothing", new(big.Rat), 0, false},
	} {
		if low, err := alarm(c.price, c.have); err != nil || low != c.low {
			t.Errorf("%s: low=%v err=%v", c.name, low, err)
		}
	}
	if low, err := alarm(nil, 0); err == nil || low {
		t.Errorf("a price that cannot be read must be an error, not an alarm: low=%v err=%v", low, err)
	}
}
