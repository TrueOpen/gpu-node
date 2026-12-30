package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/auditmaterial"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/v1verify"
	cortexv1 "github.com/TrueOpen/cortex/proto/cortex/v1"
	"github.com/TrueOpen/cortex/proto/cortex/v1/cortexv1connect"
)

// describedKeeper is v1Keeper with a service descriptor for every operator.
type describedKeeper struct {
	oldVersion bool
	v1Keeper
	descriptor chainclient.ServiceDescriptorSnapshot
	err        error
}

func (k *describedKeeper) ServiceDescriptor(context.Context, string, string, uint64) (chainclient.ServiceDescriptorSnapshot, error) {
	return k.descriptor, k.err
}

func (k *describedKeeper) version() string {
	if k.oldVersion {
		return "v1"
	}
	return materialProtocolV2
}

func (k *describedKeeper) publish(t *testing.T, uri string, pin *[32]byte) {
	t.Helper()
	ep := chainclient.ServiceEndpointSnapshot{Kind: chainclient.EndpointKindWorkerMaterial, URI: uri, ProtocolVersion: k.version()}
	if pin != nil {
		ep.TLSPubkeyHash = chainclient.NewOptionalHash32(chainclient.HexHash(*pin))
	}
	d, err := chainclient.NewServiceDescriptorSnapshot(chainclient.ParticipantTypeCortexNode, "w", 1, chainclient.HexHash{1}, 5, 1,
		[]chainclient.ServiceEndpointSnapshot{ep})
	if err != nil {
		t.Fatal(err)
	}
	k.descriptor = d
}

// materialStub serves envelope, at most perStream bytes a stream.
type materialStub struct {
	cortexv1connect.UnimplementedWorkerMaterialServiceHandler
	envelope  []byte
	key       auditmaterial.Key
	perStream int
	offsets   []uint64
}

func (s *materialStub) FetchWorkerMaterial(_ context.Context, req *connect.Request[cortexv1.FetchWorkerMaterialRequestV1], stream *connect.ServerStream[cortexv1.FetchWorkerMaterialResponseV1]) error {
	off := req.Msg.GetOffset()
	s.offsets = append(s.offsets, off)
	key := s.key.Bytes()
	if err := stream.Send(&cortexv1.FetchWorkerMaterialResponseV1{BundleSizeBytes: uint64(len(s.envelope)), AuditKey: key}); err != nil {
		return err
	}
	rest := s.envelope[off:]
	if s.perStream > 0 && len(rest) > s.perStream {
		if err := stream.Send(&cortexv1.FetchWorkerMaterialResponseV1{Data: rest[:s.perStream]}); err != nil {
			return err
		}
		return connect.NewError(connect.CodeUnavailable, errors.New("cut"))
	}
	return stream.Send(&cortexv1.FetchWorkerMaterialResponseV1{Data: rest})
}

func TestVerifierFetchesFromTheWorker(t *testing.T) {
	key, err := auditmaterial.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	stub := &materialStub{envelope: bytes.Repeat([]byte("envelope"), 100), key: key, perStream: 300}
	mux := http.NewServeMux()
	path, h := cortexv1connect.NewWorkerMaterialServiceHandler(stub)
	mux.Handle(path, h)
	srv := httptest.NewUnstartedServer(mux)
	identity, err := auditmat.LoadKeyServiceTLS(t.TempDir(), "https://127.0.0.1:1", "", "")
	if err != nil {
		t.Fatal(err)
	}
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{identity.Certificate}}
	srv.StartTLS()
	defer srv.Close()

	me, _ := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{7}, 20))
	worker, _ := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{8}, 20))
	keeper := &describedKeeper{}
	f := V1VerifyFetcher{ChainID: "c", Operator: me, Keeper: keeper, AllowPrivateHosts: true,
		Sign: func(context.Context, [32]byte) ([]byte, error) { return make([]byte, 64), nil }}
	size := uint64(len(stub.envelope))
	fetch := func(size uint64) (v1verify.Download, error) {
		stub.offsets = nil
		return f.FetchFromWorker(context.Background(), worker, [32]byte{1}, size)
	}

	keeper.publish(t, srv.URL, &identity.SPKISHA256)
	d, err := fetch(size)
	if err != nil || !bytes.Equal(d.Envelope, stub.envelope) || d.Key != key {
		t.Fatalf("fetch: %d bytes, %v", len(d.Envelope), err)
	}
	if len(stub.offsets) != 3 || stub.offsets[1] != 300 || stub.offsets[2] != 600 {
		t.Fatalf("a cut transfer was not resumed: %v", stub.offsets)
	}
	// None of these is this node's own fault, and none reaches the bytes.
	refused := func(name, want string, size uint64) {
		t.Helper()
		if _, err := fetch(size); err == nil || errors.Is(err, v1verify.ErrLocalFault) || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	refused("another size", "the chain locked", size+1)
	other := sha256.Sum256([]byte("another key"))
	keeper.publish(t, srv.URL, &other)
	refused("another certificate", "tls_pubkey_hash", size)
	if len(stub.offsets) != 0 {
		t.Fatal("a request went to a server with another key")
	}
	keeper.publish(t, srv.URL, nil)
	refused("no pin", "tls_pubkey_hash", size)
	keeper.publish(t, strings.Replace(srv.URL, "https", "http", 1), &identity.SPKISHA256)
	refused("plaintext", "https", size)
	keeper.err = chainclient.ErrNotFound
	refused("no descriptor", "no service descriptor", size)
	keeper.err = nil
	keeper.publish(t, srv.URL, &identity.SPKISHA256)
	f.AllowPrivateHosts = false
	refused("private address", "127.0.0.1", size)
	if len(stub.offsets) != 0 {
		t.Fatal("a private address was dialed")
	}
	// What this node cannot do is its own fault.
	keeper.err = errors.New("rpc down")
	if _, err := fetch(size); !errors.Is(err, v1verify.ErrLocalFault) {
		t.Fatalf("chain read failure: %v", err)
	}
	keeper.err, f.MaxBytes = nil, 10
	if _, err := fetch(size); !errors.Is(err, v1verify.ErrLocalFault) {
		t.Fatalf("local size limit: %v", err)
	}
}

func TestPublishedMaterialEndpointIsCompared(t *testing.T) {
	p := newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{KeyListen: "127.0.0.1:0"})
	keeper := &describedKeeper{err: chainclient.ErrNotFound}
	check := func(want string) {
		t.Helper()
		err := p.materialEndpointProblem(context.Background(), keeper)
		if (want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v, want %q", err, want)
		}
	}
	check("no service descriptor")
	keeper.err = nil
	keeper.publish(t, "https://other.example:8443", &p.tls.SPKISHA256)
	check("this node serves")
	other := sha256.Sum256(nil)
	keeper.publish(t, p.cfg.KeyEndpoint, &other)
	check("not this node's certificate")
	keeper.oldVersion = true
	keeper.publish(t, p.cfg.KeyEndpoint, &p.tls.SPKISHA256)
	check("cannot reach 127.0.0.1")
	p.cfg.AllowPrivateHosts = true
	check("protocol_version")
	keeper.oldVersion = false
	keeper.publish(t, p.cfg.KeyEndpoint, &p.tls.SPKISHA256)
	check("")
	// Image orders without a disk copy: the node does not claim to keep them.
	p.cfg.Diffusion = &DiffusionWorker{cfg: DiffusionWorkerConfig{MM7Loopback: &imgvid.MM7LoopbackClient{}}}
	check("protocol_version")
	keeper.oldVersion = true
	keeper.publish(t, p.cfg.KeyEndpoint, &p.tls.SPKISHA256)
	check("")
}

func TestOnlyAPublicHostIsPubliclyDialable(t *testing.T) {
	for host, want := range map[string]bool{"8.8.8.8": true, "2001:4860:4860::8888": true, "127.0.0.1": false, "::1": false,
		"localhost": false, "10.1.2.3": false, "192.168.0.4": false, "100.64.0.1": false, "169.254.169.254": false, "fd00::1": false} {
		if err := publiclyDialable(context.Background(), host); (err == nil) != want {
			t.Errorf("%s: %v", host, err)
		}
	}
}

type ruledKeeper struct {
	describedKeeper
	rule, recheck uint32
	ruleErr       error
}

func (k *ruledKeeper) MaterialRules(context.Context) (uint32, uint32, error) {
	return k.rule, k.recheck, k.ruleErr
}

func TestMaterialServiceReadsTheChainsRule(t *testing.T) {
	k := &ruledKeeper{}
	chain := auditMaterialChain{keeper: struct {
		AuditMaterialKeeper
		*ruledKeeper
	}{nil, k}}
	for _, rule := range []uint32{0, 1} {
		k.rule = rule
		if commits, err := chain.WorkerCommits(context.Background()); err != nil || commits != (rule == 1) {
			t.Fatalf("rule %d: %v, %v", rule, commits, err)
		}
	}
	k.ruleErr = errors.New("rpc down")
	if _, err := chain.WorkerCommits(context.Background()); !errors.Is(err, k.ruleErr) {
		t.Fatal(err)
	}
}

// Under rule 1 a Worker whose endpoint is missing takes no new orders; a chain
// that cannot be read neither stops nor starts them.
func TestUnpublishedMaterialEndpointStopsNewOrders(t *testing.T) {
	p := newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{KeyListen: "127.0.0.1:0", AllowPrivateHosts: true})
	k := &ruledKeeper{describedKeeper: describedKeeper{err: chainclient.ErrNotFound}}
	brake := p.AdmissionBrake()
	check := func(what string, want bool) {
		t.Helper()
		_ = p.checkMaterialEndpoint(context.Background(), k)
		if brake.AdmissionBrakeActive() != want {
			t.Fatalf("%s: stopped=%v", what, !want)
		}
	}
	check("rule 0", false)
	k.rule, k.ruleErr = 1, errors.New("rpc down")
	check("rule not read", false)
	k.ruleErr = nil
	check("rule 1", true)
	k.err = errors.New("rpc down")
	check("descriptor not read", true)
	k.err = nil
	k.publish(t, p.cfg.KeyEndpoint, &p.tls.SPKISHA256)
	check("published", false)
	k.oldVersion = true
	k.publish(t, p.cfg.KeyEndpoint, &p.tls.SPKISHA256)
	check("another version, no rechecks", false)
	k.recheck = 5
	check("another version", true)
	k.recheck = 0
	check("rechecks off again", false)
}
