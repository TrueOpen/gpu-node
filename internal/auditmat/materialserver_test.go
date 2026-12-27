package auditmat

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/TrueOpen/cortex/internal/dispatchwire"
	cortexv1 "github.com/TrueOpen/cortex/proto/cortex/v1"
	"github.com/TrueOpen/cortex/proto/cortex/v1/cortexv1connect"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type materialRig struct {
	*fixture
	server   *MaterialServer
	client   cortexv1connect.WorkerMaterialServiceClient
	envelope []byte
	verifier string
	vpriv    *secp256k1.PrivateKey
}

func newMaterialRig(t *testing.T) *materialRig {
	f := newFixture(t).committed()
	r := &materialRig{fixture: f, verifier: addr(t, 0x51)}
	r.envelope = f.lockUploaded()
	r.vpriv, _ = secp256k1.GeneratePrivateKey()
	f.chain.keys["CORTEX/"+r.verifier] = ServiceKey{Current: r.vpriv.PubKey().SerializeCompressed(), CurrentNonce: 5, CurrentActive: true}
	f.chain.views[f.task.TaskID].Panel.SeatOccupants = []string{addr(t, 0x52), r.verifier, ""}
	r.server = NewMaterialServer(testChain, f.worker, f.keys, f.chain)
	r.server.Now = func() time.Time { return f.now }
	mux := http.NewServeMux()
	path, h := cortexv1connect.NewWorkerMaterialServiceHandler(r.server)
	mux.Handle(path, WithDeadlines(h))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	r.client = cortexv1connect.NewWorkerMaterialServiceClient(srv.Client(), srv.URL)
	return r
}

func (r *materialRig) fetch(role sharedv1.ParticipantType, op string, nonce uint64, priv *secp256k1.PrivateKey, offset uint64) (size uint64, key, data []byte, err error) {
	req := &cortexv1.FetchWorkerMaterialRequestV1{SchemaVersion: 1, ChainId: testChain, TaskId: r.task.TaskID[:], WorkerOperatorAddress: r.worker,
		RequesterType: role, RequesterOperatorAddress: op, Offset: offset, IssuedUnixMs: uint64(r.now.UnixMilli()), ServiceAuthorizationNonce: nonce}
	d, err := dispatchwire.Digest(req)
	if err != nil {
		return 0, nil, nil, err
	}
	req.ServiceSignature = dispatch.SignDigest(priv, d)
	stream, err := r.client.FetchWorkerMaterial(context.Background(), connect.NewRequest(req))
	if err != nil {
		return 0, nil, nil, err
	}
	defer stream.Close()
	for stream.Receive() {
		if m := stream.Msg(); m.GetBundleSizeBytes() != 0 {
			size, key = m.GetBundleSizeBytes(), m.GetAuditKey()
		}
		data = append(data, stream.Msg().GetData()...)
	}
	return size, key, data, stream.Err()
}

const (
	asBuilder  = sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER
	asVerifier = sharedv1.ParticipantType_PARTICIPANT_TYPE_CORTEX
)

func TestWorkerMaterialIsServedToTheTasksParties(t *testing.T) {
	r := newMaterialRig(t)
	size, key, data, err := r.fetch(asBuilder, r.builder.operator, 9, r.builder.priv, 0)
	if err != nil || size != uint64(len(r.envelope)) || len(key) != 44 || !bytes.Equal(data, r.envelope) {
		t.Fatalf("Task Builder: size=%d key=%d data=%d err=%v", size, len(key), len(data), err)
	}
	if _, _, _, err := r.fetch(asVerifier, r.verifier, 5, r.vpriv, 0); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("a Verifier before the sources open: %v", err)
	}
	r.chain.material(r.task.TaskID, func(m *taskv1.MaterialLockState) { m.SourcesOpenHeight = 130 })
	if _, _, data, err = r.fetch(asVerifier, r.verifier, 5, r.vpriv, 7); err != nil || !bytes.Equal(data, r.envelope[7:]) {
		t.Fatalf("a seat after the sources open, resuming: %d bytes, %v", len(data), err)
	}
	// The same operator without a seat, then as an alternate and a reference.
	panel, view := r.chain.views[r.task.TaskID].Panel, r.chain.views[r.task.TaskID]
	panel.SeatOccupants = nil
	if _, _, _, err := r.fetch(asVerifier, r.verifier, 5, r.vpriv, 0); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("not a Verifier of the task: %v", err)
	}
	panel.BackupIndependentVerifiers = []string{r.verifier}
	if _, _, _, err := r.fetch(asVerifier, r.verifier, 5, r.vpriv, 0); err != nil {
		t.Fatalf("alternate: %v", err)
	}
	panel.BackupIndependentVerifiers, view.ReferenceVerifiers = nil, []string{r.verifier}
	if _, _, _, err := r.fetch(asVerifier, r.verifier, 5, r.vpriv, 0); err != nil {
		t.Fatalf("reference: %v", err)
	}
	for name, call := range map[string]func() error{
		"stale nonce": func() error { _, _, _, err := r.fetch(asVerifier, r.verifier, 4, r.vpriv, 0); return err },
		"wrong key":   func() error { _, _, _, err := r.fetch(asVerifier, r.verifier, 5, r.builder.priv, 0); return err },
		"wrong role":  func() error { _, _, _, err := r.fetch(asBuilder, r.verifier, 5, r.vpriv, 0); return err },
		"past the end": func() error {
			_, _, _, err := r.fetch(asVerifier, r.verifier, 5, r.vpriv, uint64(len(r.envelope)))
			return err
		},
	} {
		if call() == nil {
			t.Fatalf("%s: served", name)
		}
	}
	view.Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS
	if _, _, _, err := r.fetch(asBuilder, r.builder.operator, 9, r.builder.priv, 0); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("after the conclusion: %v", err)
	}
}

func TestWorkerMaterialStreamsAreBounded(t *testing.T) {
	now := time.Unix(1_765_000_000, 0)
	s := &MaterialServer{Now: func() time.Time { return now }}
	task := testTask(1)
	var release []func()
	for range materialPerCaller {
		free, ok := s.admit(asBuilder, "a", task)
		if !ok {
			t.Fatal("refused within the bound")
		}
		release = append(release, free)
	}
	if _, ok := s.admit(asVerifier, "a", task); ok {
		t.Fatal("one caller took more than its share")
	}
	if _, ok := s.admit(asBuilder, "b", task); ok {
		t.Fatal("the Task Builder pool is not bounded")
	}
	free, ok := s.admit(asVerifier, "v", task)
	if !ok {
		t.Fatal("busy Task Builders kept a Verifier out")
	}
	free()
	for _, f := range release {
		f()
	}
	for range materialBurst - materialPerCaller {
		free, ok := s.admit(asBuilder, "a", task)
		if !ok {
			t.Fatal("refused within the burst")
		}
		free()
	}
	if _, ok := s.admit(asBuilder, "a", task); ok {
		t.Fatal("starts are not paced")
	}
	now = now.Add(materialRefill)
	if _, ok := s.admit(asBuilder, "a", task); !ok {
		t.Fatal("a start was not given back")
	}
}

func TestPublishedPublicKeyIsKept(t *testing.T) {
	ram, disk := t.TempDir(), t.TempDir()
	a, err := LoadKeyServiceTLS(ram, "https://worker.example:8443", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := MoveKeyServiceTLS(ram, disk); err != nil {
		t.Fatal(err)
	}
	b, err := LoadKeyServiceTLS(disk, "https://worker.example:8443", "", "")
	if err != nil || b.LeafSHA256 != a.LeafSHA256 || b.SPKISHA256 != a.SPKISHA256 {
		t.Fatalf("the certificate changed with its directory: %v", err)
	}
	c, err := LoadKeyServiceTLS(disk, "https://10.0.0.7:8443", "", "")
	if err != nil || c.LeafSHA256 == a.LeafSHA256 || c.SPKISHA256 != a.SPKISHA256 {
		t.Fatalf("a new host must keep the public key: %v", err)
	}
	// A later start does not overwrite the identity on disk.
	if _, err := LoadKeyServiceTLS(t.TempDir(), "https://x.example", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := MoveKeyServiceTLS(ram, disk); err != nil {
		t.Fatal(err)
	}
	if d, err := LoadKeyServiceTLS(disk, "https://10.0.0.7:8443", "", ""); err != nil || d.LeafSHA256 != c.LeafSHA256 {
		t.Fatalf("overwritten: %v", err)
	}
}

func TestOneAddressCannotTakeEveryPlace(t *testing.T) {
	g := &peerGate{total: 5, perPeer: 2}
	leave, ok := g.enter("198.51.100.1")
	if _, second := g.enter("198.51.100.1"); !ok || !second {
		t.Fatal("refused within the bound")
	}
	if _, third := g.enter("198.51.100.1"); third {
		t.Fatal("no bound per address")
	}
	if _, other := g.enter("198.51.100.2"); !other {
		t.Fatal("one address kept another out")
	}
	leave()
	leave()
	if _, again := g.enter("198.51.100.1"); !again {
		t.Fatal("a finished one still counts")
	}
	if _, more := g.enter("198.51.100.1"); more {
		t.Fatal("one end gave back two places")
	}
}

// Connections above the bound are closed at once; a closed one makes room.
func TestConnectionsOfOneAddressAreBounded(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := LimitConns(inner)
	defer l.Close()
	accepted := make(chan net.Conn, endpointConnsPerPeer+2)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	var last net.Conn
	for range endpointConnsPerPeer {
		dial()
		last = <-accepted
	}
	over := dial()
	_ = over.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := over.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a connection above the bound stays open: %v", err)
	}
	last.Close()
	dial()
	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("a closed connection still counts")
	}
}
