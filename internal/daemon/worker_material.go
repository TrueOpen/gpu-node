package daemon

// The WorkerMaterialService outside internal/auditmat: how this node finds and
// publishes a Worker's material endpoint, and how a Verifier fetches from it.

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/auditmaterial"
	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/modelmanifest"
	"github.com/TrueOpen/cortex/internal/v1verify"
	cortexv1 "github.com/TrueOpen/cortex/proto/cortex/v1"
	"github.com/TrueOpen/cortex/proto/cortex/v1/cortexv1connect"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
)

// ServiceDescriptorReader reads the current service descriptor of an operator.
type ServiceDescriptorReader interface {
	ServiceDescriptor(ctx context.Context, participantType, operatorAddress string, snapshotHeight uint64) (chainclient.ServiceDescriptorSnapshot, error)
}

var errEndpointUnread = errors.New("the published endpoint could not be read")

// errNoMaterialEndpoint: the Worker's descriptor names no usable one.
var errNoMaterialEndpoint = errors.New("the Worker publishes no usable material endpoint")

// workerMaterialEndpoint is the published endpoint and public-key pin of a
// Worker's WorkerMaterialService.
func workerMaterialEndpoint(ctx context.Context, r ServiceDescriptorReader, worker string) (*url.URL, [32]byte, error) {
	u, pin, _, err := workerMaterialEndpointVersion(ctx, r, worker)
	return u, pin, err
}

func workerMaterialEndpointVersion(ctx context.Context, r ServiceDescriptorReader, worker string) (*url.URL, [32]byte, string, error) {
	var pin [32]byte
	d, err := r.ServiceDescriptor(ctx, chainclient.ParticipantTypeCortexNode, worker, 0)
	if errors.Is(err, chainclient.ErrNotFound) {
		return nil, pin, "", fmt.Errorf("%w: no service descriptor", errNoMaterialEndpoint)
	}
	if err != nil {
		return nil, pin, "", fmt.Errorf("%w: %v", errEndpointUnread, err)
	}
	ep, err := d.Endpoint(chainclient.EndpointKindWorkerMaterial)
	if err != nil {
		return nil, pin, "", fmt.Errorf("%w: %v", errNoMaterialEndpoint, err)
	}
	u, err := url.Parse(ep.URI)
	hash, pinned := ep.TLSPubkeyHash.Hash()
	if err != nil || u.Scheme != "https" || !pinned {
		return nil, pin, "", fmt.Errorf("%w: it must be https with a tls_pubkey_hash", errNoMaterialEndpoint)
	}
	return u, [32]byte(hash), ep.ProtocolVersion, nil
}

var errWrongPin = errors.New("the server's public key is not the published tls_pubkey_hash")

// pinnedTLS accepts exactly the server certificate with the public key pin.
func pinnedTLS(pin [32]byte) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, // replaced by the pin
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
				return errWrongPin
			}
			return nil
		}}
}

func pinnedClient(pin [32]byte, allowPrivate bool) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if !allowPrivate {
		// Checked on the address actually dialed, so a name cannot lead into
		// this node's own network.
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			return modelmanifest.CheckPublicAddr(ap.Addr())
		}
	}
	return &http.Client{
		Transport: &http.Transport{DialContext: dialer.DialContext, TLSClientConfig: pinnedTLS(pin), ForceAttemptHTTP2: true,
			TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second, DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("a material endpoint does not redirect") },
	}
}

// workerFetchResumes bounds how often one attempt resumes a broken transfer.
const workerFetchResumes = 8

// FetchFromWorker implements v1verify.WorkerFetcher: the locked bundle from the
// Worker itself, once the chain opened the task's sources.
func (f V1VerifyFetcher) FetchFromWorker(ctx context.Context, worker string, taskID [32]byte, size uint64) (v1verify.Download, error) {
	reader, ok := f.Keeper.(ServiceDescriptorReader)
	if !ok {
		return v1verify.Download{}, fmt.Errorf("%w: the Keeper client reads no service descriptors", v1verify.ErrLocalFault)
	}
	limit := f.MaxBytes
	if limit == 0 || limit > auditmaterial.MaxEnvelopeBytes {
		limit = auditmaterial.MaxEnvelopeBytes
	}
	if size > limit {
		return v1verify.Download{}, fmt.Errorf("%w: the locked bundle has %d bytes, above this node's max_bundle_bytes %d", v1verify.ErrLocalFault, size, limit)
	}
	u, pin, err := workerMaterialEndpoint(ctx, reader, worker)
	if errors.Is(err, errNoMaterialEndpoint) {
		return v1verify.Download{}, fmt.Errorf("Worker %s: %w", worker, err)
	}
	if err != nil {
		return v1verify.Download{}, fmt.Errorf("%w: read the Worker's service descriptor: %v", v1verify.ErrLocalFault, err)
	}
	httpClient := pinnedClient(pin, f.AllowPrivateHosts)
	defer httpClient.CloseIdleConnections()
	client := cortexv1connect.NewWorkerMaterialServiceClient(httpClient, strings.TrimSuffix(u.String(), "/"), connect.WithReadMaxBytes(2<<20))
	var out v1verify.Download
	for try := 0; ; try++ {
		got := len(out.Envelope)
		err := f.workerStream(ctx, client, worker, taskID, size, &out)
		if err == nil {
			return out, nil
		}
		// A transfer that moved on is resumed; one that did not is given up.
		if errors.Is(err, v1verify.ErrLocalFault) || ctx.Err() != nil || len(out.Envelope) == got || try >= workerFetchResumes {
			out.Key.Zero()
			return v1verify.Download{}, fmt.Errorf("Worker %s (%d of %d bytes): %w", worker, len(out.Envelope), size, err)
		}
	}
}

// workerStream runs one stream from where out ends.
func (f V1VerifyFetcher) workerStream(ctx context.Context, client cortexv1connect.WorkerMaterialServiceClient, worker string, taskID [32]byte, size uint64, out *v1verify.Download) error {
	nonce, err := serviceNonce(ctx, f.Keeper, f.Operator)
	if err != nil {
		return fmt.Errorf("%w: service key nonce: %v", v1verify.ErrLocalFault, err)
	}
	now := time.Now
	if f.Now != nil {
		now = f.Now
	}
	req := &cortexv1.FetchWorkerMaterialRequestV1{SchemaVersion: 1, ChainId: f.ChainID, TaskId: taskID[:], WorkerOperatorAddress: worker,
		RequesterType: sharedv1.ParticipantType_PARTICIPANT_TYPE_CORTEX, RequesterOperatorAddress: f.Operator, Offset: uint64(len(out.Envelope)),
		IssuedUnixMs: uint64(now().UnixMilli()), ServiceAuthorizationNonce: nonce}
	digest, err := dispatchwire.Digest(req)
	if err != nil {
		return fmt.Errorf("%w: %v", v1verify.ErrLocalFault, err)
	}
	if req.ServiceSignature, err = f.Sign(ctx, digest); err != nil || len(req.ServiceSignature) != dispatch.SignatureSize {
		return fmt.Errorf("%w: sign the material request: %v", v1verify.ErrLocalFault, err)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stall := time.AfterFunc(V1DownloadStall, cancel)
	defer stall.Stop()
	stream, err := client.FetchWorkerMaterial(ctx, connect.NewRequest(req))
	if err != nil {
		return err
	}
	defer stream.Close()
	for first := true; stream.Receive(); first = false {
		m := stream.Msg()
		if first {
			if m.GetBundleSizeBytes() != size {
				return fmt.Errorf("serves %d bytes, the chain locked %d", m.GetBundleSizeBytes(), size)
			}
			key, err := auditmaterial.KeyFromBytes(m.GetAuditKey())
			if err != nil {
				return fmt.Errorf("audit key: %w", err)
			}
			out.Key.Zero()
			out.Key = key
		}
		if len(m.GetData()) == 0 {
			continue // no progress: the stall timer runs on
		}
		if uint64(len(out.Envelope)+len(m.GetData())) > size {
			return errors.New("sent more than the locked size")
		}
		out.Envelope = append(out.Envelope, m.GetData()...)
		stall.Reset(V1DownloadStall)
	}
	if uint64(len(out.Envelope)) == size {
		return nil
	}
	if err := stream.Err(); err != nil {
		return err
	}
	return errors.New("the stream ended early")
}

// ---- the Worker's own endpoint -------------------------------------------------

const (
	materialEndpointCheckEvery = 5 * time.Minute
	materialEndpointWarnEvery  = time.Hour
)

// What the published endpoint says of the node behind it: one of version 2 keeps the
// material of an order until no audit can ask for it.
const (
	materialProtocolV1 = "v1"
	materialProtocolV2 = "v2"
)

var errEndpointVersion = errors.New("another protocol_version is published")

func (p *AuditMaterialPlane) materialProtocolVersion() string {
	if p.keepsUnsampled() {
		return materialProtocolV2
	}
	return materialProtocolV1
}

// materialRuleReader is the chain's current material_lock_rule and
// recheck_unpaid_orders.
type materialRuleReader interface {
	MaterialRules(ctx context.Context) (lockRule, recheckOrders uint32, err error)
}

// CheckMaterialEndpoint compares this Worker's published material endpoint with
// the one it serves, at the start and every few minutes, until ctx ends. The operator
// publishes the service descriptor; without this endpoint the task's Verifiers
// cannot fetch a bundle that no Task Builder serves, so under material_lock_rule
// 1 the node takes no new orders until it is there.
func (p *AuditMaterialPlane) CheckMaterialEndpoint(ctx context.Context) error {
	reader, ok := p.cfg.Keeper.(ServiceDescriptorReader)
	if !ok || strings.TrimSpace(p.cfg.KeyListen) == "" {
		<-ctx.Done()
		return nil
	}
	timer := time.NewTimer(5 * time.Second) // the listener is up by then
	defer timer.Stop()
	var warned time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
		stopped := p.unreachable.Load()
		err := p.checkMaterialEndpoint(ctx, reader)
		switch now := p.unreachable.Load(); {
		case now && !stopped:
			p.log.Error("ALARM: no new orders are taken: the material endpoint is not published as it should be and material_lock_rule is 1")
			warned = time.Time{}
		case stopped && !now:
			p.log.Info("material endpoint: new orders are taken again")
		}
		if err != nil && ctx.Err() == nil && time.Since(warned) >= materialEndpointWarnEvery {
			warned = time.Now()
			p.log.Warn("material endpoint: publish it in this Worker's service descriptor (MsgUpdateServiceDescriptor)", "error", err,
				"endpoint_kind", "SERVICE_ENDPOINT_KIND_WORKER_MATERIAL", "uri", p.cfg.KeyEndpoint, "protocol_version", p.materialProtocolVersion(),
				"tls_pubkey_hash", hex.EncodeToString(p.tls.SPKISHA256[:]))
		}
		timer.Reset(materialEndpointCheckEvery)
	}
}

// checkMaterialEndpoint returns what is wrong with the published endpoint and
// sets the brake. What cannot be read from the chain changes nothing.
func (p *AuditMaterialPlane) checkMaterialEndpoint(ctx context.Context, reader ServiceDescriptorReader) error {
	problem := p.materialEndpointProblem(ctx, reader)
	if problem == nil {
		p.unreachable.Store(false)
		return nil
	}
	if errors.Is(problem, errEndpointUnread) {
		return problem
	}
	if rules, ok := reader.(materialRuleReader); ok {
		if rule, recheck, err := rules.MaterialRules(ctx); err == nil {
			// The version matters only while orders are rechecked.
			p.unreachable.Store(rule != 0 && (recheck != 0 || !errors.Is(problem, errEndpointVersion)))
		}
	}
	return problem
}

// publiclyDialable refuses a host whose addresses the Verifiers do not dial
// (pinnedClient): loopback, private and other addresses that are not public.
func publiclyDialable(ctx context.Context, host string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	var dns *net.DNSError
	if errors.As(err, &dns) && !dns.IsNotFound {
		return fmt.Errorf("%w: resolve %s: %v", errEndpointUnread, host, err)
	}
	if err != nil {
		return fmt.Errorf("the endpoint's host does not resolve: %w", err)
	}
	refused := errors.New("no address")
	for _, a := range addrs {
		if refused = modelmanifest.CheckPublicAddr(a); refused == nil {
			return nil
		}
	}
	return fmt.Errorf("Verifiers cannot reach %s from the internet: %w", host, refused)
}

func (p *AuditMaterialPlane) materialEndpointProblem(ctx context.Context, reader ServiceDescriptorReader) error {
	u, pin, version, err := workerMaterialEndpointVersion(ctx, reader, p.cfg.Operator)
	if err != nil {
		return err
	}
	if strings.TrimSuffix(u.String(), "/") != strings.TrimSuffix(p.cfg.KeyEndpoint, "/") {
		return fmt.Errorf("the descriptor publishes %s, this node serves %s", u, p.cfg.KeyEndpoint)
	}
	if pin != p.tls.SPKISHA256 {
		return errors.New("the descriptor's tls_pubkey_hash is not this node's certificate")
	}
	if !p.cfg.AllowPrivateHosts {
		if err := publiclyDialable(ctx, u.Hostname()); err != nil {
			return err
		}
	}
	if own := p.materialProtocolVersion(); version != own {
		return fmt.Errorf("%w: the descriptor says %q, this node's is %q", errEndpointVersion, version, own)
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := (&tls.Dialer{Config: pinnedTLS(pin)}).DialContext(dctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		// Some networks cannot reach their own public address.
		p.log.Info("material endpoint: published correctly, but not reachable from this node itself", "uri", u.String(), "error", err)
		return nil
	}
	return conn.Close()
}

// checkOwnBundle runs the Verifier's checks on a bundle this Worker is about to
// commit to.
func checkOwnBundle(chainID string, facts func(context.Context, [32]byte) (v1verify.Facts, error)) func(context.Context, [32]byte, auditmaterial.Key, []byte) error {
	return func(ctx context.Context, taskID [32]byte, key auditmaterial.Key, envelope []byte) error {
		f, err := facts(ctx, taskID)
		if err != nil {
			return fmt.Errorf("read the task's facts: %w", err)
		}
		err = v1verify.CheckSealedBundle(chainID, taskID, f, v1verify.Download{Envelope: envelope, Key: key})
		var failed *v1verify.CheckError
		if errors.As(err, &failed) {
			return fmt.Errorf("%w: %v", auditmat.ErrBundleInvalid, err)
		}
		return err
	}
}
