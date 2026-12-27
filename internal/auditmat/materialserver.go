package auditmat

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/dispatchwire"
	cortexv1 "github.com/TrueOpen/cortex/proto/cortex/v1"
	"github.com/TrueOpen/cortex/proto/cortex/v1/cortexv1connect"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

const (
	materialChunk = 1 << 20
	// materialAuthParallel bounds the requests being authenticated: each reads
	// the chain before its caller is known.
	materialAuthParallel = 16
	// One caller runs materialPerCaller streams at most. The two roles have
	// pools of their own, so neither can keep the other out.
	materialPerCaller = 2
	// One address runs materialAuthPerPeer of the unauthenticated checks.
	materialAuthPerPeer     = 4
	materialBuilderStreams  = 2
	materialVerifierStreams = 6
	// A caller starts materialBurst streams of one task at once and one more
	// every materialRefill.
	materialBurst      = 10
	materialRefill     = 10 * time.Second
	materialMaxCallers = 4096
	// A stream ends after materialStreamMax, or when a chunk is not taken
	// within materialChunkMax; the caller resumes with an offset.
	materialStreamMax = 10 * time.Minute
	materialChunkMax  = 30 * time.Second
)

// MaterialServer serves cortex.v1.WorkerMaterialService: the bundle the chain
// locked for a sampled task of this Worker, to a Task Builder of the task and,
// once the chain opened the sources, to its Verifiers. The key never enters a
// log line.
type MaterialServer struct {
	ChainID        string
	WorkerOperator string
	Keys           *KeyStore
	Chain          Chain
	Now            func() time.Time
	Window         time.Duration

	auth    peerGate
	mu      sync.Mutex
	streams map[sharedv1.ParticipantType]int
	callers map[string]int
	starts  map[string]*startBudget
}

// NewMaterialServer returns the server with its bounds.
func NewMaterialServer(chainID, worker string, keys *KeyStore, chain Chain) *MaterialServer {
	return &MaterialServer{ChainID: chainID, WorkerOperator: worker, Keys: keys, Chain: chain,
		auth: peerGate{total: materialAuthParallel, perPeer: materialAuthPerPeer}}
}

type startBudget struct {
	left float64
	at   time.Time
}

var _ cortexv1connect.WorkerMaterialServiceHandler = (*MaterialServer)(nil)

func (k *MaterialServer) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

type responseControllerKey struct{}

// requestReadMax bounds how long a request may take to arrive.
const requestReadMax = 15 * time.Second

// WithDeadlines bounds the arrival of each request and lets the handlers below
// bound each write.
func WithDeadlines(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(requestReadMax))
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), responseControllerKey{}, rc)))
	})
}

// requestArrived ends the bound on the request's arrival: the answer may take
// longer.
func requestArrived(ctx context.Context) {
	if rc, ok := ctx.Value(responseControllerKey{}).(*http.ResponseController); ok {
		_ = rc.SetReadDeadline(time.Time{})
	}
}

var errMaterialBusy = connect.NewError(connect.CodeResourceExhausted, errors.New("too many requests, try again later"))

// FetchWorkerMaterial implements cortexv1connect.WorkerMaterialServiceHandler.
func (k *MaterialServer) FetchWorkerMaterial(ctx context.Context, req *connect.Request[cortexv1.FetchWorkerMaterialRequestV1], stream *connect.ServerStream[cortexv1.FetchWorkerMaterialResponseV1]) error {
	requestArrived(ctx)
	m := req.Msg
	if m.GetSchemaVersion() != 1 || m.GetChainId() != k.ChainID || m.GetWorkerOperatorAddress() != k.WorkerOperator ||
		len(m.GetTaskId()) != 32 || len(m.GetServiceSignature()) != dispatch.SignatureSize {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("malformed FetchWorkerMaterial request"))
	}
	window := k.Window
	if window == 0 {
		window = DefaultRequestWindow
	}
	if d := k.now().Sub(time.UnixMilli(int64(m.GetIssuedUnixMs()))); d > window || d < -window {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("request is outside the replay window"))
	}
	var taskID [32]byte
	copy(taskID[:], m.GetTaskId())
	if !k.Keys.Has(taskID) {
		return connect.NewError(connect.CodeNotFound, errors.New("no material of this task is retained"))
	}
	checked, ok := k.auth.enter(peerHost(req.Peer().Addr))
	if !ok {
		return errMaterialBusy
	}
	lock, err := k.authorize(ctx, taskID, m)
	checked()
	if err != nil {
		return err
	}
	release, ok := k.admit(m.GetRequesterType(), m.GetRequesterOperatorAddress(), taskID)
	if !ok {
		return errMaterialBusy
	}
	defer release()
	return k.send(ctx, taskID, lock, m.GetOffset(), stream)
}

// authorize returns the locked material the caller may have.
func (k *MaterialServer) authorize(ctx context.Context, taskID [32]byte, m *cortexv1.FetchWorkerMaterialRequestV1) (*taskv1.MaterialLockState, error) {
	role := ""
	switch m.GetRequesterType() {
	case sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER:
		role = "BUILDER"
	case sharedv1.ParticipantType_PARTICIPANT_TYPE_CORTEX:
		role = "CORTEX"
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("requester_type must be BUILDER or CORTEX"))
	}
	caller := m.GetRequesterOperatorAddress()
	sk, err := k.Chain.ServiceKey(ctx, role, caller)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("requester service key: %w", err))
	}
	if !sk.CurrentActive || m.GetServiceAuthorizationNonce() == 0 || m.GetServiceAuthorizationNonce() != sk.CurrentNonce {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller's service key is not current and ACTIVE"))
	}
	digest, err := dispatchwire.Digest(m)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if err := dispatch.VerifyDigestSignature(sk.Current, digest[:], m.GetServiceSignature()); err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("signature does not verify"))
	}
	view, err := k.Chain.AuditMaterial(ctx, taskID)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("audit material: %w", err))
	}
	lock := view.GetMaterial()
	if !view.GetSampled() || view.GetWorker() != k.WorkerOperator || !view.GetMaterialKnown() ||
		view.GetConclusion() != taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED ||
		lock.GetPhase() != taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("task has no locked material of this Worker under an open audit"))
	}
	if role == "BUILDER" {
		builders, err := k.Chain.TaskBuilders(ctx, taskID)
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("task builders: %w", err))
		}
		if !slices.Contains(builders, caller) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller is not a Task Builder of the task"))
		}
		return lock, nil
	}
	if lock.GetSourcesOpenHeight() == 0 {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the task's Verifiers fetch from its Task Builders until the chain opens the sources"))
	}
	panel := view.GetPanel()
	if !slices.Contains(panel.GetSeatOccupants(), caller) && !slices.Contains(panel.GetBackupIndependentVerifiers(), caller) &&
		panel.GetBackupReferenceVerifier() != caller && !slices.Contains(view.GetReferenceVerifiers(), caller) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller is not a Verifier of the task"))
	}
	return lock, nil
}

func (k *MaterialServer) send(ctx context.Context, taskID [32]byte, lock *taskv1.MaterialLockState, offset uint64, stream *connect.ServerStream[cortexv1.FetchWorkerMaterialResponseV1]) error {
	fp, key, envelope, ok, err := k.Keys.PhaseMaterial(k.ChainID, taskID, PhaseKey(false, 0))
	if err != nil {
		return connect.NewError(connect.CodeInternal, errors.New("key store read failed"))
	}
	defer key.Zero()
	if ref := refOf(envelope, fp); !ok || !bytes.Equal(ref.hash[:], lock.GetBundleHash()) || !bytes.Equal(fp[:], lock.GetKeyFingerprint()) {
		return connect.NewError(connect.CodeNotFound, errors.New("the locked bundle is not retained"))
	}
	size := uint64(len(envelope))
	if offset >= size {
		return connect.NewError(connect.CodeOutOfRange, errors.New("offset is past the end of the bundle"))
	}
	rc, _ := ctx.Value(responseControllerKey{}).(*http.ResponseController)
	end := time.Now().Add(materialStreamMax)
	first := true
	for rest := envelope[offset:]; len(rest) > 0; {
		if err := ctx.Err(); err != nil {
			return err
		}
		if time.Now().After(end) {
			return connect.NewError(connect.CodeDeadlineExceeded, errors.New("the transfer took too long: resume with an offset"))
		}
		if rc != nil {
			_ = rc.SetWriteDeadline(time.Now().Add(materialChunkMax))
		}
		n := min(len(rest), materialChunk)
		part := &cortexv1.FetchWorkerMaterialResponseV1{Data: rest[:n]}
		if first {
			part.BundleSizeBytes, part.AuditKey, first = size, key.Bytes(), false
		}
		if err := stream.Send(part); err != nil {
			return err
		}
		rest = rest[n:]
	}
	return nil
}

// admit takes a stream slot and one start of an authenticated caller.
func (k *MaterialServer) admit(role sharedv1.ParticipantType, caller string, taskID [32]byte) (func(), bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.streams == nil {
		k.streams, k.callers, k.starts = map[sharedv1.ParticipantType]int{}, map[string]int{}, map[string]*startBudget{}
	}
	pool := materialVerifierStreams
	if role == sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER {
		pool = materialBuilderStreams
	}
	if k.streams[role] >= pool || k.callers[caller] >= materialPerCaller {
		return nil, false
	}
	now, id := k.now(), caller+"/"+string(taskID[:])
	refill := func(b *startBudget) {
		b.left = min(materialBurst, b.left+float64(now.Sub(b.at))/float64(materialRefill))
		b.at = now
	}
	b := k.starts[id]
	if b == nil {
		if len(k.starts) >= materialMaxCallers {
			for other, o := range k.starts {
				if refill(o); o.left >= materialBurst {
					delete(k.starts, other)
				}
			}
			if len(k.starts) >= materialMaxCallers {
				return nil, false
			}
		}
		b = &startBudget{left: materialBurst, at: now}
		k.starts[id] = b
	}
	if refill(b); b.left < 1 {
		return nil, false
	}
	b.left--
	k.streams[role]++
	k.callers[caller]++
	return func() {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.streams[role]--
		if k.callers[caller]--; k.callers[caller] == 0 {
			delete(k.callers, caller)
		}
	}, true
}
