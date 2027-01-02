package daemon

// The daemon side of the V1 audit material plane (C4): adapters that give
// internal/auditmat the chain, the Worker's kept material, the Task Builders
// and the transaction client, and the loop that drives the sampled tasks from
// the chain's audit events (auditmat_events.go). None of it is built unless
// audit_material.enabled is set.

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/auditmaterial"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/evidencebundle"
	"github.com/TrueOpen/cortex/internal/outboundrelay"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/proto/cortex/v1/cortexv1connect"
	"github.com/TrueOpen/cortex/proto/nexus/v1/nexusv1connect"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// AuditMaterialKeeper is the Keeper surface the plane reads.
type AuditMaterialKeeper interface {
	CommittedHeight(ctx context.Context) (uint64, error)
	V1AuditMaterial(ctx context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error)
	CommittedCurrentServiceKey(ctx context.Context, participantType, operatorAddress string) (chainclient.ServiceKeySnapshot, uint64, error)
	SelectedTaskBuilders(ctx context.Context, taskID string) ([]string, error)
	TaskBillingAttestation(ctx context.Context, taskID []byte) (*taskv1.QueryTaskBillingAttestationResponse, error)
}

// auditMaterialChain adapts the Keeper client to auditmat.Chain.
type auditMaterialChain struct{ keeper AuditMaterialKeeper }

func (c auditMaterialChain) Height(ctx context.Context) (uint64, error) {
	return c.keeper.CommittedHeight(ctx)
}

// MaxAuditLifecycleBlocks implements auditmat.LifecycleCapReader; a Keeper client
// without the read states no limit.
func (c auditMaterialChain) MaxAuditLifecycleBlocks(ctx context.Context) (uint64, error) {
	reader, ok := c.keeper.(auditmat.LifecycleCapReader)
	if !ok {
		return 0, nil
	}
	return reader.MaxAuditLifecycleBlocks(ctx)
}

func (c auditMaterialChain) AuditMaterial(ctx context.Context, taskID [32]byte) (*taskv1.V1AuditMaterialViewV1, error) {
	view, err := c.keeper.V1AuditMaterial(ctx, taskID[:])
	if errors.Is(err, chainclient.ErrNotFound) {
		return nil, auditmat.ErrNotFound
	}
	return view, err
}

func (c auditMaterialChain) ServiceKey(ctx context.Context, role, operator string) (auditmat.ServiceKey, error) {
	participant := chainclient.ParticipantTypeBuilder
	if role == "CORTEX" {
		participant = chainclient.ParticipantTypeCortexNode
	}
	snap, _, err := c.keeper.CommittedCurrentServiceKey(ctx, participant, operator)
	if err != nil {
		return auditmat.ServiceKey{}, err
	}
	if snap.OperatorAddress != operator {
		return auditmat.ServiceKey{}, fmt.Errorf("service key answered for %s, asked %s", snap.OperatorAddress, operator)
	}
	cur, err := hex.DecodeString(snap.ServicePubkey)
	if err != nil || len(cur) != 33 {
		return auditmat.ServiceKey{}, fmt.Errorf("service pubkey of %s is not a compressed secp256k1 key", operator)
	}
	key := auditmat.ServiceKey{Current: cur, CurrentNonce: snap.AuthorizationNonce.Uint64(), CurrentActive: snap.Status == "ACTIVE"}
	if snap.HasPrevious {
		prev, err := hex.DecodeString(snap.Previous.ServicePubkey)
		if err == nil && len(prev) == 33 {
			key.Previous, key.PreviousNonce, key.PreviousRetiredHeight = prev, snap.Previous.AuthorizationNonce, snap.Previous.RetiredHeight
			key.PreviousRevoked = snap.Previous.Revoked
		}
	}
	return key, nil
}

func (c auditMaterialChain) TaskBuilders(ctx context.Context, taskID [32]byte) ([]string, error) {
	return c.keeper.SelectedTaskBuilders(ctx, hex.EncodeToString(taskID[:]))
}

// auditMaterialSource builds the bundle of a task from what the Worker kept.
// A text task: the order input (task-input), the delivered output
// (worker-output) and the published Worker token and value evidence bundles.
// An image, video or speech generation task (diffusion set, a record of the
// DiffusionWorker): the order input, the delivered file and the opening
// (AuditMaterialOpeningName). A text profile that requires
// WORKER_ANCHOR_OPENING, and the ADR-0047 (MM7) diffusion entries, are
// refused with ErrUnsupportedProfile: their material is not sourced here yet,
// and their models are not registered as V1-audit capable.
type auditMaterialSource struct {
	evidence  *evidence.Store
	store     *store.Store
	diffusion *DiffusionWorker
}

// OnMaterialSealed implements auditmat.SealedMaterialSource: once the encrypted
// bundle is sealed in the RAM-only KeyStore (where re-uploads read directly from
// RetainedMaterial), explicitly confirm and DELETE the staged MM7 commitment and
// .pin lock on the local llm-multimodal-worker (R2 A7 two-phase stage IPC).
func (s auditMaterialSource) OnMaterialSealed(ctx context.Context, task auditmat.TaskRef) {
	if s.diffusion != nil {
		s.diffusion.OnV1AuditMaterialSealed(ctx, hex.EncodeToString(task.TaskID[:]))
	}
}

// Evidence file names inside the bundle: per Worker bundle kind (token,
// value), "evidence-<kind>.manifest" holds the canonical manifest bytes and
// "evidence-<kind>-<artifact_id>" each artifact, in manifest order. The
// Builder's item-4 check and the Verifiers read the same names.
func evidenceFileName(kind, artifactID string) string { return "evidence-" + kind + "-" + artifactID }

func (s auditMaterialSource) Bundle(ctx context.Context, task auditmat.TaskRef) (auditmaterial.Bundle, error) {
	taskHash, rec, haveRecord, err := findInferRecord(ctx, s.store, task.TaskID)
	if err != nil {
		return auditmaterial.Bundle{}, err
	}
	if s.diffusion != nil {
		input, file, opening, found, err := s.diffusion.auditMaterialFiles(ctx, hex.EncodeToString(task.TaskID[:]))
		if err != nil {
			return auditmaterial.Bundle{}, err
		}
		if found {
			if haveRecord {
				// The local records the receipt was built from must agree.
				if tr, err := layout.GetTaskRecord(ctx, s.store, taskHash); err == nil && !tr.AcceptedInputHash.IsZero() &&
					codec.HashBytes(input) != codec.Hash(tr.AcceptedInputHash) {
					return auditmaterial.Bundle{}, fmt.Errorf("kept task input does not hash to the accepted input hash")
				}
				if !rec.OutputDigest.IsZero() && codec.HashBytes(file) != codec.Hash(rec.OutputDigest) {
					return auditmaterial.Bundle{}, fmt.Errorf("kept file does not hash to the recorded output digest")
				}
			}
			return auditmaterial.Bundle{Files: []auditmaterial.File{
				{Name: auditmaterial.InputName, Data: input},
				{Name: auditmaterial.OutputName, Data: file},
				{Name: AuditMaterialOpeningName, Data: opening},
			}}, nil
		}
	}
	var inputHash, ticket layout.StoredHash
	if haveRecord {
		tr, err := layout.GetTaskRecord(ctx, s.store, taskHash)
		if err != nil {
			return auditmaterial.Bundle{}, err
		}
		inputHash, ticket = tr.AcceptedInputHash, rec.DispatchTicketHash
	} else {
		// Settled already: an order that was not sampled then can be audited now.
		var worked layout.WorkedTask
		taskHash, worked, err = layout.FindWorkedTask(ctx, s.store, hex.EncodeToString(task.TaskID[:]))
		if err != nil {
			return auditmaterial.Bundle{}, fmt.Errorf("no local record of task %x: %w", task.TaskID, err)
		}
		inputHash, ticket = worked.AcceptedInputHash, worked.DispatchTicketHash
	}
	scope := codec.Hash(layout.DispatchEvidenceScope(taskHash, ticket))
	if ticket.IsZero() {
		scope = codec.Hash(taskHash)
	}
	if _, _, err := s.evidence.ReadBundleManifest(evidence.WorkerAnchorBundle(scope)); err == nil {
		return auditmaterial.Bundle{}, fmt.Errorf("%w: text profile with the anchor opening", auditmat.ErrUnsupportedProfile)
	}
	input, err := s.evidence.ReadTaskKind(ctx, codec.Hash(taskHash), string(layout.ArtifactTaskInput))
	if err != nil {
		return auditmaterial.Bundle{}, fmt.Errorf("task input: %w", err)
	}
	if codec.HashBytes(input) != codec.Hash(inputHash) {
		return auditmaterial.Bundle{}, fmt.Errorf("kept task input does not hash to the accepted input hash")
	}
	output, err := s.evidence.ReadTaskKind(ctx, scope, "worker-output")
	if err != nil {
		return auditmaterial.Bundle{}, fmt.Errorf("worker output: %w", err)
	}
	// A text task's recorded output digest is the output stream's MMR root,
	// not the SHA-256 of the delivered bytes, so the two are never compared
	// here: refusing on it left every sampled text task without material
	// (found in the C4 real-process integration). The text output is bound by
	// the token evidence the Task Builder recomputes (check 4).
	files := []auditmaterial.File{
		{Name: auditmaterial.InputName, Data: input},
		{Name: auditmaterial.OutputName, Data: output},
	}
	for _, b := range []struct {
		name string
		id   evidence.BundleID
	}{{"token", evidence.WorkerTokenBundle(scope)}, {"value", evidence.WorkerValueBundle(scope)}} {
		manifestBytes, _, err := s.evidence.ReadBundleManifest(b.id)
		if err != nil {
			return auditmaterial.Bundle{}, fmt.Errorf("%s evidence bundle: %w", b.name, err)
		}
		manifest, err := decodeWorkerManifest(manifestBytes)
		if err != nil {
			return auditmaterial.Bundle{}, err
		}
		files = append(files, auditmaterial.File{Name: "evidence-" + b.name + ".manifest", Data: manifestBytes})
		for _, a := range manifest {
			data, err := s.evidence.ReadBundleArtifact(b.id, a.digest, a.size)
			if err != nil {
				return auditmaterial.Bundle{}, err
			}
			files = append(files, auditmaterial.File{Name: evidenceFileName(b.name, a.id), Data: data})
		}
	}
	return auditmaterial.Bundle{Files: files}, nil
}

type manifestArtifact struct {
	id     string
	digest codec.Hash
	size   int64
}

// findInferRecord finds the local infer record of a task through the task-id
// index, falling back to a scan of the records (read once per task and phase,
// when its material is prepared, never per poll).
func findInferRecord(ctx context.Context, st *store.Store, taskID [32]byte) (layout.StoredHash, layout.InferRecord, bool, error) {
	want := hex.EncodeToString(taskID[:])
	if h, rec, err := layout.FindInferRecordByTaskID(ctx, st, want); err == nil && !h.IsZero() && strings.EqualFold(rec.TaskID, want) {
		return h, rec, true, nil
	}
	hashes, records, err := layout.ListInferRecords(ctx, st)
	if err != nil {
		return layout.StoredHash{}, layout.InferRecord{}, false, err
	}
	for i, rec := range records {
		if strings.EqualFold(rec.TaskID, want) && !hashes[i].IsZero() {
			return hashes[i], rec, true, nil
		}
	}
	return layout.StoredHash{}, layout.InferRecord{}, false, nil
}

// auditMaterialBuilders dials a Task Builder's AuditMaterialService at its
// published Nexus endpoint, over the same pinned TLS as task data.
type auditMaterialBuilders struct {
	endpoints BuilderEndpointResolver
	transport builderclient.TaskDataTransport
	http      *http.Client
}

func (b auditMaterialBuilders) AuditMaterialClient(ctx context.Context, builder string) (nexusv1connect.AuditMaterialServiceClient, error) {
	endpoint, err := b.endpoints.ResolveBuilderEndpoint(ctx, builder)
	if err != nil {
		return nil, err
	}
	origin, err := builderclient.TaskDataDialOrigin(endpoint.Endpoint, b.transport)
	if err != nil {
		return nil, err
	}
	pin := endpoint.TLSPubkeyHash
	return nexusv1connect.NewAuditMaterialServiceClient(b.http, origin, connect.WithInterceptors(pinInterceptor(pin))), nil
}

// pinInterceptor carries the Builder's tls_pubkey_hash into every call, as the
// task-data client does.
func pinInterceptor(pin string) connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			return next(builderclient.WithTLSPubkeyHash(ctx, pin), req)
		}
	}
}

// auditMaterialSubmitTimeout bounds one submission where the height bound does
// not end it: no block is made, or the transactions of this account are queued.
// The next submission goes on with the same transaction.
const auditMaterialSubmitTimeout = 30 * time.Second

// auditMaterialRescuer submits MsgSubmitSignedMaterialReceipt under this
// Worker's current service address.
type auditMaterialRescuer struct {
	submitter func() (txclient.Client, string)
	// feeCap is tx.max_fee_amount: the broadcaster refuses a request without
	// a fee cap (the self-rescue never carried one before package C).
	feeCap txclient.Coin
}

func (r auditMaterialRescuer) SubmitSignedMaterialReceipt(ctx context.Context, taskID [32]byte, msg *taskv1.MsgSubmitSignedMaterialReceipt, until uint64) error {
	tx, addr := r.submitter()
	if tx == nil || addr == "" {
		return builderclient.Retryable(errors.New("workload is not active: no service address to submit the self-rescue"))
	}
	m := proto.Clone(msg).(*taskv1.MsgSubmitSignedMaterialReceipt)
	m.SubmitterAddress = addr
	payload, err := txclient.MarshalDispatchMessage(txclient.MsgSubmitSignedMaterialReceipt, m)
	if err != nil {
		return err
	}
	digest := codec.HashWithDomain("TRUEOPEN_C4_MATERIAL_SELF_RESCUE_V1", append(append([]byte(nil), taskID[:]...), m.GetReceipt().GetAuditKeyFingerprint()...))
	ctx, cancel := context.WithTimeout(ctx, auditMaterialSubmitTimeout)
	defer cancel()
	obs, err := tx.Submit(ctx, txclient.Request{TaskID: hex.EncodeToString(taskID[:]), Kind: txclient.MsgSubmitSignedMaterialReceipt, Payload: payload, FeeCap: r.feeCap, MaterialDigest: digest, DeadlineHeight: until,
		// The plane advances one task after another and reads the lock again before it sends again.
		CallerRetries: true})
	if err != nil {
		return err
	}
	if obs.Rejected {
		return fmt.Errorf("self-rescue rejected: %s", obs.RejectReason)
	}
	return nil
}

// RegisterAuditMaterial implements auditmat.Rescuer.
func (r auditMaterialRescuer) RegisterAuditMaterial(ctx context.Context, taskID [32]byte, msg *taskv1.MsgRegisterAuditMaterial, until uint64) error {
	tx, addr := r.submitter()
	if tx == nil || addr == "" {
		return builderclient.Retryable(errors.New("workload is not active: no service address to register the material"))
	}
	m := proto.Clone(msg).(*taskv1.MsgRegisterAuditMaterial)
	m.SubmitterAddress = addr
	payload, err := txclient.MarshalDispatchMessage(txclient.MsgRegisterAuditMaterial, m)
	if err != nil {
		return err
	}
	digest := codec.HashWithDomain("TRUEOPEN_V1_MATERIAL_REGISTRATION_V1", append(append([]byte(nil), taskID[:]...), m.GetMaterialBundleHash()...))
	ctx, cancel := context.WithTimeout(ctx, auditMaterialSubmitTimeout)
	defer cancel()
	obs, err := tx.Submit(ctx, txclient.Request{TaskID: hex.EncodeToString(taskID[:]), Kind: txclient.MsgRegisterAuditMaterial, Payload: payload, FeeCap: r.feeCap, MaterialDigest: digest, DeadlineHeight: until,
		// The plane sends it again itself; waiting here would hold up the other tasks.
		CallerRetries: true})
	if err != nil {
		return err
	}
	if obs.Rejected {
		return fmt.Errorf("registration rejected: %s", obs.RejectReason)
	}
	return nil
}

// AuditMaterialPlaneConfig assembles the plane.
type AuditMaterialPlaneConfig struct {
	ChainID      string
	Operator     string
	KeyDir       string
	AllowNoRAMFS bool
	// PollEvery spaces the advances of the sampled tasks with work of their
	// own; ReconcileEvery the pass over the whole key directory; WatchLimit
	// bounds the in-memory set of sampled tasks.
	PollEvery      time.Duration
	ReconcileEvery time.Duration
	WatchLimit     int
	RescueMargin   uint64
	LifecycleCap   uint64
	// KeyListen serves the AuditKeyService over TLS; KeyEndpoint is its
	// externally reachable https URL. TLSCertFile/TLSKeyFile name the
	// operator's certificate; both empty keep a self-signed one in TLSDir, a
	// directory that survives a reboot (KeyDir when empty).
	// KeyListen binds a direct TCP listener when non-empty; mutually exclusive
	// with OutboundRelay.
	KeyListen     string
	KeyEndpoint   string
	TLSCertFile   string
	TLSKeyFile    string
	TLSDir        string
	OutboundRelay *outboundrelay.ClientConfig
	// AllowPrivateHosts accepts a published endpoint with a loopback or
	// private address (a dev stack, whose Verifiers dial those as well).
	AllowPrivateHosts bool
	// DiskDir holds the copy of the key directory that survives a reboot; empty
	// keeps none. DiskSecret opens it.
	DiskDir     string
	DiskSecret  *auditmat.DiskSecret
	MinFreeDisk uint64
	// FreeSpace replaces the file system's answer about free bytes in tests.
	FreeSpace func(dir string) (uint64, error)
	// Limits bound the key directory (ramfs).
	Limits      auditmat.Limits
	Keeper      AuditMaterialKeeper
	Store       *store.Store
	Evidence    *evidence.Store
	Endpoints   BuilderEndpointResolver
	Transport   builderclient.TaskDataTransport
	BuilderHTTP *http.Client
	UploadHTTP  *http.Client
	Runtime     *Runtime
	Logger      *slog.Logger
	// Diffusion, when this node works image, video or speech generation
	// orders, sources their material.
	Diffusion *DiffusionWorker
}

// AuditMaterialPlane runs the Worker side of C4.
type AuditMaterialPlane struct {
	cfg   AuditMaterialPlaneConfig
	svc   *auditmat.Service
	keys  *auditmat.KeyStore
	tls   auditmat.KeyServiceTLS
	relay *outboundrelay.Client
	log   *slog.Logger

	watch *auditWatch
	wake  chan struct{}
	// driving holds the tasks being advanced now, at most auditDriveParallel;
	// drives counts their goroutines.
	drivingMu sync.Mutex
	driving   map[[32]byte]bool
	drives    sync.WaitGroup
	// roomAsked is when the chain was last asked about a held reservation, by
	// pass; only decideWaitingRoom uses it and roomPass.
	roomAsked map[[32]byte]uint64
	roomPass  uint64

	// unreachable: the Verifiers could not fetch from this Worker although the
	// chain counts on it (checkMaterialEndpoint).
	unreachable atomic.Bool
	// notKeptAt is when the material of an order that was not sampled could last
	// not be kept on disk, 0 once one was (keepUnsampled).
	notKeptAt atomic.Int64
	// probing: a test write is out (auditmat_probe.go).
	probing atomic.Bool
	// diskLow tracks whether free disk space for parked audit material is at or
	// below MinFreeDisk plus reserved bytes, for transition logging.
	diskLow      atomic.Bool
	noDiskMu     sync.Mutex
	noDiskWarned time.Time
	// parked is when the chain is asked next about each parked bundle; only
	// sweepParked uses it.
	parked map[[32]byte]parkedCheck

	keyAddrMu sync.Mutex
	keyAddr   string
}

// NewAuditMaterialPlane opens the key store (refusing a non-ramfs directory)
// and builds the service. It starts nothing.
func NewAuditMaterialPlane(cfg AuditMaterialPlaneConfig) (*AuditMaterialPlane, error) {
	if cfg.Keeper == nil || cfg.Store == nil || cfg.Evidence == nil || cfg.Endpoints == nil || cfg.Runtime == nil {
		return nil, fmt.Errorf("audit material plane needs the Keeper, store, evidence store, Builder endpoints and runtime")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	var disk *auditmat.DiskCopy
	if cfg.DiskDir != "" {
		var err error
		if disk, err = auditmat.OpenDiskCopy(auditmat.DiskConfig{Dir: cfg.DiskDir, ChainID: cfg.ChainID, Secret: cfg.DiskSecret, MinFreeBytes: cfg.MinFreeDisk, FreeSpace: cfg.FreeSpace, Log: cfg.Logger}); err != nil {
			cfg.Logger.Error("ALARM: no disk copy of the audit material: it is kept in memory only, which a reboot loses", "dir", cfg.DiskDir, "error", err)
			disk = nil
		}
	}
	keys, err := auditmat.OpenKeyStoreWithDisk(cfg.KeyDir, cfg.AllowNoRAMFS, cfg.Limits, disk)
	if err != nil {
		return nil, err
	}
	tlsDir := nonEmpty(cfg.TLSDir, cfg.KeyDir)
	if err := auditmat.MoveKeyServiceTLS(cfg.KeyDir, tlsDir); err != nil {
		return nil, fmt.Errorf("audit key service TLS: %w", err)
	}
	identity, err := auditmat.LoadKeyServiceTLS(tlsDir, cfg.KeyEndpoint, cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("audit key service TLS: %w", err)
	}
	log := cfg.Logger
	keys.SetBrakeObserver(func(active bool, u auditmat.Usage) {
		if active {
			log.Error("audit material key directory is nearly full: this node takes no new orders until sampled audits conclude or reserved room is released",
				"key_dir", cfg.KeyDir, "bytes", u.Bytes, "max_bytes", cfg.Limits.MaxBytes, "tasks", u.Tasks, "max_tasks", cfg.Limits.MaxTasks,
				"reserved_bytes", u.Reserved, "reservations", u.Reservations)
			return
		}
		log.Info("audit material key directory has room again: new orders are taken",
			"bytes", u.Bytes, "tasks", u.Tasks, "reserved_bytes", u.Reserved, "reservations", u.Reservations)
	})
	if keys.AdmissionBrakeActive() {
		u := keys.Usage()
		log.Error("audit material key directory is nearly full at start: this node takes no new orders until sampled audits conclude or reserved room is released",
			"key_dir", cfg.KeyDir, "bytes", u.Bytes, "max_bytes", cfg.Limits.MaxBytes, "tasks", u.Tasks, "max_tasks", cfg.Limits.MaxTasks,
			"reserved_bytes", u.Reserved, "reservations", u.Reservations)
	}
	serviceAddress, _ := cfg.Runtime.WorkloadIdentity()
	var check func(context.Context, [32]byte, auditmaterial.Key, []byte) error
	if keeper, ok := cfg.Keeper.(V1VerifyKeeper); ok {
		check = checkOwnBundle(cfg.ChainID, V1VerifyChain{Keeper: keeper}.Facts)
	}
	svc, err := auditmat.New(auditmat.Config{
		ChainID: cfg.ChainID, WorkerOperator: cfg.Operator, WorkerServiceAddress: nonEmpty(serviceAddress, cfg.Operator),
		Sign: cfg.Runtime.DispatchSigner(), Keys: keys, HTTP: cfg.UploadHTTP,
		RescueMarginBlocks: cfg.RescueMargin, LifecycleCapBlocks: cfg.LifecycleCap, Log: cfg.Logger,
		KeyServiceEndpoint: cfg.KeyEndpoint, KeyServiceCertSHA256: identity.LeafSHA256, CheckBundle: check,
	}, auditMaterialChain{keeper: cfg.Keeper}, auditMaterialSource{evidence: cfg.Evidence, store: cfg.Store, diffusion: cfg.Diffusion},
		auditMaterialBuilders{endpoints: cfg.Endpoints, transport: cfg.Transport, http: cfg.BuilderHTTP},
		auditMaterialRescuer{submitter: cfg.Runtime.WorkloadSubmitter, feeCap: cfg.Runtime.TxFeeCap()})
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.KeyListen) != "" && cfg.OutboundRelay != nil {
		return nil, fmt.Errorf("audit material plane cannot set both KeyListen and OutboundRelay")
	}
	var relayClient *outboundrelay.Client
	if cfg.OutboundRelay != nil {
		rc := *cfg.OutboundRelay
		if rc.ChainID == "" {
			rc.ChainID = cfg.ChainID
		}
		if rc.Operator == "" {
			rc.Operator = cfg.Operator
		}
		if rc.Logger == nil {
			rc.Logger = cfg.Logger
		}
		if rc.AuthMode == outboundrelay.AuthModeServiceKey {
			if rc.Sign == nil {
				rc.Sign = cfg.Runtime.DispatchSigner()
			}
			if rc.AuthNonce == nil {
				keeper := cfg.Keeper
				op := cfg.Operator
				rc.AuthNonce = func(ctx context.Context) (uint64, error) {
					snap, _, err := keeper.CommittedCurrentServiceKey(ctx, chainclient.ParticipantTypeCortexNode, op)
					if err != nil {
						return 0, err
					}
					if snap.Status != "ACTIVE" {
						return 0, fmt.Errorf("service key for %s is not ACTIVE", op)
					}
					return snap.AuthorizationNonce.Uint64(), nil
				}
			}
		}
		var err error
		if relayClient, err = outboundrelay.NewClient(rc); err != nil {
			return nil, fmt.Errorf("outbound relay client: %w", err)
		}
	}
	limit := cfg.WatchLimit
	if limit <= 0 {
		limit = defaultAuditMaterialWatch
	}
	p := &AuditMaterialPlane{cfg: cfg, svc: svc, keys: keys, tls: identity, relay: relayClient, log: cfg.Logger,
		watch: &auditWatch{limit: limit, tasks: map[[32]byte]*watchedTask{}}, wake: make(chan struct{}, 1)}
	// Accepted orders hold room for their material in this key directory
	// from now on (N5); the diffusion worker narrows it at delivery.
	room := cfg.Runtime.AuditMaterialRoom()
	room.Bind(keys)
	cfg.Diffusion.setMaterialRoom(room)
	cfg.Diffusion.setMaterialKeeper(p.keepUnsampled)
	cfg.Diffusion.setVideoMaterialKeeper(p)
	// The sampling and material events of the Keeper poller drive the plane.
	cfg.Runtime.SetAuditMaterialObserver(p.ObserveEvent)
	return p, nil
}

// AdmissionBrake reports a key directory at its admission threshold, material that
// cannot be kept on disk or is slow to get there, or a
// material endpoint that is not published while material_lock_rule 1 is on; the
// handraise capability gate reads it so the node takes no new orders.
func (p *AuditMaterialPlane) AdmissionBrake() interface{ AdmissionBrakeActive() bool } {
	return planeBrake{p}
}

type planeBrake struct{ p *AuditMaterialPlane }

func (b planeBrake) AdmissionBrakeActive() bool {
	return b.p.unreachable.Load() || b.p.materialNotKept(b.p.notKeptAt.Load()) ||
		b.p.keys.AdmissionBrakeActive() || b.p.diskLowActive() ||
		(b.p.cfg.Diffusion.savesFirst() && (b.p.keys.DiskStuck() || b.p.cfg.Diffusion.saves.stopsOrders())) ||
		(b.p.relay != nil && b.p.relay.AdmissionBrakeActive())
}

func (p *AuditMaterialPlane) diskLowActive() bool {
	low := p.keys.DiskLow()
	if prev := p.diskLow.Swap(low); prev != low {
		if low {
			p.log.Error("ALARM: no new orders are taken: free disk space for audit material does not exceed min_free_disk_bytes plus reserved bytes",
				"disk_dir", p.cfg.DiskDir, "min_free_bytes", p.cfg.MinFreeDisk, "reserved_bytes", p.keys.Usage().Reserved)
		} else {
			p.log.Info("audit material disk space is above the floor again: new orders are taken",
				"disk_dir", p.cfg.DiskDir, "min_free_bytes", p.cfg.MinFreeDisk)
		}
	}
	return low
}

// hasKeyTransport reports whether ServeKeys has either a direct TCP listener
// or an outbound reverse relay configured.
func (p *AuditMaterialPlane) hasKeyTransport() bool {
	return strings.TrimSpace(p.cfg.KeyListen) != "" || p.relay != nil
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (p *AuditMaterialPlane) advance(ctx context.Context, task auditmat.TaskRef) auditmat.Status {
	status, err := p.svc.Advance(ctx, task)
	if err != nil {
		p.log.Warn("audit material step", "task", hex.EncodeToString(task.TaskID[:]), "error", err)
	}
	return status
}

// ServeKeys serves cortex.v1.AuditKeyService and WorkerMaterialService over TLS
// on cfg.KeyListen or via cfg.OutboundRelay until ctx ends. The leaf
// certificate's SHA-256 is what every upload confirmation signs, so a Task
// Builder pins exactly this certificate.
func (p *AuditMaterialPlane) ServeKeys(ctx context.Context) error {
	if !p.hasKeyTransport() {
		<-ctx.Done()
		return nil
	}
	chain := auditMaterialChain{keeper: p.cfg.Keeper}
	mux := http.NewServeMux()
	path, handler := cortexv1connect.NewAuditKeyServiceHandler(auditmat.NewKeyServer(p.cfg.ChainID, p.cfg.Operator, p.keys, chain), connect.WithReadMaxBytes(64<<10))
	mux.Handle(path, handler)
	path, handler = cortexv1connect.NewWorkerMaterialServiceHandler(auditmat.NewMaterialServer(p.cfg.ChainID, p.cfg.Operator, p.keys, chain), connect.WithReadMaxBytes(64<<10))
	mux.Handle(path, handler)

	var listener net.Listener
	if p.relay != nil {
		p.relay.Start(ctx)
		listener = p.relay
	} else {
		var err error
		listener, err = net.Listen("tcp", p.cfg.KeyListen)
		if err != nil {
			return fmt.Errorf("audit key service: %w", err)
		}
	}
	p.keyAddrMu.Lock()
	p.keyAddr = listener.Addr().String()
	p.keyAddrMu.Unlock()
	srv := &http.Server{Handler: auditmat.WithDeadlines(mux), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{p.tls.Certificate}, MinVersion: tls.VersionTLS12}}
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(auditmat.LimitConns(listener), "", "") }()
	if p.relay != nil {
		p.log.Info("audit key service serving via outbound relay (TLS, zero inbound ports)",
			"sni_host", listener.Addr().String(), "endpoint", p.cfg.KeyEndpoint,
			"tls_leaf_sha256", hex.EncodeToString(p.tls.LeafSHA256[:]))
	} else {
		p.log.Info("audit key service listening (TLS)", "listen", listener.Addr().String(), "endpoint", p.cfg.KeyEndpoint,
			"tls_leaf_sha256", hex.EncodeToString(p.tls.LeafSHA256[:]))
	}
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
		<-done
		if p.relay != nil {
			p.relay.Wait()
		}
		return nil
	case err := <-done:
		if p.relay != nil {
			p.relay.Wait()
		}
		return fmt.Errorf("audit key service stopped: %w", err)
	}
}

// keyServiceAddr is the address the key service listens on (tests).
func (p *AuditMaterialPlane) keyServiceAddr() string {
	p.keyAddrMu.Lock()
	defer p.keyAddrMu.Unlock()
	return p.keyAddr
}

func decodeWorkerManifest(raw []byte) ([]manifestArtifact, error) {
	manifest, err := evidencebundle.Decode(raw)
	if err != nil {
		return nil, err
	}
	out := make([]manifestArtifact, 0, len(manifest.Artifacts))
	for _, a := range manifest.Artifacts {
		digest, err := decodeCanonicalHash(a.ContentHash, "content_hash")
		if err != nil {
			return nil, err
		}
		size, err := a.SizeBytes()
		if err != nil || size > 1<<40 {
			return nil, fmt.Errorf("Worker artifact %s size is invalid", a.ID)
		}
		out = append(out, manifestArtifact{id: a.ID, digest: digest, size: int64(size)})
	}
	return out, nil
}
