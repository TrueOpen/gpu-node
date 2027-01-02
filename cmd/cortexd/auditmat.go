package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/outboundrelay"
)

// auditDiskCredential is the systemd credential that opens the disk copy of the
// audit material.
const auditDiskCredential = "trueopen-audit-material"

// auditDiskCopy is the directory of the disk copy and the secret that opens it:
// the first source that is configured, nil when none is. A secret that cannot be
// read has no Value.
func auditDiskCopy(cfg config.Config) (string, *auditmat.DiskSecret) {
	a := cfg.AuditMaterial
	if a.MemoryOnly {
		return "", nil
	}
	dir := strings.TrimSpace(a.DiskCopyDir)
	if dir == "" {
		dir = filepath.Join(cfg.Artifacts.Root, "audit-material")
	}
	path, source := strings.TrimSpace(a.DiskKeyFile), "audit_material.disk_key_file"
	if creds := os.Getenv("CREDENTIALS_DIRECTORY"); path == "" && creds != "" {
		if p := filepath.Join(creds, auditDiskCredential); fileExists(p) {
			path, source = p, "systemd credential "+auditDiskCredential
		}
	}
	if path == "" {
		path, source = strings.TrimSpace(cfg.Signer.PasswordFile), "signer.password_file"
	}
	if path != "" {
		secret, err := auditmat.ReadDiskSecret(path, source)
		if err != nil {
			slog.Error("ALARM: the secret of the audit material's disk copy cannot be read", "source", source, "error", err)
			return dir, &auditmat.DiskSecret{Source: source}
		}
		return dir, secret
	}
	if name := strings.TrimSpace(cfg.Signer.PasswordEnv); name != "" && os.Getenv(name) != "" {
		return dir, &auditmat.DiskSecret{Value: []byte(os.Getenv(name)), Source: "signer.password_env"}
	}
	return dir, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// lifecycleCapRead bounds the read of the chain's longest audit at the start.
const lifecycleCapRead = 15 * time.Second

// checkLifecycleCap refuses to start a node that would drop the material of an
// order while the chain can still audit it. An order is charged to the Worker that
// cannot show its material, and the operator has a file to correct here, so this is
// said before any order is taken and not in a log line. A chain that cannot be read
// now refuses nothing: no material is dropped at the cap without that read
// (auditmat.LifecycleCapReader), and the audit material plane looks again on its
// passes.
func checkLifecycleCap(ctx context.Context, cfg config.Config, rt *daemon.Runtime) error {
	if !cfg.AuditMaterial.Enabled || rt == nil {
		return nil
	}
	reader, ok := rt.Dependencies.Keeper.(auditmat.LifecycleCapReader)
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, lifecycleCapRead)
	defer cancel()
	chain, err := reader.MaxAuditLifecycleBlocks(ctx)
	if err != nil {
		slog.Warn("the chain's longest audit could not be read; audit_material.lifecycle_cap_blocks is not checked yet", "error", err)
		return nil
	}
	if own := cfg.AuditMaterial.WithDefaults().LifecycleCapBlocks; own < chain {
		return fmt.Errorf("audit_material.lifecycle_cap_blocks is %d and the chain audits an order for up to %d blocks (verification.max_audit_lifecycle_blocks): set it to at least %d", own, chain, chain)
	}
	return nil
}

// newAuditMaterialPlane builds the Worker side of the V1 audit material plane
// (C4) from the audit_material block, or nil when it is off. Off, the node
// starts nothing for it: no goroutine, listener, chain read or transaction.
func newAuditMaterialPlane(cfg config.Config, rt *daemon.Runtime, diffusion *daemon.DiffusionWorker) (*daemon.AuditMaterialPlane, error) {
	a := cfg.AuditMaterial
	if !a.Enabled || rt == nil {
		return nil, nil
	}
	a = a.WithDefaults()
	keeper, ok := rt.Dependencies.Keeper.(daemon.AuditMaterialKeeper)
	if !ok {
		return nil, fmt.Errorf("audit_material needs a Keeper client that reads V1AuditMaterial, service keys and Task Builders")
	}
	if rt.BuilderEndpoints == nil {
		return nil, fmt.Errorf("audit_material needs the Builder endpoint resolver (task-data plane)")
	}
	ev, err := evidence.NewStore(cfg.Artifacts.Root, &evidence.LayoutStoreIndex{Store: rt.Store})
	if err != nil {
		return nil, fmt.Errorf("audit_material evidence store: %w", err)
	}
	var relayCfg *outboundrelay.ClientConfig
	if a.OutboundRelay.Enabled {
		eps := make([]outboundrelay.ControlEndpoint, 0, len(a.OutboundRelay.ControlEndpoints))
		for _, ep := range a.OutboundRelay.ControlEndpoints {
			raw, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(ep.TLSPubkeyHash)), "0x"))
			if err != nil || len(raw) != 32 {
				return nil, fmt.Errorf("outbound_relay endpoint %q has invalid tls_pubkey_hash", ep.Address)
			}
			var pin [32]byte
			copy(pin[:], raw)
			eps = append(eps, outboundrelay.ControlEndpoint{Address: strings.TrimSpace(ep.Address), TLSPubkeyHash: pin})
		}
		relayCfg = &outboundrelay.ClientConfig{
			ChainID:              cfg.ChainID,
			Operator:             cfg.LocalIdentity.OperatorAddress,
			SNIHost:              a.OutboundRelay.SNIHost,
			Endpoints:            eps,
			AuthMode:             strings.TrimSpace(a.OutboundRelay.AuthMode),
			TokenFile:            strings.TrimSpace(a.OutboundRelay.TokenFile),
			DisconnectBrakeGrace: time.Duration(a.OutboundRelay.DisconnectBrakeGraceMS) * time.Millisecond,
			Logger:               slog.Default(),
		}
	}
	diskDir, diskSecret := auditDiskCopy(cfg)
	plane, err := daemon.NewAuditMaterialPlane(daemon.AuditMaterialPlaneConfig{
		ChainID: cfg.ChainID, Operator: cfg.LocalIdentity.OperatorAddress,
		KeyDir: a.KeyDir, AllowNoRAMFS: a.AllowNonRAMFSForTests,
		PollEvery: time.Duration(a.PollIntervalMS) * time.Millisecond, RescueMargin: a.RescueMarginBlocks,
		ReconcileEvery: time.Duration(a.ReconcileIntervalMS) * time.Millisecond, WatchLimit: a.WatchLimit,
		LifecycleCap: a.LifecycleCapBlocks, KeyListen: a.KeyServiceListen,
		KeyEndpoint: a.KeyServiceEndpoint, TLSCertFile: a.KeyServiceTLSCertFile, TLSKeyFile: a.KeyServiceTLSKeyFile,
		TLSDir: filepath.Join(cfg.Artifacts.Root, "audit-tls"), OutboundRelay: relayCfg,
		AllowPrivateHosts: cfg.V1Verify.AllowPrivateDownloadHosts,
		DiskDir:           diskDir, DiskSecret: diskSecret, MinFreeDisk: a.MinFreeDiskBytes,
		Limits: auditmat.Limits{MaxBytes: a.MaxKeyDirBytes, MaxTasks: a.MaxKeyDirTasks, BrakeBPS: a.AdmissionBrakeBPS},
		Keeper: keeper, Store: rt.Store, Evidence: ev, Endpoints: rt.BuilderEndpoints,
		Transport: builderclient.TaskDataTransport{
			AllowInsecureEndpoint: cfg.Nexus.AllowInsecureDescriptor, DowngradeEndpointTLS: cfg.Nexus.DowngradeDescriptorTLS},
		BuilderHTTP: builderclient.NewLoraStoreHTTPClient(),
		UploadHTTP:  &http.Client{Timeout: 5 * time.Minute},
		Runtime:     rt, Logger: slog.Default(), Diffusion: diffusion,
	})
	if err != nil {
		return nil, err
	}
	if diffusion != nil {
		slog.Info("audit material of image, video and speech orders", "save_at_delivery", bool(a.SaveAtDelivery), "save_before_delivery", bool(a.SaveBeforeDelivery))
	}
	// A key directory near its limit stops new orders through the handraise
	// capability gate; the material already retained still fits.
	if rt.CapabilityGate != nil {
		rt.CapabilityGate.AddAdmissionBrake(plane.AdmissionBrake())
	} else {
		slog.Warn("audit_material: no handraise capability gate; a full key directory only refuses new material, it does not stop new orders")
	}
	return plane, nil
}

// auditMaterialRunners are the task pass, the TLS listener of the AuditKeyService
// and WorkerMaterialService, and the check of the published endpoint.
func auditMaterialRunners(p *daemon.AuditMaterialPlane) []runtimeRunner {
	if p == nil {
		return nil
	}
	return []runtimeRunner{p.Run, p.ServeKeys, p.CheckMaterialEndpoint, p.SweepParked}
}
