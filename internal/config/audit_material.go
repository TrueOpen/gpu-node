package config

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/TrueOpen/cortex/internal/outboundrelay"
	"gopkg.in/yaml.v3"
)

// OnlyTrue is a switch that is on for a plain true alone: any other value leaves it
// off, and the node says at the start which it is.
type OnlyTrue bool

func (b *OnlyTrue) UnmarshalYAML(node *yaml.Node) error {
	*b = OnlyTrue(node.Tag == "!!bool" && node.Value == "true")
	return nil
}

// OutboundRelayEndpointConfig names one relay server's control/data TLS
// endpoint and its pinned SPKI SHA-256.
type OutboundRelayEndpointConfig struct {
	Address       string `yaml:"address"`
	TLSPubkeyHash string `yaml:"tls_pubkey_hash"`
}

// OutboundRelayConfig lets a Worker behind NAT or an outbound-only firewall
// serve AuditKeyService and WorkerMaterialService through an L4 TLS-SNI
// passthrough reverse relay without opening any public inbound TCP port.
// Mutually exclusive with key_service_listen.
type OutboundRelayConfig struct {
	Enabled                bool                          `yaml:"enabled"`
	ControlEndpoints       []OutboundRelayEndpointConfig `yaml:"control_endpoints"`
	SNIHost                string                        `yaml:"sni_host"`
	AuthMode               string                        `yaml:"auth_mode"`
	TokenFile              string                        `yaml:"token_file"`
	DisconnectBrakeGraceMS uint64                        `yaml:"disconnect_brake_grace_ms"`
}

// AuditMaterialConfig is the Worker side of the V1 audit material plane (C4):
// upload of the encrypted material of a sampled task, the per-object key kept
// until the audit concludes, self-rescue of the material lock and the
// AuditKeyService a Task Builder fetches the key back from. Off by default;
// with enabled false the node starts no goroutine, listener, chain read or
// transaction for it.
type AuditMaterialConfig struct {
	Enabled bool `yaml:"enabled"`
	// KeyDir holds the per-object keys, receipts and envelopes. It must be on a
	// ramfs mount (no swap); the default is /mnt/trueopen-ramfs/audit-keys.
	KeyDir string `yaml:"key_dir"`
	// AllowNonRAMFSForTests skips the ramfs mount check. Tests only.
	AllowNonRAMFSForTests bool `yaml:"allow_non_ramfs_for_tests"`
	// MemoryOnly keeps no copy of the material on disk: a reboot then loses it,
	// and with it the pay of a sampled task whose bundle no Task Builder holds.
	MemoryOnly bool `yaml:"memory_only"`
	// DiskCopyDir holds the copy, whose keys are sealed; default
	// <artifacts.root>/audit-material.
	DiskCopyDir string `yaml:"disk_copy_dir"`
	// DiskKeyFile holds the secret (16 bytes or more) that opens the copy. It
	// must be there without anybody's help when the machine starts, and should
	// not be on the disk that holds the copy. Unset: the systemd credential
	// trueopen-audit-material, then signer.password_file, then
	// signer.password_env. With none of them the material is in memory only.
	DiskKeyFile string `yaml:"disk_key_file"`
	// MinFreeDiskBytes is the free space of the disk of the copy below which no new
	// orders are taken. The material of orders already taken is still written.
	// Default 20 GiB.
	MinFreeDiskBytes uint64 `yaml:"min_free_disk_bytes"`
	// SaveAtDelivery writes the material of an image or speech order to disk as
	// soon as it is generated, beside the delivery, which does not wait for it,
	// and logs how long each write took. Off, the default, such an order is
	// written after its draw, as before. Video is written at delivery either way.
	SaveAtDelivery OnlyTrue `yaml:"save_at_delivery"`
	// SaveBeforeDelivery holds the end of the file and the receipt of an image,
	// video or speech order back until its material is on disk. Off by default. It
	// needs no SaveAtDelivery.
	SaveBeforeDelivery OnlyTrue `yaml:"save_before_delivery"`
	// PollIntervalMS spaces the passes over the sampled tasks this node is
	// driving (an upload to retry, a held receipt to rescue at the margin).
	// Tasks are added by the chain's sampling events, not by scanning the
	// local records.
	PollIntervalMS uint64 `yaml:"poll_interval_ms"`
	// ReconcileIntervalMS spaces the slow pass over every task with material
	// in the key directory (recovery after a restart, tasks that did not fit
	// the watch set). Default 300000 (5 minutes).
	ReconcileIntervalMS uint64 `yaml:"reconcile_interval_ms"`
	// WatchLimit bounds the in-memory set of sampled tasks driven between
	// reconcile passes. Default 4096.
	WatchLimit int `yaml:"watch_limit"`
	// RescueMarginBlocks: submit the held receipt when the Worker-side window
	// has at most this many blocks left (design value 60).
	RescueMarginBlocks uint64 `yaml:"rescue_margin_blocks"`
	// LifecycleCapBlocks is how long after its draw the material of an order is
	// kept at most, 195,000 by default. It must not be below the chain's
	// verification.max_audit_lifecycle_blocks: the node does not start then.
	LifecycleCapBlocks uint64 `yaml:"lifecycle_cap_blocks"`
	// KeyServiceListen serves cortex.v1.AuditKeyService over TLS on this TCP
	// address. Required when enabled.
	KeyServiceListen string `yaml:"key_service_listen"`
	// KeyServiceEndpoint is the externally reachable https URL of that
	// service. It is signed, with the SHA-256 of the service's TLS leaf
	// certificate, into every upload confirmation so a Task Builder can fetch
	// the key back over a pinned connection. Required when enabled.
	KeyServiceEndpoint string `yaml:"key_service_endpoint"`
	// KeyServiceTLSCertFile and KeyServiceTLSKeyFile name the service's
	// certificate and key (PEM). Both empty: a self-signed certificate is
	// generated and kept (0600) in <artifacts.root>/audit-tls.
	KeyServiceTLSCertFile string `yaml:"key_service_tls_cert_file"`
	KeyServiceTLSKeyFile  string `yaml:"key_service_tls_key_file"`
	// MaxKeyDirBytes and MaxKeyDirTasks bound the RAM the key directory may
	// hold. At AdmissionBrakeBPS of either the node stops taking new orders;
	// at the limit no new material is prepared. Retained material is never
	// evicted. Defaults 4 GiB, 20000 tasks, 8000 (80%): sixteen text orders
	// of 131072 output tokens (about 126 MiB of room each at accept, C4 R2)
	// fit under the brake with room for the material of sampled tasks.
	MaxKeyDirBytes    int64  `yaml:"max_key_dir_bytes"`
	MaxKeyDirTasks    int    `yaml:"max_key_dir_tasks"`
	AdmissionBrakeBPS uint32 `yaml:"admission_brake_bps"`
	// ReservationGraceBlocks: an accepted order holds room in the key
	// directory for its material until it is sampled, or until this many
	// blocks past its order_expire_height (its draw has passed by then).
	// Default 1000.
	ReservationGraceBlocks uint64 `yaml:"reservation_grace_blocks"`
	// OutboundRelay enables outbound-only reverse relay transport for
	// AuditKeyService and WorkerMaterialService (zero public inbound ports).
	// Mutually exclusive with KeyServiceListen.
	OutboundRelay OutboundRelayConfig `yaml:"outbound_relay"`
}

const (
	defaultAuditKeyDir           = "/mnt/trueopen-ramfs/audit-keys"
	defaultAuditMaxKeyDirBytes   = 4 << 30
	defaultAuditMaxKeyDirTasks   = 20_000
	defaultAuditMinFreeDisk      = 20 << 30
	defaultAuditBrakeBPS         = 8_000
	defaultAuditWatchLimit       = 4_096
	defaultAuditReconcileMS      = 300_000
	defaultAuditMaterialPollMS   = 2_000
	defaultAuditRescueMargin     = 60
	defaultAuditLifecycleCap     = 195_000
	minAuditLifecycleCapBlocks   = 194_475
	auditMaterialUploadWindowMax = 225
	defaultAuditReservationGrace = 1_000
	defaultRelayBrakeGraceMS     = 30_000
	minRelayBrakeGraceMS         = 5_000
	maxRelayBrakeGraceMS         = 120_000
)

// WithDefaults fills the unset fields.
func (a AuditMaterialConfig) WithDefaults() AuditMaterialConfig {
	if strings.TrimSpace(a.KeyDir) == "" {
		a.KeyDir = defaultAuditKeyDir
	}
	if a.PollIntervalMS == 0 {
		a.PollIntervalMS = defaultAuditMaterialPollMS
	}
	if a.ReconcileIntervalMS == 0 {
		a.ReconcileIntervalMS = defaultAuditReconcileMS
	}
	if a.WatchLimit == 0 {
		a.WatchLimit = defaultAuditWatchLimit
	}
	if a.RescueMarginBlocks == 0 {
		a.RescueMarginBlocks = defaultAuditRescueMargin
	}
	if a.LifecycleCapBlocks == 0 {
		a.LifecycleCapBlocks = defaultAuditLifecycleCap
	}
	if a.MinFreeDiskBytes == 0 {
		a.MinFreeDiskBytes = defaultAuditMinFreeDisk
	}
	if a.MaxKeyDirBytes == 0 {
		a.MaxKeyDirBytes = defaultAuditMaxKeyDirBytes
	}
	if a.MaxKeyDirTasks == 0 {
		a.MaxKeyDirTasks = defaultAuditMaxKeyDirTasks
	}
	if a.AdmissionBrakeBPS == 0 {
		a.AdmissionBrakeBPS = defaultAuditBrakeBPS
	}
	if a.ReservationGraceBlocks == 0 {
		a.ReservationGraceBlocks = defaultAuditReservationGrace
	}
	if a.OutboundRelay.Enabled && a.OutboundRelay.DisconnectBrakeGraceMS == 0 {
		a.OutboundRelay.DisconnectBrakeGraceMS = defaultRelayBrakeGraceMS
	}
	return a
}

// HasKeyTransport reports whether audit_material has either a direct TCP
// listener or an outbound reverse relay configured.
func (a AuditMaterialConfig) HasKeyTransport() bool {
	return strings.TrimSpace(a.KeyServiceListen) != "" || a.OutboundRelay.Enabled
}

// Validate checks the block only when it is enabled.
func (a AuditMaterialConfig) Validate(txEnabled bool) error {
	return a.ValidateWithIdentity(txEnabled, "", "")
}

// ValidateWithIdentity checks the block including deterministic SNI prefix
// binding when outbound_relay is enabled and chainID/operator are supplied.
func (a AuditMaterialConfig) ValidateWithIdentity(txEnabled bool, chainID, operator string) error {
	if !a.Enabled {
		return nil
	}
	d := a.WithDefaults()
	if !txEnabled {
		return fmt.Errorf("audit_material needs tx.enabled: the Worker submits its own material receipt when the Task Builder does not")
	}
	if d.RescueMarginBlocks >= auditMaterialUploadWindowMax {
		return fmt.Errorf("audit_material.rescue_margin_blocks must stay below the 225-block upload window")
	}
	if d.LifecycleCapBlocks < minAuditLifecycleCapBlocks {
		return fmt.Errorf("audit_material.lifecycle_cap_blocks must be at least 194,475, the longest audit the chain allows")
	}
	listenSet := strings.TrimSpace(d.KeyServiceListen) != ""
	if d.OutboundRelay.Enabled && listenSet {
		return fmt.Errorf("audit_material.key_service_listen and audit_material.outbound_relay.enabled are mutually exclusive")
	}
	if !d.HasKeyTransport() || strings.TrimSpace(d.KeyServiceEndpoint) == "" {
		return fmt.Errorf("audit_material needs key_service_endpoint and either key_service_listen or outbound_relay.enabled: a Task Builder that lost a key fetches it back from this Worker")
	}
	u, err := url.Parse(strings.TrimSpace(d.KeyServiceEndpoint))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("audit_material.key_service_endpoint must be an https URL with a host")
	}
	if d.OutboundRelay.Enabled {
		if err := validateOutboundRelay(d.OutboundRelay, u.Hostname(), chainID, operator); err != nil {
			return err
		}
	}
	if (d.KeyServiceTLSCertFile == "") != (d.KeyServiceTLSKeyFile == "") {
		return fmt.Errorf("audit_material.key_service_tls_cert_file and key_service_tls_key_file go together")
	}
	if d.MaxKeyDirBytes < 0 || d.MaxKeyDirTasks < 0 || d.WatchLimit < 0 {
		return fmt.Errorf("audit_material limits must not be negative")
	}
	if d.AdmissionBrakeBPS > 10_000 {
		return fmt.Errorf("audit_material.admission_brake_bps must be at most 10000")
	}
	return nil
}

func validateOutboundRelay(r OutboundRelayConfig, endpointHost, chainID, operator string) error {
	if len(r.ControlEndpoints) == 0 {
		return fmt.Errorf("audit_material.outbound_relay.control_endpoints must not be empty")
	}
	for i, ep := range r.ControlEndpoints {
		host, port, err := net.SplitHostPort(strings.TrimSpace(ep.Address))
		if err != nil || host == "" || port == "" {
			return fmt.Errorf("audit_material.outbound_relay.control_endpoints[%d].address must be host:port", i)
		}
		pin := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(ep.TLSPubkeyHash)), "0x")
		raw, err := hex.DecodeString(pin)
		if err != nil || len(raw) != 32 {
			return fmt.Errorf("audit_material.outbound_relay.control_endpoints[%d].tls_pubkey_hash must be 64 hex characters", i)
		}
	}
	if err := outboundrelay.ValidateSNIHost(r.SNIHost, chainID, operator); err != nil {
		return fmt.Errorf("audit_material.outbound_relay.sni_host: %w", err)
	}
	if outboundrelay.NormalizeSNIHost(endpointHost) != outboundrelay.NormalizeSNIHost(r.SNIHost) {
		return fmt.Errorf("audit_material.key_service_endpoint host %q must match audit_material.outbound_relay.sni_host %q", endpointHost, r.SNIHost)
	}
	switch strings.TrimSpace(r.AuthMode) {
	case outboundrelay.AuthModeServiceKey:
		if strings.TrimSpace(r.TokenFile) != "" {
			return fmt.Errorf("audit_material.outbound_relay.token_file must be empty when auth_mode is %s", outboundrelay.AuthModeServiceKey)
		}
	case outboundrelay.AuthModeToken:
		if strings.TrimSpace(r.TokenFile) == "" {
			return fmt.Errorf("audit_material.outbound_relay.token_file is required when auth_mode is %s", outboundrelay.AuthModeToken)
		}
	default:
		return fmt.Errorf("audit_material.outbound_relay.auth_mode must be %q or %q", outboundrelay.AuthModeServiceKey, outboundrelay.AuthModeToken)
	}
	if r.DisconnectBrakeGraceMS < minRelayBrakeGraceMS || r.DisconnectBrakeGraceMS > maxRelayBrakeGraceMS {
		return fmt.Errorf("audit_material.outbound_relay.disconnect_brake_grace_ms must be between %d and %d", minRelayBrakeGraceMS, maxRelayBrakeGraceMS)
	}
	return nil
}
