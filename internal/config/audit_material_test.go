package config

import (
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/outboundrelay"
)

func TestAuditMaterialIsOffByDefaultAndValidatedOnlyWhenOn(t *testing.T) {
	var zero Config
	if zero.AuditMaterial.Enabled {
		t.Fatal("audit_material must default to off")
	}
	if err := (AuditMaterialConfig{}).Validate(false); err != nil {
		t.Fatalf("off block validated: %v", err)
	}
	on := AuditMaterialConfig{Enabled: true, KeyServiceListen: ":8443", KeyServiceEndpoint: "https://worker.example:8443"}
	if err := on.Validate(false); err == nil {
		t.Fatal("audit_material without tx.enabled accepted")
	}
	if err := on.Validate(true); err != nil {
		t.Fatal(err)
	}
	d := on.WithDefaults()
	if d.KeyDir != "/mnt/trueopen-ramfs/audit-keys" || d.RescueMarginBlocks != 60 || d.LifecycleCapBlocks != 195_000 ||
		d.PollIntervalMS != 2000 || d.ReconcileIntervalMS != 300_000 || d.WatchLimit != 4096 ||
		d.MaxKeyDirBytes != 4<<30 || d.MaxKeyDirTasks != 20_000 || d.AdmissionBrakeBPS != 8000 {
		t.Fatalf("defaults %+v", d)
	}
	bad := map[string]AuditMaterialConfig{
		"margin at the upload window": {RescueMarginBlocks: 225},
		"short lifecycle cap":         {LifecycleCapBlocks: 100},
		"no key service listen":       {KeyServiceListen: " "},
		"no key service endpoint":     {KeyServiceEndpoint: " "},
		"plain http endpoint":         {KeyServiceEndpoint: "http://worker.example:8443"},
		"endpoint without host":       {KeyServiceEndpoint: "https:///keys"},
		"certificate without key":     {KeyServiceTLSCertFile: "/etc/c.pem"},
		"brake above 100%":            {AdmissionBrakeBPS: 10_001},
		"negative byte limit":         {MaxKeyDirBytes: -1},
	}
	for name, change := range bad {
		c := on
		if change.RescueMarginBlocks != 0 {
			c.RescueMarginBlocks = change.RescueMarginBlocks
		}
		if change.LifecycleCapBlocks != 0 {
			c.LifecycleCapBlocks = change.LifecycleCapBlocks
		}
		if change.KeyServiceListen != "" {
			c.KeyServiceListen = change.KeyServiceListen
		}
		if change.KeyServiceEndpoint != "" {
			c.KeyServiceEndpoint = change.KeyServiceEndpoint
		}
		c.KeyServiceTLSCertFile = change.KeyServiceTLSCertFile
		if change.AdmissionBrakeBPS != 0 {
			c.AdmissionBrakeBPS = change.AdmissionBrakeBPS
		}
		if change.MaxKeyDirBytes != 0 {
			c.MaxKeyDirBytes = change.MaxKeyDirBytes
		}
		if err := c.Validate(true); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	withCert := on
	withCert.KeyServiceTLSCertFile, withCert.KeyServiceTLSKeyFile = "/etc/c.pem", "/etc/k.pem"
	if err := withCert.Validate(true); err != nil {
		t.Fatalf("operator certificate: %v", err)
	}
}

func TestAuditMaterialOutboundRelayValidation(t *testing.T) {
	chainID := "trueopen-testnet-1"
	operator := "trueopen1sxpus493lvtkrfceu3axf9pcw6xezzukka9d95"
	sni := outboundrelay.DeterministicSNIPrefix(chainID, operator) + ".relay.example.com"
	pin := strings.Repeat("ab", 32)

	base := AuditMaterialConfig{
		Enabled:            true,
		KeyServiceEndpoint: "https://" + sni + ":443",
		OutboundRelay: OutboundRelayConfig{
			Enabled:          true,
			ControlEndpoints: []OutboundRelayEndpointConfig{{Address: "relay.example.com:18465", TLSPubkeyHash: pin}},
			SNIHost:          sni,
			AuthMode:         outboundrelay.AuthModeServiceKey,
		},
	}
	if !base.HasKeyTransport() {
		t.Fatal("HasKeyTransport must be true when outbound_relay is enabled")
	}
	if err := base.ValidateWithIdentity(true, chainID, operator); err != nil {
		t.Fatalf("valid relay config rejected: %v", err)
	}
	if got := base.WithDefaults().OutboundRelay.DisconnectBrakeGraceMS; got != 30_000 {
		t.Fatalf("default grace = %d, want 30000", got)
	}

	// Token mode works when token_file is set.
	tok := base
	tok.OutboundRelay.AuthMode = outboundrelay.AuthModeToken
	tok.OutboundRelay.TokenFile = "/etc/trueopen/relay.token"
	if err := tok.ValidateWithIdentity(true, chainID, operator); err != nil {
		t.Fatalf("valid token relay config rejected: %v", err)
	}

	// Uppercase / trailing dot normalization agrees.
	norm := base
	norm.KeyServiceEndpoint = "https://" + strings.ToUpper(sni) + ".:443"
	if err := norm.ValidateWithIdentity(true, chainID, operator); err != nil {
		t.Fatalf("normalized sni mismatch: %v", err)
	}

	cases := []struct {
		name string
		edit func(*AuditMaterialConfig)
		want string
	}{
		{"dual bind with key_service_listen", func(c *AuditMaterialConfig) { c.KeyServiceListen = "0.0.0.0:18464" }, "mutually exclusive"},
		{"empty control endpoints", func(c *AuditMaterialConfig) { c.OutboundRelay.ControlEndpoints = nil }, "control_endpoints"},
		{"bad control address", func(c *AuditMaterialConfig) { c.OutboundRelay.ControlEndpoints[0].Address = "no-port" }, "host:port"},
		{"bad pin hex", func(c *AuditMaterialConfig) { c.OutboundRelay.ControlEndpoints[0].TLSPubkeyHash = "zz" }, "64 hex"},
		{"endpoint host differs from sni", func(c *AuditMaterialConfig) { c.KeyServiceEndpoint = "https://other.relay.example.com:443" }, "must match"},
		{"ip literal sni", func(c *AuditMaterialConfig) {
			c.KeyServiceEndpoint = "https://1.2.3.4:443"
			c.OutboundRelay.SNIHost = "1.2.3.4"
		}, "not an IP"},
		{"wrong deterministic prefix", func(c *AuditMaterialConfig) {
			c.KeyServiceEndpoint = "https://w-0000000000000000.relay.example.com:443"
			c.OutboundRelay.SNIHost = "w-0000000000000000.relay.example.com"
		}, "deterministic prefix"},
		{"service_key with token_file", func(c *AuditMaterialConfig) { c.OutboundRelay.TokenFile = "/tmp/tok" }, "must be empty"},
		{"token mode without token_file", func(c *AuditMaterialConfig) { c.OutboundRelay.AuthMode = outboundrelay.AuthModeToken }, "is required"},
		{"unknown auth_mode", func(c *AuditMaterialConfig) { c.OutboundRelay.AuthMode = "magic" }, "auth_mode"},
		{"grace too short", func(c *AuditMaterialConfig) { c.OutboundRelay.DisconnectBrakeGraceMS = 1000 }, "between"},
		{"grace too long", func(c *AuditMaterialConfig) { c.OutboundRelay.DisconnectBrakeGraceMS = 200_000 }, "between"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			c.OutboundRelay.ControlEndpoints = append([]OutboundRelayEndpointConfig(nil), base.OutboundRelay.ControlEndpoints...)
			tc.edit(&c)
			err := c.ValidateWithIdentity(true, chainID, operator)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got err=%v, want substring %q", err, tc.want)
			}
		})
	}
}
