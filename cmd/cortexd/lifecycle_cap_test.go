package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
)

type cappedKeeper struct {
	plainKeeper
	longest uint64
	err     error
}

func (k cappedKeeper) MaxAuditLifecycleBlocks(context.Context) (uint64, error) {
	return k.longest, k.err
}

func TestNodeWithAShortLifecycleCapDoesNotStart(t *testing.T) {
	for name, c := range map[string]struct {
		enabled bool
		own     uint64
		keeper  cappedKeeper
		refused bool
	}{
		"the default on a chain with a long wait": {true, 0, cappedKeeper{longest: 275_000}, true},
		"one block short":                         {true, 274_999, cappedKeeper{longest: 275_000}, true},
		"equal":                                   {true, 275_000, cappedKeeper{longest: 275_000}, false},
		"the default on a chain with it":          {true, 0, cappedKeeper{longest: 195_000}, false},
		"a chain that states none":                {true, 0, cappedKeeper{}, false},
		"a chain that cannot be read":             {true, 0, cappedKeeper{err: errors.New("connection refused")}, false},
		"no audit material":                       {false, 0, cappedKeeper{longest: 275_000}, false},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := config.Config{AuditMaterial: config.AuditMaterialConfig{Enabled: c.enabled, LifecycleCapBlocks: c.own}}
			err := checkLifecycleCap(t.Context(), cfg, &daemon.Runtime{Dependencies: daemon.Dependencies{Keeper: c.keeper}})
			if (err != nil) != c.refused {
				t.Fatalf("got %v, refused want %v", err, c.refused)
			}
			if err != nil && (!strings.Contains(err.Error(), "lifecycle_cap_blocks") || !strings.Contains(err.Error(), "275000")) {
				t.Fatalf("the message names neither the setting nor the value: %v", err)
			}
		})
	}
}

// The commented audit_material block of the example is a valid one, with the long
// cap and both switches of the material save off.
func TestExampleAuditMaterialBlock(t *testing.T) {
	raw, err := os.ReadFile("../../configs/real.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, block, found := strings.Cut(string(raw), "\n# audit_material:\n")
	if !found {
		t.Fatal("no audit_material block in the example")
	}
	block, _, _ = strings.Cut(block, "\n\n")
	var lines []string
	for _, line := range strings.Split(block, "\n") {
		lines = append(lines, strings.TrimPrefix(line, "#"))
	}
	var a config.AuditMaterialConfig
	if err := yaml.Unmarshal([]byte(strings.Join(lines, "\n")), &a); err != nil {
		t.Fatal(err)
	}
	if !a.Enabled || a.LifecycleCapBlocks != 275_000 || bool(a.SaveAtDelivery) || bool(a.SaveBeforeDelivery) {
		t.Fatalf("example block: %+v", a)
	}
}
