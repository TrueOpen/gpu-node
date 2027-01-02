package config

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSaveBeforeDeliveryIsOnForAPlainTrueAlone(t *testing.T) {
	for text, want := range map[string]bool{
		"{}":                            false,
		"save_before_delivery: true":    true,
		"save_before_delivery: false":   false,
		"save_before_delivery:":         false,
		"save_before_delivery: \"true\"": false,
		"save_before_delivery: yes":     false,
		"save_before_delivery: 1":       false,
		"save_before_delivery: [true]":  false,
	} {
		var c AuditMaterialConfig
		if err := yaml.Unmarshal([]byte(text), &c); err != nil || bool(c.SaveBeforeDelivery) != want {
			t.Errorf("%q: %v, %v; want %v", text, c.SaveBeforeDelivery, err, want)
		}
	}
}

func TestSaveAtDeliveryIsASwitchOfItsOwn(t *testing.T) {
	for text, want := range map[string][2]bool{
		"{}":                         {false, false},
		"save_at_delivery: true":     {true, false},
		"save_at_delivery: \"true\"": {false, false},
		"save_before_delivery: true": {false, true},
	} {
		var c AuditMaterialConfig
		if err := yaml.Unmarshal([]byte(text), &c); err != nil || [2]bool{bool(c.SaveAtDelivery), bool(c.SaveBeforeDelivery)} != want {
			t.Errorf("%q: %v, %v, %v; want %v", text, c.SaveAtDelivery, c.SaveBeforeDelivery, err, want)
		}
	}
}
