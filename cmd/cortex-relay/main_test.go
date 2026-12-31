package main

import (
	"reflect"
	"testing"
)

func TestSplitCSV(t *testing.T) {
	if got := splitCSV(""); got != nil {
		t.Fatalf("empty = %v, want nil", got)
	}
	got := splitCSV(" 34.90.67.7 , ,34.6.63.79, 34.12.129.21 ")
	want := []string{"34.90.67.7", "34.6.63.79", "34.12.129.21"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("splitCSV = %v, want %v", got, want)
	}
}

func TestNewABCIServiceKeyLookupValidation(t *testing.T) {
	if _, err := newABCIServiceKeyLookup("ftp://bad.example.com"); err == nil {
		t.Fatal("expected error for non-http(s) RPC URL")
	}
	if _, err := newABCIServiceKeyLookup(""); err == nil {
		t.Fatal("expected error for empty RPC URL")
	}
	fn, err := newABCIServiceKeyLookup("https://testnet-rpc.trueopen.ai/")
	if err != nil || fn == nil {
		t.Fatalf("valid RPC URL failed: fn=%v err=%v", fn, err)
	}
}
