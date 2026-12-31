package main

import (
	"reflect"
	"testing"
)

func TestSplitCSV(t *testing.T) {
	if got := splitCSV(""); got != nil {
		t.Fatalf("empty = %v, want nil", got)
	}
	got := splitCSV(" 203.0.113.1 , ,203.0.113.2, 203.0.113.3 ")
	want := []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"}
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
