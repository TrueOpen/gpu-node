package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/txclient/txclienttest"
)

// assembledEarlyTextInference loads a real-mode configuration file, builds the
// runtime and assembles the task runner and the dispatch plane the way the
// daemon does (newTaskRunnerWithDiffusion). It reports whether the runner's
// executor holds requests made ahead of their Worker, and whether the plane's
// Dispatcher asks for them. dispatchYAML is added to the dispatch section.
func assembledEarlyTextInference(t *testing.T, dispatchYAML string) (runner, dispatcher bool) {
	t.Helper()
	dir := t.TempDir()
	contents := strings.ReplaceAll(realDaemonConfigWithStore(filepath.Join(dir, "admin.sock"), filepath.Join(dir, "cortex.kv")),
		"__ADMIN_SOCKET__", filepath.Join(dir, "admin.sock"))
	if dispatchYAML != "" {
		with := strings.Replace(contents, "\ndispatch:\n", "\ndispatch:\n"+dispatchYAML, 1)
		if with == contents {
			t.Fatal("the test configuration has no dispatch section")
		}
		contents = with
	}
	path := filepath.Join(dir, "cortex.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFileWithOverrides(path, nil)
	if err != nil {
		t.Fatalf("load configuration: %v", err)
	}
	cfg.Artifacts.Root = filepath.Join(dir, "evidence")
	if want := dispatchYAML != ""; cfg.Dispatch.EarlyTextInference != want {
		t.Fatalf("dispatch.early_text_inference = %v after loading, want %v", cfg.Dispatch.EarlyTextInference, want)
	}

	keeper := newTransitionKeeperClient(true)
	rt, err := daemon.BuildRuntimeWithOptions(context.Background(), cfg, daemon.RuntimeOptions{
		SigningClient:               stubSigner{},
		TrustInjectedSignerForTests: true,
		ModelClient:                 modelservice.NewFakeService(),
		TxClient:                    txclienttest.NewFake(),
		Keeper:                      keeper,
		KeeperEvents:                keeper,
		ChainStatus:                 keeper,
	})
	if err != nil {
		t.Fatalf("BuildRuntimeWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close() })

	taskRunner, err := newTaskRunnerWithDiffusion(cfg, rt, nil)
	if err != nil || taskRunner == nil {
		t.Fatalf("newTaskRunnerWithDiffusion() = %v, %v, want a runner", taskRunner, err)
	}
	if rt.Dispatch == nil || rt.Dispatch.Plane() == nil {
		t.Fatal("the dispatch plane was not assembled with the runner")
	}
	early := assembledField(t, taskRunner, "cfg", "InferExecutor", "early")
	asks := assembledField(t, rt.Dispatch.Plane(), "dispatcher", "cfg", "EarlyTextInference")
	if early.Kind() != reflect.Pointer || asks.Kind() != reflect.Bool {
		t.Fatalf("the assembled fields are a %s and a %s, want a pointer and a bool", early.Kind(), asks.Kind())
	}
	return !early.IsNil(), asks.Bool()
}

// assembledField reads the field at path below root, through pointers and
// interfaces. The runner and the Dispatcher do not export what they were
// assembled with, so it is read where it is kept; a field that is renamed or
// moved fails here by name.
func assembledField(t *testing.T, root any, path ...string) reflect.Value {
	t.Helper()
	v := reflect.ValueOf(root)
	for _, name := range path {
		for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
			if v.IsNil() {
				t.Fatalf("%T: nothing to read %q from", root, name)
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			t.Fatalf("%T: %q is looked up in a %s", root, name, v.Kind())
		}
		f := v.FieldByName(name)
		if !f.IsValid() {
			t.Fatalf("%T: %s has no field %q", root, v.Type(), name)
		}
		v = f
	}
	return v
}

// A node assembled from a configuration that does not name
// dispatch.early_text_inference makes no request ahead of the Worker: neither
// the runner nor the Dispatcher has it.
func TestEarlyTextInferenceIsNotAssembledByDefault(t *testing.T) {
	runner, dispatcher := assembledEarlyTextInference(t, "")
	if runner {
		t.Error("the runner assembled from the default configuration holds requests made ahead of the Worker")
	}
	if dispatcher {
		t.Error("the Dispatcher assembled from the default configuration asks the engine ahead of the Worker")
	}
}

// dispatch.early_text_inference: true reaches both the runner and the
// Dispatcher.
func TestEarlyTextInferenceIsAssembledWhenConfigured(t *testing.T) {
	runner, dispatcher := assembledEarlyTextInference(t, "  early_text_inference: true\n")
	if !runner {
		t.Error("the runner assembled with dispatch.early_text_inference does not hold requests made ahead of the Worker")
	}
	if !dispatcher {
		t.Error("the Dispatcher assembled with dispatch.early_text_inference does not ask the engine ahead of the Worker")
	}
}
