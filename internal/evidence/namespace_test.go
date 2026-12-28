package evidence

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

func TestDropNamespaceRetiresOneNamespace(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "kv"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s, err := NewStore(t.TempDir(), st)
	if err != nil {
		t.Fatal(err)
	}
	keep, drop := codec.Hash{1}, codec.Hash{2}
	for _, k := range []codec.Hash{keep, drop} {
		if _, err := s.Write(ctx, WriteRequest{TaskHash: k, TaskID: "t", Kind: "worker-output-fin", Data: []byte("fin")}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DropNamespace(ctx, drop); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadTaskKind(ctx, drop, "worker-output-fin"); err == nil {
		t.Fatal("the dropped namespace is gone")
	}
	if got, err := s.ReadTaskKind(ctx, keep, "worker-output-fin"); err != nil || string(got) != "fin" {
		t.Fatalf("the other namespace stays: %q, %v", got, err)
	}
	if err := s.DropNamespace(ctx, drop); err != nil {
		t.Fatal("idempotent")
	}
}

func namespaceStore(t *testing.T) *Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "kv"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s, err := NewStore(t.TempDir(), st)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func putInput(t *testing.T, s *Store, key codec.Hash) {
	t.Helper()
	if _, err := s.Write(context.Background(), WriteRequest{TaskHash: key, TaskID: "t", Kind: string(layout.ArtifactTaskInput), Data: []byte("input")}); err != nil {
		t.Fatal(err)
	}
}

// Only a namespace that holds an input and nothing else is retired.
func TestDropInputKeepsWhatElseIsThere(t *testing.T) {
	ctx := context.Background()
	s := namespaceStore(t)
	for i, tc := range []struct {
		name  string
		setup func(codec.Hash) error
		want  bool
	}{
		{"input only", func(codec.Hash) error { return nil }, true},
		{"input without its row", func(k codec.Hash) error { return s.index.DeleteEvidence(ctx, k) }, true},
		{"another object", func(k codec.Hash) error {
			_, err := s.Write(ctx, WriteRequest{TaskHash: k, TaskID: "t", Kind: "worker-output-fin", Data: []byte("fin")})
			return err
		}, false},
		{"a retention height", func(k codec.Hash) error {
			_, err := s.index.MergeEvidence(ctx, k, func(e layout.Evidence, _ bool) (layout.Evidence, error) {
				e.RetentionStartHeight = 7
				return e, nil
			})
			return err
		}, false},
	} {
		key := codec.Hash{byte(i + 1)}
		putInput(t, s, key)
		if err := tc.setup(key); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		got, err := s.DropInput(ctx, key)
		if err != nil || got != tc.want {
			t.Fatalf("%s: dropped %v, %v", tc.name, got, err)
		}
		if there, err := s.HasNamespace(key); err != nil || there == tc.want {
			t.Fatalf("%s: still there %v, %v", tc.name, there, err)
		}
	}
}

// SweepTrash deletes every directory past the grace period, over several holds
// of the lock, and leaves the others and the live tree alone.
func TestSweepTrashDeletesInBatches(t *testing.T) {
	ctx := context.Background()
	s := namespaceStore(t)
	total := 2*sweepTrashBatch + 3
	for i := range total {
		key := codec.Hash{byte(i), 1}
		putInput(t, s, key)
		if ok, err := s.DropInput(ctx, key); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	live, fresh := codec.Hash{0xaa}, codec.Hash{0xbb}
	putInput(t, s, live)
	if n, err := s.SweepTrash(ctx, time.Hour); err != nil || n != 0 {
		t.Fatalf("deleted %d within the grace period: %v", n, err)
	}
	old := time.Now().Add(-2 * time.Hour)
	for i := range total {
		if err := os.Chtimes(filepath.Join(s.root, trashRelDir(codec.Hash{byte(i), 1})), old, old); err != nil {
			t.Fatal(err)
		}
	}
	putInput(t, s, fresh)
	if _, err := s.DropInput(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if n, err := s.SweepTrash(ctx, time.Hour); err != nil || n != total {
		t.Fatalf("deleted %d of %d: %v", n, total, err)
	}
	if _, err := os.Stat(filepath.Join(s.root, trashRelDir(fresh))); err != nil {
		t.Fatal("a directory within the grace period is deleted")
	}
	if ok, err := s.HasNamespace(live); err != nil || !ok {
		t.Fatal("a live directory is gone")
	}
}

// The grace period runs from the retirement, however old the directory is.
func TestSweepTrashCountsFromTheRetirement(t *testing.T) {
	ctx := context.Background()
	s := namespaceStore(t)
	key := codec.Hash{1}
	putInput(t, s, key)
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(filepath.Join(s.root, taskRelDir(key)), old, old); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.DropInput(ctx, key); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if n, err := s.SweepTrash(ctx, time.Hour); err != nil || n != 0 {
		t.Fatalf("deleted %d right after the retirement: %v", n, err)
	}
	trashed := filepath.Join(s.root, trashRelDir(key))
	past := time.Now().Add(-61 * time.Minute)
	if err := os.Chtimes(trashed, past, past); err != nil {
		t.Fatal(err)
	}
	if n, err := s.SweepTrash(ctx, time.Hour); err != nil || n != 1 {
		t.Fatalf("deleted %d after the grace period: %v", n, err)
	}
}

// A directory that was in the trash before retirements were marked waits a whole
// grace period from the first sweep that sees it, however old it is.
func TestSweepTrashWaitsForUnmarkedDirectories(t *testing.T) {
	ctx := context.Background()
	s := namespaceStore(t)
	key := codec.Hash{1}
	putInput(t, s, key)
	trashed := filepath.Join(s.root, trashRelDir(key))
	if err := os.MkdirAll(filepath.Dir(trashed), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(s.root, taskRelDir(key)), trashed); err != nil {
		t.Fatal(err)
	}
	age := func(by time.Duration) {
		t.Helper()
		at := time.Now().Add(-by)
		if err := os.Chtimes(trashed, at, at); err != nil {
			t.Fatal(err)
		}
	}
	sweep := func(want int) {
		t.Helper()
		if n, err := s.SweepTrash(ctx, time.Hour); err != nil || n != want {
			t.Fatalf("deleted %d, want %d: %v", n, want, err)
		}
	}
	age(48 * time.Hour)
	sweep(0)
	sweep(0) // also not by the sweep after the one that marked it
	age(59 * time.Minute)
	sweep(0)
	age(61 * time.Minute)
	sweep(1)
}

// Publications of different tasks run side by side; retiring waits for them.
func TestPublicationsShareTheArtifactLock(t *testing.T) {
	ctx := context.Background()
	s := namespaceStore(t)
	dropped := make(chan error, 1)
	err := s.index.WithSharedArtifactLock(func() error {
		wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		wrote := make(chan error, 1)
		go func() {
			_, err := s.Write(wctx, WriteRequest{TaskHash: codec.Hash{1}, TaskID: "t", Kind: string(layout.ArtifactTaskInput), Data: []byte("input")})
			wrote <- err
		}()
		select {
		case err := <-wrote:
			if err != nil {
				return err
			}
		case <-wctx.Done():
			return wctx.Err()
		}
		go func() { _, err := s.DropInput(ctx, codec.Hash{1}); dropped <- err }()
		select {
		case <-dropped:
			t.Error("retired during a publication")
		case <-time.After(50 * time.Millisecond):
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-dropped; err != nil {
		t.Fatal(err)
	}
}
