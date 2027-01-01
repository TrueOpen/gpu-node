package auditmat

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// Bundles of several tasks are written at the same time, while they are listed and
// raised; each opens afterwards and nothing is left over.
func TestParkedBundlesAreWrittenSideBySide(t *testing.T) {
	r := newDiskRig(t)
	ks := r.open()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := testTask(byte(10 + i))
			unlock := ks.lockParked(id)
			err := ks.disk.park(Parked{TaskID: id}, []byte{byte(i)})
			unlock()
			if err != nil {
				t.Error(err)
			}
			if err := ks.NoteParkedHeight(id, 9); err != nil {
				t.Error(err)
			}
			ks.ParkedTasks()
		}()
	}
	wg.Wait()
	if n := len(ks.ParkedTasks()); n != 8 {
		t.Fatalf("%d parked, want 8", n)
	}
	for i := range 8 {
		id := testTask(byte(10 + i))
		got, ok, err := ks.ParkedBundle(id)
		if p, _ := ks.ParkedTask(id); err != nil || !ok || len(got) != 1 || got[0] != byte(i) || p.Height != 9 {
			t.Fatalf("bundle %d: %x %v %v %+v", i, got, ok, err, p)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(r.root, parkedDir, parkedTmp+"*")); len(left) != 0 {
		t.Fatalf("left over: %v", left)
	}
}

func TestProbeDiskLeavesNothing(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "disk")
	if err := ProbeDisk(dir); err == nil {
		t.Fatal("a directory that is not there takes writes")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ProbeDisk(dir); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{root, dir} {
		entries, err := os.ReadDir(d)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.Name() != "disk" {
				t.Fatalf("%s left in %s", e.Name(), d)
			}
		}
	}
}
