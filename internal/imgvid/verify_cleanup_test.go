package imgvid

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDecideAndCheckerVerifyLeaveZeroResidualFiles(t *testing.T) {
	v := loadDiffusionVectors(t)
	registry, err := ParseRegistry([]byte(v.RegistryFileUTF8))
	if err != nil {
		t.Fatal(err)
	}
	var imageCase, inputCase string
	for _, c := range v.RequestCases {
		if c.RequestJSON != nil && c.TaskType == "IMAGE_GENERATION" {
			imageCase, inputCase = c.RegistrationHashHex, c.InputCase
			break
		}
	}
	var input []byte
	for _, c := range v.InputCases {
		if c.Name == inputCase {
			input, _ = hex.DecodeString(c.InputHex)
		}
	}
	if imageCase == "" || input == nil {
		t.Fatal("missing image request vector")
	}
	opening := []byte("IVO1 test opening")
	delivered := []byte("PNG delivered bytes")
	base := PanelTask{
		TaskID:           validRequestID,
		RegistrationHash: imageCase,
		WorkUnits:        420,
		TaskType:         ImageGeneration,
		Positions:        [2]uint64{3, 12},
		InputHash:        sha256.Sum256(input),
		OpeningHash:      sha256.Sum256(opening),
		OpeningSizeBytes: uint64(len(opening)),
		OutputHash:       sha256.Sum256(delivered),
		AnchorRoot:       mustHash32(t, hexRepeat("11")),
	}
	material := fakeMaterial{input: input, opening: opening, delivered: delivered}
	storeDir := t.TempDir()
	checker := fakeChecker(t, `
out=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--out" ]; then out="$arg"; fi
  prev="$arg"
done
printf '{"request_id":"`+validRequestID+`","vote":"PASS","kind":null,"sampled":[3,27],"replay":{"3":true,"27":true}}\n' > "$out"
echo '{"request_id":"`+validRequestID+`","vote":"PASS","kind":null,"sampled":[3,27],"replay":{"3":true,"27":true}}'
`)

	vote, err := Decide(context.Background(), base, registry, material, fileStore{storeDir}, checker)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if vote.Verdict != Passed {
		t.Fatalf("verdict = %v, want Passed", vote.Verdict)
	}

	// Verify 0 files remain in the material store directory.
	storeEntries, err := os.ReadDir(storeDir)
	if err != nil {
		t.Fatalf("ReadDir store: %v", err)
	}
	if len(storeEntries) != 0 {
		t.Fatalf("verifier material dir still has %d file(s): %v", len(storeEntries), storeEntries)
	}

	// Verify 0 tasks-*.json / verdict-*.json remain in checker.WorkDir.
	workEntries, err := os.ReadDir(checker.WorkDir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("ReadDir workDir: %v", err)
	}
	if len(workEntries) != 0 {
		t.Fatalf("checker WorkDir still has %d file(s): %v", len(workEntries), workEntries)
	}
}

func TestCleanStaleWorkDirSkipsActiveTasksAndReapsOrphans(t *testing.T) {
	workDir := t.TempDir()
	orphanID := "1111111111111111111111111111111111111111111111111111111111111111"
	activeID := "2222222222222222222222222222222222222222222222222222222222222222"

	for _, name := range []string{
		"tasks-" + orphanID + ".json",
		"verdict-" + orphanID + ".json",
		"batches-" + orphanID + ".json",
		"commit-" + orphanID + ".json",
		"leftover.tmp",
		"tasks-" + activeID + ".json",
		"verdict-" + activeID + ".json",
		"unrelated.txt",
	} {
		if err := os.WriteFile(filepath.Join(workDir, name), []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	release := trackActiveVerifyTask(activeID)
	defer release()

	removed, err := CleanStaleWorkDir(workDir, IsVerifyTaskActive, 0)
	if err != nil {
		t.Fatalf("CleanStaleWorkDir: %v", err)
	}
	if removed != 5 {
		t.Fatalf("removed = %d, want 5", removed)
	}
	for _, mustStay := range []string{"tasks-" + activeID + ".json", "verdict-" + activeID + ".json", "unrelated.txt"} {
		if _, err := os.Stat(filepath.Join(workDir, mustStay)); err != nil {
			t.Fatalf("expected %s to remain: %v", mustStay, err)
		}
	}
	for _, mustGo := range []string{"tasks-" + orphanID + ".json", "verdict-" + orphanID + ".json", "leftover.tmp"} {
		if _, err := os.Stat(filepath.Join(workDir, mustGo)); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be deleted: %v", mustGo, err)
		}
	}
}

func TestCleanStaleWorkDirPeriodicMinAgeAndLiveTmpProtection(t *testing.T) {
	workDir := t.TempDir()
	orphanID := "1111111111111111111111111111111111111111111111111111111111111111"
	activeID := "2222222222222222222222222222222222222222222222222222222222222222"

	staleOrphanJSON := filepath.Join(workDir, "tasks-"+orphanID+".json")
	staleOrphanTmp := filepath.Join(workDir, "tasks-"+orphanID+".json.abc123.tmp")
	staleActiveTmp := filepath.Join(workDir, "tasks-"+activeID+".json.abc123.tmp")
	freshOrphanJSON := filepath.Join(workDir, "verdict-"+orphanID+".json")
	freshGenericTmp := filepath.Join(workDir, "inflight.999.tmp")

	for _, p := range []string{staleOrphanJSON, staleOrphanTmp, staleActiveTmp, freshOrphanJSON, freshGenericTmp} {
		if err := os.WriteFile(p, []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-10 * time.Minute)
	for _, p := range []string{staleOrphanJSON, staleOrphanTmp, staleActiveTmp} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}

	release := trackActiveVerifyTask(activeID)
	defer release()

	removed, err := CleanStaleWorkDir(workDir, IsVerifyTaskActive, 5*time.Minute)
	if err != nil {
		t.Fatalf("CleanStaleWorkDir periodic: %v", err)
	}
	if removed != 2 {
		t.Fatalf("removed = %d, want 2 (only stale orphan json + stale orphan tmp)", removed)
	}
	for _, mustStay := range []string{staleActiveTmp, freshOrphanJSON, freshGenericTmp} {
		if _, err := os.Stat(mustStay); err != nil {
			t.Fatalf("expected %s to survive periodic sweep: %v", mustStay, err)
		}
	}
	for _, mustGo := range []string{staleOrphanJSON, staleOrphanTmp} {
		if _, err := os.Stat(mustGo); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be deleted: %v", mustGo, err)
		}
	}
}
