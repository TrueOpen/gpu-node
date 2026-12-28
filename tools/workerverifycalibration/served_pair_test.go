package workerverifycalibration_test

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/metric"
)

func runPython(t *testing.T, code string) string {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found in PATH")
	}
	out, err := exec.Command(py, "-c", "import json, served_pair as s\n"+code).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// The report allows the anomalous positions the node and the chain allow.
func TestReportBudgetIsTheNodes(t *testing.T) {
	var got []uint32
	if err := json.Unmarshal([]byte(runPython(t, "print(json.dumps([s.binom_budget(n) for n in range(600)]))")), &got); err != nil {
		t.Fatal(err)
	}
	for n, budget := range got {
		if want := metric.V1LogprobAnomalyBudget(uint32(n)); budget != want {
			t.Fatalf("t(%d) = %d, the node allows %d", n, budget, want)
		}
	}
}

// A position is compared as the node compares it: values framed in millionths,
// the sampled token outside the top k dropped from the Worker's list with rank 0.
func TestPositionComparison(t *testing.T) {
	for name, x := range map[string]struct{ code, want string }{
		"equal": {`w = s.worker_position(7, -0.5, [(7, -0.5), (8, -1.0)], 2)
v = s.verifier_position(7, {"token_id:7": {"logprob": -0.5, "rank": 1}, "token_id:8": {"logprob": -1.0, "rank": 2}}, 2)`, "[0, 0, 1000000, 0]"},
		"rank and token changed": {`w = s.worker_position(7, -0.5, [(7, -0.5), (8, -1.0)], 2)
v = s.verifier_position(7, {"token_id:7": {"logprob": -0.75, "rank": 2}, "token_id:9": {"logprob": -0.7, "rank": 1}}, 2)`, "[250000, 1, 333333, "},
		"sampled outside the top k": {`w = s.worker_position(5, -9.0, [(7, -0.5), (8, -1.0), (5, -9.0)], 2)
v = s.verifier_position(5, {"5": {"logprob": -9.25, "rank": 40}, "7": {"logprob": -0.5, "rank": 1}, "8": {"logprob": -1.0, "rank": 2}}, 2)`, "[250000, 0, 1000000, 0]"},
	} {
		if got := runPython(t, x.code+"\nprint(s.compare(w, v))"); !strings.HasPrefix(got, x.want) {
			t.Errorf("%s: %s, want %s", name, got, x.want)
		}
	}
	if got := runPython(t, `print(s.verifier_position(5, {"7": {"logprob": -0.5, "rank": 1}}, 1), s.compare(None, None))`); got != "None None" {
		t.Errorf("missing values: %s", got)
	}
}

// The summary trims the budget's largest values from the tails and caps the mean.
func TestReportSummary(t *testing.T) {
	got := runPython(t, `rows = [[1000, 0, 1000000, 10]] * 90 + [[5000000, 1, 0, 600000]] * 10
r = s.summary(rows); print(r["mean"], r["p95"], r["p99"], r["rank"], r["jaccard"], r["js_p99"], r["over"])
print(s.summary([None] * 8)["over"], s.summary([None] * 7 + [[1, 0, 1000000, 0]])["over"])`)
	if want := fmt.Sprintf("%d 1000 1000 100000 900000 10 False\nTrue False", (90*1000+10*1_000_000+50)/100); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}
