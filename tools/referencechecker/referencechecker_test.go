package referencechecker_test

import (
	"os/exec"
	"testing"
)

// The tools are Python scripts that ship with tests of their own; this runs them with the Go suite.
func TestPythonTools(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found in PATH")
	}
	for _, script := range []string{"shared_checker_test.py", "ref_watch_test.py", "close_intake_test.py"} {
		t.Run(script, func(t *testing.T) {
			t.Parallel()
			out, err := exec.Command(py, script).CombinedOutput()
			t.Logf("%s", out)
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
