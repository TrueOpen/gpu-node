package modelprofilebuilder_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The chat template hash of a repository with a native encoder covers the
// encoder's sources, never the template it keeps for other programs, and half an
// encoder is an error.
func TestChatTemplateHashOfANativeEncoder(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found in PATH")
	}
	hash := func(files map[string]string) (string, error) {
		dir := t.TempDir()
		for name, body := range files {
			at := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(at, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		out, err := exec.Command(py, "-c",
			"import sys, pathlib; import build_model_profile as b; print(*b.hash_chat_template(pathlib.Path(sys.argv[1]), None))", dir).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	base := map[string]string{"tokenizer-compat/chat_template.jinja": "a", "encoding_qwen4.py": "e", "tokenization_qwen4.py": "t"}
	first, err := hash(base)
	if err != nil || !strings.HasSuffix(first, "encoding_qwen4.py+tokenization_qwen4.py") {
		t.Fatalf("%v: %s", err, first)
	}
	base["tokenizer-compat/chat_template.jinja"] = "b"
	if got, err := hash(base); err != nil || got != first {
		t.Fatalf("the unused template changed the hash: %v: %s", err, got)
	}
	base["tokenization_qwen4.py"] = "u"
	if got, err := hash(base); err != nil || got == first {
		t.Fatalf("the encoder's source is not hashed: %v: %s", err, got)
	}
	delete(base, "tokenization_qwen4.py")
	if got, err := hash(base); err == nil {
		t.Fatalf("half an encoder was hashed: %s", got)
	}
}

// The repository's own file is read before a copy in a directory.
func TestFindFilePrefersTheRepositoryRoot(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found in PATH")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tokenizer-compat"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"tokenizer_config.json", "tokenizer-compat/tokenizer_config.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command(py, "-c", "import sys, pathlib; import build_model_profile as b; d = pathlib.Path(sys.argv[1]); "+
		"print(b.find_file(d, 'tokenizer_config.json').relative_to(d))", dir).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "tokenizer_config.json" {
		t.Fatalf("%v: %s", err, out)
	}
}
