package modelmanifest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Package C round 5: the chat template text of the three file forms.
func TestExtractChatTemplate(t *testing.T) {
	if got, _ := ExtractChatTemplate("chat_template.jinja", []byte("{{ x }}")); got != "{{ x }}" {
		t.Fatalf("jinja %q", got)
	}
	if got, _ := ExtractChatTemplate("tokenizer_config.json", []byte(`{"chat_template":"{{ strftime_now('%d') }}"}`)); got != "{{ strftime_now('%d') }}" {
		t.Fatalf("string %q", got)
	}
	got, err := ExtractChatTemplate("tokenizer_config.json", []byte(`{"chat_template":[{"name":"default","template":"a"},{"name":"tool_use","template":"b"}]}`))
	if err != nil || got != "a\nb" {
		t.Fatalf("list %q %v", got, err)
	}
	if _, err := ExtractChatTemplate("tokenizer_config.json", []byte(`{"bos_token":"x"}`)); !errors.Is(err, ErrNoChatTemplate) {
		t.Fatalf("no template: %v", err)
	}
}

// Reading again does not change a file that is not the pinned one; it may bring
// back one that is missing or could not be read.
func TestPinnedFileTellsAMissingFileFromAFailedRead(t *testing.T) {
	const name = "chat_template.jinja"
	sum := sha256.Sum256([]byte("{{ x }}"))
	digest := hex.EncodeToString(sum[:])
	dir := t.TempDir()
	f := &Fetcher{cfg: FetcherConfig{CacheDir: dir}}
	path := filepath.Join(dir, digest+"."+name)
	if _, err := f.pinnedFile(digest, name, TokenizerRef{}); !errors.Is(err, ErrChatTemplateAbsent) || ChatTemplateUnusable(err) {
		t.Fatalf("missing: %v", err)
	}
	if err := os.WriteFile(path, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pinnedFile(digest, name, TokenizerRef{}); !ChatTemplateUnusable(err) {
		t.Fatalf("other bytes: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil { // opens, does not read
		t.Fatal(err)
	}
	if _, err := f.pinnedFile(digest, name, TokenizerRef{}); err == nil || ChatTemplateUnusable(err) || errors.Is(err, ErrChatTemplateAbsent) {
		t.Fatalf("unreadable: %v", err)
	}
}
