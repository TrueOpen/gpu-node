package modelmanifest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"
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

// encoderFixture is a fetcher over a hub snapshot holding files, and the profile
// whose manifest pins them by their own digests.
func encoderFixture(t *testing.T, files map[string]string, roles map[string]string) (*Fetcher, chainclient.CurrentProfileSnapshot) {
	t.Helper()
	hub, revision := t.TempDir(), strings.Repeat("ab", 20)
	snapshot := filepath.Join(hub, "models--Org--Model", "snapshots", revision)
	var entries []string
	for name, body := range files {
		at := filepath.Join(snapshot, name)
		if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(at, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		role := roles[name]
		if role == "" {
			role = "OTHER_REQUIRED"
		}
		entries = append(entries, tokenizerFileEntry(name, role, sha256.Sum256([]byte(body))))
	}
	body, hash := manifestWithTokenizer(strings.Join(entries, ","), "Org/Model", revision)
	// The manifest comes from the cache, the pinned files from the snapshot.
	cache := t.TempDir()
	if err := os.WriteFile(filepath.Join(cache, hash.Hex()+".json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	f, _ := newTestFetcher(t, nil, FetcherConfig{CacheDir: cache, HFHubCacheDirs: []string{hub}})
	return f, chainclient.CurrentProfileSnapshot{ManifestHash: hash}
}

// A repository whose chat encoder is program code is rendered with that code by
// the engine: its sources are read, not the template kept for other programs.
func TestChatTemplateReadsANativeEncoder(t *testing.T) {
	const encoder, tokenizer = "import json\nfrom dataclasses import dataclass\n", "import os\nfrom .encoding_qwen4 import E\n"
	base := map[string]string{"tokenizer_config.json": `{"bos_token":"x"}`, "tokenizer-compat/chat_template.jinja": "{{ strftime_now('%d') }}"}
	with := func(extra map[string]string) map[string]string {
		out := maps.Clone(base)
		maps.Copy(out, extra)
		return out
	}
	for _, x := range []struct {
		name  string
		files map[string]string
		want  string
		err   error
	}{
		{"both sources", with(map[string]string{"encoding_qwen4.py": encoder, "tokenization_qwen4.py": tokenizer}), encoder + "\n" + tokenizer, nil},
		{"one source", with(map[string]string{"encoding_qwen4.py": encoder}), "", ErrNoChatTemplate},
		{"no source", base, "", ErrNoChatTemplate},
		{"imports the clock", with(map[string]string{"encoding_qwen4.py": "from datetime import date\n", "tokenization_qwen4.py": tokenizer}), "", ErrChatEncoderTimeDependent},
		{"imports it second", with(map[string]string{"encoding_qwen4.py": "import json, time\n", "tokenization_qwen4.py": tokenizer}), "", ErrChatEncoderTimeDependent},
		{"hides an import", with(map[string]string{"encoding_qwen4.py": "x = __import__('time')\n", "tokenization_qwen4.py": tokenizer}), "", ErrChatEncoderTimeDependent},
	} {
		t.Run(x.name, func(t *testing.T) {
			f, profile := encoderFixture(t, x.files, nil)
			got, err := f.ChatTemplate(context.Background(), profile)
			if got != x.want || !errors.Is(err, x.err) || (x.err != nil && !ChatTemplateUnusable(err)) {
				t.Fatalf("got %q, %v; want %q, %v", got, err, x.want, x.err)
			}
		})
	}
}

// A tokenizer.json kept beside a tokenizer that is program code is used only when
// the repository pins none of its own.
func TestTokenizerJSONFallsBackToTheCompatCopy(t *testing.T) {
	roles := map[string]string{TokenizerJSONPath: "TOKENIZER", TokenizerJSONCompatPath: "TOKENIZER"}
	for _, x := range []struct {
		files map[string]string
		want  string
	}{
		{map[string]string{TokenizerJSONCompatPath: "compat"}, "compat"},
		{map[string]string{TokenizerJSONCompatPath: "compat", TokenizerJSONPath: "own"}, "own"},
	} {
		f, profile := encoderFixture(t, x.files, roles)
		for range 2 { // from the snapshot, then from the cache
			got, err := f.TokenizerJSON(context.Background(), profile)
			if err != nil || string(got) != x.want {
				t.Fatalf("got %q, %v; want %q", got, err, x.want)
			}
			f.cfg.HFHubCacheDirs = nil
		}
	}
}
