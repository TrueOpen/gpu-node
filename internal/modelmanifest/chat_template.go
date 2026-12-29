package modelmanifest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/TrueOpen/cortex/internal/chainclient"
)

// ChatTemplateFiles are the manifest artifact paths a chat template is read
// from, in order: a separate template file, or the chat_template of the
// tokenizer configuration.
var ChatTemplateFiles = []string{"chat_template.jinja", "chat_template.json", "tokenizer_config.json"}

// NativeChatEncoderFiles are the manifest artifact paths of a chat encoder a
// repository ships as program code instead of a template: the encoder, and the
// tokenizer that calls it. vLLM renders such a model with this code and refuses
// a template for it (Qwen4: tokenizer mode "qwen4"). All files must be pinned.
var NativeChatEncoderFiles = [][]string{{"encoding_qwen4.py", "tokenization_qwen4.py"}}

// ErrChatEncoderTimeDependent is a native chat encoder that can read the clock,
// so that the same order input may render differently by date.
var ErrChatEncoderTimeDependent = errors.New("the model's chat encoder can read the clock")

// clockImport matches the ways a Python source gets at the clock or at code
// this check does not see.
var clockImport = regexp.MustCompile(`(?m)^\s*(?:import|from)\s+(?:[\w.]+\s*,\s*)*(?:datetime|time|calendar|zoneinfo|random|secrets|importlib)\b|\b(?:strftime|__import__|eval|exec)\s*\(`)

// MaxChatTemplateFileBytes bounds a chat template file read.
const MaxChatTemplateFileBytes = 8 << 20

// ErrNoChatTemplate is a manifest that pins no chat template file.
var ErrNoChatTemplate = errors.New("the model manifest pins no chat template file")

// ErrChatTemplateMismatch is a chat template file this node has only with other
// bytes than the pinned ones.
var ErrChatTemplateMismatch = errors.New("the model's chat template file is not the pinned one")

// ErrChatTemplateAbsent is a chat template file that no place this node reads
// it from has. It may come: a disk mounted late, a download in progress.
var ErrChatTemplateAbsent = errors.New("the model's chat template file is missing")

// ChatTemplateUnusable reports whether reading a chat template failed for a
// reason that reading it again does not change: the file is not the pinned one,
// or holds no template. ErrChatTemplateAbsent becomes one when it lasts. Any
// other failure says nothing about the template.
func ChatTemplateUnusable(err error) bool {
	return errors.Is(err, ErrNoChatTemplate) || errors.Is(err, ErrChatTemplateMismatch) ||
		errors.Is(err, ErrChatEncoderTimeDependent) || errors.Is(err, ErrInvalid)
}

// ChatTemplate returns the chat template text the profile's manifest pins
// (every template of the file, joined), read from the cache (as
// <sha256 hex>.<file name>) or the Hugging Face hub cache snapshot vLLM
// loaded, and accepted only when it hashes to the manifest's digest. A V1
// Verifier checks it for clock dependence before it declares verification
// support (package C round 5; wire dispatch.ChatTemplateTimeDependent).
//
// A manifest that pins a native chat encoder (NativeChatEncoderFiles) gets the
// encoder's sources instead: they are what the engine renders with, whatever
// template the repository keeps for other programs.
func (f *Fetcher) ChatTemplate(ctx context.Context, profile chainclient.CurrentProfileSnapshot) (string, error) {
	var files []ArtifactFile
	var source struct{ RepoID, RepoType, Revision string }
	if _, err := f.fetch(ctx, profile, func(body []byte) (*Manifest, error) {
		var top struct {
			Artifacts struct {
				Files []ArtifactFile `json:"files"`
			} `json:"artifacts"`
			Source struct {
				RepoID   string `json:"repo_id"`
				RepoType string `json:"repo_type"`
				Revision string `json:"revision"`
			} `json:"source"`
		}
		digest := Hash(body)
		if !bytes.Equal(digest[:], profile.ManifestHash) {
			return nil, fmt.Errorf("%w: got %s, chain has %s", ErrHashMismatch, digest, profile.ManifestHash.Hex())
		}
		if err := json.Unmarshal(body, &top); err != nil {
			return nil, fmt.Errorf("%w: parse manifest artifacts: %v", ErrInvalid, err)
		}
		files = top.Artifacts.Files
		source.RepoID, source.RepoType, source.Revision = top.Source.RepoID, top.Source.RepoType, top.Source.Revision
		return nil, nil
	}); err != nil {
		return "", err
	}
	ref := TokenizerRef{RepoID: source.RepoID, RepoType: source.RepoType, Revision: source.Revision}
	read := func(name string) ([]byte, bool, error) {
		for _, file := range files {
			if file.Path != name {
				continue
			}
			digestHex, ok := strings.CutPrefix(file.Digest, "sha256:")
			if !ok || !isLowerHex(digestHex, 64) {
				return nil, true, fmt.Errorf("%w: %s digest %q is not sha256:<64 hex>", ErrInvalid, name, file.Digest)
			}
			body, err := f.pinnedFile(digestHex, name, ref)
			return body, true, err
		}
		return nil, false, nil
	}
	for _, names := range NativeChatEncoderFiles {
		var sources []string
		for _, name := range names {
			body, pinned, err := read(name)
			if err != nil {
				return "", err
			}
			if pinned {
				sources = append(sources, string(body))
			}
		}
		switch len(sources) {
		case 0:
			continue
		case len(names):
		default:
			return "", fmt.Errorf("%w: a native chat encoder needs %s", ErrNoChatTemplate, strings.Join(names, " and "))
		}
		text := strings.Join(sources, "\n")
		if at := clockImport.FindString(text); at != "" {
			return "", fmt.Errorf("%w: %q", ErrChatEncoderTimeDependent, strings.TrimSpace(at))
		}
		return text, nil
	}
	for _, name := range ChatTemplateFiles {
		body, pinned, err := read(name)
		if err != nil {
			return "", err
		}
		if pinned {
			return ExtractChatTemplate(name, body)
		}
	}
	return "", ErrNoChatTemplate
}

// pinnedFile reads a manifest-pinned file from the cache or the hub cache.
func (f *Fetcher) pinnedFile(digestHex, name string, ref TokenizerRef) ([]byte, error) {
	verify := func(body []byte) bool {
		sum := sha256.Sum256(body)
		return hex.EncodeToString(sum[:]) == digestHex
	}
	var failures []string
	conclusive, mismatch := true, false
	if f.cfg.CacheDir != "" {
		path := filepath.Join(f.cfg.CacheDir, digestHex+"."+name)
		if body, err := readBoundedFile(path, MaxChatTemplateFileBytes); err == nil && verify(body) {
			return body, nil
		} else if err != nil {
			failures = append(failures, "cache: "+err.Error())
			conclusive = conclusive && errors.Is(err, fs.ErrNotExist)
		} else {
			mismatch = true
			failures = append(failures, "cache: copy does not hash to the manifest digest")
		}
	}
	for _, hub := range f.cfg.HFHubCacheDirs {
		snapshot := hfSnapshotPath(hub, ref)
		if snapshot == "" {
			continue
		}
		path := filepath.Join(filepath.Dir(snapshot), name)
		body, err := readBoundedFile(path, MaxChatTemplateFileBytes)
		if err != nil {
			failures = append(failures, "hf hub cache: "+err.Error())
			conclusive = conclusive && errors.Is(err, fs.ErrNotExist)
			continue
		}
		if !verify(body) {
			mismatch = true
			failures = append(failures, "hf hub cache "+path+": does not hash to the manifest digest")
			continue
		}
		return body, nil
	}
	err := fmt.Errorf("chat template file %s (sha256:%s) not obtained: %s", name, digestHex, strings.Join(failures, "; "))
	switch {
	case conclusive && mismatch:
		err = fmt.Errorf("%w: %w", ErrChatTemplateMismatch, err)
	case conclusive:
		err = fmt.Errorf("%w: %w", ErrChatTemplateAbsent, err)
	}
	return nil, err
}

// ExtractChatTemplate returns the template text of a chat template file:
// the file itself (.jinja), or the chat_template member, a string or a list
// of {name, template} (every template joined).
func ExtractChatTemplate(name string, body []byte) (string, error) {
	if strings.HasSuffix(name, ".jinja") {
		return string(body), nil
	}
	var doc struct {
		ChatTemplate json.RawMessage `json:"chat_template"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", fmt.Errorf("%w: %s: %v", ErrInvalid, name, err)
	}
	if len(doc.ChatTemplate) == 0 || string(doc.ChatTemplate) == "null" {
		return "", fmt.Errorf("%w: %s has no chat_template", ErrNoChatTemplate, name)
	}
	var text string
	if err := json.Unmarshal(doc.ChatTemplate, &text); err == nil {
		return text, nil
	}
	var named []struct {
		Template string `json:"template"`
	}
	if err := json.Unmarshal(doc.ChatTemplate, &named); err != nil {
		return "", fmt.Errorf("%w: %s chat_template: %v", ErrInvalid, name, err)
	}
	parts := make([]string, 0, len(named))
	for _, n := range named {
		parts = append(parts, n.Template)
	}
	return strings.Join(parts, "\n"), nil
}
