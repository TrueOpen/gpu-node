package imgvid

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// textCasesSHA256 pins the file of cases, so that every copy of it stays the same.
const textCasesSHA256 = "0d58998aa19b4cbf74f8c9fe7902071c1dfb63ffae23f4810126dc460f8a0f9e"

func TestCheckText(t *testing.T) {
	raw, err := os.ReadFile("testdata/order_text_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != textCasesSHA256 {
		t.Fatal("the cases changed: change every copy of the rules and of the file")
	}
	checkTextCases(t, raw)
	// More cases of the same form, for a run by hand.
	if path := os.Getenv("ORDER_TEXT_CASES"); path != "" {
		if raw, err = os.ReadFile(path); err != nil {
			t.Fatal(err)
		}
		checkTextCases(t, raw)
	}
}

func checkTextCases(t *testing.T, raw []byte) {
	t.Helper()
	var cases []struct {
		Name           string `json:"name"`
		Kind           string `json:"kind"`
		Prompt         string `json:"prompt"`
		Repeat         int    `json:"repeat"`
		NegativePrompt string `json:"negative_prompt"`
		RepeatNegative int    `json:"repeat_negative"`
		Refuse         string `json:"refuse"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) == 0 {
		t.Fatalf("%d cases, %v", len(cases), err)
	}
	for _, c := range cases {
		prompt, negative := strings.Repeat(c.Prompt, max(c.Repeat, 1)), strings.Repeat(c.NegativePrompt, max(c.RepeatNegative, 1))
		var err error
		switch c.Kind {
		case "image":
			err = Request{Prompt: prompt, NegativePrompt: negative}.CheckText(ImageGeneration)
		case "video":
			err = Request{Prompt: prompt, NegativePrompt: negative}.CheckText(VideoGeneration)
		case "speech":
			err = Request{Speech: &SpeechRequest{Text: prompt}}.CheckText(SpeechGeneration)
		case "phonemes":
			err = Request{Speech: &SpeechRequest{Phonemes: prompt}}.CheckText(SpeechGeneration)
		default:
			t.Fatalf("%s: kind %q", c.Name, c.Kind)
		}
		var ie *InputError
		switch {
		case c.Refuse == "" && err != nil:
			t.Errorf("%s: %v", c.Name, err)
		case c.Refuse != "" && (!errors.As(err, &ie) || !strings.HasSuffix(ie.Reason, "_"+c.Refuse)):
			t.Errorf("%s: got %v, want %s", c.Name, err, c.Refuse)
		}
	}
}
