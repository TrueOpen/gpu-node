package imgvid

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckEvaluable(t *testing.T) {
	nested := func(n int) string { return strings.Repeat("(", n) + "dog" + strings.Repeat(")", n) }
	speech := func(s SpeechRequest) Request { return Request{Speech: &s} }
	for name, tc := range map[string]struct {
		req    Request
		kind   TaskType
		reason string
	}{
		"image prompt":            {Request{Prompt: "a dog, (red:1.2)\n"}, ImageGeneration, ""},
		"image blank":             {Request{Prompt: " \t\n"}, ImageGeneration, ReasonPromptEmpty},
		"image wide blank":        {Request{Prompt: "\u3000\u00a0"}, ImageGeneration, ReasonPromptEmpty},
		"image control character": {Request{Prompt: "\x01"}, ImageGeneration, ReasonPromptEmpty},
		"image takes any syntax":  {Request{Prompt: "the word embedding: in a caption " + nested(40)}, ImageGeneration, ""},
		"video prompt":            {Request{Prompt: "a dog, (red:1.2)"}, VideoGeneration, ""},
		"video blank":             {Request{Prompt: " "}, VideoGeneration, ReasonPromptEmpty},
		"video nesting":           {Request{Prompt: nested(maxPromptNesting), NegativePrompt: nested(maxPromptNesting)}, VideoGeneration, ""},
		"video deep nesting":      {Request{Prompt: nested(maxPromptNesting + 1)}, VideoGeneration, ReasonPromptUnsupported},
		"video deep negative":     {Request{Prompt: "a dog", NegativePrompt: nested(maxPromptNesting + 1)}, VideoGeneration, ReasonPromptUnsupported},
		"video embedding":         {Request{Prompt: "a dog, embedding:style"}, VideoGeneration, ReasonPromptUnsupported},
		"video siblings":          {Request{Prompt: strings.Repeat("(a) ", 100)}, VideoGeneration, ""},
		"speech":                  {speech(SpeechRequest{Text: "hello"}), SpeechGeneration, ""},
		"speech blank":            {speech(SpeechRequest{Text: " \n"}), SpeechGeneration, ReasonTextEmpty},
		"phonemes":                {speech(SpeechRequest{Phonemes: "həˈloʊ"}), SpeechGeneration, ""},
		"phonemes blank":          {speech(SpeechRequest{Phonemes: " "}), SpeechGeneration, ReasonPhonemesEmpty},
		"transcription":           {Request{}, SpeechTranscription, ""},
	} {
		err := tc.req.CheckEvaluable(tc.kind)
		var ie *InputError
		switch {
		case tc.reason == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.reason != "" && (!errors.As(err, &ie) || ie.Reason != tc.reason):
			t.Errorf("%s: got %v, want %s", name, err, tc.reason)
		}
	}
}
