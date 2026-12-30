package imgvid

import (
	"strings"
	"unicode"
)

// Limits on the text of an order that a Worker checks before it accepts: what the registered
// engines take. They are simpler and stricter than an engine's own prompt parser. The Task
// Builder and the engine service hold the same limits, so a change is made in all of them. A
// Verifier does not apply them: an order that was served is checked by its result.
const (
	// ReasonPromptUnsupported refuses prompt syntax on-chain video orders do not take.
	ReasonPromptUnsupported = "prompt_unsupported"

	maxPromptNesting   = 32
	embeddingReference = "embedding:"
)

// CheckEvaluable refuses an order whose text the engines do not take.
func (r Request) CheckEvaluable(taskType TaskType) error {
	switch taskType {
	case ImageGeneration, VideoGeneration:
		if blankText(r.Prompt) {
			return &InputError{ReasonPromptEmpty}
		}
		if taskType == VideoGeneration {
			for _, text := range []string{r.Prompt, r.NegativePrompt} {
				if strings.Contains(text, embeddingReference) || promptNesting(text) > maxPromptNesting {
					return &InputError{ReasonPromptUnsupported}
				}
			}
		}
	case SpeechGeneration:
		switch {
		case r.Speech == nil:
		case r.Speech.Phonemes != "":
			if blankText(r.Speech.Phonemes) {
				return &InputError{ReasonPhonemesEmpty}
			}
		case blankText(r.Speech.Text):
			return &InputError{ReasonTextEmpty}
		}
	}
	return nil
}

// blankText reports a text of white space and control characters only. Languages disagree on which
// control characters are white space, so all of them count.
func blankText(s string) bool {
	return strings.TrimFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) == ""
}

// promptNesting is the deepest level of parentheses, escaped ones included.
func promptNesting(s string) int {
	depth, deepest := 0, 0
	for _, r := range s {
		switch r {
		case '(':
			depth++
			deepest = max(deepest, depth)
		case ')':
			depth = max(depth-1, 0)
		}
	}
	return deepest
}
