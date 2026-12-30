package imgvid

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits on the text of an order, checked before it is accepted.
// Keep in step with the shared order text cases (testdata/order_text_v1.json).
const (
	// In characters, as everywhere else in the service. The registered text encoders make about one
	// token per character at most, so this bounds the bytes and the tokens of a prompt too.
	maxPromptChars         = 4000
	maxNegativePromptChars = 2000

	maxPromptNesting   = 32
	embeddingReference = "embedding:"
)

var (
	// escapedParentheses are text, not grouping: any letter stands for them.
	escapedParentheses = strings.NewReplacer(`\)`, "x", `\(`, "x")
	// groupWeight is the weight of a group, after its last colon.
	groupWeight = regexp.MustCompile(`:([^:()]*)\)`)
	// weightNumber is a weight, weightInRange one below 100.
	weightNumber = regexp.MustCompile(`^[+-]?(?:[nN][aA][nN]|[iI][nN][fF](?:[iI][nN][iI][tT][yY])?|` +
		`(?:\p{Nd}[\p{Nd}_]*\.?[\p{Nd}_]*|\.\p{Nd}[\p{Nd}_]*)(?:[eE][+-]?\p{Nd}[\p{Nd}_]*)?)$`)
	weightInRange = regexp.MustCompile(`^[+-]?\p{Nd}{0,2}(?:\.[\p{Nd}_]*)?$`)
)

func isBlank(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }

// blankText reports a text of white space and control characters only.
func blankText(s string) bool { return strings.TrimFunc(s, isBlank) == "" }

// unsupportedVideoText says what a video prompt holds that orders do not take, or "".
func unsupportedVideoText(s string) string {
	if strings.Contains(s, embeddingReference) {
		return "names an embedding"
	}
	s = escapedParentheses.Replace(s)
	depth := 0
	for _, r := range s {
		switch r {
		case '(':
			if depth++; depth > maxPromptNesting {
				return "nests parentheses too deeply"
			}
		case ')':
			depth = max(depth-1, 0)
		}
	}
	for _, m := range groupWeight.FindAllStringSubmatch(s, -1) {
		if w := strings.TrimFunc(m[1], isBlank); weightNumber.MatchString(w) && !weightInRange.MatchString(w) {
			return "gives a weight of 100 or more in parentheses"
		}
	}
	return ""
}

// Reasons for the limits above.
const (
	ReasonPromptUnsupported     = "prompt_unsupported"
	ReasonPromptTooLong         = "prompt_too_long"
	ReasonNegativePromptTooLong = "negative_prompt_too_long"
)

// CheckText refuses an order whose text is outside the limits.
func (r Request) CheckText(taskType TaskType) error {
	switch taskType {
	case ImageGeneration, VideoGeneration:
		switch {
		case utf8.RuneCountInString(r.Prompt) > maxPromptChars:
			return &InputError{ReasonPromptTooLong}
		case utf8.RuneCountInString(r.NegativePrompt) > maxNegativePromptChars:
			return &InputError{ReasonNegativePromptTooLong}
		case blankText(r.Prompt):
			return &InputError{ReasonPromptEmpty}
		case taskType == VideoGeneration && unsupportedVideoText(r.Prompt)+unsupportedVideoText(r.NegativePrompt) != "":
			return &InputError{ReasonPromptUnsupported}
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
