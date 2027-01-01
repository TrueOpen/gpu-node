package imgvid

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits on the text of an order, checked before it is accepted.
// Keep in step with the shared order text cases (testdata/order_text_v1.json).
const (
	maxPromptChars         = 4000
	maxNegativePromptChars = 2000
	// Of either prompt, in UTF-8.
	maxPromptBytes = 8000

	// maxPromptWeight is provisional: above what prompts use, until the weights the registered engine
	// takes have been measured.
	maxPromptWeight    = 10.0
	pairWeight         = 1.1 // of a pair of parentheses that gives no weight
	embeddingReference = "embedding:"
)

var (
	// escapedParentheses are text, not grouping: any letter stands for them.
	escapedParentheses = strings.NewReplacer(`\)`, "x", `\(`, "x")
	// groupWeight is the weight of a group, after its last colon.
	groupWeight = regexp.MustCompile(`:([^:()]*)\)`)
	// weightNumber is a weight, plainWeight one written with a sign, digits and a point only.
	weightNumber = regexp.MustCompile(`^[+-]?(?:[nN][aA][nN]|[iI][nN][fF](?:[iI][nN][iI][tT][yY])?|` +
		`(?:\p{Nd}[\p{Nd}_]*\.?[\p{Nd}_]*|\.\p{Nd}[\p{Nd}_]*)(?:[eE][+-]?\p{Nd}[\p{Nd}_]*)?)$`)
	plainWeight = regexp.MustCompile(`^[+-]?[0-9]*\.?[0-9]*$`)
)

func isBlank(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }

// blankText reports a text of white space and control characters only.
func blankText(s string) bool { return strings.TrimFunc(s, isBlank) == "" }

// unsupportedVideoText says what a video prompt holds that orders do not take, or "".
func unsupportedVideoText(s string) string {
	if strings.Contains(s, embeddingReference) {
		return "names an embedding"
	}
	if !weightsInRange(escapedParentheses.Replace(s)) {
		return "gives a text a weight above 10"
	}
	return ""
}

// weightsInRange reports whether no part of s can get a weight above maxPromptWeight. The weight a
// group gives replaces the one around it, and every other pair of parentheses multiplies by
// pairWeight. So nothing gets more than the largest weight given, times pairWeight for each other pair
// at the deepest place. The two are taken over the whole text, wherever they stand: a text with a high
// weight in one place and deep parentheses in another can be refused though no part gets above the limit.
func weightsInRange(s string) bool {
	weight := pairWeight
	for _, m := range groupWeight.FindAllStringSubmatch(s, -1) {
		w := strings.TrimFunc(m[1], isBlank)
		if !weightNumber.MatchString(w) {
			continue
		}
		v, err := strconv.ParseFloat(w, 64)
		if err != nil || !plainWeight.MatchString(w) {
			return false
		}
		weight = max(weight, math.Abs(v))
	}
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
	for ; deepest > 1 && weight <= maxPromptWeight; deepest-- {
		weight *= pairWeight
	}
	return weight <= maxPromptWeight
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
		case len(r.Prompt) > maxPromptBytes || utf8.RuneCountInString(r.Prompt) > maxPromptChars:
			return &InputError{ReasonPromptTooLong}
		case len(r.NegativePrompt) > maxPromptBytes || utf8.RuneCountInString(r.NegativePrompt) > maxNegativePromptChars:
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
