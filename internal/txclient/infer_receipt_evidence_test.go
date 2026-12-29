package txclient

import "testing"

func TestInferReceiptEvidenceKinds(t *testing.T) {
	const value, token, anchor = EvidenceKindWorkerValueOpening, EvidenceKindWorkerTokenOpening, EvidenceKindWorkerAnchorOpening
	for _, c := range []struct {
		name  string
		kinds []string
		want  bool
	}{
		{"none", nil, false},
		{"text", []string{value, token}, true},
		{"text with the anchor", []string{value, token, anchor}, true},
		{"image or video", []string{anchor}, true},
		{"value alone", []string{value}, false},
		{"token alone", []string{token}, false},
		{"without the token", []string{value, anchor}, false},
		{"wrong order", []string{token, value}, false},
		{"four", []string{value, token, anchor, anchor}, false},
	} {
		items := make([]EvidenceCommitmentMessage, len(c.kinds))
		for i, kind := range c.kinds {
			items[i].EvidenceKind = kind
		}
		if got := inferReceiptEvidenceKinds(items); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
