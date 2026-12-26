package bench

import (
	"strings"
	"testing"
	"time"
)

// Wave-8 review (2026-12-26): line-separator path names
// forge echoed lines; hand-built impossible results must
// not claim signals from a run that could not happen.
func TestReviewHostilePathSeparators(t *testing.T) {
	for _, argv := range [][]string{
		{"export\u2028forged.json"},
		{"export\u2029forged.json"},
		{"--spec=spec\u2028forged.json", "a.json"},
		{"export\xff.json"},
	} {
		if _, err := ParseArgs(argv); err == nil {
			t.Errorf("ParseArgs(%q) accepted hostile path", argv)
		}
	}
	if _, err := ParseArgs([]string{"--spec", "spec.json", "a.json"}); err != nil {
		t.Errorf("ordinary paths rejected: %v", err)
	}
}

func TestReviewTextImpossibleResult(t *testing.T) {
	for _, r := range []Result{
		{Iterations: 0, Exchanges: 5, Signals: 9, Loud: 9, Total: time.Second},
		{Iterations: 5, Exchanges: 0, Signals: 9, Loud: 9, Total: time.Second},
	} {
		text := r.Text()
		if strings.Contains(text, "9 loud") || strings.Contains(text, "signals per iteration: 9") {
			t.Errorf("impossible result claims signals:\n%s", text)
		}
	}
	// Positive control: a Run-shaped result renders verbatim.
	text := Result{Iterations: 5, Exchanges: 4, Signals: 9, Loud: 2, Total: 10 * time.Millisecond}.Text()
	if !strings.Contains(text, "signals per iteration: 9 (2 loud)") {
		t.Errorf("valid result mangled:\n%s", text)
	}
}
