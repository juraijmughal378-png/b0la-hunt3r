package verdictbench

import (
	"fmt"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/similarity"
	"math"
	"strings"
	"testing"
	"time"
)

// Lane N continuation 2026-12-31 (wave 4 overall).
//
// Overflow: sensitivity rows were the one unbounded
// appendix in Text — Run emits at most four, but a
// hand-built Report printed every distinct label.
// Cap the printed rows; ordinary rows still print.
func TestLaneN2SensitivityRowCap20261231(t *testing.T) {
	r := Report{CorpusSize: 1, VulnerableCount: 1, Iterations: 1}
	for i := 0; i < 100; i++ {
		r.Sensitivity = append(r.Sensitivity,
			SensitivityRow{Label: fmt.Sprintf("row-%d", i)})
	}
	text := r.Text()
	if n := strings.Count(text, "row-"); n > 16 {
		t.Errorf("printed %d sensitivity rows, want <= 16", n)
	}
	r.Sensitivity = []SensitivityRow{
		{Label: "similarity, indeterminate excluded"}}
	if text = r.Text(); !strings.Contains(text, "indeterminate excluded") {
		t.Errorf("control sensitivity row missing:\n%s", text)
	}
}

// Secret labels: secretLabel missed the Google OAuth
// (ya29.), npm, Hugging Face, Slack xoxs and JWT
// (eyJ...) shapes the sibling packages already
// refuse, so they printed verbatim as sensitivity
// labels / case IDs in Text.
func TestLaneN2SecretLabelShapes20261231(t *testing.T) {
	for _, secret := range []string{
		"ya29." + "plantedsecretvalue",
		"npm_" + "plantedsecretvalue",
		"hf_" + "plantedsecretvalue",
		"xoxs-" + "plantedsecretvalue",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.plantedsecret",
	} {
		r := Report{CorpusSize: 1, VulnerableCount: 1, Iterations: 1,
			Cases:       []CaseResult{{ID: secret, Vulnerable: true}},
			Sensitivity: []SensitivityRow{{Label: secret}}}
		if text := r.Text(); strings.Contains(text, "plantedsecret") {
			t.Errorf("secret-shaped label %q rendered:\n%s", secret, text)
		}
	}
	// Control: ordinary IDs/labels still print.
	r := Report{CorpusSize: 1, VulnerableCount: 1, Iterations: 1,
		Cases:       []CaseResult{{ID: "read-bola-1", Vulnerable: true}},
		Sensitivity: []SensitivityRow{{Label: "similarity, indeterminate excluded"}}}
	if text := r.Text(); !strings.Contains(text, "read-bola-1") ||
		!strings.Contains(text, "indeterminate excluded") {
		t.Errorf("control labels missing:\n%s", text)
	}
}

// Overflow: a hand-built elapsed of MaxInt64 ns
// printed as billions of ms beside clamped counts.
// Judging time is bounded by the iteration/case
// caps; clamp it to a day at most.
func TestLaneN2ElapsedClamp20261231(t *testing.T) {
	r := Report{CorpusSize: 1, VulnerableCount: 1, Iterations: 1,
		SimilarityElapsed: time.Duration(math.MaxInt64),
		OracleElapsed:     time.Duration(math.MaxInt64)}
	if text := r.Text(); strings.Contains(text, "9223372036854") {
		t.Errorf("MaxInt64 elapsed rendered:\n%s", text)
	}
	r.SimilarityElapsed, r.OracleElapsed = 100*time.Millisecond, 50*time.Millisecond
	if text := r.Text(); !strings.Contains(text, "similarity 100.000 ms total") {
		t.Errorf("control elapsed changed:\n%s", text)
	}
}

// Wave 2 duplicate lines: Run's duplicate-ID fold
// covered Cyrillic/Greek homoglyphs but not
// full-width spellings or combining marks, so
// "ｃａｓｅ-1" beside "case-1" counted one displayed
// row twice.
func TestLaneN2RunDuplicateIDSpellings20261231(t *testing.T) {
	for _, dupID := range []string{"ｃａｓｅ-1", "case-1́", "cаse-1"} {
		c1 := wave28Case("case-1", false)
		c2 := wave28Case(dupID, false)
		if _, err := Run([]Case{c1, c2}, similarity.DefaultConfig(), 1, nil); err == nil {
			t.Errorf("duplicate ID spelling %q accepted", dupID)
		}
	}
	// Control: genuinely distinct IDs run.
	c1 := wave28Case("case-1", false)
	c2 := wave28Case("case-2", false)
	if _, err := Run([]Case{c1, c2}, similarity.DefaultConfig(), 1, nil); err != nil {
		t.Errorf("control distinct IDs refused: %v", err)
	}
}
