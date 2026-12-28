package differcorpus

// Wave 6 lane AH (2026-12-25): corpus integrity and
// scorecard honesty. Validate rejects control/format IDs
// and duplicated body pairs; Summary clamps impossible
// hand-built figures and folds bidi/separator characters.

import (
	"math"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
)

func TestLaneAHValidateCorpusIntegrity(t *testing.T) {
	if err := Validate(Corpus()); err != nil {
		t.Fatalf("Validate(Corpus()) = %v, want nil", err)
	}
	base := Corpus()[0]

	ctrl := base
	ctrl.ID = "evil\nforged"
	if err := Validate([]Pair{ctrl}); err == nil {
		t.Error("control-character ID accepted")
	}
	bidi := base
	bidi.ID = "evil\u202eforged"
	if err := Validate([]Pair{bidi}); err == nil {
		t.Error("bidi-format ID accepted")
	}

	dup := base
	dup.ID = "another-id"
	if err := Validate([]Pair{base, dup}); err == nil {
		t.Error("duplicate pair under second ID accepted")
	}
	rev := base
	rev.ID = "reversed-id"
	rev.A, rev.B = base.B, base.A
	if err := Validate([]Pair{base, rev}); err == nil {
		t.Error("reversed duplicate pair accepted")
	}
	// Same bodies under a different profile calibrate a
	// different normaliser and stay legal.
	other := base
	other.ID = "other-profile"
	other.Profile = differ.ProfileText
	other.ContentType = "text/plain; charset=utf-8"
	if err := Validate([]Pair{base, other}); err != nil {
		t.Errorf("cross-profile pair rejected: %v", err)
	}
}

func TestLaneAHSummaryClampsImpossibleFigures(t *testing.T) {
	summary := Report{
		Total: 2, Passed: 5, Failed: -1,
		FalseEqual: -3, FalseDifferent: 99, Accuracy: 2.5,
		ByProfile: []ProfileScore{
			{Profile: differ.ProfileJSON, Total: 1, Passed: 7, Accuracy: math.NaN()},
		},
	}.Summary()
	for _, want := range []string{
		"differ corpus: 2/2 passed (accuracy 1.000), 0 false-equal, 0 false-different", // directions bounded by failures (2026-12-28)
		"json 1/1 passed (accuracy 1.000)",
	} {
		if !strings.Contains(summary, want) {
			t.Errorf("Summary missing %q:\n%s", want, summary)
		}
	}
	for _, bad := range []string{"5/2", "2.500", "-3", "NaN"} {
		if strings.Contains(summary, bad) {
			t.Errorf("Summary contains impossible %q:\n%s", bad, summary)
		}
	}
}

func TestLaneAHSummaryFoldsBidiAndSeparators(t *testing.T) {
	summary := Report{
		Total: 1,
		Failures: []Result{
			{PairID: "a\u202eb\u2028c\u2029d", Profile: differ.ProfileJSON, Kind: KindDynamicOnly},
		},
	}.Summary()
	for _, bad := range []string{"\u202e", "\u2028", "\u2029"} {
		if strings.Contains(summary, bad) {
			t.Errorf("Summary kept %q:\n%q", bad, summary)
		}
	}
}
