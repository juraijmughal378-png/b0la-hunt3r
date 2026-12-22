package differcorpus

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
)

func TestCorpusShape(t *testing.T) {
	pairs := Corpus()
	if len(pairs) < 40 {
		t.Fatalf("corpus has %d pairs, want at least 40", len(pairs))
	}
	if err := Validate(pairs); err != nil {
		t.Fatalf("Validate(Corpus()): %v", err)
	}
	perProfile := map[differ.Profile]map[string]int{}
	for _, pair := range pairs {
		if perProfile[pair.Profile] == nil {
			perProfile[pair.Profile] = map[string]int{}
		}
		perProfile[pair.Profile][pair.Kind]++
		// The content-type routing each pair relies on.
		if got := differ.ProfileForContentType(pair.ContentType); got != pair.Profile {
			t.Errorf("%s: ProfileForContentType(%q) = %q, want %q",
				pair.ID, pair.ContentType, got, pair.Profile)
		}
	}
	for _, profile := range []differ.Profile{
		differ.ProfileJSON, differ.ProfileHTML, differ.ProfileXML,
		differ.ProfileForm, differ.ProfileText,
	} {
		kinds := perProfile[profile]
		if kinds[KindDynamicOnly] == 0 || kinds[KindPrivateDifference] == 0 {
			t.Errorf("profile %s kinds = %v, want both dynamic-only and private-difference",
				profile, kinds)
		}
		if kinds[KindDynamicOnly] != kinds[KindPrivateDifference] {
			t.Errorf("profile %s kinds = %v, want balanced labels", profile, kinds)
		}
	}
}

func TestScoreCorpusAllPass(t *testing.T) {
	report := ScoreCorpus()
	t.Log("\n" + report.Summary())
	if report.Failed != 0 {
		t.Fatalf("corpus failures:\n%s", report.Summary())
	}
	if report.Passed != report.Total || report.Accuracy != 1 {
		t.Errorf("passed %d/%d accuracy %v, want all", report.Passed, report.Total, report.Accuracy)
	}
	if report.FalseEqual != 0 || report.FalseDifferent != 0 {
		t.Errorf("false-equal %d false-different %d, want 0/0",
			report.FalseEqual, report.FalseDifferent)
	}
	if len(report.Results) != report.Total || len(report.Failures) != 0 {
		t.Errorf("results %d failures %d for total %d",
			len(report.Results), len(report.Failures), report.Total)
	}
	// Canonical profile order, each fully passing.
	wantOrder := []differ.Profile{
		differ.ProfileJSON, differ.ProfileHTML, differ.ProfileXML,
		differ.ProfileForm, differ.ProfileText,
	}
	if len(report.ByProfile) != len(wantOrder) {
		t.Fatalf("ByProfile = %+v", report.ByProfile)
	}
	for i, want := range wantOrder {
		score := report.ByProfile[i]
		if score.Profile != want {
			t.Errorf("ByProfile[%d] = %s, want %s", i, score.Profile, want)
		}
		if score.Passed != score.Total || score.Accuracy != 1 {
			t.Errorf("profile %s: %d/%d accuracy %v", score.Profile, score.Passed, score.Total, score.Accuracy)
		}
	}
	// Every private-difference result must carry at least one
	// reported difference; every equal result none.
	for _, result := range report.Results {
		if result.ExpectedEqual && result.Differences != 0 {
			t.Errorf("%s: equal pair reported %d differences", result.PairID, result.Differences)
		}
		if !result.ExpectedEqual && result.Differences == 0 {
			t.Errorf("%s: different pair reported no differences", result.PairID)
		}
	}
}

// TestScoreCountsFailureDirections flips labels on known pairs
// so both failure directions are exercised deterministically:
// a dynamic-only pair mislabelled private must count as
// false-equal, a private pair mislabelled dynamic as
// false-different.
func TestScoreCountsFailureDirections(t *testing.T) {
	var dynamic, private Pair
	for _, pair := range Corpus() {
		if pair.ID == "json-dyn-request-trace-ids" {
			dynamic = pair
		}
		if pair.ID == "json-priv-owner-id" {
			private = pair
		}
	}
	dynamic.ExpectEqual = false
	dynamic.Kind = KindPrivateDifference
	private.ExpectEqual = true
	private.Kind = KindDynamicOnly

	report := Score([]Pair{dynamic, private})
	if report.Total != 2 || report.Passed != 0 || report.Failed != 2 {
		t.Fatalf("report = %+v", report)
	}
	if report.FalseEqual != 1 || report.FalseDifferent != 1 {
		t.Errorf("false-equal %d false-different %d, want 1/1",
			report.FalseEqual, report.FalseDifferent)
	}
	if report.Accuracy != 0 {
		t.Errorf("accuracy = %v, want 0", report.Accuracy)
	}
	if len(report.Failures) != 2 || len(report.ByProfile) != 1 {
		t.Fatalf("failures %d byProfile %+v", len(report.Failures), report.ByProfile)
	}
	score := report.ByProfile[0]
	if score.Profile != differ.ProfileJSON || score.FalseEqual != 1 || score.FalseDifferent != 1 {
		t.Errorf("profile score = %+v", score)
	}
	summary := report.Summary()
	for _, want := range []string{"0/2 passed", "1 false-equal", "1 false-different",
		"FAIL json-dyn-request-trace-ids", "FAIL json-priv-owner-id"} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary missing %q:\n%s", want, summary)
		}
	}
}

func TestScoreEmptyAndCopyIsolation(t *testing.T) {
	report := Score(nil)
	if report.Total != 0 || report.Passed != 0 || report.Accuracy != 0 ||
		len(report.ByProfile) != 0 || len(report.Results) != 0 {
		t.Errorf("empty score = %+v", report)
	}
	if !strings.Contains(report.Summary(), "0/0 passed") {
		t.Errorf("empty summary = %q", report.Summary())
	}

	pairs := Corpus()
	pairs[0].ID = "mutated"
	pairs[0].A = "mutated"
	if Corpus()[0].ID == "mutated" || Corpus()[0].A == "mutated" {
		t.Error("Corpus() must return a copy isolated from the built-in pairs")
	}
	// Score must not mutate its input.
	input := Corpus()[:3]
	before := append([]Pair(nil), input...)
	_ = Score(input)
	for i := range input {
		if input[i] != before[i] {
			t.Errorf("Score mutated input pair %d", i)
		}
	}
}

func TestValidateRejectsBadCorpus(t *testing.T) {
	base := Corpus()[0]
	cases := []struct {
		name  string
		pairs []Pair
	}{
		{"empty id", []Pair{{Profile: base.Profile, ContentType: base.ContentType,
			Kind: base.Kind, A: base.A, B: base.B, ExpectEqual: base.ExpectEqual}}},
		{"duplicate id", []Pair{base, base}},
		{"empty body", []Pair{{ID: "x", Profile: base.Profile, ContentType: base.ContentType,
			Kind: base.Kind, A: "", B: base.B, ExpectEqual: base.ExpectEqual}}},
		{"identical bodies", []Pair{{ID: "x", Profile: base.Profile, ContentType: base.ContentType,
			Kind: base.Kind, A: base.A, B: base.A, ExpectEqual: base.ExpectEqual}}},
		{"kind/label mismatch", []Pair{{ID: "x", Profile: base.Profile, ContentType: base.ContentType,
			Kind: KindDynamicOnly, A: base.A, B: base.B, ExpectEqual: false}}},
		{"unknown kind", []Pair{{ID: "x", Profile: base.Profile, ContentType: base.ContentType,
			Kind: "mystery", A: base.A, B: base.B, ExpectEqual: true}}},
		{"content type mismatch", []Pair{{ID: "x", Profile: differ.ProfileHTML, ContentType: ctJSON,
			Kind: base.Kind, A: base.A, B: base.B, ExpectEqual: base.ExpectEqual}}},
	}
	for _, c := range cases {
		if err := Validate(c.pairs); err == nil {
			t.Errorf("%s: Validate = nil, want error", c.name)
		}
	}
	if err := Validate(nil); err != nil {
		t.Errorf("Validate(nil) = %v, want nil", err)
	}
}
