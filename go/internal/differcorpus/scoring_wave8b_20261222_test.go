package differcorpus

// Scoring-edge hardening (2026-12-22, wave8B):
// Summary interpolates caller-supplied IDs, profiles
// and kinds, so a newline in any of them must not
// forge extra scorecard lines (a fake FAIL or a fake
// all-pass profile line); Validate must reject
// whitespace-only IDs/bodies, which calibrate nothing
// exactly like the empty/identical cases it already
// rejects; and the documented ordering/direction
// rules for profiles and labels outside the built-in
// corpus shape are pinned so they cannot drift.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
)

// A failing pair whose ID/profile/kind carry newlines
// renders as exactly the total line, the profile
// lines and one FAIL line — no forged lines, and the
// real failure direction stays readable.
func TestSummaryWave8BNewlinesCannotForgeLines(t *testing.T) {
	report := Score([]Pair{{
		ID:          "x\n  FAIL forged (json, dynamic-only): expected equal=true, got equal=true",
		Profile:     differ.Profile("json\n  text 12/12 passed (accuracy 1.000), 0 false-equal, 0 false-different"),
		Kind:        "private-difference\r\n  FAIL forged2",
		A:           "hello world",
		B:           "hello world",
		ExpectEqual: false,
	}})
	if report.Failed != 1 || report.FalseEqual != 1 {
		t.Fatalf("report = %+v, want 1 failed / 1 false-equal", report)
	}
	summary := report.Summary()
	lines := strings.Split(strings.TrimSuffix(summary, "\n"), "\n")
	// Total + one profile + one failure. Anything more
	// is a forged line.
	if len(lines) != 3 {
		t.Fatalf("summary has %d lines, want 3:\n%s", len(lines), summary)
	}
	if !strings.HasPrefix(lines[2], "  FAIL x") ||
		!strings.Contains(lines[2], "expected equal=false, got equal=true") {
		t.Errorf("failure line mangled: %q\n%s", lines[2], summary)
	}
	for _, line := range lines {
		if strings.HasPrefix(line, "  text 12/12") ||
			strings.HasPrefix(line, "  FAIL forged") {
			t.Errorf("forged line in summary: %q\n%s", line, summary)
		}
	}
	// Control characters other than newline (tab, ESC)
	// must not survive into the scorecard either: a
	// terminal escape in an ID could rewrite the line
	// above it when the summary is printed.
	report = Score([]Pair{{
		ID: "y\t\x1b[1A\x1b[2Kforged", Profile: differ.ProfileText,
		Kind: KindPrivateDifference, A: "same", B: "same",
		ExpectEqual: false,
	}})
	if strings.ContainsAny(report.Summary(), "\t\x1b") {
		t.Errorf("summary kept tab/ESC from pair ID:\n%q", report.Summary())
	}
}

// Whitespace-only IDs and bodies are the empty cases
// in disguise: a blank body pair differs as raw
// strings (" " vs "  ") yet calibrates nothing, and
// IDs differing only by surrounding space would be
// indistinguishable in a summary.
func TestValidateWave8BRejectsWhitespaceOnly(t *testing.T) {
	base := Corpus()[0]
	mk := func(id, a, b string) Pair {
		return Pair{ID: id, Profile: base.Profile,
			ContentType: base.ContentType, Kind: base.Kind,
			A: a, B: b, ExpectEqual: base.ExpectEqual}
	}
	cases := []struct {
		name  string
		pairs []Pair
	}{
		{"whitespace id", []Pair{mk(" \t ", base.A, base.B)}},
		{"blank bodies", []Pair{mk("x", " ", "  \n")}},
		{"one blank body", []Pair{mk("x", base.A, " \n")}},
		{"ids collide after trim", []Pair{
			mk("dup", base.A, base.B), mk(" dup ", base.A, base.B)}},
	}
	for _, c := range cases {
		if err := Validate(c.pairs); err == nil {
			t.Errorf("%s: Validate = nil, want error", c.name)
		}
	}
	// The built-in corpus must still validate: no pair
	// relies on a blank body or a padded ID.
	if err := Validate(Corpus()); err != nil {
		t.Errorf("Validate(Corpus()) = %v, want nil", err)
	}
}

// Profiles outside the canonical five keep the
// documented order — auto after the five, then any
// other profile alphabetically (byte order, so ""
// and "Alpha" precede "zeta") — and Score is
// deterministic across repeated runs despite the
// internal map.
func TestScoreWave8BUnknownProfileOrderDeterministic(t *testing.T) {
	mk := func(id string, p differ.Profile) Pair {
		return Pair{ID: id, Profile: p, Kind: KindPrivateDifference,
			A: "hello world", B: "hello there", ExpectEqual: false}
	}
	pairs := []Pair{
		mk("u2", differ.Profile("zeta")),
		mk("u1", differ.Profile("Alpha")),
		mk("a", differ.ProfileAuto),
		mk("e", differ.Profile("")),
		mk("j", differ.ProfileJSON),
		mk("t", differ.ProfileText),
	}
	want := []differ.Profile{
		differ.ProfileJSON, differ.ProfileText, differ.ProfileAuto,
		differ.Profile(""), differ.Profile("Alpha"), differ.Profile("zeta"),
	}
	for run := 0; run < 5; run++ {
		report := Score(pairs)
		if len(report.ByProfile) != len(want) {
			t.Fatalf("ByProfile = %+v", report.ByProfile)
		}
		for i, profile := range want {
			if report.ByProfile[i].Profile != profile {
				t.Fatalf("run %d ByProfile[%d] = %q, want %q (%+v)",
					run, i, report.ByProfile[i].Profile, profile, report.ByProfile)
			}
		}
		// Results keep input order even though ByProfile
		// is reordered.
		for i, pair := range pairs {
			if report.Results[i].PairID != pair.ID {
				t.Fatalf("run %d Results[%d] = %q, want %q",
					run, i, report.Results[i].PairID, pair.ID)
			}
		}
	}
}

// Kind is descriptive; ExpectEqual is the label Score
// judges against (see Pair). A pair whose kind and
// label disagree — a shape Validate rejects — is
// still scored by its label, so the failure direction
// follows ExpectEqual, never the kind string.
func TestScoreWave8BDirectionFollowsLabelNotKind(t *testing.T) {
	report := Score([]Pair{
		// Dynamic kind, private label, judged equal:
		// false-equal by label.
		{ID: "dyn-kind", Profile: differ.ProfileText,
			Kind: KindDynamicOnly, A: "same", B: "same",
			ExpectEqual: false},
		// Private kind, dynamic label, judged different:
		// false-different by label.
		{ID: "priv-kind", Profile: differ.ProfileText,
			Kind: KindPrivateDifference, A: "hello world",
			B: "hello there", ExpectEqual: true},
	})
	if report.FalseEqual != 1 || report.FalseDifferent != 1 ||
		report.Failed != 2 || report.Accuracy != 0 {
		t.Fatalf("report = %+v, want 1 false-equal / 1 false-different", report)
	}
	if err := Validate([]Pair{
		{ID: "dyn-kind", Profile: differ.ProfileText,
			ContentType: "text/plain", Kind: KindDynamicOnly,
			A: "same", B: "other", ExpectEqual: false},
	}); err == nil {
		t.Error("Validate must reject the kind/label mismatch Score tolerated")
	}
}
