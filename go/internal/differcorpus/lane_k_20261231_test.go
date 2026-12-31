package differcorpus

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
)

// Lane K 2026-12-31, calibration honesty. Two gaps:
// (1) Validate's reportUnsafe covered control/Cf only,
// so an ID carrying an invisible character outside Cf
// (variation selector, grapheme joiner, Hangul filler,
// Khmer inherent mark — the set soft200corpus already
// rejects) printed identically to the same ID without
// it, a duplicate scorecard identity uniqueness could
// not tell apart. (2) Summary printed a plain accuracy
// for a one-direction corpus: all expect-equal pairs
// scoring 1.000 says nothing about the false-equal
// direction, yet the scorecard read as full calibration.
// The summary must name the untested direction; a
// two-direction corpus carries no such note.
func TestLaneK20261231InvisibleIDCharsRejected(t *testing.T) {
	base := Pair{
		ID: "lane-k-base", Profile: differ.ProfileJSON,
		ContentType: "application/json", Kind: KindDynamicOnly,
		A: `{"id":1,"requestId":"a"}`, B: `{"id":1,"requestId":"b"}`,
		ExpectEqual: true,
	}
	if err := Validate([]Pair{base}); err != nil {
		t.Fatalf("Validate(base) = %v, want nil", err)
	}
	for name, id := range map[string]string{
		"variation selector": "lane-k\ufe0f-base",
		"grapheme joiner":    "lane-k\u034f-base",
		"hangul filler":      "lane-k-base\u3164",
		"khmer inherent":     "lane-k\u17b4-base",
		"mongolian selector": "lane-k\u180b-base",
		"braille blank":      "lane-k\u2800-base",
	} {
		p := base
		p.ID = id
		if err := Validate([]Pair{p}); err == nil {
			t.Errorf("Validate(%s ID %q) = nil, want rejection", name, id)
		}
	}
}

func TestLaneK20261231SummaryNamesUntestedDirection(t *testing.T) {
	dyn := Pair{
		ID: "lane-k-dyn", Profile: differ.ProfileJSON,
		ContentType: "application/json", Kind: KindDynamicOnly,
		A: `{"id":1,"requestId":"a"}`, B: `{"id":1,"requestId":"b"}`,
		ExpectEqual: true,
	}
	summary := Score([]Pair{dyn}).Summary()
	if !strings.Contains(summary, "false-equal direction untested") {
		t.Errorf("one-direction (expect-equal) summary hides untested direction:\n%s", summary)
	}
	priv := dyn
	priv.ID = "lane-k-priv"
	priv.Kind = KindPrivateDifference
	priv.A = `{"id":1,"owner":"alice"}`
	priv.B = `{"id":1,"owner":"bob"}`
	priv.ExpectEqual = false
	summary = Score([]Pair{priv}).Summary()
	if !strings.Contains(summary, "false-different direction untested") {
		t.Errorf("one-direction (expect-different) summary hides untested direction:\n%s", summary)
	}
	// Two-direction corpus: no untested-direction note.
	summary = Score([]Pair{dyn, priv}).Summary()
	if strings.Contains(summary, "untested") {
		t.Errorf("two-direction summary carries untested note:\n%s", summary)
	}
	// A failing one-direction scorecard already shows
	// its failure; the note guards the all-passed
	// accuracy claim, and pinned line counts stay.
	failing := priv
	failing.A = `{"id":1,"requestId":"a"}`
	failing.B = `{"id":1,"requestId":"b"}`
	if summary := Score([]Pair{failing}).Summary(); strings.Contains(summary, "untested") {
		t.Errorf("failing summary carries untested note:\n%s", summary)
	}
	// Empty corpus: no direction claim either way beyond
	// the pinned 0/0 line.
	if got := Score(nil).Summary(); !strings.Contains(got, "0/0 passed") {
		t.Errorf("empty summary = %q", got)
	}
}

// Wave 2: per-profile lines clamp to the headline
// budget — a hand-built report whose profiles sum past
// its total must not render 12/12 under a 1/1 headline.
func TestLaneK20261231SummaryProfileBudgetClamp(t *testing.T) {
	summary := Report{
		Total: 1, Passed: 1,
		ByProfile: []ProfileScore{
			{Profile: differ.ProfileJSON, Total: 12, Passed: 12},
			{Profile: differ.ProfileText, Total: 12, Passed: 12},
		},
	}.Summary()
	if strings.Contains(summary, "12/12") {
		t.Errorf("profile lines exceed headline budget:\n%s", summary)
	}
	if !strings.Contains(summary, "1/1 passed") {
		t.Errorf("headline missing:\n%s", summary)
	}
}

// Wave 4: rendered-spelling ID duplicates — fullwidth
// and mathematical-bold spellings of an ID print as the
// same scorecard identity to a reader skimming the
// report, like the case/NFD variants already refused.
func TestLaneK20261231RenderedSpellingIDDuplicates(t *testing.T) {
	mk := func(id, a, b string) Pair {
		return Pair{
			ID: id, Profile: differ.ProfileJSON,
			ContentType: "application/json", Kind: KindDynamicOnly,
			A: a, B: b, ExpectEqual: true,
		}
	}
	a := mk("case-01", `{"id":1,"requestId":"a"}`, `{"id":1,"requestId":"b"}`)
	for _, dupID := range []string{"ｃase-01", "𝐜ase-01"} {
		b := mk(dupID, `{"id":2,"requestId":"a"}`, `{"id":2,"requestId":"b"}`)
		if err := Validate([]Pair{a, b}); err == nil {
			t.Errorf("rendered-spelling duplicate ID %q accepted", dupID)
		}
	}
	b := mk("case-02", `{"id":2,"requestId":"a"}`, `{"id":2,"requestId":"b"}`)
	if err := Validate([]Pair{a, b}); err != nil {
		t.Errorf("distinct IDs rejected: %v", err)
	}
}
