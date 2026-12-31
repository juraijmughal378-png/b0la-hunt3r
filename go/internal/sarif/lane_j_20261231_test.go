package sarif

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane J 2026-12-31: circled-letter, accented and
// eta/dje homoglyph secret labels leaked through the
// SARIF scrub (circled letters are not unicode letters,
// so the word folder never saw them as a word).
func TestLaneJSarifHomoglyphSecretLabels(t *testing.T) {
	for _, in := range []string{
		"ⓟⓐⓢⓢⓦⓞⓡⓓ=LaneJSecret99",
		"pàssword=LaneJSecret99",
		"passworԁ=LaneJSecret99",
		"tokeη=LaneJSecret99",
	} {
		if out := scrubText(in); strings.Contains(out, "LaneJSecret99") {
			t.Errorf("scrubText(%q) = %q, secret value leaked", in, out)
		}
	}
	if out := scrubText("password reset required"); out != "password reset required" {
		t.Errorf("prose mangled: %q", out)
	}
}

// Lane J 2026-12-31: truncation was silent. A log capped
// at 10,000 results, 16 runs or 10,000 rules — or a
// builder input capped at the scan bound — marshalled as
// if complete, so a CI consumer read a partial result
// set as the whole analysis. The marshalled run must
// disclose the truncation and how much was omitted; a
// complete log must carry no such claim.
func TestLaneJSarifTruncationDisclosure(t *testing.T) {
	mkResults := func(n int) []Result {
		rs := make([]Result, n)
		for i := range rs {
			rs[i] = Result{RuleID: "CUSTOM_RULE", Level: "warning",
				Message: Text{fmt.Sprintf("result %d", i)},
				Locations: []Location{{PhysicalLocation: PhysicalLocation{
					ArtifactLocation: ArtifactLocation{
						URI: fmt.Sprintf("https://example.test/%d", i)}}}}}
		}
		return rs
	}
	// Results cap.
	b, err := (&Log{Runs: []Run{{Results: mkResults(maxResultsPerRun + 3)}}}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"truncated": true`) ||
		!strings.Contains(string(b), `"resultsOmitted": 3`) {
		t.Errorf("results-cap truncation not disclosed")
	}
	// Runs cap: 17 runs in, 16 out, disclosed on the log.
	runs := make([]Run, 17)
	for i := range runs {
		runs[i] = Run{Results: mkResults(1)}
	}
	b, err = (&Log{Runs: runs}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"runsOmitted": 1`) {
		t.Errorf("runs-cap truncation not disclosed")
	}
	// Builder scan cap: more flagged verdicts than the
	// scan bound must disclose the omitted input.
	flagged := make([]FlaggedVerdict, maxScanResults+2)
	for i := range flagged {
		flagged[i] = FlaggedVerdict{
			Verdict: models.AccessVerdict{Verdict: "inconclusive",
				IdentityLabel: "b", ObjectID: fmt.Sprint(i), Expected: "denied"},
			Method: "GET", URL: fmt.Sprintf("https://example.test/%d", i),
			Status: 200}
	}
	b, err = BuildLog(flagged, nil).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"truncated": true`) {
		t.Errorf("builder-cap truncation not disclosed")
	}
	// Positive control: a complete small log claims no
	// truncation.
	b, err = (&Log{Runs: []Run{{Results: mkResults(2)}}}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "truncated") ||
		strings.Contains(string(b), "Omitted") {
		t.Errorf("complete log falsely claims truncation: %s", b)
	}
}

// Lane J 2026-12-31 (wave 3): the truncation disclosure
// itself must not be forgeable away — a hand-built run
// claiming truncated:false / resultsOmitted:0 beside an
// over-cap result set still marshals the real omission,
// and a non-numeric or negative reported count is
// ignored rather than echoed.
func TestLaneJTruncationDisclosureNotForgeable(t *testing.T) {
	results := make([]Result, maxResultsPerRun+1)
	for i := range results {
		results[i] = Result{RuleID: "CUSTOM_RULE", Level: "warning",
			Message: Text{fmt.Sprintf("result %d", i)},
			Locations: []Location{{PhysicalLocation: PhysicalLocation{
				ArtifactLocation: ArtifactLocation{
					URI: fmt.Sprintf("https://example.test/%d", i)}}}}}
	}
	b, err := (&Log{Runs: []Run{{
		Results: results,
		Properties: map[string]any{
			"truncated": false, "resultsOmitted": 0},
	}}}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"truncated": true`) ||
		!strings.Contains(string(b), `"resultsOmitted": 1`) {
		t.Error("forged truncated:false suppressed the disclosure")
	}
	// A string/negative reported count on a complete log
	// manufactures no disclosure.
	for _, forged := range []any{"999", -5} {
		b, err = (&Log{Runs: []Run{{
			Results:    results[:1],
			Properties: map[string]any{"resultsOmitted": forged},
		}}}).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "resultsOmitted") {
			t.Errorf("forged resultsOmitted %v echoed", forged)
		}
	}
}

// Lane J 2026-12-31 (wave 6): per-result location caps
// (4 physical, 4 logical each) truncated silently; the
// result must disclose how many locations were omitted,
// overwriting any forged count.
func TestLaneJLocationsTruncationDisclosure(t *testing.T) {
	locs := make([]Location, 6)
	for i := range locs {
		locs[i] = Location{
			PhysicalLocation: PhysicalLocation{ArtifactLocation: ArtifactLocation{
				URI: fmt.Sprintf("https://example.test/%d", i)}},
			LogicalLocations: []LogicalLocation{
				{Name: "a", Kind: "function"}, {Name: "b", Kind: "function"},
				{Name: "c", Kind: "function"}, {Name: "d", Kind: "function"},
				{Name: "e", Kind: "function"}},
		}
	}
	b, err := (&Log{Runs: []Run{{Results: []Result{{
		RuleID: "CUSTOM_RULE", Level: "warning",
		Message: Text{"m"}, Locations: locs,
		Properties: map[string]any{"locationsOmitted": 0},
	}}}}}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// 2 physical omitted + 1 logical omitted in each of
	// the 4 kept locations = 6.
	if !strings.Contains(string(b), `"locationsOmitted": 6`) {
		t.Errorf("locations truncation not disclosed: %s", b)
	}
}

// Lane J 2026-12-31 (wave 8): the exposure identity list
// caps at 32 silently; the result must disclose the
// omitted identities.
func TestLaneJIdentitiesTruncationDisclosure(t *testing.T) {
	ids := make([]string, 35)
	for i := range ids {
		ids[i] = fmt.Sprintf("user-%02d", i)
	}
	b, err := BuildLog(nil, []models.ExposureFinding{{
		Kind: "sensitive_field", Method: "GET", Operation: "getNote",
		FieldPath: "password", Identities: ids, Occurrences: 35,
		URL: "https://example.test/notes/1",
	}}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"identitiesOmitted": 3`) {
		t.Errorf("identities truncation not disclosed: %s", b)
	}
}
