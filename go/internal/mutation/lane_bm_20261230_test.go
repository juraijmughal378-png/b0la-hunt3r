package mutation

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane BM 2026-12-30, wave 9 second pass (plan safety,
// destructive carriers): a method-override tunnel riding
// as a matrix parameter (;_method=DELETE) was invisible
// to the safety classifier — embeddedOverrideVerbs read
// headers, the query and the body, and the matrix check
// in urlDestructiveAction knew only action carriers.
// A stack that binds matrix parameters (the same stacks
// the matrix action= check exists for) would execute
// the tunnel while the entry was labelled safe/read,
// AutoSafe in the shape plan, and unlabelled in Mutate.
func TestLaneBM20261230MatrixOverrideTunnelGated(t *testing.T) {
	for _, rawURL := range []string{
		"https://lab.test/notes/42;_method=DELETE",
		"https://lab.test/notes;_method=DELETE/42",
		"https://lab.test/notes/42;method=DELETE",
		"https://lab.test/notes/42;x-http-method-override=DELETE",
		"https://lab.test/notes/42;_method%5B%5D=DELETE",
	} {
		for _, e := range VerbSwapPlan(models.Exchange{
			Method: "GET", URL: rawURL}) {
			if e.SafetyClass == SafetySafe || !e.RequiresAllowWrites {
				t.Errorf("%s verb swap labelled safe: %+v", rawURL, e)
			}
		}
		e := PlanEntry{Kind: "x", Method: "GET", URL: rawURL,
			SafetyClass: SafetySafe, OracleJudge: JudgeRead}
		if err := ValidatePlanEntry(e); err == nil {
			t.Errorf("safe-labelled %s validated clean", rawURL)
		}
		plan := PlanShapeMutations(RequestShape{
			Method:      "POST",
			Path:        strings.TrimPrefix(rawURL, "https://lab.test"),
			Allowlisted: true,
			ContentType: "application/json", BodyKind: BodyJSON,
		}, ShapePlanOptions{})
		if len(plan.Entries) == 0 {
			t.Fatalf("%s shape plan empty", rawURL)
		}
		for _, se := range plan.Entries {
			if se.AutoSafe || se.Safety == ShapeReadOnly {
				t.Errorf("%s shape entry auto-safe/read-only: %+v", rawURL, se)
			}
			if err := ValidateShapePlanEntry(se); err != nil {
				t.Errorf("%s shape entry invalid: %v (%+v)", rawURL, err, se)
			}
		}
	}
	// Round-1 Mutate labels the swap destructive too.
	ms := Mutate(models.Exchange{Method: "GET",
		URL: "https://lab.test/notes;_method=DELETE/42"}, "42", "99")
	if len(ms) == 0 {
		t.Fatal("matrix tunnel: no mutation")
	}
	for _, m := range ms {
		if m.SafetyClass != SafetyDestructive ||
			!m.RequiresAllowWrites || m.OracleJudge != JudgeWrite {
			t.Errorf("matrix tunnel mutation unlabelled: %+v", m)
		}
	}
	// Positive control: an inert matrix parameter keeps
	// the safe QUERY verb swap.
	found := false
	for _, e := range VerbSwapPlan(models.Exchange{Method: "GET",
		URL: "https://lab.test/notes/42;view=full"}) {
		if e.Method == "QUERY" && e.SafetyClass == SafetySafe &&
			!e.RequiresAllowWrites && e.OracleJudge == JudgeRead {
			found = true
		}
	}
	if !found {
		t.Error("inert matrix param lost its safe QUERY entry")
	}
}
