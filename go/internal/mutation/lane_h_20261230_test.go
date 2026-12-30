package mutation

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane H 2026-12-30, Week 5 mutation round 2: the
// embedded-override scan trusted the declared
// Content-Type, so a tunnelled DELETE riding in a
// body whose label disagreed with its shape slipped
// into the safe QUERY verb-swap entry (the one safe
// verb that carries the recorded body): a JSON
// {"_method":"DELETE"} labelled text/plain or form,
// a form _method=DELETE labelled JSON, and the same
// under text/json were all classed safe/read. A
// stack that sniffs or re-parses the body (the very
// parser disagreement round 2 probes) would act on
// the tunnel ungated. The carrier spellings the
// 2026-12-29 header fix recognised (x-method,
// x-override-method, ...) also slipped when they
// rode as query/JSON parameters instead of headers.
func TestLaneH20261230VerbSwapTunnelUnderMismatchedContentType(t *testing.T) {
	for _, tc := range []struct{ name, body, ct string }{
		{"json body, plain label", `{"_method":"DELETE","user_id":42}`, "text/plain"},
		{"json body, form label", `{"_method":"DELETE","user_id":42}`, "application/x-www-form-urlencoded"},
		{"json body, text/json label", `{"_method":"DELETE","user_id":42}`, "text/json"},
		{"form body, json label", "_method=DELETE&user_id=42", "application/json"},
		{"form body, plain label", "_method=DELETE&user_id=42", "text/plain"},
		{"json body, xml label", `{"_method":"DELETE","user_id":42}`, "application/xml"},
	} {
		ex := models.Exchange{
			Method: "GET", URL: "https://lab.test/notes/42",
			RequestBody: tc.body,
			RequestHeaders: []models.HeaderRecord{
				{Name: "Content-Type", Present: true, Value: tc.ct},
			},
		}
		for _, e := range VerbSwapPlan(ex) {
			if e.SafetyClass == SafetySafe && e.Body != "" {
				t.Errorf("%s: safe entry carries tunnelled body: %+v", tc.name, e)
			}
			if e.Method == "QUERY" {
				t.Errorf("%s: QUERY entry planned over _method=DELETE tunnel: %+v", tc.name, e)
			}
		}
		// The agreeing DELETE swap is still planned,
		// destructive and gated.
		found := false
		for _, e := range VerbSwapPlan(ex) {
			if e.Method == "DELETE" && e.SafetyClass == SafetyDestructive &&
				e.RequiresAllowWrites && e.OracleJudge == JudgeWrite {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: agreeing DELETE swap missing: %+v", tc.name, VerbSwapPlan(ex))
		}
	}
	// Carrier spellings recognised as headers must
	// also count as query parameters.
	for _, key := range []string{
		"x-method", "x-original-method", "x-override-method",
		"override-method", "x.http.method.override",
	} {
		ex := models.Exchange{Method: "GET",
			URL: "https://lab.test/notes/42?" + key + "=DELETE"}
		for _, e := range VerbSwapPlan(ex) {
			if e.SafetyClass == SafetySafe {
				t.Errorf("query %s=DELETE: safe entry planned: %+v", key, e)
			}
		}
	}
	// Positive control: a benign body under a
	// mismatched label keeps its safe QUERY entry,
	// and a _method mention inside a data value is
	// not a tunnel.
	for _, tc := range []struct{ body, ct string }{
		{`{"user_id":42}`, "text/plain"},
		{`{"note":"_method=DELETE","user_id":42}`, "text/plain"},
		{"user_id=42&note=hello", "application/json"},
	} {
		ex := models.Exchange{
			Method: "GET", URL: "https://lab.test/notes/42",
			RequestBody: tc.body,
			RequestHeaders: []models.HeaderRecord{
				{Name: "Content-Type", Present: true, Value: tc.ct},
			},
		}
		found := false
		for _, e := range VerbSwapPlan(ex) {
			if e.Method == "QUERY" && e.SafetyClass == SafetySafe &&
				!e.RequiresAllowWrites && e.OracleJudge == JudgeRead {
				found = true
			}
		}
		if !found {
			t.Errorf("benign body %q (%s): safe QUERY entry missing: %+v",
				tc.body, tc.ct, VerbSwapPlan(ex))
		}
	}
}
