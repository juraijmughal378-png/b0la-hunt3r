package mutation

import "testing"

// 2026-12-29 lane B: embeddedOverrideVerbs recognised only four
// override header names, while replay refuses a wider set
// (x-method, method-override, x-override-method, ...) as tunnels.
// A plan entry carrying one of those headers was classed by its
// outer verb alone, so a safe entry could hide a DELETE tunnel.
func TestLaneB20261229EmbeddedOverrideHeaderSpellings(t *testing.T) {
	for _, name := range []string{
		"X-Method", "Method-Override", "HTTP-Method-Override",
		"X-Override-Method", "Override-Method", "X-Original-Method",
		"x_method_override", "X.Http.Method.Override",
	} {
		e := PlanEntry{Method: "GET", URL: "https://lab.test/notes/1",
			Headers: map[string]string{name: "DELETE"}}
		found := false
		for _, v := range embeddedOverrideVerbs(e) {
			if v == "DELETE" {
				found = true
			}
		}
		if !found {
			t.Errorf("override header %s not seen as embedded tunnel: %v",
				name, embeddedOverrideVerbs(e))
		}
	}
	// Positive control: an ordinary header names no tunnel.
	e := PlanEntry{Method: "GET", URL: "https://lab.test/notes/1",
		Headers: map[string]string{"Accept": "application/json"}}
	if got := embeddedOverrideVerbs(e); len(got) != 0 {
		t.Errorf("benign header judged tunnel: %v", got)
	}
}
