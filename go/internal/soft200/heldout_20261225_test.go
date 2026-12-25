package soft200

import "testing"

// Held-out probing (2026-12-25, Lane C): volatile-labelled
// containers, prose and bools manufactured identical-body
// proof (Bypassed) between bodies differing only in that
// private content, and text ISO masking merged appointment
// times. Fixes move verdicts only toward inconclusive;
// positive controls pin that shaped rotation still proves.

func TestHeldout20261225VolatileShapeGuard(t *testing.T) {
	for _, tc := range []struct{ name, owner, cross string }{
		{"timestamp container note differs",
			`{"id":42,"note":"private diary entry","timestamp":{"note":"alice secret reminder friday"}}`,
			`{"id":42,"note":"private diary entry","timestamp":{"note":"bob secret reminder friday"}}`},
		{"csrf container identity differs",
			`{"id":42,"note":"private diary entry","csrf":{"user":"alice","role":"admin"}}`,
			`{"id":42,"note":"private diary entry","csrf":{"user":"bob","role":"user"}}`},
		{"request_id container note differs",
			`{"id":42,"note":"private diary entry","request_id":{"note":"alice secret reminder"}}`,
			`{"id":42,"note":"private diary entry","request_id":{"note":"bob secret reminder"}}`},
		{"timestamp prose differs",
			`{"id":42,"note":"private diary entry","timestamp":"alice secret diary reminder"}`,
			`{"id":42,"note":"private diary entry","timestamp":"bob secret diary reminder"}`},
		{"request_id prose differs",
			`{"id":42,"note":"private diary entry","request_id":"alice secret diary reminder"}`,
			`{"id":42,"note":"private diary entry","request_id":"bob secret diary reminder"}`},
		{"etag prose differs",
			`{"id":42,"note":"private diary entry","etag":"alice private diary"}`,
			`{"id":42,"note":"private diary entry","etag":"bob private diary"}`},
		{"etag bool state differs",
			`{"id":42,"note":"private diary entry","etag":true}`,
			`{"id":42,"note":"private diary entry","etag":false}`},
		{"timestamp null vs time differs",
			`{"id":42,"note":"private diary entry","timestamp":null}`,
			`{"id":42,"note":"private diary entry","timestamp":"2026-12-25T10:00:00Z"}`},
		{"text appointment time differs",
			"Alice private appointment with doctor at 2026-12-25T10:00:00Z clinic room nine",
			"Alice private appointment with doctor at 2026-12-26T15:30:00Z clinic room nine"},
	} {
		got := judge(200, tc.owner, 200, tc.cross, "")
		if got.Verdict == Bypassed {
			t.Errorf("%s: got bypassed/%s, want not bypassed",
				tc.name, got.Rule)
		}
	}

	// Positive controls: shaped rotation still proves.
	for _, tc := range []struct{ name, owner, cross string }{
		{"shaped request id and timestamp rotate",
			`{"id":42,"note":"private diary entry","request_id":"req-aaa","timestamp":"2026-12-25T10:00:00Z","etag":"W/\"abc123-def456\""}`,
			`{"id":42,"note":"private diary entry","request_id":"req-bbb","timestamp":"2026-12-25T10:05:00Z","etag":"W/\"xyz789-uvw012\""}`},
		{"epoch server time rotates",
			`{"id":42,"note":"private diary entry","server_time":1766570100}`,
			`{"id":42,"note":"private diary entry","server_time":1766573700}`},
		{"volatile container inner rotation",
			`{"id":42,"note":"private diary entry","timestamp":{"timestamp":"2026-12-25T10:00:00Z"}}`,
			`{"id":42,"note":"private diary entry","timestamp":{"timestamp":"2026-12-25T10:05:00Z"}}`},
		{"text served time rotates",
			"Alice private statement generated at 2026-12-25T10:00:00Z for account review",
			"Alice private statement generated at 2026-12-25T10:05:00Z for account review"},
	} {
		got := judge(200, tc.owner, 200, tc.cross, "")
		if got.Verdict != Bypassed || got.Rule != RuleIdenticalBody {
			t.Errorf("%s: got %s/%s, want bypassed/%s",
				tc.name, got.Verdict, got.Rule, RuleIdenticalBody)
		}
	}
}
