package soft200

import "testing"

// Review 2026-12-28 (wave W second pass): the
// public/shared downgrade on identical-body proof
// (declaredSharedOrPublic) was a raw substring scan over
// the body text, so it recognised only exact minified
// spellings. The same public object pretty-printed the
// way Go's MarshalIndent / Python's json.dumps emit it
// ("is_public": true, "public": true, "visibility" :
// "public") was not recognised as declared public, and
// an identical body every identity legitimately receives
// was reported Bypassed — a manufactured bypass that
// flips on JSON whitespace alone. A unicode-escaped key
// spelling ("visibilit\u0079") escaped the scan the same
// way, although the JSON parser (and canonicalisation)
// treats it as the same field.
func TestReview20261228DeclaredPublicSpacingNotBypass(t *testing.T) {
	// Identical owner/cross bodies that declare
	// themselves public/shared: legitimate access cannot
	// be excluded, so the verdict must be inconclusive
	// whatever the JSON formatting.
	declared := map[string]string{
		"minified is_public (control)": `{"id":42,"email":"alice@example.test","note":"private diary entry","is_public":true}`,
		"pretty is_public":             "{\n  \"id\": 42,\n  \"email\": \"alice@example.test\",\n  \"note\": \"private diary entry\",\n  \"is_public\": true\n}",
		"pretty public":                "{\n  \"id\": 42,\n  \"email\": \"alice@example.test\",\n  \"note\": \"private diary entry\",\n  \"public\": true\n}",
		"pretty isPublic":              "{\n  \"id\": 42,\n  \"email\": \"alice@example.test\",\n  \"note\": \"private diary entry\",\n  \"isPublic\": true\n}",
		"spaced visibility":            `{"id":42,"email":"alice@example.test","note":"private diary entry","visibility" : "public"}`,
		"escaped visibility key":       `{"id":42,"email":"alice@example.test","note":"private diary entry","visibilit\u0079":"public"}`,
		"pretty shared_with":           "{\n  \"id\": 42,\n  \"email\": \"alice@example.test\",\n  \"note\": \"private diary entry\",\n  \"shared_with\": [\n    \"bob\"\n  ]\n}",
	}
	for name, body := range declared {
		got := judge(200, body, 200, body, "")
		if got.Verdict != Inconclusive {
			t.Errorf("%s: identical declared-public body judged %s/%s (%q), want inconclusive",
				name, got.Verdict, got.Rule, got.Reason)
		}
	}

	// Positive controls: an identical private body with
	// no public/shared declaration is still proof, in
	// minified and pretty spellings, and a declaration
	// of private visibility does not downgrade it.
	private := map[string]string{
		"minified private":       `{"id":42,"email":"alice@example.test","note":"private diary entry"}`,
		"pretty private":         "{\n  \"id\": 42,\n  \"email\": \"alice@example.test\",\n  \"note\": \"private diary entry\"\n}",
		"visibility private":     `{"id":42,"email":"alice@example.test","note":"private diary entry","visibility":"private"}`,
		"is_public false pretty": "{\n  \"id\": 42,\n  \"email\": \"alice@example.test\",\n  \"note\": \"private diary entry\",\n  \"is_public\": false\n}",
		"shared_with empty":      `{"id":42,"email":"alice@example.test","note":"private diary entry","shared_with":[]}`,
	}
	for name, body := range private {
		got := judge(200, body, 200, body, "")
		if got.Verdict != Bypassed || got.Rule != RuleIdenticalBody {
			t.Errorf("%s: identical private body judged %s/%s (%q), want bypassed/%s",
				name, got.Verdict, got.Rule, got.Reason, RuleIdenticalBody)
		}
	}
}
