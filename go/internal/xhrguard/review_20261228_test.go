package xhrguard

import "testing"

// Review 2026-12-28: a same-scheme reference without a
// double slash is a relative path on the page origin in
// WHATWG URL parsing — https:evil.example.test/api on an
// https page resolves to https://app.example.test/
// evil.example.test/api (verified against Node's URL),
// not to the evil host. cleanURLRef rewrote it to
// https://evil.example.test/api anyway, so a credentialed
// same-origin call flagged loud cross-origin. Only a
// cross-scheme http:host names that host as authority.
func TestReview20261228SameSchemeRefIsRelative(t *testing.T) {
	same := []struct{ pageURL, target string }{
		{"https://app.example.test/x", "https:evil.example.test/api"},
		{"https://app.example.test/x", "https:/evil.example.test/api"},
		{"https://app.example.test/x", `https:\evil.example.test/api`},
		{"https://app.example.test/x/y", "https:./api"},
		{"https://app.example.test/x/y", "https:../api"},
		{"https://app.example.test/x", "https:?q=1"},
		{"http://app.example.test/x", "http:evil.example.test/api"},
		{"http://app.example.test/x", "http:/evil.example.test/api"},
	}
	for _, tc := range same {
		entries := hardAnalyze(tc.pageURL,
			`<script>x.open("GET","`+tc.target+`"); x.withCredentials = true;</script>`)
		if len(entries) != 1 || entries[0].Verdict != VerdictSameOrigin ||
			entries[0].Loud {
			t.Errorf("page %q target %q entries = %+v, want quiet same-origin",
				tc.pageURL, tc.target, entries)
		}
	}

	// Positive controls: a cross-scheme reference and the
	// ordinary absolute/protocol-relative spellings still
	// name the other host and stay loud when credentialed.
	loud := []struct{ pageURL, target, verdict string }{
		{"https://app.example.test/x", "http:evil.example.test/api",
			VerdictHTTPDowngrade},
		{"https://app.example.test/x", "http:/evil.example.test/api",
			VerdictHTTPDowngrade},
		{"https://app.example.test/x", "https://evil.example.test/api",
			VerdictCredentialedCrossOrigin},
		{"https://app.example.test/x", "///evil.example.test/api",
			VerdictCredentialedCrossOrigin},
		{"http://app.example.test/x", "https:evil.example.test/api",
			VerdictCredentialedCrossOrigin},
	}
	for _, tc := range loud {
		entries := hardAnalyze(tc.pageURL,
			`<script>x.open("GET","`+tc.target+`"); x.withCredentials = true;</script>`)
		if !verdicts(entries)[tc.verdict].Loud {
			t.Errorf("page %q target %q entries = %+v, want loud %s",
				tc.pageURL, tc.target, entries, tc.verdict)
		}
	}
}
