package packnegtest

import (
	"strings"
	"testing"
)

// Review 2026-12-29: convertOne appended the trial
// negtest.Generate error verbatim, and negtest's
// validators quote the offending descriptor value
// (%q), so a generic (non-provider-shaped) secret
// riding in a supplied template or an invalid
// identity label was echoed into the log-bound skip
// reason — the exact leak the package doc promises
// skip reasons never carry. Provider-shaped secrets
// were already withheld by negtest's own scan; plain
// session values were not.
func TestReview20261229TrialValidationReasonWithholdsValues(t *testing.T) {
	secret := strings.Join([]string{"quiet", "value", "7319"}, "-")
	in := confirmed()
	in.URL = ""
	in.URLTemplate = "/api/v1//" + secret
	res := Convert([]PackFinding{in})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 {
		t.Fatalf("template query: findings=%d skipped=%+v, want 0/1",
			len(res.Findings), res.Skipped)
	}
	if strings.Contains(res.Skipped[0].Reason, secret) {
		t.Fatalf("skip reason leaks template secret: %q", res.Skipped[0].Reason)
	}
	if !strings.Contains(res.Skipped[0].Reason, "negtest validation") {
		t.Fatalf("skip reason lost its diagnostic: %q", res.Skipped[0].Reason)
	}

	other := strings.Join([]string{"second", "value", "4820"}, "-")
	in = confirmed()
	in.Owner = "alice." + other
	res = Convert([]PackFinding{in})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 {
		t.Fatalf("invalid identity: findings=%d skipped=%+v, want 0/1",
			len(res.Findings), res.Skipped)
	}
	if strings.Contains(res.Skipped[0].Reason, other) {
		t.Fatalf("skip reason leaks identity value: %q", res.Skipped[0].Reason)
	}
	if !strings.Contains(res.Skipped[0].Reason, "identity") {
		t.Fatalf("skip reason lost its diagnostic: %q", res.Skipped[0].Reason)
	}

	// Positive controls: a valid finding still converts,
	// and an invalid method still skips with a reason
	// naming the method rule.
	if res := Convert([]PackFinding{confirmed()}); len(res.Findings) != 1 ||
		len(res.Skipped) != 0 {
		t.Fatalf("valid finding broke: %+v", res)
	}
	in = confirmed()
	in.Method = "FETCH"
	res = Convert([]PackFinding{in})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, "method") {
		t.Fatalf("invalid method control: %+v", res)
	}
}
