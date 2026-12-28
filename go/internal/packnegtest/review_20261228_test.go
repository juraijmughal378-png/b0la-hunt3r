package packnegtest

import (
	"strings"
	"testing"
)

// Review 2026-12-28.
//
// 1. Mid-word invisible rule disguise (same hole as
//    bolataxonomy/negtest): normalizeRule separator-folded
//    every non-letter/digit, so "acce\u200bss_refused"
//    normalised to an unknown rule and a downgraded pack
//    converted, though a reviewer reads access_refused.
// 2. Template-binding scheme bypass: accessedPathForBinding
//    tolerated a query/fragment by design (supplying a
//    template states the query is not load-bearing), but it
//    also tolerated everything else pathFromURL refuses —
//    a file/ftp scheme, a scheme-relative host, userinfo
//    credentials. Supplying URLTemplate therefore bypassed
//    the wave13C accessed-URL shape checks entirely: a
//    non-HTTP or credential-bearing accessed record
//    converted as long as its path matched the template.

func TestReview20261228MidWordInvisibleRuleSkipped(t *testing.T) {
	for _, rule := range []string{
		"acce\u200bss_refused",
		"acce\u200dss_refused",
		"acce\u00adss_refused",
		"acce\ufeffss_refused",
		"acce\u2060ss_refused",
		"acce\U000e0073ss_refused",
		"shared_base\u200bline",
	} {
		in := confirmed()
		in.Rule = rule
		res := Convert([]PackFinding{in})
		if len(res.Findings) != 0 || len(res.Skipped) != 1 {
			t.Errorf("rule %q: findings=%d skipped=%+v, want 0/1",
				rule, len(res.Findings), res.Skipped)
		}
	}
	// Same disguise arriving through a pack: the shared
	// downgrade must still be recognised as shared.
	p := confirmedPack()
	p.Contract.Oracle.Rule = "shared_base\u200bline"
	res := Convert([]PackFinding{FromPack(p)})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, "shared-downgraded") {
		t.Fatalf("pack mid-word shared baseline: findings=%d skipped=%+v",
			len(res.Findings), res.Skipped)
	}
	// Positive controls.
	for _, rule := range []string{"canary_marker_match", "operator prose", ""} {
		in := confirmed()
		in.Rule = rule
		if res := Convert([]PackFinding{in}); len(res.Findings) != 1 {
			t.Errorf("rule %q: findings=%d skipped=%+v, want 1/0",
				rule, len(res.Findings), res.Skipped)
		}
	}
}

func TestReview20261228TemplateBindingURLShape(t *testing.T) {
	for _, accessed := range []string{
		"file:///api/v1/orders/42",
		"ftp://lab.example.com/api/v1/orders/42",
		"//lab.example.com/api/v1/orders/42",
		"https://user:pass@lab.example.com/api/v1/orders/42",
		"https:///api/v1/orders/42",
	} {
		in := confirmed()
		in.URL = accessed
		in.URLTemplate = "/api/v1/orders/{id}"
		in.ObjectID = "42"
		res := Convert([]PackFinding{in})
		if len(res.Findings) != 0 || len(res.Skipped) != 1 {
			t.Errorf("accessed %q with template: findings=%d skipped=%+v, want 0/1",
				accessed, len(res.Findings), res.Skipped)
		}
		if len(res.Skipped) == 1 &&
			strings.Contains(res.Skipped[0].Reason, "pass") {
			t.Errorf("accessed %q: skip reason quotes credentials: %q",
				accessed, res.Skipped[0].Reason)
		}
	}
	// Positive controls: an https accessed URL with a query
	// (the documented reason binding tolerates one) and a
	// bare accessed path both still bind and convert.
	for _, accessed := range []string{
		"https://lab.example.com/api/v1/orders/42?view=full",
		"http://lab.example.com/api/v1/orders/42",
		"/api/v1/orders/42",
	} {
		in := confirmed()
		in.URL = accessed
		in.URLTemplate = "/api/v1/orders/{id}"
		in.ObjectID = "42"
		if res := Convert([]PackFinding{in}); len(res.Findings) != 1 {
			t.Errorf("accessed %q with template: findings=%d skipped=%+v, want 1/0",
				accessed, len(res.Findings), res.Skipped)
		}
	}
}
