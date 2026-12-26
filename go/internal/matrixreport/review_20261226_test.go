package matrixreport

import (
	"strings"
	"testing"
)

// Wave-7 (2026-12-26): disguised downgrade class, disguised
// verdict, and secret shapes in detail/identity.
func TestReviewDisguisedClassVerdictSecrets(t *testing.T) {
	rows := []Row{
		{Name: "cache", Method: "GET", Verdict: "CONFIRMED", Class: "cаche_leak", Reportable: true, CleanupVerified: true},
		{Name: "cache2", Method: "GET", Verdict: "CONFIRMED", Class: "𝐜𝐚𝐜𝐡𝐞_𝐥𝐞𝐚𝐤", Reportable: true, CleanupVerified: true},
		{Name: "cache3", Method: "GET", Verdict: "CONFIRMED", Class: "cache\u0301_leak", Reportable: true, CleanupVerified: true},
		{Name: "real", Method: "GET", Verdict: "ＣＯＮＦＩＲＭＥＤ", Class: "object_read", Reportable: true, CleanupVerified: true,
			Detail: "whsec_9f8e7d6c5b4a3210fedc otp: 847291 sid=abc123def456 api.key=zzz999 alice@example.com"},
		{Name: "neg", Method: "GET", Verdict: "NOT\u200b_CONFIRMED", Class: "object_read", CleanupVerified: true},
	}
	out := Markdown(rows, "whsec_9f8e7d6c5b4a3210fedc", "bob")
	if !strings.Contains(out, "Reportable findings: 1") {
		t.Errorf("want exactly 1 reportable (disguised cache_leak demoted, fullwidth CONFIRMED binds)\n%s", out)
	}
	if !strings.Contains(out, "Not confirmed: 1") {
		t.Errorf("disguised NOT_CONFIRMED must count as not confirmed\n%s", out)
	}
	for _, bad := range []string{"whsec_9f8e7d6c5b4a3210fedc", "847291", "abc123def456", "zzz999", "alice@example.com"} {
		if strings.Contains(out, bad) {
			t.Errorf("matrix report leaks %q\n%s", bad, out)
		}
	}
	// Positive control: plain reportable row still a finding.
	good := Markdown([]Row{{Name: "r", Method: "GET", Verdict: "CONFIRMED",
		Class: "object_read", Reportable: true, CleanupVerified: true}}, "alice", "bob")
	if !strings.Contains(good, "Reportable findings: 1") {
		t.Errorf("positive control broken\n%s", good)
	}
}
