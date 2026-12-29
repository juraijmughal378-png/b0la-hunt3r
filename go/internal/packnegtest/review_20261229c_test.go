package packnegtest

import (
	"strings"
	"testing"
)

// Review 2026-12-29 third pass: otp/passcode/passphrase/
// csrf matrix parameters matched no credential name, so a
// template carrying a live code converted and would embed
// it in every generated artefact. An ordinary matrix
// parameter still converts and jsessionid still skips.
func TestReview20261229cCodeMatrixParams(t *testing.T) {
	value := strings.Join([]string{"live", "value", "6142"}, "-")
	for _, param := range []string{
		"otp", "passcode", "passphrase", "csrf", "xsrf", "mfa",
	} {
		in := confirmed()
		in.URL = ""
		in.URLTemplate = "/api/v1/orders/42;" + param + "=" + value
		res := Convert([]PackFinding{in})
		if len(res.Findings) != 0 || len(res.Skipped) != 1 {
			t.Errorf("param %s: findings=%d skipped=%+v, want 0/1",
				param, len(res.Findings), res.Skipped)
			continue
		}
		if !strings.Contains(res.Skipped[0].Reason, "credential matrix parameter") {
			t.Errorf("param %s: skip reason = %q", param, res.Skipped[0].Reason)
		}
		if strings.Contains(res.Skipped[0].Reason, value) {
			t.Errorf("param %s: skip reason leaks value: %q", param, res.Skipped[0].Reason)
		}
	}
	in := confirmed()
	in.URL = ""
	in.URLTemplate = "/api/v1/orders/42;theme=dark"
	if res := Convert([]PackFinding{in}); len(res.Findings) != 1 ||
		len(res.Skipped) != 0 {
		t.Fatalf("ordinary matrix parameter broke: %+v", res)
	}
	in.URLTemplate = "/api/v1/orders/42;jsessionid=" + value
	if res := Convert([]PackFinding{in}); len(res.Findings) != 0 ||
		len(res.Skipped) != 1 {
		t.Fatalf("jsessionid control lost: %+v", res)
	}
}
