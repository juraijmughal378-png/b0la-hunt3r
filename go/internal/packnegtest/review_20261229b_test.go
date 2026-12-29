package packnegtest

import (
	"strings"
	"testing"
)

// Review 2026-12-29 second pass: framework session
// cookie names riding as matrix parameters
// (connect.sid, ASP.NET_SessionId, laravel_session)
// matched no credential name, so a template carrying a
// live session value converted and would embed it in
// every generated artefact. An ordinary matrix
// parameter still converts and jsessionid still skips
// (positive controls).
func TestReview20261229bFrameworkSessionMatrixParams(t *testing.T) {
	secret := strings.Join([]string{"session", "value", "4820"}, "-")
	for _, param := range []string{
		"connect.sid", "ASP.NET_SessionId", "laravel_session",
		"ci_session", "bearer", "jwt",
	} {
		in := confirmed()
		in.URL = ""
		in.URLTemplate = "/api/v1/orders/42;" + param + "=" + secret
		res := Convert([]PackFinding{in})
		if len(res.Findings) != 0 || len(res.Skipped) != 1 {
			t.Errorf("param %s: findings=%d skipped=%+v, want 0/1",
				param, len(res.Findings), res.Skipped)
			continue
		}
		if !strings.Contains(res.Skipped[0].Reason, "credential matrix parameter") {
			t.Errorf("param %s: skip reason = %q, want credential matrix parameter",
				param, res.Skipped[0].Reason)
		}
		if strings.Contains(res.Skipped[0].Reason, secret) {
			t.Errorf("param %s: skip reason leaks value: %q",
				param, res.Skipped[0].Reason)
		}
	}
	in := confirmed()
	in.URL = ""
	in.URLTemplate = "/api/v1/orders/42;theme=dark"
	if res := Convert([]PackFinding{in}); len(res.Findings) != 1 ||
		len(res.Skipped) != 0 {
		t.Fatalf("ordinary matrix parameter broke: %+v", res)
	}
	in.URLTemplate = "/api/v1/orders/42;jsessionid=" + secret
	if res := Convert([]PackFinding{in}); len(res.Findings) != 0 ||
		len(res.Skipped) != 1 {
		t.Fatalf("jsessionid control lost: %+v", res)
	}
}
