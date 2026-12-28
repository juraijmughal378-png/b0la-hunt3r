package fetchguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: browsers collapse extra slashes in
// a protocol-relative fetch target, so ///host and
// ////host name that host, not a same-origin path.
func TestReviewFetchExtraSlashTarget(t *testing.T) {
	for _, target := range []string{
		"///api.other.example.test/me",
		"////api.other.example.test/me",
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/me",
				`<script>fetch("`+target+`", {credentials: "include"})</script>`),
		})
		e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]
		if !ok || !e.Loud {
			t.Fatalf("target %s entries = %+v", target, entries)
		}
	}
	// Positive control: extra slashes to the page's own
	// host stay same-origin, not credentialed cross-origin.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/me",
			`<script>fetch("////app.example.test/me", {credentials: "include"})</script>`),
	})
	if _, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]; ok {
		t.Fatalf("control entries = %+v", entries)
	}
	if _, ok := verdicts(entries)[VerdictSameOrigin]; !ok {
		t.Fatalf("control entries = %+v", entries)
	}
}
