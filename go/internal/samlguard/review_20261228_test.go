package samlguard

import (
	"net/url"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a RelayState with three or more
// leading slashes is still protocol-relative — browsers
// resolve ///evil.example.net as the evil host (the
// redirect sibling already treats it so), so the extra
// slash must not hide the external target.
func TestReviewRelayExtraLeadingSlashes(t *testing.T) {
	for _, relay := range []string{
		"///evil.example.net/phish",
		"////evil.example.net/phish",
		`/\/\evil.example.net/phish`,
	} {
		entries := Analyze([]models.Exchange{
			postACS("RelayState=" + url.QueryEscape(relay)),
		})
		e, ok := verdicts(entries)[VerdictRelayStateExternal]
		if !ok || !e.Loud || len(e.Hosts) != 1 || e.Hosts[0] != "evil.example.net" {
			t.Errorf("relay %q: got %+v, want loud external evil.example.net", relay, entries)
		}
	}
	// Positive controls: extra slashes to the SP's own host
	// stay same-host, and a plain relative path stays quiet.
	for _, relay := range []string{"///app.example.test/home", "/home"} {
		if entries := Analyze([]models.Exchange{
			postACS("RelayState=" + url.QueryEscape(relay)),
		}); len(entries) != 0 {
			t.Errorf("relay %q judged external: %+v", relay, entries)
		}
	}
}
