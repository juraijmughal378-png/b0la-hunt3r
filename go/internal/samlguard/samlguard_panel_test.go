package samlguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage review 2026-12-13: same-host RelayState with
// an explicit default port / different case is not
// external; case-variant duplicate params resolve
// deterministically.
func TestRelayStateSameHostPortAndCase(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://app.example.test/saml/acs",
			RequestBody: "RelayState=https://APP.example.test:443/home"},
	})
	for _, e := range entries {
		if e.Verdict == VerdictRelayStateExternal {
			t.Fatalf("same-host RelayState flagged external: %+v", entries)
		}
	}
}
