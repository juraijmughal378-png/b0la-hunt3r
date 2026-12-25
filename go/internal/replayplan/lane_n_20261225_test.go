package replayplan

// Lane N (2026-12-25) redaction pins: refresh/hmac/
// hash/digest/nonce values, JWT and secret-prefix values
// in innocuous parameters, and invite/share bearer-link
// URLs must never ride a drafted plan.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func draftJSON(t *testing.T, exchanges []models.Exchange) string {
	t.Helper()
	raw, err := json.Marshal(Draft(exchanges, "alice"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestLaneNRedaction20261225(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"
	ex := models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: "https://lab.test/api/notes/42?refresh=SECRETVAL" +
			"&hmac=SECRETVAL&hash=SECRETVAL&digest=SECRETVAL" +
			"&nonce=SECRETVAL&state=" + jwt + "&view=full"}
	out := draftJSON(t, []models.Exchange{ex})
	if strings.Contains(out, "SECRETVAL") || strings.Contains(out, jwt) {
		t.Fatalf("credential material in draft: %s", out)
	}
	if !strings.Contains(out, "view=full") {
		t.Fatalf("ordinary parameter stripped: %s", out)
	}

	// Secret-prefix value in an innocuous parameter.
	ex.URL = "https://lab.test/api/notes/42?ref=sk-liveSECRETVAL123&view=full"
	if out := draftJSON(t, []models.Exchange{ex}); strings.Contains(out, "SECRETVAL") {
		t.Fatalf("secret-prefix value in draft: %s", out)
	}

	// QUERY body: sensitive keys stripped, JWT value
	// refuses the QUERY check body entirely.
	q := models.Exchange{IdentityLabel: "alice", Method: "QUERY",
		URL:         "https://lab.test/api/notes/42",
		RequestBody: `{"filter":{"refresh":"SECRETVAL","hmac":"SECRETVAL","title":"x"}}`}
	if out := draftJSON(t, []models.Exchange{q}); strings.Contains(out, "SECRETVAL") {
		t.Fatalf("QUERY credential keys in draft: %s", out)
	}
	q.RequestBody = `{"filter":{"state":"` + jwt + `"}}`
	if out := draftJSON(t, []models.Exchange{q}); strings.Contains(out, jwt) {
		t.Fatalf("QUERY JWT value in draft: %s", out)
	}
}

func TestLaneNInviteShareLinks20261225(t *testing.T) {
	token := "abcdef1234567890abcdef1234567890"
	for _, rawURL := range []string{
		"https://lab.test/invite/" + token,
		"https://lab.test/share/" + token,
		"https://lab.test/api/invitation/" + token + "/accept",
	} {
		checks := Draft([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL}}, "alice")
		if len(checks) != 0 {
			t.Errorf("%s drafted %d checks, want none", rawURL, len(checks))
		}
	}
	// Numeric invite resource and trailing share action
	// remain draftable object surface.
	for _, rawURL := range []string{
		"https://lab.test/invites/42",
		"https://lab.test/api/notes/42/share",
	} {
		checks := Draft([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL}}, "alice")
		if len(checks) == 0 {
			t.Errorf("%s drafted nothing, want object checks", rawURL)
		}
	}
}
