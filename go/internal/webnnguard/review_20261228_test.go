package webnnguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a secret/email/credential-pair
// identity label was recorded verbatim in Identities and
// printed by Detail — the package promises category
// shapes only, never values. Distinct secret labels must
// stay distinct records (hash suffix), a plain label and
// the genuine shape must survive.
func TestReview20261228SecretIdentityNotRecorded(t *testing.T) {
	body := `<script>navigator.ml.createContext()</script>`
	labels := []string{
		"alice",
		"password=hunter2secret",
		"password=other2secret",
		"alice@canary.example.test",
		"whsec_abc123secret",
	}
	var exchanges []models.Exchange
	for _, label := range labels {
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: label, Method: "GET", Status: 200,
			URL: "https://app.example.test/x", ResponseBody: body,
		})
	}
	got := Analyze(exchanges)
	if len(got) != 1 || got[0].Verdict != VerdictCreateContext ||
		got[0].Hits != len(labels) {
		t.Fatalf("genuine shape lost: %+v", got)
	}
	if len(got[0].Identities) != len(labels) {
		t.Fatalf("distinct labels merged: %v", got[0].Identities)
	}
	joined := strings.Join(got[0].Identities, ",") + " " + got[0].Detail()
	for _, leak := range []string{
		"hunter2secret", "other2secret",
		"alice@canary.example.test", "whsec_abc123secret",
	} {
		if strings.Contains(joined, leak) {
			t.Errorf("identity leak %q in %q", leak, joined)
		}
	}
	foundAlice := false
	for _, id := range got[0].Identities {
		if id == "alice" {
			foundAlice = true
		}
	}
	if !foundAlice {
		t.Errorf("plain identity lost: %v", got[0].Identities)
	}
	// A secret-shaped method or path segment in a recording
	// is likewise never recorded.
	got = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "whsec_abc123secret", Status: 200,
		URL:          "https://app.example.test/password=hunter2secret/x",
		ResponseBody: body,
	}})
	if len(got) != 1 || got[0].Verdict != VerdictCreateContext {
		t.Fatalf("shape lost under secret method/path: %+v", got)
	}
	if joined := strings.ToLower(got[0].Method + " " + got[0].Template + " " + got[0].Detail()); strings.Contains(joined, "whsec_abc123secret") ||
		strings.Contains(joined, "hunter2secret") {
		t.Errorf("method/template leak: %q", joined)
	}
	// A hand-built entry gets the same scrub in Detail:
	// method, template, identity and shape alike.
	e := Entry{
		Template: "/whsec_abc123secret", Method: "whsec_abc123secret",
		Verdict: VerdictCreateContext, Hits: 1, Statuses: []int{200},
		Identities: []string{"password=hunter2secret"},
		Shapes:     []string{"whsec_abc123secret"},
	}
	if d := e.Detail(); strings.Contains(d, "whsec_abc123secret") ||
		strings.Contains(d, "hunter2secret") {
		t.Errorf("hand-built detail leak: %s", d)
	}
}
