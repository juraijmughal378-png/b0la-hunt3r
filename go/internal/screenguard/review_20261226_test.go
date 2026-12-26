package screenguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: secret/math identity labels printed
// or split, math method split entries, same path on two
// origins pooled, ID-suffix segments printed, hand-built
// Detail inflated counts and claimed for unknown verdicts.

func TestReviewIdentityMethodOrigin(t *testing.T) {
	body := "<script>el.requestFullscreen()</script>"
	ex := []models.Exchange{
		{Method: "GET", URL: "https://a.test/usr_41/page", Status: 200, IdentityLabel: "whsec_abc123def456", ResponseBody: body},
		{Method: "𝐆𝐄𝐓", URL: "https://a.test/usr_41/page", Status: 200, IdentityLabel: "𝐚𝐥𝐢𝐜𝐞", ResponseBody: body},
		{Method: "GET", URL: "https://a.test/usr_41/page", Status: 200, IdentityLabel: "alice", ResponseBody: body},
		{Method: "GET", URL: "https://b.test/usr_41/page", Status: 200, IdentityLabel: "alice", ResponseBody: body},
	}
	entries := Analyze(ex)
	if len(entries) != 2 {
		t.Fatalf("want 2 origin-scoped entries, got %+v", entries)
	}
	for _, e := range entries {
		blob := e.Template + e.Method + strings.Join(e.Identities, ",") + e.Detail()
		for _, leak := range []string{"whsec_", "usr_41", "𝐆𝐄𝐓", "𝐚𝐥𝐢𝐜𝐞"} {
			if strings.Contains(blob, leak) {
				t.Errorf("leak %q in %+v", leak, e)
			}
		}
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	d := Entry{Template: "/whsec_abc123def456", Method: "GET", Verdict: "bogus",
		Hits: -3, Identities: []string{"alice", "alice"}, Statuses: []int{200, 200, 99999},
		Shapes: []string{"whsec_abc123def456"}}.Detail()
	for _, bad := range []string{"whsec_", "-3", "alice, alice", "99999", "usually the product"} {
		if strings.Contains(d, bad) {
			t.Errorf("hand-built Detail %q contains %q", d, bad)
		}
	}
	// Positive control.
	d = Entry{Template: "/page", Method: "GET", Verdict: VerdictRequest,
		Hits: 1, Identities: []string{"alice"}, Statuses: []int{200},
		Shapes: []string{"requestFullscreen"}}.Detail()
	if !strings.Contains(d, "requestFullscreen") || !strings.Contains(d, "1 hit") {
		t.Errorf("genuine Detail lost: %s", d)
	}
}
