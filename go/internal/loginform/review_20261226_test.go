package loginform

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-10 review (2026-12-26).
func TestReview20261226Loginform(t *testing.T) {
	body := `<html><form method="post" action="http://app.example.test/login">` +
		`<input type="password" autocomplete="off"></form></html>`
	mk := func(label, method, url string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: method,
			URL: url, Status: 200, ResponseBody: body,
			ResponseHeaders: []models.HeaderRecord{
				{Name: "content-type", Present: true, Value: "text/html"}}}
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "GET", "https://app.example.test/usr_41/login"),
		mk("𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓", "https://app.example.test/doc-9/login")})
	for _, e := range entries {
		if strings.Contains(e.Template, "usr_41") ||
			strings.Contains(e.Template, "doc-9") {
			t.Errorf("ID segment printed: %s", e.Template)
		}
		if len(e.Identities) > 1 {
			t.Errorf("math twin split: %+v", e)
		}
	}
	// Same path, two origins: no pooling.
	two := Analyze([]models.Exchange{
		mk("alice", "GET", "https://a.example.test/login"),
		mk("alice", "GET", "https://b.example.test/login")})
	over := 0
	for _, e := range two {
		if e.Verdict == VerdictPasswordOverHTTP {
			over++
		}
	}
	if over != 2 {
		t.Errorf("origins pooled: %+v", two)
	}
	for _, label := range []string{"whsec_abc123secret", "hf_abc123secret",
		"alice,bob", "alice@localhost", "alice@example.com"} {
		for _, e := range Analyze([]models.Exchange{
			mk(label, "GET", "https://app.example.test/login")}) {
			joined := strings.Join(e.Identities, ",") + e.Detail()
			if strings.Contains(joined, "abc123secret") ||
				strings.Contains(joined, "alice,bob") ||
				strings.Contains(joined, "alice@") {
				t.Errorf("label %q leaked: %s", label, joined)
			}
		}
	}
	d := Entry{Template: "/x", Method: "GET", Verdict: "bogus",
		Hits: -2, Statuses: []int{200, 200, 99999},
		Identities: []string{"alice", "alice"}}.Detail()
	if strings.Contains(d, "-2") || strings.Contains(d, "99999") ||
		strings.Count(d, "200") > 1 ||
		strings.Contains(d, "no downgrade shapes") {
		t.Errorf("hand-built Detail inflated/claimed: %s", d)
	}
	if len(entries) == 0 {
		t.Error("positive control lost")
	}
}
