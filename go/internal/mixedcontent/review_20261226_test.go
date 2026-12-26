package mixedcontent

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-10 review (2026-12-26).
func TestReview20261226Mixedcontent(t *testing.T) {
	body := `<html><script src="http://cdn.example.test/x.js"></script></html>`
	mk := func(label, url string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: "GET",
			URL: url, Status: 200, ResponseBody: body}
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "https://app.example.test/usr_41/page")})
	if len(entries) == 0 || !entries[0].Loud {
		t.Fatalf("positive control lost: %+v", entries)
	}
	if strings.Contains(entries[0].Template, "usr_41") {
		t.Errorf("ID segment printed: %s", entries[0].Template)
	}
	for _, label := range []string{"whsec_abc123secret", "hf_abc123secret",
		"npm_abc123secret", "alice,bob", "alice@localhost"} {
		for _, e := range Analyze([]models.Exchange{
			mk(label, "https://app.example.test/page")}) {
			joined := strings.Join(e.Identities, ",") + e.Detail()
			if strings.Contains(joined, "abc123secret") ||
				strings.Contains(joined, "alice,bob") ||
				strings.Contains(joined, "alice@localhost") {
				t.Errorf("label %q leaked: %s", label, joined)
			}
		}
	}
	d := Entry{Template: "/x", Method: "GET", Verdict: "bogus",
		Hits: 1, Statuses: []int{200, 200, 99999},
		Identities: []string{"alice"}}.Detail()
	if strings.Contains(d, "99999") || strings.Count(d, "200") > 1 ||
		strings.Contains(d, "good shape") {
		t.Errorf("hand-built Detail inflated/claimed: %s", d)
	}
}
