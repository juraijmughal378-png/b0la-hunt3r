package contenttypeguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-9 review 2026-12-26. Positive control: plain
// alice HTML-as-text/plain still reports loud.
func TestReviewLabelTemplateHonesty(t *testing.T) {
	mk := func(label string) models.Exchange {
		ex := page("https://app.example.test/usr_41/42.json/doc-9/alice@localhost/upload",
			`<html><script>alert(1)</script></html>`, "text/plain; charset=utf-8")
		ex.IdentityLabel = label
		return ex
	}
	entries := Analyze([]models.Exchange{
		mk("alice"), mk("whsec_9f8e7d6c5b"), mk("npm_9f8e7d6c5b4a"),
		mk("alice,bob"), mk("alice@localhost"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTMLBodyNonHTMLType || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	d := entries[0].Detail()
	for _, leak := range []string{"whsec_", "npm_", "alice,bob", "alice@localhost", "usr_41", "42.json", "doc-9"} {
		if strings.Contains(d, leak) {
			t.Fatalf("detail leaks %q: %s", leak, d)
		}
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Template: "/x/whsec_9f8e7d6c/alice@localhost", Method: "GET",
		Verdict: VerdictHTMLBodyNonHTMLType, Loud: true, Hits: -3,
		Identities: []string{"alice", "alice", "whsec_9f8e7d6c"},
		Statuses:   []int{200, 200, 99999},
		Shapes:     []string{"whsec_9f8e7d6c"}}
	d := e.Detail()
	for _, leak := range []string{"whsec_", "alice@localhost", "-3", "99999"} {
		if strings.Contains(d, leak) {
			t.Fatalf("hand-built detail leaks %q: %s", leak, d)
		}
	}
	if strings.Count(d, "200") != 1 {
		t.Fatalf("duplicate statuses in detail: %s", d)
	}
}
