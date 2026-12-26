package charsetguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-9 review 2026-12-26: identity/method/template
// honesty parity with the guard packages hardened
// 2026-12-25. Positive controls: plain alice/GET page
// still aggregates and reports utf8_early.
func TestReviewLabelMethodTemplateHonesty(t *testing.T) {
	body := `<html><head><meta charset="utf-8"></head></html>`
	mk := func(url, label, method string) models.Exchange {
		ex := page(url, body)
		ex.IdentityLabel, ex.Method = label, method
		return ex
	}
	entries := Analyze([]models.Exchange{
		mk("https://app.example.test/a", "alice", "GET"),
		mk("https://app.example.test/a", "𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓"), // math-bold twin
		mk("https://app.example.test/a", "whsec_9f8e7d6c5b", "GET"),
		mk("https://app.example.test/a", "alice,bob", "GET"),
		mk("https://app.example.test/a", "alice@localhost", "GET"),
		mk("https://app.example.test/a", "password=hunter2secret", "GET"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUTF8Early {
		t.Fatalf("entries = %+v", entries)
	}
	d := entries[0].Detail()
	for _, leak := range []string{"whsec_", "alice,bob", "alice@localhost", "hunter2secret", "𝐚𝐥𝐢𝐜𝐞"} {
		if strings.Contains(d, leak) {
			t.Fatalf("detail leaks %q: %s", leak, d)
		}
	}
	if entries[0].Method != "GET" {
		t.Fatalf("method = %q", entries[0].Method)
	}
	alice := 0
	for _, id := range entries[0].Identities {
		if id == "alice" {
			alice++
		}
	}
	if alice != 1 {
		t.Fatalf("identities = %v, math twin must aggregate", entries[0].Identities)
	}
}

func TestReviewTemplateSegmentsAndOrigin(t *testing.T) {
	body := `<html><head></head></html>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/usr_41/42.json/doc-9/alice@localhost/whsec_9f8e7d6c", body),
		page("https://other.example.test/usr_41/42.json/doc-9/alice@localhost/whsec_9f8e7d6c", body),
	})
	if len(entries) != 2 {
		t.Fatalf("cross-origin pooling: entries = %+v", entries)
	}
	for _, e := range entries {
		for _, leak := range []string{"usr_41", "42.json", "doc-9", "alice@localhost", "whsec_"} {
			if strings.Contains(e.Template, leak) {
				t.Fatalf("template leaks %q: %s", leak, e.Template)
			}
		}
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Template: "/x/whsec_9f8e7d6c/alice@localhost", Method: "whsec_9f8e7d6c",
		Verdict: VerdictDangerousCharset, Loud: true, Hits: -3,
		Identities: []string{"alice", "alice", "whsec_9f8e7d6c", "alice,bob"},
		Statuses:   []int{200, 200, 99999},
		Shapes:     []string{"header:dangerous", "whsec_9f8e7d6c"}}
	d := e.Detail()
	for _, leak := range []string{"whsec_", "alice@localhost", "alice,bob", "-3", "99999"} {
		if strings.Contains(d, leak) {
			t.Fatalf("hand-built detail leaks %q: %s", leak, d)
		}
	}
	if strings.Count(d, "alice") != 1 {
		t.Fatalf("duplicate identities in detail: %s", d)
	}
}
