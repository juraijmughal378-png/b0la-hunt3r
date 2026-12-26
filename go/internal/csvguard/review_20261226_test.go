package csvguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-9 review 2026-12-26. Positive control: plain
// alice export still reports formula cells loud.
func TestReviewLabelMethodTemplateHonesty(t *testing.T) {
	body := "name,note\nalice,=2+5\n"
	mk := func(url, label, method string) models.Exchange {
		ex := export(url, body)
		ex.IdentityLabel, ex.Method = label, method
		return ex
	}
	entries := Analyze([]models.Exchange{
		mk("https://app.example.test/export.csv", "alice", "GET"),
		mk("https://app.example.test/export.csv", "𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓"),
		mk("https://app.example.test/export.csv", "whsec_9f8e7d6c5b", "GET"),
		mk("https://app.example.test/export.csv", "alice,bob", "GET"),
		mk("https://app.example.test/export.csv", "alice@localhost", "GET"),
		mk("https://app.example.test/export.csv", "password=hunter2secret", "GET"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictFormulaCells || !entries[0].Loud {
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
	body := "name,note\nalice,=2+5\n"
	entries := Analyze([]models.Exchange{
		export("https://app.example.test/usr_41/42.json/doc-9/alice@localhost/whsec_9f8e7d6c/export.csv", body),
		export("https://other.example.test/usr_41/42.json/doc-9/alice@localhost/whsec_9f8e7d6c/export.csv", body),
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
		Verdict: VerdictFormulaCells, Loud: true, Hits: -3,
		Identities: []string{"alice", "alice", "whsec_9f8e7d6c", "alice,bob"},
		Statuses:   []int{200, 200, 99999},
		Leading:    []string{"equals", "whsec_9f8e7d6c"}}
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
