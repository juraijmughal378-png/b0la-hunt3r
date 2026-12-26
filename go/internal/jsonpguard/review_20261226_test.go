package jsonpguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-9 review 2026-12-26. Positive control: plain
// alice JSONP callback still reports loud.
func TestReviewLabelMethodTemplateHonesty(t *testing.T) {
	mk := func(label, method string) models.Exchange {
		ex := exchange("https://app.example.test/api/usr_41/widgets?callback=cb1",
			"application/javascript", `cb1({"ok":true})`)
		ex.IdentityLabel, ex.Method = label, method
		return ex
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "GET"),
		mk("𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓"),
		mk("whsec_9f8e7d6c5b", "GET"),
		mk("npm_9f8e7d6c5b4a", "GET"),
		mk("alice,bob", "GET"),
		mk("alice@localhost", "GET"),
		mk("password=hunter2secret", "GET"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackJavaScript || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	d := entries[0].Detail()
	for _, leak := range []string{"whsec_", "npm_", "alice,bob", "alice@localhost", "hunter2secret", "𝐚𝐥𝐢𝐜𝐞", "usr_41"} {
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

func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Template: "/x/whsec_9f8e7d6c/alice@localhost", Method: "whsec_9f8e7d6c",
		Verdict: VerdictCallbackJavaScript, Loud: true, Hits: -3,
		Identities: []string{"alice", "alice", "whsec_9f8e7d6c", "alice,bob"},
		Statuses:   []int{200, 200, 99999},
		Params:     []string{"callback"}}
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
