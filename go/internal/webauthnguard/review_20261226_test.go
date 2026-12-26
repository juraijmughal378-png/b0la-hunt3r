package webauthnguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: disguised identity/method twins must
// aggregate, secret/comma/email labels and ID-suffix
// segments must not leak, and one template on two origins
// must not pool into one entry.
func TestReview20261226AnalyzeHonesty(t *testing.T) {
	body := `<script>navigator.credentials.create({publicKey:{}})</script>`
	mk := func(label, method, url string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: method, Status: 200, URL: url, ResponseBody: body}
	}
	url := "https://app.example.test/usr_41/alice@localhost/whsec_abc123secret/page"
	got := Analyze([]models.Exchange{
		mk("alice", "GET", url),
		mk("𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓", url),
		mk("whsec_abc123secret", "GET", url),
		mk("alice,bob", "GET", url),
		mk("alice@localhost", "GET", url),
		mk("password=hunter2secret", "GET", url),
		mk("alice", "GET", "https://other.example.test/usr_41/alice@localhost/whsec_abc123secret/page"),
	})
	if len(got) != 2 {
		t.Fatalf("entries=%d want 2 (origin-scoped): %+v", len(got), got)
	}
	for _, e := range got {
		joined := e.Template + " " + e.Method + " " + strings.Join(e.Identities, ",") + " " + e.Detail()
		for _, leak := range []string{"usr_41", "alice@localhost", "whsec_", "hunter2secret", "alice,bob"} {
			if strings.Contains(joined, leak) {
				t.Errorf("leak %q in %q", leak, joined)
			}
		}
		if e.Method != "GET" {
			t.Errorf("method=%q want GET", e.Method)
		}
		alice := 0
		for _, id := range e.Identities {
			if id == "alice" {
				alice++
			}
		}
		if alice > 1 {
			t.Errorf("alice twin split: %v", e.Identities)
		}
	}
	// Positive control: genuine shape still fires quiet.
	one := Analyze([]models.Exchange{mk("alice", "GET", "https://app.example.test/page")})
	if len(one) != 1 || one[0].Verdict != VerdictCreate || one[0].Loud {
		t.Fatalf("positive control: %+v", one)
	}
	if !strings.Contains(one[0].Detail(), "uses WebAuthn Create") {
		t.Errorf("positive detail: %s", one[0].Detail())
	}
}

// Review 2026-12-26: hand-built Detail must scrub secret
// fields, clamp/dedupe counts, and an unknown verdict
// must not claim a judged shape.
func TestReview20261226DetailHonesty(t *testing.T) {
	e := Entry{
		Template: "/usr_41/whsec_abc123secret", Method: "whsec_abc123secret",
		Verdict: "unknown_verdict", Hits: -3,
		Identities: []string{"alice", "𝐚𝐥𝐢𝐜𝐞", "whsec_abc123secret", "alice,bob"},
		Statuses:   []int{200, 200, 999, -1},
		Shapes:     []string{"whsec_abc123secret", "ok:shape", "ok:shape"},
	}
	d := e.Detail()
	for _, leak := range []string{"usr_41", "whsec_", "alice,bob", "-3", "999"} {
		if strings.Contains(d, leak) {
			t.Errorf("detail leak %q: %s", leak, d)
		}
	}
	if strings.Count(d, "alice") != 1 {
		t.Errorf("identity not deduped: %s", d)
	}
	if strings.Contains(d, "uses WebAuthn Create") {
		t.Errorf("unknown verdict claimed judged shape: %s", d)
	}
}
