package contactsguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b follow-up gaps: aggregation pooled
// origins, a secret-shaped identity label printed
// verbatim, a hand-built Entry leaked through Detail,
// and frame qualifiers (top/parent/frames/opener, indexed
// frames) that reach the same Contact Picker were missed.
func TestReview20261228bOriginSecretDetailQualifiers(t *testing.T) {
	body := "<script>" + w25Call + "</script>"
	mk := func(label, rawURL string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: "GET",
			Status: 200, URL: rawURL, ResponseBody: body}
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "https://a.example.test/dashboard"),
		mk("bob", "https://b.example.test/dashboard"),
	})
	if len(entries) != 2 {
		t.Fatalf("origin pooling: %+v, want 2 entries", entries)
	}
	for _, e := range entries {
		if e.Hits != 1 || len(e.Identities) != 1 {
			t.Errorf("pooled entry: %+v, want 1 hit / 1 identity", e)
		}
	}
	// Positive control: same-origin spellings (case,
	// trailing dot, default port) still aggregate, and an
	// empty label lists no identity.
	entries = Analyze([]models.Exchange{
		mk("alice", "https://APP.example.test.:443/dashboard"),
		mk("", "https://app.example.test/dashboard"),
		mk("  ", "https://app.example.test/dashboard"),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("same-origin control: %+v", entries)
	}
	// Secret/comma/email labels never print; distinct
	// secret labels stay distinct identities.
	const secret = "sk_live_supersecretvalue123"
	entries = Analyze([]models.Exchange{
		mk(secret, "https://app.example.test/dashboard"),
		mk("whsec_anothersecretvalue456", "https://app.example.test/dashboard"),
		mk("alice,bob", "https://app.example.test/dashboard"),
		mk("alice@example.test", "https://app.example.test/dashboard"),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 4 {
		t.Fatalf("secret labels: %+v, want 1 entry / 4 redacted identities", entries)
	}
	joined := strings.Join(entries[0].Identities, " ") + entries[0].Detail()
	for _, leak := range []string{secret, "whsec_anothersecretvalue456",
		"alice,bob", "alice@example.test"} {
		if strings.Contains(joined, leak) {
			t.Errorf("secret label leaked %q: %s", leak, joined)
		}
	}
	// Hand-built Detail is a printing boundary.
	hand := Entry{Template: "/x/" + secret + "/alice@example.test",
		Method: "GET\n" + secret, Verdict: VerdictSelect, Hits: -3,
		Identities: []string{secret, "alice", "alice", ""},
		Statuses:   []int{200, 200, 999, -1},
		Shapes:     []string{"contacts.select\n" + secret, "contacts.select"}}
	d := hand.Detail()
	if strings.Contains(d, secret) || strings.Contains(d, "alice@example.test") ||
		strings.Contains(d, "\n") || strings.Contains(d, "-3") ||
		strings.Contains(d, "999") || !strings.Contains(d, "alice") {
		t.Errorf("hand-built Detail leaked/overclaimed: %q", d)
	}
	// Frame qualifiers reach the same API.
	for _, code := range []string{
		"top.navigator.contacts.select(['email'])",
		"parent.navigator.contacts.select(['email'])",
		"frames.navigator.contacts.select(['email'])",
		"frames[0].navigator.contacts.select(['email'])",
		"opener.navigator.contacts.select(['email'])",
		"window[0].navigator.contacts.select(['email'])",
		"window.top.navigator.contacts.select(['email'])",
		"top[0][1].navigator.contacts.getProperties()",
		"const c = top.navigator.contacts; c.select(['email'])",
		"const nav = parent.navigator; nav.contacts.select(['email'])",
		"Reflect.apply(top.navigator.contacts.select, top.navigator.contacts, [['email']])",
	} {
		want := VerdictSelect
		if strings.Contains(code, "getProperties") {
			want = VerdictProperties
		}
		if got := w25Verdicts("<script>"+code+"</script>", w25HTTPS); got[want] != 1 || len(got) != 1 {
			t.Errorf("frame qualifier %q: %v, want one %s", code, got, want)
		}
	}
	// Positive control + lookalikes.
	if got := w25Verdicts("<script>"+w25Call+"</script>", w25HTTPS); got[VerdictSelect] != 1 {
		t.Errorf("positive control: %v", got)
	}
	for _, code := range []string{
		"foo.top.navigator.contacts.select(['email'])",
		"mytop.navigator.contacts.select(['email'])",
		"foo.frames[0].navigator.contacts.select(['email'])",
		"foo[0].navigator.contacts.select(['email'])",
	} {
		if got := w25Verdicts("<script>"+code+"</script>", w25HTTPS); len(got) != 0 {
			t.Errorf("lookalike %q: %v, want none", code, got)
		}
	}
}
