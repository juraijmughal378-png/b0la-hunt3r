package windowopenguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b follow-up gaps: a hand-built Entry
// leaked secret-shaped fields through Detail, a
// secret identity label printed verbatim, and frame
// qualifiers (frames/indexed frames) that reach
// the same window.open were missed.
func TestReview20261228bHandBuiltDetailAndQualifiers(t *testing.T) {
	const secret = "sk_live_supersecretvalue123"
	hand := Entry{Template: "/x/" + secret + "/alice@example.test",
		Method: "GET\n" + secret, Verdict: VerdictCrossOriginNoNoopener,
		Hits:       -3,
		Identities: []string{secret, "alice", "alice", ""},
		Statuses:   []int{200, 200, 999, -1},
		Shapes: []string{"cross-origin:no-noopener\n" + secret,
			"cross-origin:no-noopener"}}
	d := hand.Detail()
	if strings.Contains(d, secret) || strings.Contains(d, "alice@example.test") ||
		strings.Contains(d, "\n") || strings.Contains(d, "-3") ||
		strings.Contains(d, "999") || !strings.Contains(d, "alice") ||
		!strings.Contains(d, "cross-origin:no-noopener") {
		t.Errorf("hand-built Detail leaked/overclaimed: %q", d)
	}
	// A secret label from Analyze never prints either;
	// distinct secret labels stay distinct.
	body := `<script>window.open("https://partner.example.net/x")</script>`
	mk := func(label string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: "GET",
			Status: 200, URL: "https://app.example.test/dashboard",
			ResponseBody: body}
	}
	entries := Analyze([]models.Exchange{mk(secret),
		mk("whsec_anothersecretvalue456"), mk("alice,bob")})
	if len(entries) != 1 || len(entries[0].Identities) != 3 ||
		strings.Contains(strings.Join(entries[0].Identities, " ")+entries[0].Detail(), secret) ||
		strings.Contains(entries[0].Detail(), "alice,bob") {
		t.Fatalf("secret labels: %+v detail %q", entries, entries[0].Detail())
	}
	// Frame qualifiers reach the same window.open.
	for _, code := range []string{
		`frames.open("https://partner.example.net/x")`,
		`frames[0].open("https://partner.example.net/x")`,
		`window[0].open("https://partner.example.net/x")`,
		`top[0][1].open("https://partner.example.net/x")`,
		`parent.frames[0].open("https://partner.example.net/x")`,
		`const o = frames[0].open; o("https://partner.example.net/x")`,
		`const w = frames[0]; w.open("https://partner.example.net/x")`,
		`const {open: o} = frames[0]; o("https://partner.example.net/x")`,
	} {
		got := Analyze([]models.Exchange{page(
			"https://app.example.test/dashboard", "<script>"+code+"</script>")})
		if len(got) != 1 || got[0].Verdict != VerdictCrossOriginNoNoopener ||
			!got[0].Loud || got[0].Hits != 1 {
			t.Errorf("frame qualifier %q: %+v, want one loud cross-origin", code, got)
		}
	}
	// Positive controls: plain protected stays quiet.
	got := Analyze([]models.Exchange{page(
		"https://app.example.test/dashboard",
		`<script>window.open("https://partner.example.net/x","_blank","noopener")</script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictProtected || got[0].Loud {
		t.Fatalf("protected control: %+v", got)
	}
	for _, code := range []string{
		`foo.frames[0].open("https://partner.example.net/x")`,
		`myframes.open("https://partner.example.net/x")`,
		`foo[0].open("https://partner.example.net/x")`,
		`foo.opener.open("https://partner.example.net/x")`,
	} {
		got := Analyze([]models.Exchange{page(
			"https://app.example.test/dashboard", "<script>"+code+"</script>")})
		if len(got) != 0 {
			t.Errorf("lookalike %q: %+v, want none", code, got)
		}
	}
}
