package passwordpolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const review26WeakForm = `<form action="/signup"><input type="password" name="p"></form>`

// 2026-12-26 wave-6: secret labels/methods must not print,
// origins must not pool, disguised form cues/autocomplete
// judge like plain spellings, confirm fields do not
// inflate hits, and a no-op pattern is no constraint.
func TestReview20261226LeaksPoolingDisguises(t *testing.T) {
	out := Analyze([]models.Exchange{covExchange(
		"ghp_hunter2secretvalue", "GET", 200,
		"https://app.example.test/signup", review26WeakForm)})
	if len(out) == 0 || strings.Contains(out[0].Detail(), "hunter2") {
		t.Fatalf("secret label leaked: %+v", out)
	}
	out = Analyze([]models.Exchange{covExchange(
		"alice", "ghp_hunter2secretvalue", 200,
		"https://app.example.test/signup", review26WeakForm)})
	if len(out) == 0 || strings.Contains(out[0].Detail(), "hunter2") ||
		strings.Contains(out[0].Method, "hunter2") {
		t.Fatalf("secret method leaked: %+v", out)
	}
	e := Entry{Template: "/signup/password=hunter2secret", Method: "ghp_hunter2secret",
		Verdict: VerdictNoMinlength, Loud: true,
		Identities: []string{"ghp_hunter2secret"}, Hits: -3,
		Statuses: []int{200, 200}, Shapes: []string{"signup=hunter2secret"}}
	if d := e.Detail(); strings.Contains(d, "hunter2") || strings.Contains(d, "-3") {
		t.Fatalf("hand-built detail leaked/inflated: %q", d)
	}
	// Same path on two origins is two entries, hits not pooled.
	out = Analyze([]models.Exchange{
		covExchange("alice", "GET", 200, "https://a.example.test/signup", review26WeakForm),
		covExchange("alice", "GET", 200, "https://b.example.test/signup", review26WeakForm),
	})
	loud := 0
	for _, entry := range out {
		if entry.Verdict == VerdictNoMinlength {
			loud++
			if entry.Hits != 1 {
				t.Fatalf("origins pooled hits: %+v", out)
			}
		}
	}
	if loud != 2 {
		t.Fatalf("origins pooled into one entry: %+v", out)
	}
	// Fullwidth form cue text still names the flow.
	out = Analyze([]models.Exchange{covExchange("alice", "GET", 200,
		"https://app.example.test/account",
		`<form action="/account">ｓｉｇｎ ｕｐ<input type="password" name="p"></form>`)})
	if _, ok := verdicts(out)[VerdictNoMinlength]; !ok {
		t.Fatalf("fullwidth signup cue evaded: %+v", out)
	}
	// Fullwidth autocomplete token still declares new-password.
	out = Analyze([]models.Exchange{covExchange("alice", "GET", 200,
		"https://app.example.test/signup",
		`<form action="/signup"><input type="password" minlength="14" autocomplete="ｎｅｗ-ｐａｓｓｗｏｒｄ"></form>`)})
	by := verdicts(out)
	if _, ok := by[VerdictStrongShape]; !ok {
		t.Fatalf("fullwidth autocomplete evaded: %+v", out)
	}
	if _, ok := by[VerdictNoNewPasswordAutocomplete]; ok {
		t.Fatalf("fullwidth autocomplete fabricated quiet verdict: %+v", out)
	}
	// Password + confirm in one exchange = one hit.
	out = Analyze([]models.Exchange{covExchange("alice", "GET", 200,
		"https://app.example.test/signup",
		`<form action="/signup"><input type="password" name="p"><input type="password" name="c"></form>`)})
	if e, ok := verdicts(out)[VerdictNoMinlength]; !ok || e.Hits != 1 {
		t.Fatalf("confirm field inflated hits: %+v", out)
	}
	// No-op pattern is not a constraint.
	out = Analyze([]models.Exchange{covExchange("alice", "GET", 200,
		"https://app.example.test/signup",
		`<form action="/signup"><input type="password" pattern=".*" autocomplete="new-password"></form>`)})
	by = verdicts(out)
	if _, ok := by[VerdictNoMinlength]; !ok {
		t.Fatalf("no-op pattern suppressed loud: %+v", out)
	}
	if _, ok := by[VerdictStrongShape]; ok {
		t.Fatalf("no-op pattern fabricated strong shape: %+v", out)
	}
	// Positive controls: plain weak + real pattern.
	out = Analyze([]models.Exchange{covExchange("alice", "GET", 200,
		"https://app.example.test/signup", review26WeakForm)})
	if e, ok := verdicts(out)[VerdictNoMinlength]; !ok || e.Hits != 1 {
		t.Fatalf("plain control broke: %+v", out)
	}
	out = Analyze([]models.Exchange{covExchange("alice", "GET", 200,
		"https://app.example.test/signup",
		`<form action="/signup"><input type="password" pattern=".{12,}" autocomplete="new-password"></form>`)})
	if _, ok := verdicts(out)[VerdictStrongShape]; !ok {
		t.Fatalf("real pattern control broke: %+v", out)
	}
}
