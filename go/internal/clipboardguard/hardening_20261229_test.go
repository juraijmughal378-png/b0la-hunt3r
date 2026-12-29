package clipboardguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Alias-of-alias bindings: a variable bound to an existing
// clipboard/cookie/location alias is the same shape at its
// use sites, exactly as the first binding is.
func TestAliasChain20261229(t *testing.T) {
	cases := []struct {
		name, body, verdict, shape string
		loud                       bool
	}{
		{"clip chain cookie loud",
			`const cb = navigator.clipboard; const cb2 = cb; cb2.writeText(document.cookie);`,
			VerdictWriteSensitiveSource, "clipboard:writeText:cookie-source", true},
		{"cookie chain loud",
			`const c = document.cookie; const c2 = c; navigator.clipboard.writeText(c2);`,
			VerdictWriteSensitiveSource, "clipboard:writeText:cookie-source", true},
		{"nav chain read",
			`const nav = navigator; const nav2 = nav; nav2.clipboard.readText();`,
			VerdictRead, "clipboard:readText", false},
		{"location chain quiet",
			`const u = location.href; const u2 = u; navigator.clipboard.writeText(u2);`,
			VerdictWrite, "clipboard:writeText:location-source", false},
		{"bound method chain",
			`const wt = navigator.clipboard.writeText.bind(navigator.clipboard); const wt2 = wt; wt2(document.cookie);`,
			VerdictWriteSensitiveSource, "clipboard:writeText:cookie-source", true},
		{"method chain via call",
			`const wt = navigator.clipboard.writeText; const wt2 = wt; wt2.call(navigator.clipboard, document.cookie);`,
			VerdictWriteSensitiveSource, "clipboard:writeText:cookie-source", true},
		{"destructured then chained",
			`const {clipboard: cb} = navigator; const cb2 = cb; cb2.writeText(document.cookie);`,
			VerdictWriteSensitiveSource, "clipboard:writeText:cookie-source", true},
		{"three deep",
			`const cb = navigator.clipboard; const a = cb; const b = a; b.writeText(document.cookie);`,
			VerdictWriteSensitiveSource, "clipboard:writeText:cookie-source", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			entries := Analyze([]models.Exchange{
				page("https://app.example.test/share", c.body),
			})
			by := verdicts(entries)
			e, ok := by[c.verdict]
			if !ok || e.Loud != c.loud || len(e.Shapes) != 1 || e.Shapes[0] != c.shape {
				t.Fatalf("entries = %+v, want %s loud=%v shape %s", entries, c.verdict, c.loud, c.shape)
			}
		})
	}
}

// Positive controls: benign chained write stays quiet, a
// member continuation binds the member (not the clipboard),
// an unknown source binds nothing, and the direct known-bad
// shape is still loud.
func TestAliasChainControls20261229(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/share",
			`const cb = navigator.clipboard; const cb2 = cb; cb2.writeText(text);`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictWrite]; !ok || e.Loud {
		t.Fatalf("benign chained write: entries = %+v", entries)
	}
	if _, ok := by[VerdictWriteSensitiveSource]; ok {
		t.Fatalf("benign chained write went loud: %+v", entries)
	}

	for _, body := range []string{
		`const cb = navigator.clipboard; const n = cb.length; n.writeText(document.cookie);`,
		`const cb2 = somethingElse; cb2.writeText(document.cookie);`,
	} {
		if entries := Analyze([]models.Exchange{
			page("https://app.example.test/share", body),
		}); len(entries) != 0 {
			t.Fatalf("body %q: entries = %+v, want none", body, entries)
		}
	}

	entries = Analyze([]models.Exchange{
		page("https://app.example.test/share",
			`navigator.clipboard.writeText(document.cookie);`),
	})
	if e, ok := verdicts(entries)[VerdictWriteSensitiveSource]; !ok || !e.Loud {
		t.Fatalf("direct known-bad: entries = %+v", entries)
	}
}
