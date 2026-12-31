package eventhandler

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave3 lane D (2026-12-31): $-carrying alias names in
// a handler body. The alias file is shared with domsink
// (package line aside); the per-name patterns were
// `\b` + name + `\b` unquoted, so a $ in the name acted
// as an end anchor and the alias was never judged.
func TestLaneDWave3DollarAlias(t *testing.T) {
	for _, code := range []string{
		`const $e=eval;$e(x)`,
		`const e$=eval;e$(x)`,
		`const e$v=eval;e$v(x)`,
		`const $$=Function;$$(x)()`,
	} {
		body := `<button onclick="` + code + `">a</button>`
		got := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)})
		if len(got) != 1 || got[0].Verdict != VerdictDangerousHandler || !got[0].Loud {
			t.Errorf("$-alias spelling %q not loud: %+v", code, got)
		}
	}
	for _, code := range []string{
		`let $e=eval;$e=save;$e(x)`,
		`const $e=save;$e(x)`,
		`const $e=eval;$extra(x)`,
	} {
		body := `<button onclick="` + code + `">a</button>`
		got := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)})
		if len(got) != 1 || got[0].Verdict != VerdictInlineHandlers || got[0].Loud {
			t.Errorf("benign $-control %q not quiet: %+v", code, got)
		}
	}
}
