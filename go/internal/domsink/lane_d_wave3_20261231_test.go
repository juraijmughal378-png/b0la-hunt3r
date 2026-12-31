package domsink

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave3 lane D (2026-12-31): $-carrying alias names.
// $ is a legal JS identifier character and the alias
// capture accepts it, but the per-name patterns were
// built as `\b` + name + `\b` with the name unquoted:
// the $ acted as an end anchor and \b never fires
// beside a $, so a $-alias of eval was silently never
// rewritten or judged. The patterns now go through
// regexp.QuoteMeta with an explicit boundary, and are
// compiled through regexcache.
func TestLaneDWave3DollarAlias(t *testing.T) {
	for _, body := range []string{
		`<script>const $e=eval;$e(x)</script>`,
		`<script>const e$=eval;e$(x)</script>`,
		`<script>const e$v=eval;e$v(x)</script>`,
		`<script>const $$=Function;$$(x)()</script>`,
		`<script>const $w=window;$w.eval(x)</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if e, ok := verdicts(entries)[VerdictEvalFamily]; !ok || !e.Loud {
			t.Errorf("$-alias spelling %q not loud: %+v", body, entries)
		}
	}
	// Controls: a reassigned $-alias, a benign $-alias,
	// and a longer identifier merely containing the
	// alias name stay quiet.
	for _, body := range []string{
		`<script>let $e=eval;$e=save;$e(x)</script>`,
		`<script>const $e=save;$e(x)</script>`,
		`<script>const $e=eval;$extra(x)</script>`,
		`<script>const e=eval;extra(x)</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		for _, e := range entries {
			if e.Loud {
				t.Errorf("benign $-control %q loud: %+v", body, entries)
			}
		}
	}
}
