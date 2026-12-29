package errorleak

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass (encoding): inside a JSON error body
// the quotes of a quoted leak shape arrive backslash-escaped
// (relation \"users\" does not exist) — that is the canonical
// spelling a client decodes, exactly like the \/ escape
// already unfolded, so the SQL/file shapes must still match.
func TestErrorleak20261229bJSONEscapedQuotes(t *testing.T) {
	for _, tc := range []struct{ body, category string }{
		{`{"detail":"relation \"users\" does not exist"}`, CategorySQLError},
		{`{"detail":"column \"email\" does not exist"}`, CategorySQLError},
		{`{"detail":"File \"/srv/app/main.py\", line 42, in handler"}`, CategoryStackTrace},
	} {
		e := only(t, Analyze([]models.Exchange{ex("http://lab/api/report", 500, tc.body)}))
		if e.Verdict != VerdictLeak || e.Categories[tc.category] != 1 {
			t.Errorf("body %q: entry=%+v, want %s leak", tc.body, e, tc.category)
		}
	}
	// Positive control: the plain-text spelling still flags.
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/api/report", 500, `relation "users" does not exist`),
	}))
	if e.Categories[CategorySQLError] != 1 {
		t.Errorf("control: entry=%+v, want sql_error", e)
	}
	// Benign control: a generic JSON error stays generic.
	e = only(t, Analyze([]models.Exchange{
		ex("http://lab/api/report", 500, `{"detail":"something \"went\" wrong"}`),
	}))
	if e.Verdict != VerdictGeneric || len(e.Categories) != 0 {
		t.Errorf("generic control: entry=%+v, want generic", e)
	}
}
