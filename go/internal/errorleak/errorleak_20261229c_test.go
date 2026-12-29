package errorleak

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass (encoded JSON): a double-encoded
// error body escapes the quotes twice (relation
// \\\"users\\\" does not exist) — decoding twice, as the
// client of a JSON-in-JSON error does, yields the same
// quoted SQL shape the single-escape spelling already
// judges.
func TestErrorleak20261229cDoubleEscapedQuotes(t *testing.T) {
	for _, tc := range []struct{ body, category string }{
		{`{"detail":"relation \\\"users\\\" does not exist"}`, CategorySQLError},
		{`{"detail":"column \\\"email\\\" does not exist"}`, CategorySQLError},
		{`{"detail":"File \\\"/srv/app/main.py\\\", line 42, in handler"}`, CategoryStackTrace},
	} {
		e := only(t, Analyze([]models.Exchange{ex("http://lab/api/report", 500, tc.body)}))
		if e.Verdict != VerdictLeak || e.Categories[tc.category] == 0 {
			t.Errorf("body %s: entry=%+v, want leak with %s", tc.body, e, tc.category)
		}
	}
	// Positive control: the single-escaped spelling still flags.
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/api/report", 500, `{"detail":"relation \"users\" does not exist"}`),
	}))
	if e.Verdict != VerdictLeak || e.Categories[CategorySQLError] == 0 {
		t.Errorf("single-escape control: entry=%+v, want sql leak", e)
	}
	// Benign control: a double-escaped generic message stays generic.
	e = only(t, Analyze([]models.Exchange{
		ex("http://lab/api/report", 500, `{"detail":"something \\\"went wrong\\\", try again"}`),
	}))
	if e.Verdict != VerdictGeneric {
		t.Errorf("generic control: entry=%+v, want generic", e)
	}
}
