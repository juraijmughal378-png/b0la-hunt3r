package fieldvis

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 (second pass): arrays are traversed
// under the same field prefix, but each array wrapper
// consumed a level of the field-depth cap. A sensitive
// field at an ordinary path depth therefore vanished
// when its value sat in a grouped (nested) array, while
// the same field in a single array or a plain object
// flagged.
func TestReviewNestedArrayDoesNotEatFieldDepth(t *testing.T) {
	nested := `{"data":{"account":{"user":{"groups":[[{"id":1,"token":"x"}]]}}}}`
	tmpl := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/account", 200, nested),
	}))
	if tmpl.Verdict != VerdictSensitive ||
		len(tmpl.SensitiveFields) != 1 ||
		tmpl.SensitiveFields[0] != "data.account.user.groups.token" {
		t.Errorf("nested-array token: verdict=%s sensitive=%v fields=%v, "+
			"want sensitive data.account.user.groups.token",
			tmpl.Verdict, tmpl.SensitiveFields, tmpl.FieldsByID)
	}
	// Positive controls: the same field in a single array
	// flags (as before), an ordinary field in a nested
	// array records without flagging, and a sensitive
	// field buried past the object-depth cap still does
	// not record — the cap itself is unchanged.
	single := `{"data":{"account":{"user":{"groups":[{"id":1,"token":"x"}]}}}}`
	tmpl = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/account", 200, single),
	}))
	if tmpl.Verdict != VerdictSensitive {
		t.Errorf("single-array token verdict = %s, want sensitive", tmpl.Verdict)
	}
	ordinary := `{"data":{"account":{"user":{"groups":[[{"id":1,"name":"a"}]]}}}}`
	tmpl = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/account", 200, ordinary),
	}))
	if tmpl.Verdict != VerdictUniform ||
		!strings.Contains(strings.Join(tmpl.FieldsByID["alice"], ","),
			"data.account.user.groups.name") {
		t.Errorf("nested-array ordinary field: verdict=%s fields=%v, "+
			"want uniform with the field recorded",
			tmpl.Verdict, tmpl.FieldsByID)
	}
	deep := `{"a":{"b":{"c":{"d":{"e":{"f":{"token":"x"}}}}}}}`
	tmpl = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/account", 200, deep),
	}))
	if tmpl.Verdict != VerdictUniform {
		t.Errorf("beyond-cap object verdict = %s, want uniform (cap unchanged)",
			tmpl.Verdict)
	}
}
