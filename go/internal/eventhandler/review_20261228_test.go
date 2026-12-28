package eventhandler

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: the Function constructor inside an
// inline handler compiles code like eval does.
func TestReviewFunctionConstructorHandler(t *testing.T) {
	for _, body := range []string{
		`<button onclick="new Function(x)()">a</button>`,
		`<button onclick="Function(x)()">a</button>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/home", body)})
		e, ok := verdicts(entries)[VerdictDangerousHandler]
		if !ok || !e.Loud {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
	// Positive control: an ordinary handler stays a quiet
	// inventory entry.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home", `<button onclick="save()">a</button>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictInlineHandlers || entries[0].Loud {
		t.Fatalf("control entries = %+v", entries)
	}
}
