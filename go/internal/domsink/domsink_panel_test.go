package domsink

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Panel review 2026-12-13 (Gemini): javascript: URIs in
// link/frame attributes are a script-execution shape.
func TestJavaScriptURILoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/page",
			ResponseBody: `<a href="javascript:doThing()">x</a>`},
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictJavaScriptURI || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}
