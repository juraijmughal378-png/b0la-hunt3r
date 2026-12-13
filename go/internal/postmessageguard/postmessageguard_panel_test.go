package postmessageguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Panel review 2026-12-13 (Gemini): JSON.parse of
// unchecked message data is the sink shape.
func TestListenerJSONParseNoOriginCheck(t *testing.T) {
	body := `<script>window.addEventListener('message', e => { const d = JSON.parse(e.data); handle(d); });</script>`
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/embed", ResponseBody: body},
	})
	found := false
	for _, e := range entries {
		if e.Verdict == VerdictListenerJSONParse && e.Loud {
			found = true
		}
	}
	if !found {
		t.Fatalf("entries = %+v", entries)
	}
}
