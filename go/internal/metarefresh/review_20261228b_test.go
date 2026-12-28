package metarefresh

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b wave AZ: a refresh target carrying
// userinfo credentials puts a password in the URL even
// when host and scheme look clean; value never prints.
func TestReview20261228bCredentialTarget(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="5; url=https://alice:plainpw9@app.example.test/next">`),
	})
	e, ok := verdicts(entries)[VerdictCredentialTarget]
	if !ok || !e.Loud {
		t.Fatalf("credential target not loud: %+v", entries)
	}
	if strings.Contains(e.Detail(), "plainpw9") {
		t.Fatalf("credential leaked: %s", e.Detail())
	}
	// Positive control: clean same-origin refresh stays
	// quiet; cross-origin stays loud.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="5; url=/next">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginTarget {
		t.Fatalf("clean refresh changed: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="5; url=https://evil.example.test/land">`),
	})
	if _, ok := verdicts(entries)[VerdictCrossOriginTarget]; !ok {
		t.Fatalf("positive control lost: %+v", entries)
	}
}
