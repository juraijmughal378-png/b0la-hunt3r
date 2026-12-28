package speculationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28c: script-data double escape. A
// <!--<script> sequence inside a JSON string puts the
// tokenizer in the double-escaped state, so the inner
// </script> only ends the double escape and the rules
// JSON after it is still the script's content. A plain
// first-</script> scan truncated the JSON to malformed
// and missed the cross-origin prerender a browser runs.
func TestReview20261228cDoubleEscapedRulesJudged(t *testing.T) {
	body := `<script type="speculationrules">` +
		`{"prerender":[{"urls":["https://evil.example.test/<!--<script></script>"]}]}` +
		`</script>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home", body),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginPrerender ||
		!entries[0].Loud {
		t.Fatalf("double-escaped rules not judged: %+v", entries)
	}
}

// Positive controls: without the <!-- escape the inner
// </script> really closes the element (the truncated
// JSON is malformed, nothing loud), and ordinary rules
// still judge loud.
func TestReview20261228cDoubleEscapeControls(t *testing.T) {
	body := `<script type="speculationrules">` +
		`{"prerender":[{"urls":["https://evil.example.test/<script></script>"]}]}` +
		`</script>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home", body),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictMalformed ||
		entries[0].Loud {
		t.Fatalf("unescaped inner close = %+v, want malformed quiet", entries)
	}

	entries = Analyze([]models.Exchange{
		page("https://app.example.test/home", review20261228Rules),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginPrerender ||
		!entries[0].Loud {
		t.Fatalf("ordinary rules not judged: %+v", entries)
	}
}
