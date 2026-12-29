package documentdomain

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass: a handler token inside
// <select>/<frameset> never becomes an element; a
// script inside <select> still runs.
func TestReview20261229bHandlerInSelectFramesetInert(t *testing.T) {
	const home = "https://app.example.test/home"
	for _, body := range []string{
		`<select><div onclick="document.domain='example.test'"></select>`,
		`<frameset><div onclick="document.domain='example.test'"></frameset>`,
	} {
		if entries := Analyze([]models.Exchange{page(home, body)}); len(entries) != 0 {
			t.Errorf("inert handler %q judged: %+v", body, entries)
		}
	}
	for _, body := range []string{
		`<select><script>document.domain="example.test"</script></select>`,
		`<script>document.domain="example.test"</script>`,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictAssignment]; !ok || !e.Loud {
			t.Errorf("live assignment %q: %+v", body, entries)
		}
	}
}
