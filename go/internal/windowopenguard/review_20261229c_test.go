package windowopenguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29c: <script:foo> is an unknown element
// (the tag name runs to whitespace, "/" or ">"), so its
// text is not script data. A real nested script and an
// on* handler on the unknown element still run.
func TestReview20261229cTagNameContinuation(t *testing.T) {
	code := `window.open("https://partner.example.net/x")`
	for _, body := range []string{
		`<script:foo>` + code + `</script:foo>`,
		`<script.foo>` + code + `</script.foo>`,
	} {
		if got := Analyze([]models.Exchange{page("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("unknown element flagged %q: %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>` + code + `</script>`,
		`<script:foo><script>` + code + `</script></script:foo>`,
		`<script:foo onclick='` + code + `'>x</script:foo>`,
	} {
		got := Analyze([]models.Exchange{page("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictCrossOriginNoNoopener || !got[0].Loud {
			t.Errorf("control %q: got %+v want loud cross-origin", body, got)
		}
	}
}
