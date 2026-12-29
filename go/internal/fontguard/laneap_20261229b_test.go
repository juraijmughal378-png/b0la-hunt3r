package fontguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AP second pass (2026-12-29): duplicate
// font-display descriptors in one @font-face block
// cascade like declarations — the last valid keyword
// wins — while duplicate HTML attributes keep the
// first. (Duplicate src declarations keep the settled
// inventory behaviour: every declared source is
// judged, the old IE pattern included.)
func TestLaneAP20261229bDuplicateDescriptors(t *testing.T) {
	face := func(inner string) []Entry {
		return Analyze([]models.Exchange{page(
			"https://app.example.test/app",
			`<style>@font-face{font-family:X;`+inner+`}</style>`)})
	}
	// font-display: the last valid keyword wins; an
	// invalid later value is dropped, not applied.
	for inner, want := range map[string]string{
		`src:url(/f.woff2);font-display:swap;font-display:block`: "display-block",
		`src:url(/f.woff2);font-display:bogus;font-display:swap`: "display-swap",
		`src:url(/f.woff2);font-display:swap;font-display:bogus`: "display-swap",
		`src:url(/f.woff2);font-display:bogus`:                   "display-other",
	} {
		got := face(inner)
		if len(got) != 1 || len(got[0].Shapes) != 1 ||
			got[0].Shapes[0] != "src:relative:same-origin:no-format:"+want {
			t.Errorf("font-display cascade %q: %+v, want shape ending %s",
				inner, got, want)
		}
	}
	// Duplicate HTML attributes keep the first: a
	// text/plain style type is not rescued by a glued
	// second type, and the reverse order applies.
	httpFace := `@font-face{font-family:X;` +
		`src:url(http://cdn.example.test/f.woff2);font-display:swap}`
	got := Analyze([]models.Exchange{page(
		"https://app.example.test/app",
		`<style type="text/plain"type="text/css">`+httpFace+`</style>`)})
	if len(got) != 0 {
		t.Errorf("duplicate style type, plain first: %+v", got)
	}
	got = Analyze([]models.Exchange{page(
		"https://app.example.test/app",
		`<style type="text/css"type="text/plain">`+httpFace+`</style>`)})
	if by := verdicts(got); by[VerdictHTTPFont].Hits != 1 {
		t.Errorf("duplicate style type, css first: %+v", got)
	}
	// Script-data double escape: the style element is
	// script text until the real </script>.
	got = Analyze([]models.Exchange{page(
		"https://app.example.test/app",
		`<script><!--<script></script><style>`+httpFace+
			`</style>--></script>`)})
	if len(got) != 0 {
		t.Errorf("double-escaped script style flagged: %+v", got)
	}
}
