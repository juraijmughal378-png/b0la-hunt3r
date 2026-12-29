package svgguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AO second pass: href and xlink:href on
// one link are duplicate spellings of the same target,
// and the plain href wins when both are present (SVG2),
// whatever their order. Judging the shadowed xlink:href
// as well dressed a plain https link as a javascript:
// target.
func TestReview20261229bHrefPrecedenceOverXlinkDuplicate(t *testing.T) {
	for _, body := range []string{
		`<svg><a href="https://app.example.test/x" xlink:href="javascript:alert(1)"><circle r="1"/></a></svg>`,
		`<svg><a xlink:href="javascript:alert(1)" href="https://app.example.test/x"><circle r="1"/></a></svg>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/avatar", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG ||
			entries[0].Loud {
			t.Fatalf("body %q: entries = %+v, want one clean SVG (href wins over xlink:href)", body, entries)
		}
	}
	// Positive controls: a javascript: plain href stays
	// loud even beside an https xlink:href, a lone
	// xlink:href javascript: target stays loud, and a
	// lone https href stays clean.
	for _, body := range []string{
		`<svg><a href="javascript:alert(1)" xlink:href="https://app.example.test/x"><circle r="1"/></a></svg>`,
		`<svg><a xlink:href="javascript:alert(1)"><circle r="1"/></a></svg>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/avatar", body),
		})
		if e, ok := verdicts(entries)[VerdictJavaScriptHref]; !ok ||
			!e.Loud || e.Hits != 1 {
			t.Fatalf("body %q: entries = %+v, want one loud javascript href", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/avatar",
			`<svg><a href="https://app.example.test/x"><circle r="1"/></a></svg>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG {
		t.Fatalf("plain https href entries = %+v, want one clean SVG", entries)
	}
}
