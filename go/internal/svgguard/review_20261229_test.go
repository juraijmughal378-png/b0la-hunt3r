package svgguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane T: a javascript: form action /
// formaction inside <foreignObject> is real HTML: on
// submit it runs script in the serving origin, exactly
// like a javascript: link href. Only the href spelling
// was judged, so the form spelling inventoried as a
// quiet foreignObject (and the block never counted
// loud).
func TestReview20261229JavaScriptFormActionInForeignObject(t *testing.T) {
	for _, body := range []string{
		`<svg><foreignObject><form action="javascript:alert(1)"><input type="submit"></form></foreignObject></svg>`,
		`<svg><foreignObject><form><button formaction=" JaVaScRiPt:alert(1)">go</button></form></foreignObject></svg>`,
		`<svg><foreignObject><form><input type="image" formaction="java&#115;cript:alert(1)"></form></foreignObject></svg>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/avatar", body),
		})
		e, ok := verdicts(entries)[VerdictJavaScriptHref]
		if !ok || !e.Loud || e.Hits != 1 {
			t.Fatalf("body %q: entries = %+v, want one loud javascript target", body, entries)
		}
	}
	// Positive controls: an https form action is the
	// legitimate shape and stays quiet (foreignObject
	// inventory only, no loud entry); a formaction on a
	// div is inert markup; and a form in pure SVG
	// content (no foreignObject) is a foreign element,
	// not an HTML form, so it stays clean.
	for _, body := range []string{
		`<svg><foreignObject><form action="https://app.example.test/submit"><input type="submit"></form></foreignObject></svg>`,
		`<svg><foreignObject><div formaction="javascript:alert(1)">x</div></foreignObject></svg>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/avatar", body),
		})
		for _, e := range entries {
			if e.Loud {
				t.Fatalf("body %q: loud entry %+v, want quiet only", body, e)
			}
		}
		if _, ok := verdicts(entries)[VerdictForeignObject]; !ok {
			t.Fatalf("body %q: entries = %+v, want foreignObject inventory", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/avatar",
			`<svg><form action="javascript:alert(1)"><circle r="1"/></form></svg>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG {
		t.Fatalf("pure-SVG form entries = %+v, want one clean SVG", entries)
	}
	// Legitimate case still works: a javascript: link
	// href inside the same foreignObject stays loud.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/avatar",
			`<svg><foreignObject><a href="javascript:alert(1)">x</a></foreignObject></svg>`),
	})
	if e, ok := verdicts(entries)[VerdictJavaScriptHref]; !ok || !e.Loud {
		t.Fatalf("link href entries = %+v, want loud javascript href", entries)
	}
}
