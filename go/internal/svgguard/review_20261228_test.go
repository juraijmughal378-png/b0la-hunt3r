package svgguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a javascript: href was loud on ANY
// element inside SVG, but only <a> (and HTML <area> in a
// foreignObject) navigates. On <use>, <image>, <mpath>,
// <animate>, <feImage> and friends href is a resource or
// target reference a browser never runs as script, so
// those blocks were false-positive loud (and never
// counted clean), with a Detail claiming a click runs it.
func TestReview28JavaScriptHrefOnlyLinks(t *testing.T) {
	review28 := func(body string) []Entry {
		return Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/x", ResponseBody: body,
		}})
	}
	got := review28(`<svg><use href="javascript:alert(1)"/>` +
		`<image href="javascript:alert(2)"/>` +
		`<animate href="javascript:alert(3)"/>` +
		`<filter><feImage href="javascript:alert(4)"/></filter>` +
		`<path><animateMotion><mpath href="javascript:alert(5)"/>` +
		`</animateMotion></path></svg>`)
	if len(got) != 1 || got[0].Verdict != VerdictCleanSVG || got[0].Loud {
		t.Errorf("non-link javascript hrefs: %+v, want one clean entry", got)
	}
	// Positive controls: a real link stays loud, in SVG
	// and as HTML inside a foreignObject; a script
	// element stays loud as script (not also as a link).
	for name, body := range map[string]string{
		"svg a":        `<svg><a href="javascript:alert(1)"><circle r="1"/></a></svg>`,
		"svg a xlink":  `<svg><a xlink:href="javascript:alert(1)"><circle r="1"/></a></svg>`,
		"foreign a":    `<svg><foreignObject><a href="javascript:alert(1)">x</a></foreignObject></svg>`,
		"foreign area": `<svg><foreignObject><map><area href="javascript:alert(1)"/></map></foreignObject></svg>`,
		"animate retarget": `<svg><a href="https://app.example.test/">` +
			`<animate attributeName="href" values="javascript:alert(1)"/></a></svg>`,
	} {
		got := review28(body)
		found := false
		for _, e := range got {
			if e.Verdict == VerdictJavaScriptHref && e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: %+v, want loud javascript-href", name, got)
		}
	}
	got = review28(`<svg><script href="javascript:alert(1)"></script></svg>`)
	if len(got) != 1 || got[0].Verdict != VerdictScriptInSVG || !got[0].Loud {
		t.Errorf("script href: %+v, want only loud script entry", got)
	}
	got = review28(`<svg><circle r="1"/></svg>`)
	if len(got) != 1 || got[0].Verdict != VerdictCleanSVG || got[0].Loud {
		t.Errorf("quiet control broken: %+v", got)
	}
}
