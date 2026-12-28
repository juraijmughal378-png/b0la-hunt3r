package svgguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: an <animate>/<set> retargets the
// href of its target element — its parent, unless its
// own href names a target. The 2026-12-28 pass gated a
// javascript: href to links, but the animate path fired
// on any parent: retargeting a <circle>/<use>/<g> href
// to javascript: navigates nothing and runs nothing, so
// those blocks were false-positive loud, never clean.
func TestReview20261228bAnimateParentMustBeLink(t *testing.T) {
	mk := func(body string) []Entry {
		return Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/x", ResponseBody: body,
		}})
	}
	anim := `<animate attributeName="href" values="javascript:alert(1)"/>`
	for name, body := range map[string]string{
		"circle parent": `<svg><circle r="1">` + anim + `</circle></svg>`,
		"use parent":    `<svg><use href="#x">` + anim + `</use></svg>`,
		"image parent":  `<svg><image href="x.png">` + anim + `</image></svg>`,
		"set on use": `<svg><use href="#x">` +
			`<set attributeName="href" to="javascript:alert(1)"/></use></svg>`,
		"g inside a": `<svg><a href="https://app.example.test/"><g>` +
			anim + `</g></a></svg>`,
		"after a closes": `<svg><a href="https://app.example.test/"></a>` +
			anim + `</svg>`,
		"svg parent": `<svg>` + anim + `</svg>`,
	} {
		got := mk(body)
		if len(got) != 1 || got[0].Verdict != VerdictCleanSVG || got[0].Loud {
			t.Errorf("%s: %+v, want one clean entry", name, got)
		}
	}
	// Positive controls: a link parent stays loud (also
	// unclosed, after a script sibling, and after a
	// self-closing sibling), and an animate naming its
	// target by fragment href stays loud wherever it sits.
	for name, body := range map[string]string{
		"a parent": `<svg><a href="https://app.example.test/">` + anim + `</a></svg>`,
		"a set": `<svg><a><set attributeName="xlink:href" ` +
			`to="javascript:alert(1)"/></a></svg>`,
		"unclosed a": `<svg><a href="https://app.example.test/">` + anim + `</svg>`,
		"script sibling": `<svg><a href="https://app.example.test/">` +
			`<script>1</script>` + anim + `</a></svg>`,
		"self-closing sibling": `<svg><a href="https://app.example.test/">` +
			`<circle r="1"/>` + anim + `</a></svg>`,
		"fragment target": `<svg><a id="l" href="https://app.example.test/"/>` +
			`<animate attributeName="href" href="#l" values="javascript:alert(1)"/></svg>`,
		"xlink fragment target": `<svg><circle r="1">` +
			`<animate attributeName="href" xlink:href="#l" values="javascript:alert(1)"/>` +
			`</circle></svg>`,
	} {
		got := mk(body)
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
	// Quiet and loud controls unchanged.
	got := mk(`<svg><circle r="1"/></svg>`)
	if len(got) != 1 || got[0].Verdict != VerdictCleanSVG || got[0].Loud {
		t.Errorf("quiet control: %+v", got)
	}
	got = mk(`<svg><a href="javascript:alert(1)"><circle r="1"/></a></svg>`)
	if len(got) != 1 || got[0].Verdict != VerdictJavaScriptHref || !got[0].Loud {
		t.Errorf("loud control: %+v", got)
	}
}
