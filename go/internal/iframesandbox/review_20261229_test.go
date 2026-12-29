package iframesandbox

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: <font color/face/size> is a foreign-content
// breakout element and SVG desc/title are HTML
// integration points, so iframes there are live; a
// javascript: iframe inherits the embedding origin and
// runs script in it when unsandboxed.
func TestReview20261229BreakoutIntegrationAndJavascriptSrc(t *testing.T) {
	const home = "https://app.example.test/home"
	for _, body := range []string{
		`<svg><font color="red"><iframe src="https://widget.example.test/x"></iframe>`,
		`<svg><font face="x"><iframe src="https://widget.example.test/x"></iframe>`,
		`<svg><desc><iframe src="https://widget.example.test/x"></iframe></desc></svg>`,
		`<svg><title><iframe src="https://widget.example.test/x"></iframe></title></svg>`,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictCrossOriginUnsandboxed]; !ok || !e.Loud {
			t.Errorf("live iframe %q not judged: %+v", body, entries)
		}
	}
	for _, body := range []string{
		`<iframe src="javascript:alert(1)"></iframe>`,
		`<iframe src="java&#115;cript:alert(1)"></iframe>`,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		loud := false
		for _, e := range entries {
			loud = loud || e.Loud
		}
		if !loud {
			t.Errorf("javascript: iframe %q not loud: %+v", body, entries)
		}
	}
	// Controls: plain <font> and plain foreign iframe
	// stay inert, sandboxed javascript: and about:blank
	// stay quiet, ordinary cross-origin still loud.
	for _, body := range []string{
		`<svg><font><iframe src="https://widget.example.test/x"></iframe>`,
		`<svg><iframe src="https://widget.example.test/x"></iframe></svg>`,
	} {
		if entries := Analyze([]models.Exchange{page(home, body)}); len(entries) != 0 {
			t.Errorf("inert iframe %q judged: %+v", body, entries)
		}
	}
	for _, body := range []string{
		`<iframe src="javascript:alert(1)" sandbox=""></iframe>`,
		`<iframe src="about:blank"></iframe>`,
	} {
		for _, e := range Analyze([]models.Exchange{page(home, body)}) {
			if e.Loud {
				t.Errorf("quiet iframe %q loud: %+v", body, e)
			}
		}
	}
	entries := Analyze([]models.Exchange{page(home,
		`<iframe src="https://widget.example.test/x"></iframe>`)})
	if e, ok := verdicts(entries)[VerdictCrossOriginUnsandboxed]; !ok || !e.Loud {
		t.Errorf("ordinary cross-origin iframe: %+v", entries)
	}
}
