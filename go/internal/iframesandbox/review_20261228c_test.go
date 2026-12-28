package iframesandbox

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Third-pass audit 2026-12-28: an iframe inside
// SVG/MathML foreign content is not an HTML iframe and
// loads nothing, while one inside a foreignObject or
// annotation-xml integration point is live.

func reviewCVerdicts(pageURL, body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{page(pageURL, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestReview20261228CForeignContent(t *testing.T) {
	const home = "https://app.example.test/home"
	if got := reviewCVerdicts(home,
		`<iframe src="https://widget.example.test/x"></iframe>`); got[VerdictCrossOriginUnsandboxed] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	for _, body := range []string{
		`<svg><iframe src="https://widget.example.test/x"></iframe></svg>`,
		`<math><iframe src="https://widget.example.test/x"></iframe></math>`,
		`<svg><g><iframe src="https://widget.example.test/x"></iframe></g></svg>`,
	} {
		if got := reviewCVerdicts(home, body); len(got) != 0 {
			t.Errorf("foreign-content iframe flagged %q: %v", body, got)
		}
	}
	// Integration points and content after the foreign
	// element are live HTML again.
	for _, body := range []string{
		`<svg><foreignObject><iframe src="https://widget.example.test/x"></iframe></foreignObject></svg>`,
		`<svg><p>x</p></svg><iframe src="https://widget.example.test/x"></iframe>`,
		`<math><annotation-xml encoding="text/html"><iframe src="https://widget.example.test/x"></iframe></annotation-xml></math>`,
	} {
		if got := reviewCVerdicts(home, body); got[VerdictCrossOriginUnsandboxed] != 1 {
			t.Errorf("live iframe %q: %v", body, got)
		}
	}
}
