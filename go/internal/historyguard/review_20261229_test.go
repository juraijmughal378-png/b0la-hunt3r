package historyguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: frame qualifiers reach the same
// History object as top/parent (windowopenguard learned
// this 2026-12-28b), but frames[0].history.pushState and
// friends inventoried nothing. A member-glued receiver
// and a dynamic frame index stay inert.
func TestReview20261229FrameHistoryShapes(t *testing.T) {
	verdictsOf := func(code string) map[string]int {
		out := map[string]int{}
		for _, e := range Analyze([]models.Exchange{page(
			"https://app.example.test/x", "<script>"+code+"</script>")}) {
			out[e.Verdict] += e.Hits
		}
		return out
	}
	loud := []string{
		`frames[0].history.pushState({},'','https://evil.example.test/')`,
		`window[0].history.replaceState({},'','https://evil.example.test/')`,
		`frames.history.pushState({},'','https://evil.example.test/')`,
		`window.frames[1].history.pushState({},'','https://evil.example.test/')`,
		`const h=frames[0].history; h.pushState({},'','https://evil.example.test/')`,
		`const p=frames[0].history.pushState; p({},'','https://evil.example.test/')`,
		// Positive control: the direct call stays loud.
		`history.pushState({},'','https://evil.example.test/')`,
	}
	for _, code := range loud {
		if got := verdictsOf(code); got[VerdictCrossOriginURL] != 1 {
			t.Errorf("frame history %q: %v, want one cross-origin hit", code, got)
		}
	}
	// A same-origin URL through a frame still classifies
	// quiet, not loud.
	if got := verdictsOf(`frames[0].history.pushState({},'','/ok')`); got[VerdictSameOriginURL] != 1 || got[VerdictCrossOriginURL] != 0 {
		t.Errorf("same-origin frame history: %v", got)
	}
	inert := []string{
		`foo.frames[0].history.pushState({},'','https://evil.example.test/')`,
		`frames[x].history.pushState({},'','https://evil.example.test/')`,
		`xframes[0].history.pushState({},'','https://evil.example.test/')`,
	}
	for _, code := range inert {
		if got := verdictsOf(code); len(got) != 0 {
			t.Errorf("inert shape flagged %q: %v", code, got)
		}
	}
}
