package historyguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b: a plain-assignment history alias
// (h = history, including the h = h2 = history chain)
// and a window alias (const w = window; w.history...,
// copied or not) reach the same History object; an
// abruptly-closed comment (<!-->) is complete; and
// attribute text carrying a stray ">" must not spin
// parseAttrs forever. A rebound alias and a real comment
// stay inert.
func TestReview20261229bAssignmentAndWindowAlias(t *testing.T) {
	verdictsOf := func(body string) map[string]int {
		out := map[string]int{}
		for _, e := range Analyze([]models.Exchange{page(
			"https://app.example.test/x", body)}) {
			out[e.Verdict] += e.Hits
		}
		return out
	}
	loud := []string{
		`<script>let h;h=history;h.pushState({},'','https://evil.example.test/')</script>`,
		`<script>let h,h2;h=h2=history;h2.pushState({},'','https://evil.example.test/')</script>`,
		`<script>const w=window;w.history.pushState({},'','https://evil.example.test/')</script>`,
		`<script>const w=window;const w2=w;w2.history.pushState({},'','https://evil.example.test/')</script>`,
		`<script>const w=window;const h=w.history;h.pushState({},'','https://evil.example.test/')</script>`,
		`<!--><script>history.pushState({},'','https://evil.example.test/')</script>`,
		`<script>history.pushState({},'','https://evil.example.test/')</script>`,
	}
	for _, body := range loud {
		if got := verdictsOf(body); got[VerdictCrossOriginURL] != 1 {
			t.Errorf("live shape %q: %v, want one cross-origin hit", body, got)
		}
	}
	inert := []string{
		`<script>let h;h=history;h=fake;h.pushState({},'','https://evil.example.test/')</script>`,
		`<script>const w=fake;w.history.pushState({},'','https://evil.example.test/')</script>`,
		`<script>const w=window;const p=w.pushState;p({},'','https://evil.example.test/')</script>`,
		`<!-- <script>history.pushState({},'','https://evil.example.test/')</script> -->`,
	}
	for _, body := range inert {
		if got := verdictsOf(body); len(got) != 0 {
			t.Errorf("inert shape flagged %q: %v", body, got)
		}
	}
}

func TestReview20261229bStrayAttrAngleTerminates(t *testing.T) {
	body := `<div a=b"c>d" onclick="history.pushState({},'','https://evil.example.test/')">x</div>`
	got := Analyze([]models.Exchange{page("https://app.example.test/x", body)})
	found := false
	for _, e := range got {
		if e.Verdict == VerdictCrossOriginURL && e.Loud {
			found = true
		}
	}
	if !found {
		t.Fatalf("stray > in attribute text: got %+v want the handler inventoried loud", got)
	}
}
