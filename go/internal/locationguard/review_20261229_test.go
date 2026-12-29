package locationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 adversarial pass: optional chaining, bracket
// members spelled by literal concatenation, a target built
// by literal concatenation, and a parenthesised literal
// target are the same navigation as the plain form. A
// dynamic concatenation operand, a comparison, and a
// foreign foo.location stay quiet.
func review20261229Verdicts(body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{page("https://app.example.test/go", body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestReview20261229LiveShapes(t *testing.T) {
	if got := review20261229Verdicts(`<script>location.assign("javascript:x")</script>`); got[VerdictScriptScheme] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	for name, body := range map[string]string{
		"optional receiver": `<script>location?.assign("javascript:x")</script>`,
		"optional prefix":   `<script>window?.location?.href="javascript:x"</script>`,
		"optional call":     `<script>location.assign?.("javascript:x")</script>`,
		"bracket concat":    `<script>location['ass'+'ign']("javascript:x")</script>`,
		"bracket href":      `<script>location["hre"+"f"]="javascript:x"</script>`,
		"concat target":     `<script>location.assign("java"+"script:x")</script>`,
		"paren target":      `<script>location.href=("javascript:x")</script>`,
		"paren concat":      `<script>location.assign(("java"+"script:x"))</script>`,
	} {
		if got := review20261229Verdicts(body); got[VerdictScriptScheme] != 1 {
			t.Errorf("%s missed: %v", name, got)
		}
	}
}

func TestReview20261229InertShapes(t *testing.T) {
	for name, body := range map[string]string{
		"foreign optional": `<script>foo?.location.assign("javascript:x")</script>`,
		"foreign bracket":  `<script>foo.location['ass'+'ign']("javascript:x")</script>`,
		"dynamic concat":   `<script>location.assign("java"+next)</script>`,
		"dynamic paren":    `<script>location.href=(next)</script>`,
		"comparison":       `<script>if(location.href=="javascript:x"){}</script>`,
		"ternary decimal":  `<script>var n=ok?.5:1;location.assign(next)</script>`,
	} {
		if got := review20261229Verdicts(body); len(got) != 0 {
			t.Errorf("%s control flagged: %v", name, got)
		}
	}
}
