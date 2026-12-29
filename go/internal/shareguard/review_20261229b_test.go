package shareguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b (second pass): alias chains,
// Reflect.get, named frames (frames.<name>) and computed
// members (parenthesised / array / key-alias spellings)
// reach the same API as the direct form, so they
// inventory alike. Lookalike receivers, a locally bound
// Reflect/frames, a reassigned alias or key, an unknown
// key and inert text stay quiet.
func TestReview20261229bAliasReflectNamedComputed(t *testing.T) {
	has := func(body string) bool {
		for _, e := range Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "GET", Status: 200, URL: "https://app.example.test/x",
			ResponseBody: body}}) {
			if e.Verdict == VerdictShare {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"alias chain navigator":   `<script>const n=navigator;const m=n;m.share({})</script>`,
		"alias chain method":      `<script>const s=navigator.share;const t=s;t.call(navigator,{})</script>`,
		"reflect get navigator":   `<script>Reflect.get(window,'navigator').share({})</script>`,
		"reflect get alias chain": `<script>const s=Reflect.get(navigator,'share');const t=s;t.call(navigator,{})</script>`,
		"named frame":             `<script>frames.shareFrame.navigator.share({})</script>`,
		"named frame alias":       `<script>const f=frames.shareFrame;f.navigator.share({})</script>`,
		"computed paren":          `<script>navigator[(('share'))]({})</script>`,
		"computed key alias":      `<script>const k='share';const j=k;navigator[j]({})</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"lookalike reflect":      `<script>Reflect.get(foo,'navigator').share({})</script>`,
		"shadowed reflect":       `<script>const Reflect={get:(o,k)=>o[k]};Reflect.get(window,'navigator').share({})</script>`,
		"shadowed frames":        `<script>const frames={shareFrame:{navigator:{share(){}}}};frames.shareFrame.navigator.share({})</script>`,
		"member frames":          `<script>foo.frames.shareFrame.navigator.share({})</script>`,
		"reassigned alias chain": `<script>let n=navigator;n={share(){}};const m=n;m.share({})</script>`,
		"key reassigned":         `<script>let k='share';k='other';navigator[k]({})</script>`,
		"inert string":           `<script>var s='navigator.share'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
