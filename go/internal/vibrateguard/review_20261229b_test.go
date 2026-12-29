package vibrateguard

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
			if e.Verdict == VerdictVibrate {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"alias chain navigator":     `<script>const n=navigator;const m=n;m.vibrate(200)</script>`,
		"alias chain method":        `<script>const v=navigator.vibrate;const w=v;w.call(navigator,200)</script>`,
		"reflect get method":        `<script>Reflect.get(navigator,'vibrate').call(navigator,200)</script>`,
		"reflect get navigator":     `<script>Reflect.get(window,'navigator').vibrate(200)</script>`,
		"named frame":               `<script>frames.vibeFrame.navigator.vibrate(200)</script>`,
		"named frame bracket":       `<script>window.frames['vibeFrame'].navigator.vibrate(200)</script>`,
		"named frame alias":         `<script>const f=frames.vibeFrame;f.navigator.vibrate(200)</script>`,
		"computed paren concat":     `<script>navigator[('vib'+'rate')](200)</script>`,
		"computed key alias":        `<script>const k='vibrate';const j=k;navigator[j](200)</script>`,
		"computed key concat alias": `<script>const p='vib';navigator[p+'rate'](200)</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"lookalike reflect":      `<script>Reflect.get(foo,'vibrate').call(foo,200)</script>`,
		"shadowed reflect":       `<script>const Reflect={get:(o,k)=>o[k]};Reflect.get(navigator,'vibrate').call(navigator,200)</script>`,
		"shadowed frames":        `<script>const frames={vibeFrame:{navigator:{vibrate(){}}}};frames.vibeFrame.navigator.vibrate(200)</script>`,
		"member frames":          `<script>foo.frames.vibeFrame.navigator.vibrate(200)</script>`,
		"reassigned alias chain": `<script>let n=navigator;n={vibrate(){}};const m=n;m.vibrate(200)</script>`,
		"key reassigned":         `<script>let k='vibrate';k='other';navigator[k](200)</script>`,
		"unknown key":            `<script>Reflect.get(navigator,key).call(navigator,200)</script>`,
		"inert string":           `<script>var s='frames.vibeFrame.navigator.vibrate(200)'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
