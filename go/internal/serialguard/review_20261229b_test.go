package serialguard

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
			if e.Verdict == VerdictRequestPort {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"alias chain serial":    `<script>const s=navigator.serial;const t=s;t.requestPort()</script>`,
		"alias chain navigator": `<script>const n=navigator;const m=n;m.serial.requestPort()</script>`,
		"reflect get serial":    `<script>Reflect.get(navigator,'serial').requestPort()</script>`,
		"reflect get method":    `<script>Reflect.get(navigator.serial,'requestPort').call(navigator.serial)</script>`,
		"named frame":           `<script>frames.serialFrame.navigator.serial.requestPort()</script>`,
		"named frame alias":     `<script>const f=frames.serialFrame;f.navigator.serial.requestPort()</script>`,
		"computed paren concat": `<script>navigator[('ser'+'ial')].requestPort()</script>`,
		"computed key alias":    `<script>const k='serial';const j=k;navigator[j].requestPort()</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"lookalike reflect":      `<script>Reflect.get(foo,'serial').requestPort()</script>`,
		"shadowed reflect":       `<script>const Reflect={get:(o,k)=>o[k]};Reflect.get(navigator,'serial').requestPort()</script>`,
		"shadowed frames":        `<script>const frames={serialFrame:{navigator:{serial:{requestPort(){}}}}};frames.serialFrame.navigator.serial.requestPort()</script>`,
		"member frames":          `<script>foo.frames.serialFrame.navigator.serial.requestPort()</script>`,
		"reassigned alias chain": `<script>let s=navigator.serial;s={requestPort(){}};const t=s;t.requestPort()</script>`,
		"key reassigned":         `<script>let k='serial';k='other';navigator[k].requestPort()</script>`,
		"inert string":           `<script>var s='navigator.serial.requestPort'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
