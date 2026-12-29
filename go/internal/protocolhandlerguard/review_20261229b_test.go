package protocolhandlerguard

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
			if e.Verdict == VerdictRegister {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"alias chain navigator": `<script>const n=navigator;const m=n;m.registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"alias chain method":    `<script>const r=navigator.registerProtocolHandler;const s=r;s.call(navigator,'web+demo','https://app.example.test/h')</script>`,
		"reflect get method":    `<script>Reflect.get(navigator,'registerProtocolHandler').call(navigator,'web+demo','https://app.example.test/h')</script>`,
		"reflect get navigator": `<script>Reflect.get(window,'navigator').registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"named frame":           `<script>frames.protoFrame.navigator.registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"named frame alias":     `<script>const f=frames.protoFrame;f.navigator.registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"computed concat":       `<script>navigator['register'+'ProtocolHandler']('web+demo','https://app.example.test/h')</script>`,
		"computed paren":        `<script>navigator[(('registerProtocolHandler'))]('web+demo','https://app.example.test/h')</script>`,
		"computed key alias":    `<script>const k='registerProtocolHandler';const j=k;navigator[j]('web+demo','https://app.example.test/h')</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"lookalike reflect":      `<script>Reflect.get(foo,'registerProtocolHandler').call(foo,'web+demo','https://app.example.test/h')</script>`,
		"shadowed reflect":       `<script>const Reflect={get:(o,k)=>o[k]};Reflect.get(navigator,'registerProtocolHandler').call(navigator,'web+demo','https://app.example.test/h')</script>`,
		"shadowed frames":        `<script>const frames={protoFrame:{navigator:{registerProtocolHandler(){}}}};frames.protoFrame.navigator.registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"member frames":          `<script>foo.frames.protoFrame.navigator.registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"reassigned alias chain": `<script>let n=navigator;n={registerProtocolHandler(){}};const m=n;m.registerProtocolHandler('web+demo','https://app.example.test/h')</script>`,
		"key reassigned":         `<script>let k='registerProtocolHandler';k='other';navigator[k]('web+demo','https://app.example.test/h')</script>`,
		"inert string":           `<script>var s='navigator.registerProtocolHandler'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
