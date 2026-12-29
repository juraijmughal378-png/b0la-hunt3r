package usbguard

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
			if e.Verdict == VerdictRequestDevice {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"alias chain usb":       `<script>const u=navigator.usb;const v=u;v.requestDevice({filters:[]})</script>`,
		"alias chain navigator": `<script>const n=navigator;const m=n;m.usb.requestDevice({filters:[]})</script>`,
		"reflect get usb":       `<script>Reflect.get(navigator,'usb').requestDevice({filters:[]})</script>`,
		"reflect get method":    `<script>Reflect.get(navigator.usb,'requestDevice').call(navigator.usb,{filters:[]})</script>`,
		"named frame":           `<script>frames.usbFrame.navigator.usb.requestDevice({filters:[]})</script>`,
		"named frame alias":     `<script>const f=frames.usbFrame;f.navigator.usb.requestDevice({filters:[]})</script>`,
		"computed paren concat": `<script>navigator[('us'+'b')].requestDevice({filters:[]})</script>`,
		"computed key alias":    `<script>const k='usb';const j=k;navigator[j].requestDevice({filters:[]})</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"lookalike reflect":      `<script>Reflect.get(foo,'usb').requestDevice({filters:[]})</script>`,
		"shadowed reflect":       `<script>const Reflect={get:(o,k)=>o[k]};Reflect.get(navigator,'usb').requestDevice({filters:[]})</script>`,
		"shadowed frames":        `<script>const frames={usbFrame:{navigator:{usb:{requestDevice(){}}}}};frames.usbFrame.navigator.usb.requestDevice({filters:[]})</script>`,
		"member frames":          `<script>foo.frames.usbFrame.navigator.usb.requestDevice({filters:[]})</script>`,
		"reassigned alias chain": `<script>let u=navigator.usb;u={requestDevice(){}};const v=u;v.requestDevice({filters:[]})</script>`,
		"key reassigned":         `<script>let k='usb';k='other';navigator[k].requestDevice({filters:[]})</script>`,
		"inert string":           `<script>var s='navigator.usb.requestDevice'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
