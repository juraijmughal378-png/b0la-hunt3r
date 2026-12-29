package wakelockguard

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
			if e.Verdict == VerdictRequest {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"alias chain wakeLock":  `<script>const w=navigator.wakeLock;const x=w;x.request('screen')</script>`,
		"alias chain navigator": `<script>const n=navigator;const m=n;m.wakeLock.request('screen')</script>`,
		"reflect get wakeLock":  `<script>Reflect.get(navigator,'wakeLock').request('screen')</script>`,
		"reflect get request":   `<script>Reflect.get(navigator.wakeLock,'request').call(navigator.wakeLock,'screen')</script>`,
		"named frame":           `<script>frames.wakeFrame.navigator.wakeLock.request('screen')</script>`,
		"named frame alias":     `<script>const f=frames.wakeFrame;f.navigator.wakeLock.request('screen')</script>`,
		"computed paren concat": `<script>navigator[('wake'+'Lock')].request('screen')</script>`,
		"computed key alias":    `<script>const k='wakeLock';const j=k;navigator[j].request('screen')</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"lookalike reflect":      `<script>Reflect.get(foo,'wakeLock').request('screen')</script>`,
		"shadowed reflect":       `<script>const Reflect={get:(o,k)=>o[k]};Reflect.get(navigator,'wakeLock').request('screen')</script>`,
		"shadowed frames":        `<script>const frames={wakeFrame:{navigator:{wakeLock:{request(){}}}}};frames.wakeFrame.navigator.wakeLock.request('screen')</script>`,
		"member frames":          `<script>foo.frames.wakeFrame.navigator.wakeLock.request('screen')</script>`,
		"reassigned alias chain": `<script>let w=navigator.wakeLock;w={request(){}};const x=w;x.request('screen')</script>`,
		"key reassigned":         `<script>let k='wakeLock';k='other';navigator[k].request('screen')</script>`,
		"inert string":           `<script>var s='navigator.wakeLock.request'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
