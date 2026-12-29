package screenguard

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
			if e.Verdict == VerdictRequest || e.Verdict == VerdictExit {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"alias chain method":    `<script>const f=el.requestFullscreen;const g=f;g.call(el)</script>`,
		"alias chain document":  `<script>const d=document;const e=d;e.exitFullscreen()</script>`,
		"reflect get request":   `<script>Reflect.get(el,'requestFullscreen').call(el)</script>`,
		"reflect get document":  `<script>Reflect.get(window,'document').exitFullscreen()</script>`,
		"named frame":           `<script>frames.screenFrame.document.exitFullscreen()</script>`,
		"named frame alias":     `<script>const f=frames.screenFrame;f.document.exitFullscreen()</script>`,
		"computed paren concat": `<script>el[('request'+'Fullscreen')]()</script>`,
		"computed key alias":    `<script>const k='requestFullscreen';const j=k;el[j]()</script>`,
		"computed array key":    `<script>el[['requestFullscreen']]()</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"reflect wrong prop":     `<script>Reflect.get(el,'other').call(el)</script>`,
		"shadowed reflect":       `<script>const Reflect={get:(o,k)=>o[k]};Reflect.get(el,'requestFullscreen').call(el)</script>`,
		"shadowed frames":        `<script>const frames={screenFrame:{document:{exitFullscreen(){}}}};frames.screenFrame.document.exitFullscreen()</script>`,
		"member frames":          `<script>foo.frames.screenFrame.document.exitFullscreen()</script>`,
		"reassigned alias chain": `<script>let d=document;d={exitFullscreen(){}};const e=d;e.exitFullscreen()</script>`,
		"key reassigned":         `<script>let k='requestFullscreen';k='other';el[k]()</script>`,
		"inert string":           `<script>var s='el.requestFullscreen'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
