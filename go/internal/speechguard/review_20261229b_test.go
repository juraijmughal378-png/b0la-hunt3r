package speechguard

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
			if e.Verdict == VerdictRecognition || e.Verdict == VerdictSynthesis {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"alias chain ctor":      `<script>const A=webkitSpeechRecognition;const B=A;new B()</script>`,
		"alias chain synthesis": `<script>const s=speechSynthesis;const t=s;t.speak(u)</script>`,
		"reflect get ctor":      `<script>new (Reflect.get(window,'webkitSpeechRecognition'))()</script>`,
		"reflect get synthesis": `<script>Reflect.get(window,'speechSynthesis').speak(u)</script>`,
		"named frame":           `<script>new frames.speechFrame.webkitSpeechRecognition()</script>`,
		"named frame synthesis": `<script>frames.speechFrame.speechSynthesis.speak(u)</script>`,
		"named frame alias":     `<script>const f=frames.speechFrame;new f.webkitSpeechRecognition()</script>`,
		"computed paren concat": `<script>new window[('webkitSpeech'+'Recognition')]()</script>`,
		"computed key alias":    `<script>const k='webkitSpeechRecognition';const j=k;new window[j]()</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"lookalike reflect":      `<script>new (Reflect.get(foo,'webkitSpeechRecognition'))()</script>`,
		"shadowed reflect":       `<script>const Reflect={get:(o,k)=>o[k]};new (Reflect.get(window,'webkitSpeechRecognition'))()</script>`,
		"shadowed frames":        `<script>const frames={speechFrame:{webkitSpeechRecognition:class{}}};new frames.speechFrame.webkitSpeechRecognition()</script>`,
		"member frames":          `<script>new foo.frames.speechFrame.webkitSpeechRecognition()</script>`,
		"reassigned alias chain": `<script>let A=webkitSpeechRecognition;A=class{};const B=A;new B()</script>`,
		"key reassigned":         `<script>let k='webkitSpeechRecognition';k='Other';new window[k]()</script>`,
		"inert string":           `<script>var s='new webkitSpeechRecognition'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
