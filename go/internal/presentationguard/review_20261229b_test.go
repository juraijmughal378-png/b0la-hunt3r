package presentationguard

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
			if e.Verdict == VerdictRequest || e.Verdict == VerdictDefaultRequest {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"alias chain ctor":         `<script>const C=PresentationRequest;const D=C;new D(['https://app.example.test/r'])</script>`,
		"alias chain presentation": `<script>const p=navigator.presentation;const q=p;q.defaultRequest</script>`,
		"reflect get ctor":         `<script>new (Reflect.get(window,'PresentationRequest'))(['https://app.example.test/r'])</script>`,
		"reflect get navigator":    `<script>Reflect.get(window,'navigator').presentation.defaultRequest</script>`,
		"reflect alias":            `<script>const R=Reflect;const S=R;new (S.get(window,'PresentationRequest'))(['https://app.example.test/r'])</script>`,
		"named frame":              `<script>new frames.castFrame.PresentationRequest(['https://app.example.test/r'])</script>`,
		"named frame bracket":      `<script>new window.frames['castFrame'].PresentationRequest(['https://app.example.test/r'])</script>`,
		"named frame alias":        `<script>const f=frames.castFrame;new f.PresentationRequest(['https://app.example.test/r'])</script>`,
		"computed paren concat":    `<script>new window[('Presentation'+'Request')](['https://app.example.test/r'])</script>`,
		"computed key alias":       `<script>const k='PresentationRequest';const j=k;new window[j](['https://app.example.test/r'])</script>`,
		"computed array key":       `<script>new window[['PresentationRequest']](['https://app.example.test/r'])</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"lookalike reflect":      `<script>new (Reflect.get(foo,'PresentationRequest'))(['https://app.example.test/r'])</script>`,
		"shadowed reflect":       `<script>const Reflect={get:(o,k)=>o[k]};new (Reflect.get(window,'PresentationRequest'))(['https://app.example.test/r'])</script>`,
		"shadowed frames":        `<script>const frames={castFrame:{PresentationRequest:class{}}};new frames.castFrame.PresentationRequest([])</script>`,
		"member frames":          `<script>new foo.frames.castFrame.PresentationRequest(['https://app.example.test/r'])</script>`,
		"reassigned alias chain": `<script>let C=PresentationRequest;C=class{};const D=C;new D(['https://app.example.test/r'])</script>`,
		"key reassigned":         `<script>let k='PresentationRequest';k='Other';new window[k](['https://app.example.test/r'])</script>`,
		"inert string":           `<script>var s='frames.castFrame.PresentationRequest'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
