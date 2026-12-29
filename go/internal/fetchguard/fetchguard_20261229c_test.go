package fetchguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29c: string-eval forms (eval / Function /
// setTimeout with a string, through an eval alias),
// Reflect.get (direct, through a Reflect alias and a
// Reflect.get alias), a member alias chain and named
// frames all reach the same fetch as window.fetch.
// None was recognised, so a credentialed cross-origin
// call spelled any of these ways was missed entirely.
func TestFetchguard20261229cStringEvalReflectFrames(t *testing.T) {
	inner := `fetch("https://api.other.example.test/me",{credentials:"include"})`
	loud := []string{
		`<script>eval('` + inner + `')</script>`,
		`<script>new Function('` + inner + `')()</script>`,
		`<script>setTimeout('` + inner + `',0)</script>`,
		`<script>const e=eval;e('` + inner + `')</script>`,
		`<script>window.eval('` + inner + `')</script>`,
		`<script>eval("fet"+"ch(\"https://api.other.example.test/me\",{credentials:\"include\"})")</script>`,
		`<script>Reflect.get(window,"fetch")("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>const R=Reflect;R.get(globalThis,'fet'+'ch')("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>const g=Reflect.get;g(window,"fetch")("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>const f=window.fetch;const g=f;g("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>const {fetch:f}=window;f("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>window.frames.ad.fetch("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>frames['ad'].fetch("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>frames[0].fetch("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>parent.fetch("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>opener.fetch("https://api.other.example.test/me",{credentials:"include"})</script>`,
		// Positive control: the plain spelling.
		`<script>window.fetch("https://api.other.example.test/me",{credentials:"include"})</script>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{page("https://app.example.test/me", body)})
		e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]
		if !ok || !e.Loud || e.Hits != 1 {
			t.Errorf("body %s entries = %+v, want one loud credentialed cross-origin", body, entries)
		}
	}
	// String-eval to a same-origin target stays quiet.
	entries := Analyze([]models.Exchange{page("https://app.example.test/me",
		`<script>eval('fetch("/api/me",{credentials:"include"})')</script>`)})
	if _, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]; ok {
		t.Errorf("same-origin control entries = %+v", entries)
	}
	if e, ok := verdicts(entries)[VerdictSameOrigin]; !ok || e.Loud {
		t.Errorf("same-origin control entries = %+v", entries)
	}
	// Controls that must stay unreported: a shadowed
	// eval, a non-global eval/Reflect.get/frames owner, a
	// reassigned member alias, a use before the alias
	// assignment, and the call merely quoted as a string.
	for _, body := range []string{
		`<script>function eval(s){}eval('` + inner + `')</script>`,
		`<script>obj.eval('` + inner + `')</script>`,
		`<script>Reflect.get(obj,"fetch")("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>const f=window.fetch;f=other;f("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>g("https://api.other.example.test/me",{credentials:"include"});const f=window.fetch;const g=f;</script>`,
		`<script>const s='` + inner + `';</script>`,
		`<script>const frames={};frames.ad.fetch("https://api.other.example.test/me",{credentials:"include"})</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/me", body)})
		if len(entries) != 0 {
			t.Errorf("body %s entries = %+v, want none", body, entries)
		}
	}
}
