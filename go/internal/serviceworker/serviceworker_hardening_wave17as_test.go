package serviceworker

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func w17asVerdicts(body string) map[string]Entry {
	return verdicts(Analyze([]models.Exchange{
		page("https://app.test/page", body)}))
}

// A regex literal after a keyword is not division: its
// contents are inert and must not raise loud verdicts.
func TestWave17ASRegexAfterKeywordInert(t *testing.T) {
	loud := `navigator.serviceWorker.register('http://evil.test/sw.js')`
	for _, body := range []string{
		`function f(){return /` + loud + `/.test(s)}`,
		`switch(x){case /` + loud + `/:break}`,
		`typeof /` + loud + `/`,
		`function f(){throw /` + loud + `/}`,
		`x + /` + loud + `/`,
		`x+++ /` + loud + `/`,
	} {
		if got := w17asVerdicts(body); len(got) != 0 {
			t.Errorf("%q -> %+v, want inert", body, got)
		}
	}
	// Division after ++ or a property named like a keyword
	// must not swallow the real call that follows.
	for _, body := range []string{
		`x++ / 2; navigator.serviceWorker.register('/sw.js'); y=/a/`,
		`x-- / 2; navigator.serviceWorker.register('/sw.js'); y=/a/`,
		`foo.return / 2; navigator.serviceWorker.register('/sw.js')`,
	} {
		got := w17asVerdicts(body)
		if _, ok := got[VerdictSameOriginScript]; !ok || len(got) != 1 {
			t.Errorf("%q -> %+v, want same-origin", body, got)
		}
	}
}

func TestWave17ASOptionalCallAndBracketSpellings(t *testing.T) {
	for _, body := range []string{
		`navigator.serviceWorker.register?.('/sw.js')`,
		"navigator[`serviceWorker`].register('/sw.js')",
		`navigator['service\u0057orker'].register('/sw.js')`,
		`navigator.serviceWorker['reg\u0069ster']('/sw.js')`,
		`const sw=navigator.serviceWorker; sw['register']('/sw.js')`,
		"navigator\v.\vserviceWorker\v.\vregister('/sw.js')",
	} {
		got := w17asVerdicts(body)
		if _, ok := got[VerdictSameOriginScript]; !ok || len(got) != 1 {
			t.Errorf("%q -> %+v, want same-origin", body, got)
		}
	}
	// An array literal is not a member access: rewriting
	// must not invent a receiver.
	if got := w17asVerdicts(`const a=['register']; a[0]('/sw.js')`); len(got) != 0 {
		t.Errorf("array literal -> %+v, want inert", got)
	}
}

func TestWave17ASAliasForms(t *testing.T) {
	for _, body := range []string{
		`let sw; sw=navigator.serviceWorker; sw.register('/sw.js')`,
		`const {serviceWorker}=navigator; serviceWorker.register('/sw.js')`,
		`const nav=navigator; nav.serviceWorker.register('/sw.js')`,
		`let nav; nav=window.navigator; nav['serviceWorker'].register('/sw.js')`,
		`function f(navigator){const sw=window.navigator.serviceWorker; sw.register('/sw.js')}`,
	} {
		got := w17asVerdicts(body)
		if _, ok := got[VerdictSameOriginScript]; !ok || len(got) != 1 {
			t.Errorf("%q -> %+v, want same-origin", body, got)
		}
	}
	// An alias taken from a shadowed bare navigator is the
	// local object, not the platform API.
	body := `function f(navigator){const sw=navigator.serviceWorker;` +
		` sw.register('http://evil.test/sw.js')}`
	if got := w17asVerdicts(body); len(got) != 0 {
		t.Errorf("shadowed alias -> %+v, want inert", got)
	}
	// A member assignment is not an alias declaration.
	body = `foo.sw=navigator.serviceWorker; sw.register('/sw.js')`
	if got := w17asVerdicts(body); len(got) != 0 {
		t.Errorf("member assign -> %+v, want inert", got)
	}
}

// Fullwidth/ideographic host spellings fold the way a
// browser's host parser folds them.
func TestWave17ASFullwidthHost(t *testing.T) {
	got := w17asVerdicts(`navigator.serviceWorker.register('https://ａpp.test/sw.js')`)
	if _, ok := got[VerdictSameOriginScript]; !ok || len(got) != 1 {
		t.Errorf("fullwidth same host -> %+v", got)
	}
	got = w17asVerdicts("navigator.serviceWorker.register('https://app\u3002test/sw.js')")
	if _, ok := got[VerdictSameOriginScript]; !ok || len(got) != 1 {
		t.Errorf("ideographic dot -> %+v", got)
	}
	// Fullwidth localhost is loopback: cross-origin from
	// app.test, but not an http-script verdict.
	got = w17asVerdicts(`navigator.serviceWorker.register('http://ｌocalhost/sw.js')`)
	if _, ok := got[VerdictHTTPScript]; ok {
		t.Errorf("fullwidth loopback -> %+v, want no http verdict", got)
	}
	if _, ok := got[VerdictCrossOriginScript]; !ok {
		t.Errorf("fullwidth loopback -> %+v, want cross-origin", got)
	}
}

// Adversarial shapes stay bounded: huge concatenations,
// many aliases, unterminated options objects and escaped
// bracket quotes complete without quadratic blowup.
func TestWave17ASBoundedWork(t *testing.T) {
	huge := `navigator.serviceWorker.register('` +
		strings.Repeat("a'+'", 20000) + `a')`
	if got := w17asVerdicts(huge); len(got) != 0 {
		t.Errorf("huge concat -> %+v, want skipped", got)
	}
	var b strings.Builder
	for i := 0; i < 120; i++ {
		b.WriteString("const sw" + strings.Repeat("x", i%7) +
			"a=navigator.serviceWorker;")
	}
	b.WriteString("navigator.serviceWorker.register('/sw.js')")
	if got := w17asVerdicts(b.String()); len(got) != 1 {
		t.Errorf("many aliases -> %+v, want same-origin", got)
	}
	unterminated := strings.Repeat(
		`navigator.serviceWorker.register('/sw.js',{scope:'/x',`, 400)
	got := w17asVerdicts(unterminated)
	if _, ok := got[VerdictSameOriginScript]; !ok {
		t.Errorf("unterminated options -> %+v", got)
	}
	escaped := strings.Repeat(`a['\'`, 5000) +
		`;navigator.serviceWorker.register('/sw.js')`
	_ = w17asVerdicts(escaped) // must simply complete
}
