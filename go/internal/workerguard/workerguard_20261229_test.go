package workerguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: the 2026-12-28d Reflect.construct
// support only recognised a bare Reflect head. The same
// construction qualified through a global object
// (window.Reflect.construct) or parenthesised
// ((Reflect).construct) was skipped, so a loud
// cross-origin http worker hid behind the qualifier.
// Conversely a shadowed or reassigned Reflect is some
// other object whose construct method is not the
// worker constructor, yet it inventoried loud.
func TestReview20261229ReflectHeadSpellings(t *testing.T) {
	loud := []string{
		`<script>window.Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>globalThis.Reflect.construct(SharedWorker,["http://cdn.other.test/w.js"])</script>`,
		`<script>self?.Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>window.Reflect?.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>(Reflect).construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>((window.Reflect)).construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>(window).Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>const {Reflect}=window; Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>const Reflect=window.Reflect; Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>Reflect=window.Reflect; Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body)})
		if !verdicts(entries)[VerdictHTTPScript].Loud ||
			!verdicts(entries)[VerdictCrossOriginScript].Loud {
			t.Errorf("%s entries = %+v, want loud http+cross-origin", body, entries)
		}
	}

	// Positive controls: bare Reflect and plain new still
	// fire, and a qualified same-origin Reflect worker is
	// the quiet shape.
	entries := Analyze([]models.Exchange{page(
		"https://app.example.test/app",
		`<script>Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`)})
	if !verdicts(entries)[VerdictHTTPScript].Loud {
		t.Errorf("bare Reflect control = %+v, want loud http", entries)
	}
	entries = Analyze([]models.Exchange{page(
		"https://app.example.test/app",
		`<script>new Worker("http://cdn.other.test/w.js")</script>`)})
	if !verdicts(entries)[VerdictHTTPScript].Loud {
		t.Errorf("plain new control = %+v, want loud http", entries)
	}
	entries = Analyze([]models.Exchange{page(
		"https://app.example.test/app",
		`<script>window.Reflect.construct(Worker,["/w.js"])</script>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginScript ||
		entries[0].Loud {
		t.Errorf("same-origin qualified Reflect = %+v, want quiet same-origin", entries)
	}

	// A shadowed, reassigned or non-global Reflect head is
	// not the worker constructor and stays quiet, as does
	// a call result that merely has a construct method.
	for _, body := range []string{
		`<script>const Reflect=Fake; Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>function f(Reflect){ Reflect.construct(Worker,["http://cdn.other.test/w.js"]) }</script>`,
		`<script>Reflect=Fake; Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>const {Reflect}=Fake; Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>foo.Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>foo(window).Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>foo(Reflect).construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>const window=Fake; window.Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>window=Fake; window.Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
	} {
		if entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body)}); len(entries) != 0 {
			t.Errorf("%s entries = %+v, want none", body, entries)
		}
	}
}
