package workerguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29b: an alias chain through the global object
// itself (const a = window; const b = a; new b.Worker(...))
// constructs the same worker as new window.Worker, as
// does a destructured window. Neither was recognised, so
// a loud http cross-origin worker spelled this way hid.
func TestWorkerguard20261229bGlobalAliasChain(t *testing.T) {
	loud := []string{
		`<script>const a=window;const b=a;new b.Worker("http://cdn.other.test/w.js")</script>`,
		`<script>const a=globalThis;new a?.SharedWorker("http://cdn.other.test/w.js")</script>`,
		`<script>let a;a=self;const b=a;new b['Wor'+'ker']("http://cdn.other.test/w.js")</script>`,
		`<script>const {window:a}=globalThis;const b=a;new b.Worker("http://cdn.other.test/w.js")</script>`,
		`<script>const a=window;a={};a=globalThis;new a.Worker("http://cdn.other.test/w.js")</script>`,
		`<script>const a=window;a.Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		// Positive control: the plain spelling.
		`<script>new window.Worker("http://cdn.other.test/w.js")</script>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{page("https://app.example.test/app", body)})
		if !verdicts(entries)[VerdictHTTPScript].Loud ||
			!verdicts(entries)[VerdictCrossOriginScript].Loud {
			t.Errorf("body %s entries = %+v, want loud http+cross-origin", body, entries)
		}
	}
	for _, body := range []string{
		`<script>const a={};const b=a;new b.Worker("http://cdn.other.test/w.js")</script>`,
		`<script>const a=window;a={};new a.Worker("http://cdn.other.test/w.js")</script>`,
		`<script>new b.Worker("http://cdn.other.test/w.js");const a=window;const b=a;</script>`,
		`<script>const window={};const a=window;new a.Worker("http://cdn.other.test/w.js")</script>`,
		`<script>const a=window;new o.a.Worker("http://cdn.other.test/w.js")</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/app", body)})
		if len(entries) != 0 {
			t.Errorf("body %s entries = %+v, want none", body, entries)
		}
	}
}
