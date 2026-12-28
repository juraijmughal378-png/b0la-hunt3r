package indexeddbguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Second-pass audit 2026-12-28: parenthesised receivers,
// destructuring the factory off the global object, bind
// invocation, and shadowed indexedDB/window bindings
// (a local fake is not the browser API).

func reviewBHits(body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex("https://app.example.test/x", body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestReview20261228BTruePositives(t *testing.T) {
	for _, body := range []string{
		`<script>indexedDB.open('db')</script>`,
		`<script>(indexedDB).open('db')</script>`,
		`<script>(window.indexedDB).open('db')</script>`,
		`<script>const {indexedDB:idb}=window; idb.open('db')</script>`,
		`<script>const {indexedDB}=globalThis; indexedDB.open('db')</script>`,
		`<script>indexedDB.open.bind(indexedDB)('db')</script>`,
		`<script>const idb=indexedDB; (idb).open('db')</script>`,
		// Shadowed bare name, qualified shape still real.
		`<script>const indexedDB=fake; window.indexedDB.open('db')</script>`,
		// Rebound from the real global is not a shadow.
		`<script>const indexedDB=window.indexedDB; indexedDB.open('db')</script>`,
		// Shadowed window, bare shape still real.
		`<script>const window=fake; indexedDB.open('db')</script>`,
	} {
		if got := reviewBHits(body); got[VerdictOpen] != 1 {
			t.Errorf("missed %q: %v", body, got)
		}
	}
}

func TestReview20261228BFalsePositives(t *testing.T) {
	for _, body := range []string{
		`<script>const indexedDB=fake; indexedDB.open('db')</script>`,
		`<script>function f(indexedDB){indexedDB.open('db')}</script>`,
		`<script>const window=fake; window.indexedDB.open('db')</script>`,
		`<script>const {indexedDB:idb}=foo; idb.open('db')</script>`,
		`<script>const f=indexedDB.open.bind(indexedDB)</script>`,
		`<script>foo(indexedDB).open('db')</script>`,
		`<script>const s="indexedDB.open('db')"</script>`,
	} {
		if got := reviewBHits(body); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
	}
}
