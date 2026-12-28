package workerguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28d: Reflect.construct(Worker, [url])
// constructs the same worker as new Worker(url), but was
// skipped entirely — a loud cross-origin http worker hid
// behind Reflect. A fake or shadowed constructor stays
// quiet; a same-origin Reflect worker is the quiet shape.
func TestReview20261228dReflectConstructWorker(t *testing.T) {
	loud := []string{
		`<script>Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>Reflect.construct(window.Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>Reflect.construct(SharedWorker,["http://cdn.other.test/w.js"])</script>`,
		`<script>const W=Worker; Reflect.construct(W,["http://cdn.other.test/w.js"])</script>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body)})
		if !verdicts(entries)[VerdictHTTPScript].Loud ||
			!verdicts(entries)[VerdictCrossOriginScript].Loud {
			t.Errorf("%s entries = %+v, want loud http+cross-origin", body, entries)
		}
	}
	// Positive controls: plain new still loud, same-origin
	// Reflect construction is quiet same-origin.
	entries := Analyze([]models.Exchange{page(
		"https://app.example.test/app",
		`<script>new Worker("http://cdn.other.test/w.js")</script>`)})
	if !verdicts(entries)[VerdictHTTPScript].Loud {
		t.Fatalf("positive control = %+v, want loud http", entries)
	}
	entries = Analyze([]models.Exchange{page(
		"https://app.example.test/app",
		`<script>Reflect.construct(Worker,["/w.js"])</script>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginScript ||
		entries[0].Loud {
		t.Fatalf("same-origin Reflect = %+v, want quiet same-origin", entries)
	}
	for _, body := range []string{
		`<script>Reflect.construct(Fake,["http://cdn.other.test/w.js"])</script>`,
		`<script>const Worker=Fake; Reflect.construct(Worker,["http://cdn.other.test/w.js"])</script>`,
		`<script>Reflect.construct(Worker,[])</script>`,
	} {
		if entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body)}); len(entries) != 0 {
			t.Errorf("%s entries = %+v, want none", body, entries)
		}
	}
}
