package syncguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func review28Ex(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET",
		Status: 200, URL: url, ResponseBody: body}
}

// A tracked registration name rebound as a function/catch/for
// binding is that binding inside the block, not the service-worker
// registration: it must not fabricate the loud http verdict (the
// arrow-parameter form was already handled).
func TestReview20261228ShadowedTrackedName(t *testing.T) {
	for name, body := range map[string]string{
		"function param": `<script>const r=await navigator.serviceWorker.ready;` +
			`function f(r){return r.sync.register('x')}</script>`,
		"function param default": `<script>const r=await navigator.serviceWorker.ready;` +
			`function f(r=other){return r.sync.register('x')}</script>`,
		"catch binding": `<script>const r=await navigator.serviceWorker.ready;` +
			`try{}catch(r){r.sync.register('x')}</script>`,
		"for-of const": `<script>const r=await navigator.serviceWorker.ready;` +
			`for(const r of xs){r.sync.register('x')}</script>`,
		"for-of bare": `<script>let r=await navigator.serviceWorker.ready;` +
			`for(r of xs){r.sync.register('x')}</script>`,
	} {
		entries := Analyze([]models.Exchange{
			review28Ex("http://app.example.test/x", body)})
		if len(entries) != 0 {
			t.Errorf("%s: shadowed name flagged: %+v", name, entries)
		}
	}
}

// Positive controls: the tracked registration itself still fires
// (quiet on https, loud on http), and an unrelated parameter name
// does not suppress it.
func TestReview20261228PositiveControls(t *testing.T) {
	body := `<script>const r=await navigator.serviceWorker.ready;` +
		`function f(q){return q} r.sync.register('x')</script>`
	quiet := Analyze([]models.Exchange{
		review28Ex("https://app.example.test/x", body)})
	if len(quiet) != 1 || quiet[0].Verdict != VerdictRegister || quiet[0].Loud {
		t.Fatalf("quiet control: %+v", quiet)
	}
	loud := Analyze([]models.Exchange{
		review28Ex("http://app.example.test/x", body)})
	if len(loud) != 1 || loud[0].Verdict != VerdictInsecureContext || !loud[0].Loud {
		t.Fatalf("loud control: %+v", loud)
	}
}
