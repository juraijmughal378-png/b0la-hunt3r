package webgpuguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: the requestAdapter method taken as
// a value and invoked with its receiver — const ra =
// navigator.gpu.requestAdapter; ra.call(navigator.gpu) —
// is the same ceremony and must inventory. A bare ra()
// throws Illegal invocation and stays quiet, as do a
// fake source and a rebound alias.
func TestReview20261229RequestAdapterMethodAlias(t *testing.T) {
	live := []string{
		`<script>const ra=navigator.gpu.requestAdapter; ra.call(navigator.gpu)</script>`,
		`<script>const {requestAdapter:ra}=navigator.gpu; ra.apply(navigator.gpu,[])</script>`,
		`<script>const gpu=navigator.gpu; const ra=gpu.requestAdapter; ra.call(gpu)</script>`,
		`<script>let ra; ra=navigator.gpu.requestAdapter; ra.bind(navigator.gpu)()</script>`,
		`<script>const ra=navigator.gpu.requestAdapter; const r2=ra; r2.call(navigator.gpu)</script>`,
		`<script>const ra=navigator.gpu.requestAdapter; Reflect.apply(ra,navigator.gpu,[])</script>`,
		`<script>navigator.gpu.requestAdapter.call(navigator.gpu)</script>`,
		`<script>const navigator=fake; const ra=window.navigator.gpu.requestAdapter; ra.call(window.navigator.gpu)</script>`,
		// Positive control: direct spelling still fires.
		`<script>navigator.gpu.requestAdapter()</script>`,
	}
	for _, body := range live {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictRequestAdapter || got[0].Hits != 1 {
			t.Errorf("method alias %q: got %+v want one request_adapter hit", body, got)
		}
	}
	quiet := []string{
		`<script>const ra=navigator.gpu.requestAdapter; ra()</script>`,
		`<script>const ra=fake.requestAdapter; ra.call(fake)</script>`,
		`<script>let ra=navigator.gpu.requestAdapter; ra=fake; ra.call(navigator.gpu)</script>`,
		`<script>ra.call(navigator.gpu); const ra=navigator.gpu.requestAdapter;</script>`,
		`<script>const ra=navigator.gpu.requestAdapter;</script>`,
		`<script>const ra=navigator.gpu.requestAdapter.foo; ra.call(navigator.gpu)</script>`,
		`<script>const navigator=fake; const ra=navigator.gpu.requestAdapter; ra.call(navigator.gpu)</script>`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("bare/fake/rebound method alias flagged %q: %+v", body, got)
		}
	}
}
