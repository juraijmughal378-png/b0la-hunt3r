package webgpuguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: requestAdapter through a tracked
// navigator/gpu alias is the same ceremony and must
// inventory; an untracked or rebound alias, and a locally
// shadowed navigator, stay quiet.
func TestReview20261228AdapterAliases(t *testing.T) {
	live := []string{
		`<script>const gpu=navigator.gpu; gpu.requestAdapter()</script>`,
		`<script>const gpu=window.navigator.gpu; gpu.requestAdapter()</script>`,
		`<script>const nav=navigator; nav.gpu.requestAdapter()</script>`,
		`<script>const {gpu}=navigator; gpu.requestAdapter()</script>`,
		`<script>const {gpu:g}=globalThis.navigator; g.requestAdapter()</script>`,
		`<script>const {navigator:nav}=window; nav.gpu.requestAdapter()</script>`,
		`<script>const nav=navigator; const gpu=nav.gpu; gpu.requestAdapter()</script>`,
		`<script>const gpu=navigator.gpu; const g=gpu; g.requestAdapter()</script>`,
		`<script>let gpu; gpu=navigator.gpu; gpu.requestAdapter()</script>`,
		// Qualified global under a shadowed bare navigator.
		`<script>const navigator=fake; window.navigator.gpu.requestAdapter()</script>`,
		`<script>const navigator=fake; const gpu=window.navigator.gpu; gpu.requestAdapter()</script>`,
		// Positive control: direct spelling still fires once.
		`<script>navigator.gpu.requestAdapter()</script>`,
	}
	for _, body := range live {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictRequestAdapter || got[0].Hits != 1 {
			t.Errorf("alias %q: got %+v want one request_adapter hit", body, got)
		}
	}
	quiet := []string{
		`<script>gpu.requestAdapter()</script>`,
		`<script>const gpu=fake.gpu; gpu.requestAdapter()</script>`,
		`<script>const nav=fake; nav.gpu.requestAdapter()</script>`,
		`<script>let gpu=navigator.gpu; gpu={}; gpu.requestAdapter()</script>`,
		`<script>gpu.requestAdapter(); const gpu=navigator.gpu;</script>`,
		`<script>const navigator={gpu:{requestAdapter(){}}}; navigator.gpu.requestAdapter()</script>`,
		`<script>const navigator=fake; const gpu=navigator.gpu; gpu.requestAdapter()</script>`,
		`<script>const f=navigator.gpu.requestAdapter;</script>`,
		// Safe-shape control: adapter held, never requested.
		`<script>const gpu=navigator.gpu;</script>`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("untracked/shadowed flagged %q: %+v", body, got)
		}
	}
}
