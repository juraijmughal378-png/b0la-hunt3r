package webgpuguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28d: a parenthesised receiver is the same
// object — (navigator.gpu).requestAdapter() and friends
// must inventory like the unparenthesised spellings. A
// call result wrapping the name, or a shadowed navigator,
// stays quiet.
func TestReview20261228dParenthesisedReceiver(t *testing.T) {
	live := []string{
		`<script>(navigator).gpu.requestAdapter()</script>`,
		`<script>(navigator.gpu).requestAdapter()</script>`,
		`<script>((navigator.gpu)).requestAdapter()</script>`,
		`<script>(window.navigator.gpu).requestAdapter()</script>`,
		`<script>const gpu=(navigator.gpu); gpu.requestAdapter()</script>`,
		`<script>const gpu=navigator.gpu; (gpu).requestAdapter()</script>`,
		`<script>const nav=(navigator); nav.gpu.requestAdapter()</script>`,
		// Positive control: direct spelling still fires.
		`<script>navigator.gpu.requestAdapter()</script>`,
	}
	for _, body := range live {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictRequestAdapter || got[0].Hits != 1 {
			t.Errorf("parenthesised %q: got %+v want one request_adapter hit", body, got)
		}
	}
	quiet := []string{
		`<script>foo(navigator.gpu).requestAdapter()</script>`,
		`<script>foo(navigator).gpu.requestAdapter()</script>`,
		`<script>const gpu=foo(navigator.gpu); gpu.requestAdapter()</script>`,
		`<script>const navigator=fake; (navigator.gpu).requestAdapter()</script>`,
		`<script>const gpu=(navigator.gpu);</script>`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("call-result/shadowed flagged %q: %+v", body, got)
		}
	}
}
