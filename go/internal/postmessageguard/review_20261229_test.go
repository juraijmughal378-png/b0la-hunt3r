package postmessageguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: substring origin checks are bypassable —
// endsWith("app.example.test") matches an attacker host
// ending in that string, includes matches it as a
// subdomain label of an attacker origin, and startsWith
// matches it as a prefix of an attacker origin. They are
// not an origin check. Double-escaped script content is
// still script a browser runs.
func TestReview20261229WeakOriginChecksAndDoubleEscape(t *testing.T) {
	for _, body := range []string{
		`<script>window.addEventListener("message",e=>{if(e.origin.endsWith("app.example.test"))act(e.data)})</script>`,
		`<script>window.addEventListener("message",e=>{if(e.origin.includes("app.example.test"))act(e.data)})</script>`,
		`<script>window.addEventListener("message",e=>{if(e.origin.startsWith("https://app.example.test"))act(e.data)})</script>`,
		`<script><!--
<script>
</script>
window.addEventListener("message",e=>act(e.data))</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if e, ok := verdicts(entries)[VerdictListenerNoOriginCheck]; !ok || !e.Loud {
			t.Errorf("weak/no origin check %q not loud: %+v", body, entries)
		}
		if _, ok := verdicts(entries)[VerdictListenerWithOriginCheck]; ok {
			t.Errorf("weak origin check %q credited as check: %+v", body, entries)
		}
	}
	// Controls: exact equality (either polarity) is a
	// real check and stays quiet; an unchecked listener
	// still loud.
	for _, body := range []string{
		`<script>window.addEventListener("message",e=>{if(e.origin==="https://app.example.test")act(e.data)})</script>`,
		`<script>window.addEventListener("message",e=>{if(e.origin!=="https://app.example.test")return;act(e.data)})</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if e, ok := verdicts(entries)[VerdictListenerWithOriginCheck]; !ok || e.Loud {
			t.Errorf("exact origin check %q: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page(
		`<script>window.addEventListener("message",e=>act(e.data))</script>`)})
	if e, ok := verdicts(entries)[VerdictListenerNoOriginCheck]; !ok || !e.Loud {
		t.Errorf("unchecked listener: %+v", entries)
	}
}
