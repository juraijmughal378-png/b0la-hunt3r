package xhrguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29b: a parenthesised optional-chain callee
// ((x?.open)(...)) is the same open() call as x.open(...)
// — grouping parentheses do not change the receiver —
// including through a receiver alias chain and a computed
// member name. It was missed, so a credentialed
// cross-origin call spelled this way hid.
func TestXhrguard20261229bParenthesisedOptionalOpen(t *testing.T) {
	loud := []string{
		`<script>(x?.open)("GET","https://evil.example.test/api");x.withCredentials=true</script>`,
		`<script>((x.open))("GET","https://evil.example.test/api");x.withCredentials=true</script>`,
		`<script>(x?.['op'+'en'])("GET","https://evil.example.test/api");x.withCredentials=true</script>`,
		`<script>const a=x;const b=a;(b?.open)("GET","https://evil.example.test/api");b.withCredentials=true</script>`,
		// Positive control: the plain spelling.
		`<script>x.open("GET","https://evil.example.test/api");x.withCredentials=true</script>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{page("https://app.example.test/x", body)})
		e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]
		if !ok || !e.Loud || e.Hits != 1 {
			t.Errorf("body %s entries = %+v, want one loud credentialed cross-origin", body, entries)
		}
	}
	// Same spelling to a same-origin target stays quiet.
	entries := Analyze([]models.Exchange{page("https://app.example.test/x",
		`<script>(x?.open)("GET","/api");x.withCredentials=true</script>`)})
	if _, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]; ok {
		t.Errorf("same-origin control entries = %+v", entries)
	}
	if e, ok := verdicts(entries)[VerdictSameOrigin]; !ok || e.Loud {
		t.Errorf("same-origin control entries = %+v", entries)
	}
	// Controls: a different method, and a call-result
	// receiver whose credentials cannot be named (quiet
	// cross-origin at most, never loud).
	entries = Analyze([]models.Exchange{page("https://app.example.test/x",
		`<script>(x?.close)("GET","https://evil.example.test/api");x.withCredentials=true</script>`)})
	if len(entries) != 0 {
		t.Errorf("close control entries = %+v, want none", entries)
	}
	entries = Analyze([]models.Exchange{page("https://app.example.test/x",
		`<script>(getXHR().open)("GET","https://evil.example.test/api")</script>`)})
	if e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]; ok && e.Loud {
		t.Errorf("call-result control entries = %+v, want not loud", entries)
	}
}
