package eventsourceguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29b: an alias chain through the global object
// itself (const a = window; const b = a;
// new b.EventSource(...)) opens the same stream as
// new window.EventSource, as does a destructured
// window. Neither was recognised, so a credentialed
// cross-origin stream spelled this way was missed.
func TestEventsourceguard20261229bGlobalAliasChain(t *testing.T) {
	loud := []string{
		`<script>const a=window;const b=a;new b.EventSource("https://api.other.example.test/s",{withCredentials:true})</script>`,
		`<script>const a=globalThis;new a?.EventSource("https://api.other.example.test/s",{withCredentials:true})</script>`,
		`<script>let a;a=self;const b=a;new b['Event'+'Source']("https://api.other.example.test/s",{withCredentials:true})</script>`,
		`<script>const {window:a}=globalThis;const b=a;new b.EventSource("https://api.other.example.test/s",{withCredentials:true})</script>`,
		`<script>const a=window;a={};a=globalThis;new a.EventSource("https://api.other.example.test/s",{withCredentials:true})</script>`,
		// Positive control: the plain spelling.
		`<script>new window.EventSource("https://api.other.example.test/s",{withCredentials:true})</script>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{page("https://app.example.test/feed", body)})
		e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]
		if !ok || !e.Loud || e.Hits != 1 {
			t.Errorf("body %s entries = %+v, want one loud credentialed cross-origin", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page("https://app.example.test/feed",
		`<script>const a=window;const b=a;new b.EventSource("/s",{withCredentials:true})</script>`)})
	if _, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]; ok {
		t.Errorf("same-origin control entries = %+v", entries)
	}
	if e, ok := verdicts(entries)[VerdictSameOrigin]; !ok || e.Loud {
		t.Errorf("same-origin control entries = %+v", entries)
	}
	for _, body := range []string{
		`<script>const a={};const b=a;new b.EventSource("https://api.other.example.test/s",{withCredentials:true})</script>`,
		`<script>const a=window;a={};new a.EventSource("https://api.other.example.test/s",{withCredentials:true})</script>`,
		`<script>new b.EventSource("https://api.other.example.test/s",{withCredentials:true});const a=window;const b=a;</script>`,
		`<script>const window={};const a=window;new a.EventSource("https://api.other.example.test/s",{withCredentials:true})</script>`,
		`<script>const a=window;new o.a.EventSource("https://api.other.example.test/s",{withCredentials:true})</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/feed", body)})
		if len(entries) != 0 {
			t.Errorf("body %s entries = %+v, want none", body, entries)
		}
	}
}
