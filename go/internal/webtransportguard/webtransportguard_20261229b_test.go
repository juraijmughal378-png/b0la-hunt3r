package webtransportguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29b: an alias chain through the global object
// itself (const a = window; const b = a;
// new b.WebTransport(...)) opens the same transport as
// new window.WebTransport, as does a destructured
// window. Neither was recognised.
func TestWebtransportguard20261229bGlobalAliasChain(t *testing.T) {
	live := []string{
		`<script>const a=window;const b=a;new b.WebTransport('https://app.example.test/wt')</script>`,
		`<script>const a=globalThis;new a?.WebTransport('https://app.example.test/wt')</script>`,
		`<script>let a;a=self;const b=a;new b['Web'+'Transport']('https://app.example.test/wt')</script>`,
		`<script>const {window:a}=globalThis;const b=a;new b.WebTransport('https://app.example.test/wt')</script>`,
		`<script>const a=window;a={};a=globalThis;new a.WebTransport('https://app.example.test/wt')</script>`,
		// Positive control: the plain spelling.
		`<script>new window.WebTransport('https://app.example.test/wt')</script>`,
	}
	for _, body := range live {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictConnect || got[0].Hits != 1 {
			t.Errorf("body %s got %+v, want one connect hit", body, got)
		}
	}
	for _, body := range []string{
		`<script>const a={};const b=a;new b.WebTransport('https://app.example.test/wt')</script>`,
		`<script>const a=window;a={};new a.WebTransport('https://app.example.test/wt')</script>`,
		`<script>new b.WebTransport('https://app.example.test/wt');const a=window;const b=a;</script>`,
		`<script>const window={};const a=window;new a.WebTransport('https://app.example.test/wt')</script>`,
		`<script>const a=window;new o.a.WebTransport('https://app.example.test/wt')</script>`,
	} {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 0 {
			t.Errorf("body %s got %+v, want none", body, got)
		}
	}
}
