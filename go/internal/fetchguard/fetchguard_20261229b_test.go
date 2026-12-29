package fetchguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29b: an alias chain through the global object
// itself (const a = window; const b = a; b.fetch(...))
// reaches the same fetch as window.fetch, as does a
// destructured window and a parenthesised optional-chain
// callee ((window?.fetch)(...)). None was recognised, so
// a credentialed cross-origin call spelled this way was
// missed entirely.
func TestFetchguard20261229bGlobalAliasChain(t *testing.T) {
	loud := []string{
		`<script>const a=window;const b=a;b.fetch("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>const a=globalThis;a?.fetch?.("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>let a;a=self;const b=a;b['fet'+'ch']("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>const {window:a}=globalThis;const b=a;b.fetch("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>const a=window.window;a.fetch("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>const a=window;a={};a=globalThis;a.fetch("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>(window?.fetch)("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>const a=window;(a?.fetch)("https://api.other.example.test/me",{credentials:"include"})</script>`,
		// Positive control: the plain spelling.
		`<script>window.fetch("https://api.other.example.test/me",{credentials:"include"})</script>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{page("https://app.example.test/me", body)})
		e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]
		if !ok || !e.Loud || e.Hits != 1 {
			t.Errorf("body %s entries = %+v, want one loud credentialed cross-origin", body, entries)
		}
	}
	// Same alias chain to a same-origin target stays quiet.
	entries := Analyze([]models.Exchange{page("https://app.example.test/me",
		`<script>const a=window;const b=a;b.fetch("/api/me",{credentials:"include"})</script>`)})
	if _, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]; ok {
		t.Errorf("same-origin control entries = %+v", entries)
	}
	if e, ok := verdicts(entries)[VerdictSameOrigin]; !ok || e.Loud {
		t.Errorf("same-origin control entries = %+v", entries)
	}
	// Controls that must stay unreported: a non-global
	// object, an alias reassigned away, a use before the
	// assignment, an alias of a shadowed window, and a
	// property that merely shares the alias name.
	for _, body := range []string{
		`<script>const a={};const b=a;b.fetch("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>const a=window;a={};a.fetch("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>b.fetch("https://api.other.example.test/me",{credentials:"include"});const a=window;const b=a;</script>`,
		`<script>const window={};const a=window;a.fetch("https://api.other.example.test/me",{credentials:"include"})</script>`,
		`<script>const a=window;o.a.fetch("https://api.other.example.test/me",{credentials:"include"})</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/me", body)})
		if len(entries) != 0 {
			t.Errorf("body %s entries = %+v, want none", body, entries)
		}
	}
}
