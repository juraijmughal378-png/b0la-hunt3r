package fetchguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane G: a computed member name built from
// concatenated string literals still names the global
// fetch (window['fet'+'ch'] is window.fetch), exactly as
// a computed option key built the same way already
// counts. The bracket parser accepted only a single
// literal, so the credentialed cross-origin call below
// was missed entirely.
func TestFetchguard20261229BracketConcatFetch(t *testing.T) {
	loud := []string{
		`<script>window['fet'+'ch']("https://api.other.example.test/me", {credentials: "include"})</script>`,
		`<script>globalThis["fet" + "ch"]("https://api.other.example.test/me", {credentials: "include"})</script>`,
		`<script>self?.['fet'+'ch']?.("https://api.other.example.test/me", {credentials: "include"})</script>`,
		`<script>window[('fetch')]("https://api.other.example.test/me", {credentials: "include"})</script>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{page("https://app.example.test/me", body)})
		e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]
		if !ok || !e.Loud || e.Hits != 1 {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
	// Positive control: the same spelling to a same-origin
	// target stays quiet, not credentialed cross-origin.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/me",
			`<script>window['fet'+'ch']("/api/me", {credentials: "include"})</script>`),
	})
	if _, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]; ok {
		t.Fatalf("control entries = %+v", entries)
	}
	if e, ok := verdicts(entries)[VerdictSameOrigin]; !ok || e.Loud {
		t.Fatalf("control entries = %+v", entries)
	}
	// Controls that must stay unreported: a concatenated
	// name that is not fetch, a dynamic part glued to the
	// literal, and a shadowed qualifier.
	for _, body := range []string{
		`<script>window['fet'+'x']("https://api.other.example.test/me", {credentials: "include"})</script>`,
		`<script>window['fetch'+suffix]("https://api.other.example.test/me", {credentials: "include"})</script>`,
		`<script>const window = {}; window['fet'+'ch']("https://api.other.example.test/me", {credentials: "include"})</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/me", body)})
		if len(entries) != 0 {
			t.Fatalf("body %s entries = %+v, want none", body, entries)
		}
	}
}
