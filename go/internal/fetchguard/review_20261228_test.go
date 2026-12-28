package fetchguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: fetch(new Request(url, init)) hides
// both the literal target and the credentials option
// inside the Request constructor.
func TestReviewFetchRequestConstructor(t *testing.T) {
	for _, body := range []string{
		`<script>fetch(new Request("https://api.other.example.test/me", {credentials: "include"}))</script>`,
		`<script>fetch(new Request("https://api.other.example.test/me"), {credentials: "include"})</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/me", body)})
		e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]
		if !ok || !e.Loud {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
	// Positive control: same-origin Request stays quiet.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/me",
			`<script>fetch(new Request("https://app.example.test/me", {credentials: "include"}))</script>`),
	})
	if _, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]; ok {
		t.Fatalf("control entries = %+v", entries)
	}
}
