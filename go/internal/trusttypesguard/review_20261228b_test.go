package trusttypesguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: a recorded page URL spelled the way
// a browser reads it — "https:app.example.test/x" (special
// scheme, authority implied), backslashes as slashes, or a
// tab inside the scheme (the WHATWG URL parser strips
// tab/LF/CR anywhere) — was dropped instead of judged.
// The origin key also re-parsed the raw URL with net/url,
// so percent-spelled hosts pooled distinct origins under
// "" and an explicit default port split one origin.
func TestReview20261228bBrowserSpelledPageAndOriginKey(t *testing.T) {
	for _, pageURL := range []string{
		"https:app.example.test/dashboard",
		"https:/app.example.test/dashboard",
		`https:\\app.example.test\dashboard`,
		"htt\tps://app.example.test/dashboard",
		"https\t://app.example.test/dashboard",
		"\thttps://app.example.test/dashboard",
	} {
		got := Analyze([]models.Exchange{page(pageURL, reviewBody)})
		if len(got) != 1 || got[0].Verdict != VerdictEnforced ||
			got[0].Loud || got[0].Template != "/dashboard" {
			t.Errorf("browser-spelled page %q: %+v, want quiet enforced /dashboard",
				pageURL, got)
		}
	}
	// Browser spellings and the explicit default port are
	// the same origin as the plain spelling.
	got := Analyze([]models.Exchange{
		page("https:app.example.test/dashboard", reviewBody),
		page("htt\tps://app.example.test/dashboard", reviewBody),
		page("https://app.example.test:443/dashboard", reviewBody),
		page("https://app.example.test/dashboard", reviewBody),
	})
	if len(got) != 1 || got[0].Hits != 4 {
		t.Errorf("one-origin spellings split: %+v, want 1 entry / 4 hits", got)
	}
	// Distinct percent-spelled origins never pool.
	got = Analyze([]models.Exchange{
		page("https://%61.example.test/dashboard", reviewBody),
		page("https://%62.example.test/dashboard", reviewBody),
	})
	if len(got) != 2 {
		t.Errorf("percent origins pooled: %+v, want 2 entries", got)
	}
	// Positive controls: wildcard on a spelled page stays
	// loud; plain enforced stays quiet.
	wild := page("https:app.example.test/dashboard",
		`<html><head><meta http-equiv="Content-Security-Policy" content="trusted-types *"></head><body>x</body></html>`)
	got = Analyze([]models.Exchange{wild})
	if len(got) != 1 || got[0].Verdict != VerdictWildcardPolicy || !got[0].Loud {
		t.Errorf("loud control: %+v", got)
	}
	got = Analyze([]models.Exchange{
		page("https://app.example.test/dashboard", reviewBody)})
	if len(got) != 1 || got[0].Verdict != VerdictEnforced || got[0].Loud {
		t.Errorf("quiet control: %+v", got)
	}
	// Lookalike: a non-special scheme gains no implied
	// authority, so the page stays unjudged.
	got = Analyze([]models.Exchange{
		page("ftp:app.example.test/dashboard", reviewBody)})
	if len(got) != 0 {
		t.Errorf("non-special lookalike: %+v, want none", got)
	}
}
