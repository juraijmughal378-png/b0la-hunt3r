package targetblank

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: a recorded page URL spelled the way
// a browser reads it — "https:app.example.test/x" (special
// scheme, authority implied), backslashes as slashes, or a
// tab inside the scheme (the WHATWG URL parser strips
// tab/LF/CR anywhere) — was dropped instead of being read
// as the https page it is, so its _blank links vanished.
func TestReview20261228bBrowserSpelledPage(t *testing.T) {
	for _, pageURL := range []string{
		"https:app.example.test/x",
		"https:/app.example.test/x",
		`https:\\app.example.test\x`,
		`https:/\app.example.test/x`,
		"htt\tps://app.example.test/x",
		"https\t://app.example.test/x",
		"\thttps://app.example.test/x",
		"https://app.example.test/x\t",
	} {
		got := Analyze([]models.Exchange{
			reviewPage("alice", "GET", pageURL, reviewBody)})
		if len(got) != 1 || got[0].Verdict != VerdictCrossOriginNoRel ||
			!got[0].Loud || got[0].Template != "/x" {
			t.Errorf("browser-spelled page %q: %+v, want loud cross-origin /x",
				pageURL, got)
		}
	}
	// Browser spellings are the same origin as the plain
	// spelling for aggregation.
	got := Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https:app.example.test/x", reviewBody),
		reviewPage("alice", "GET", "htt\tps://app.example.test/x", reviewBody),
		reviewPage("alice", "GET", "https://app.example.test/x", reviewBody),
	})
	if len(got) != 1 || got[0].Hits != 3 {
		t.Errorf("browser spellings split: %+v, want 1 entry / 3 hits", got)
	}
	// Positive controls: a protected link on a spelled page
	// stays quiet, and a relative href resolves same-origin
	// against the spelled host.
	quiet := Analyze([]models.Exchange{
		reviewPage("alice", "GET", "https:app.example.test/x",
			`<a href="https://evil.example.test/x" target="_blank" rel="noopener">x</a>`),
	})
	if len(quiet) != 1 || quiet[0].Verdict != VerdictProtected || quiet[0].Loud {
		t.Errorf("quiet control: %+v", quiet)
	}
	same := Analyze([]models.Exchange{
		reviewPage("alice", "GET", `https:\\app.example.test\x`,
			`<a href="/help" target="_blank">x</a>`),
	})
	if len(same) != 1 || same[0].Verdict != VerdictSameOriginNoRel || same[0].Loud {
		t.Errorf("same-origin control: %+v", same)
	}
	// Lookalike: a non-special scheme gains no implied
	// authority, so the page stays unjudged.
	none := Analyze([]models.Exchange{
		reviewPage("alice", "GET", "ftp:app.example.test/x", reviewBody),
	})
	if len(none) != 0 {
		t.Errorf("non-special lookalike: %+v, want none", none)
	}
}
