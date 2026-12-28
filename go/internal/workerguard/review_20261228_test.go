package workerguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a parenthesised worker argument was
// only recognised when it wrapped a string literal. The
// same parentheses around a literal new URL(...) or a
// URL.createObjectURL(...) call — shapes the package doc
// inventories — were skipped entirely, so a loud
// cross-origin http worker hid behind one pair of parens.
func TestReview20261228ParenthesisedWorkerArg(t *testing.T) {
	loud := []string{
		`<script>new Worker((new URL("http://cdn.other.test/w.js")))</script>`,
		`<script>new Worker(((new URL("http://cdn.other.test/w.js"))))</script>`,
		`<script>new SharedWorker((new URL("/w.js", "http://cdn.other.test")))</script>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body)})
		if !verdicts(entries)[VerdictHTTPScript].Loud ||
			!verdicts(entries)[VerdictCrossOriginScript].Loud {
			t.Errorf("%s entries = %+v, want loud http+cross-origin", body, entries)
		}
	}

	inline := []string{
		`<script>new Worker((URL.createObjectURL(blob)))</script>`,
		`<script>new SharedWorker(((self.URL.createObjectURL(blob))))</script>`,
	}
	for _, body := range inline {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body)})
		if len(entries) != 1 ||
			entries[0].Verdict != VerdictInlineScript || entries[0].Loud {
			t.Errorf("%s entries = %+v, want quiet inline", body, entries)
		}
	}

	// Safe shapes stay quiet: a parenthesised same-origin
	// new URL is the ordinary shape, and dynamic or
	// non-global arguments are still never guessed.
	entries := Analyze([]models.Exchange{page(
		"https://app.example.test/app",
		`<script>new Worker((new URL("/w.js", location.href)))</script>`)})
	if len(entries) != 1 ||
		entries[0].Verdict != VerdictSameOriginScript || entries[0].Loud {
		t.Fatalf("same-origin control = %+v, want quiet same-origin", entries)
	}
	for _, body := range []string{
		`<script>new Worker((new URL(dynamic)))</script>`,
		`<script>new Worker((foo.createObjectURL(blob)))</script>`,
		`<script>new Worker((new URL("http://cdn.other.test/w.js", dynamicBase)))</script>`,
	} {
		if entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body)}); len(entries) != 0 {
			t.Errorf("%s entries = %+v, want none", body, entries)
		}
	}

	// Positive control: the unparenthesised loud shape
	// still fires.
	entries = Analyze([]models.Exchange{page(
		"https://app.example.test/app",
		`<script>new Worker(new URL("http://cdn.other.test/w.js"))</script>`)})
	if !verdicts(entries)[VerdictHTTPScript].Loud {
		t.Fatalf("positive control = %+v, want loud http", entries)
	}
}
