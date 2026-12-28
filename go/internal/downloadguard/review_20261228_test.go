package downloadguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: blob: download links carry their
// origin inside the URL; they were dropped entirely
// instead of inventoried same-/cross-origin.
func TestReviewBlobDownloadOrigin(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/files",
			`<a href="blob:https://app.example.test/123" download>same</a>`+
				`<a href="blob:https://evil.example.test/123" download>cross</a>`),
	})
	by := verdicts(entries)
	if _, ok := by[VerdictSameOriginDownload]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	if _, ok := by[VerdictCrossOriginDownload]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	// Positive control: an opaque blob origin cannot be
	// judged and stays unreported.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/files", `<a href="blob:null/123" download>x</a>`),
	})
	if len(entries) != 0 {
		t.Fatalf("control entries = %+v", entries)
	}
}
