package targetblank

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: a same-origin download link is
// honoured as a download — target is ignored and no new
// tab (hence no opener) is created, so it is not a
// _blank shape at all. A cross-origin download attribute
// is ignored by browsers, so that link still navigates
// in a new tab and stays loud.
func TestReview20261229SameOriginDownloadInert(t *testing.T) {
	for _, body := range []string{
		`<a href="/files/report.pdf" download target="_blank">x</a>`,
		`<a href="https://app.example.test/files/report.pdf" download="r.pdf" target="_blank" rel="noopener">x</a>`,
		`<map><area href="/files/report.pdf" download target="_blank"></map>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)})
		if len(entries) != 0 {
			t.Fatalf("download body %s entries = %+v", body, entries)
		}
	}
	// Positive controls: cross-origin download is ignored
	// (still a loud _blank navigation), a relative href
	// under a cross-origin base resolves cross-origin, and
	// a plain same-origin _blank link still inventories.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<a href="https://evil.example.test/report.pdf" download target="_blank">x</a>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginNoRel || !entries[0].Loud {
		t.Fatalf("cross-origin download entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<base href="https://evil.example.test/"><a href="report.pdf" download target="_blank">x</a>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginNoRel || !entries[0].Loud {
		t.Fatalf("cross-origin base download entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<a href="/help" target="_blank">x</a>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginNoRel || entries[0].Loud {
		t.Fatalf("plain same-origin control entries = %+v", entries)
	}
}
