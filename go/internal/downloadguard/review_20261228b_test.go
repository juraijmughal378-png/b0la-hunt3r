package downloadguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: a <base href> re-targets every
// relative download link; resolving against the page URL
// alone misjudged cross-origin and downgrade links as
// same-origin.
func TestReviewBaseHrefDownloadOrigin(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/files",
			`<base href="https://cdn.example.test/assets/">`+
				`<a href="report.zip" download>cross</a>`),
	})
	if _, ok := verdicts(entries)[VerdictCrossOriginDownload]; !ok {
		t.Fatalf("cross entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/files",
			`<base href="http://app.example.test/assets/">`+
				`<a href="report.zip" download>downgrade</a>`),
	})
	if _, ok := verdicts(entries)[VerdictDownloadDowngrade]; !ok {
		t.Fatalf("downgrade entries = %+v", entries)
	}
	// Positive controls: a same-origin base keeps the
	// link same-origin, and an inert base inside a
	// template does not re-target anything.
	for _, body := range []string{
		`<base href="/assets/"><a href="report.zip" download>same</a>`,
		`<template><base href="https://cdn.example.test/"></template>` +
			`<a href="/report.zip" download>same</a>`,
	} {
		entries = Analyze([]models.Exchange{
			page("https://app.example.test/files", body),
		})
		by := verdicts(entries)
		if _, ok := by[VerdictSameOriginDownload]; !ok || len(entries) != 1 {
			t.Fatalf("control body %s entries = %+v", body, entries)
		}
	}
}
