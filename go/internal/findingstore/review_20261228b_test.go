package findingstore

import "testing"

// Review 2026-12-28 second pass: a placeholder embedded in
// a segment ("file-{id}.json", "{id}-thumb.jpg") did not
// canonicalise like the concrete instance it stands for
// ("file-123.json" -> "file-{id}.json"), and a compound
// extension split the pair too ("123.tar.gz" stayed
// verbatim while "{id}.tar.gz" lost ".tar"). The same
// hole split into distinct fingerprints depending on
// whether the producer recorded a template or an
// instance, and per concrete id for the suffix form.
func TestReview20261228bEmbeddedPlaceholderTemplates(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"https://h.test/api/files/file-123.json", "https://h.test/api/files/file-{id}.json"},
		{"https://h.test/api/files/file-{id}.json", "https://h.test/api/files/file-{id}.json"},
		{"https://h.test/api/files/file-{userId}.json", "https://h.test/api/files/file-{id}.json"},
		{"https://h.test/api/files/file-[id].json", "https://h.test/api/files/file-{id}.json"},
		{"https://h.test/api/files/123-thumb.jpg", "https://h.test/api/files/{id}-thumb.jpg"},
		{"https://h.test/api/files/{id}-thumb.jpg", "https://h.test/api/files/{id}-thumb.jpg"},
		{"https://h.test/api/files/{userId}-thumb.jpg", "https://h.test/api/files/{id}-thumb.jpg"},
		{"https://h.test/api/files/123.tar.gz", "https://h.test/api/files/{id}.tar.gz"},
		{"https://h.test/api/files/{id}.tar.gz", "https://h.test/api/files/{id}.tar.gz"},
		{"https://h.test/api/files/file-123.tar.gz", "https://h.test/api/files/file-{id}.tar.gz"},
		{"https://h.test/api/files/file-{id}.tar.gz", "https://h.test/api/files/file-{id}.tar.gz"},
	} {
		if got := TemplateURL(tc.raw); got != tc.want {
			t.Errorf("TemplateURL(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
	// Positive controls: word segments with dots or a
	// hyphenated word stay route vocabulary, and a
	// different suffix stays a different route.
	for _, tc := range []struct{ raw, want string }{
		{"https://h.test/api/files/report.final.json", "https://h.test/api/files/report.final.json"},
		{"https://h.test/api/files/annual-report.jpg", "https://h.test/api/files/annual-report.jpg"},
		{"https://h.test/api/files/{id}-large.jpg", "https://h.test/api/files/{id}-large.jpg"},
		{"https://h.test/api/files/report.json", "https://h.test/api/files/report.json"},
		{"https://h.test/api/files/file-[redacted].json", "https://h.test/api/files/file-[redacted].json"},
	} {
		if got := TemplateURL(tc.raw); got != tc.want {
			t.Errorf("TemplateURL(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}
