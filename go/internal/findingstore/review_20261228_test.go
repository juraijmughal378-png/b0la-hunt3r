package findingstore

import "testing"

// Wave T lane A (2026-12-28): a route placeholder carrying a
// file extension ("{id}.json", "[id].json", ":id.json") did
// not canonicalise like the concrete instance it stands for
// ("123.json" -> "{id}.json"): bracketed forms stayed
// verbatim and the colon form dropped the extension, so the
// same hole split into distinct fingerprints depending on
// whether the producer recorded a template or an instance.
func TestReview20261228PlaceholderWithExtensionTemplates(t *testing.T) {
	want := "https://h.test/api/files/{id}.json"
	for _, raw := range []string{
		"https://h.test/api/files/123.json",
		"https://h.test/api/files/{id}.json",
		"https://h.test/api/files/{userId}.json",
		"https://h.test/api/files/[id].json",
		"https://h.test/api/files/<int:user_id>.json",
		"https://h.test/api/files/:id.json",
	} {
		if got := TemplateURL(raw); got != want {
			t.Errorf("TemplateURL(%q) = %q, want %q", raw, got, want)
		}
	}
	// Positive controls: a different extension stays a
	// different route, an ordinary word segment with an
	// extension is route vocabulary, and a bare placeholder
	// still templates without inventing an extension.
	if got := TemplateURL("https://h.test/api/files/{id}.pdf"); got != "https://h.test/api/files/{id}.pdf" {
		t.Errorf("pdf placeholder = %q, want {id}.pdf kept distinct", got)
	}
	if got := TemplateURL("https://h.test/api/files/report.json"); got != "https://h.test/api/files/report.json" {
		t.Errorf("word segment = %q, want report.json unchanged", got)
	}
	if got := TemplateURL("https://h.test/api/users/{userId}"); got != "https://h.test/api/users/{id}" {
		t.Errorf("bare placeholder = %q, want {id}", got)
	}
}
