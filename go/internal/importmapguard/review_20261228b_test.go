package importmapguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b wave AZ: the slash-key rule judges
// the address path; a query/fragment after a slash path
// does not invalidate the map, so an http target is the
// live plaintext load it is.
func TestReview20261228bSlashKeyQueryFragment(t *testing.T) {
	for _, addr := range []string{
		"http://cdn.example.test/vue/?v=2",
		"http://cdn.example.test/vue/#build",
	} {
		body := `<script type="importmap">{"imports":{"vue/":"` + addr + `"}}</script>`
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body),
		})
		e, ok := verdicts(entries)[VerdictHTTPTarget]
		if !ok || !e.Loud {
			t.Errorf("addr %s not http-loud: %+v", addr, entries)
		}
		if _, ok := verdicts(entries)[VerdictMalformed]; ok {
			t.Errorf("addr %s read malformed: %+v", addr, entries)
		}
	}
	// Positive control: non-slash path stays malformed
	// even when the query itself ends in a slash.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<script type="importmap">{"imports":{"vue/":"http://cdn.example.test/vue?next=/"}}</script>`),
	})
	if _, ok := verdicts(entries)[VerdictMalformed]; !ok {
		t.Fatalf("non-slash path not malformed: %+v", entries)
	}
	if _, ok := verdicts(entries)[VerdictHTTPTarget]; ok {
		t.Fatalf("rejected map read as http load: %+v", entries)
	}
}
