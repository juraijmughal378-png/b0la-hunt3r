package importmapguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave S: per the import-map spec a
// specifier key ending in "/" must map to an address
// ending in "/", and an empty key is invalid; browsers
// reject such a map, so its http target must not read as
// a live plaintext load — malformed inventory instead.
func TestReview20261228TrailingSlashKeyRule(t *testing.T) {
	for _, body := range []string{
		`<script type="importmap">{"imports":{"vue/":"http://cdn.example.test/vue.js"}}</script>`,
		`<script type="importmap">{"imports":{"":"http://cdn.example.test/vue.js"}}</script>`,
		`<script type="importmap">{"scopes":{"/app/":{"vue/":"http://cdn.example.test/vue.js"}}}</script>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body),
		})
		if _, ok := verdicts(entries)[VerdictHTTPTarget]; ok {
			t.Errorf("rejected map read as http load: %s -> %+v", body, entries)
		}
		if _, ok := verdicts(entries)[VerdictMalformed]; !ok {
			t.Errorf("rejected map not malformed: %s -> %+v", body, entries)
		}
	}
	// Positive control: slash key to slash address over
	// http is still the loud plaintext shape.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<script type="importmap">{"imports":{"vue/":"http://cdn.example.test/vue/"}}</script>`),
	})
	if e, ok := verdicts(entries)[VerdictHTTPTarget]; !ok || !e.Loud {
		t.Fatalf("positive control lost: %+v", entries)
	}
}
