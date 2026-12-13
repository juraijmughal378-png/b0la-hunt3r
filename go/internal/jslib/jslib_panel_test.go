package jslib

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage review 2026-12-13: npm-CDN @ versions and
// v-prefixed versions are real-world script URLs.
func TestNpmCDNAndVPrefixedVersions(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/page",
			ResponseBody: `<script src="https://unpkg.com/jquery@3.4.1/dist/jquery.min.js"></script>` +
				`<script src="https://cdn.jsdelivr.net/npm/vue@2.6.14/dist/vue.js"></script>` +
				`<script src="/js/bootstrap-v2.3.2.min.js"></script>`},
	})
	by := map[string]bool{}
	for _, e := range entries {
		by[e.Verdict] = e.Loud
	}
	if !by[VerdictOutdatedVulnerable] || !by[VerdictEOL] {
		t.Fatalf("entries = %+v", entries)
	}
}
