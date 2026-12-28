package injectmark

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 wave S: common interpreter error
// signatures (MySQL unknown-column, Thymeleaf/Django
// template, XML external-entity) paired with a probe.
func TestReview20261228SignatureFamilies(t *testing.T) {
	cases := []struct{ body, family string }{
		{"Unknown column 'x' in 'where clause'", "sql"},
		{"Column count doesn't match value count at row 1", "sql"},
		{"Error resolving template [home], template might not exist or might not be accessible", "template"},
		{"nunjucks render error: unknown block tag", "template"},
		{"org.xml.sax.SAXParseException: DOCTYPE is disallowed", "xml"},
		{"lxml.etree.XMLSyntaxError: Entity 'xxe' not defined", "xml"},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL:    "https://a.example.test/search?q=x%27+OR+1%3D1",
			Status: 500, ResponseBody: tc.body,
		}})
		found := false
		for _, e := range entries {
			if e.Verdict == VerdictProbeError && e.Loud &&
				strings.Contains(strings.Join(e.Families, ","), tc.family) {
				found = true
			}
		}
		if !found {
			t.Errorf("body %q: no loud %s probe-error: %+v", tc.body, tc.family, entries)
		}
	}
	// Positive control: classic SQL signature still loud.
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL:    "https://a.example.test/search?q=x%27+OR+1%3D1",
		Status: 500, ResponseBody: "You have an error in your SQL syntax near",
	}})
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("positive control lost: %+v", entries)
	}
}
