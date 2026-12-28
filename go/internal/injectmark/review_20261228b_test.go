package injectmark

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b wave AZ: more interpreter error
// signatures (PostgreSQL unterminated string, Mongo
// unknown operator, Liquid template, expat XML).
func TestReview20261228bSignatureFamilies(t *testing.T) {
	cases := []struct{ body, family string }{
		{"ERROR: unterminated quoted string at or near \"'\u0027\"", "sql"},
		{"MongoServerError: unknown operator: $where2", "nosql"},
		{"Liquid error: undefined filter money2", "template"},
		{"xml.parsers.expat.ExpatError: not well-formed (invalid token)", "xml"},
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
