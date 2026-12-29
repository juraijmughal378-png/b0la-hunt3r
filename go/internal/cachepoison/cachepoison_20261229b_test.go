package cachepoison

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AF second pass: encoding layers in the
// reflected URL. A foreign host reflected percent-encoded
// (once or twice) in a shared-cacheable body is the same
// poisoned absolute URL a decoding client follows, but
// the scan only recognised literal "//" spellings.
func TestLaneAFEncodedReflectedHost20261229b(t *testing.T) {
	for _, body := range []string{
		`{"next":"https%3A%2F%2Fevil.example%2Fx"}`,
		`{"next":"https%253A%252F%252Fevil.example%252Fx"}`,
	} {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/page", Status: 200,
			ResponseHeaders: []models.HeaderRecord{
				{Name: "cache-control", Present: true, Value: "public, max-age=60"},
			},
			ResponseBody: body,
		}})
		found := false
		for _, e := range es {
			if e.Verdict == VerdictForeignHost && e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("body %s: got %v, want loud %s", body, es, VerdictForeignHost)
		}
	}
	// Positive controls: the own host percent-encoded is
	// not foreign, and the plain foreign spelling (already
	// caught) still counts.
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/page", Status: 200,
		ResponseHeaders: []models.HeaderRecord{
			{Name: "cache-control", Present: true, Value: "public, max-age=60"},
		},
		ResponseBody: `{"next":"https%3A%2F%2Fapp.example.test%2Fx"}`,
	}})
	for _, e := range es {
		if e.Verdict == VerdictForeignHost {
			t.Errorf("own host encoded: got %v, want no %s", es, VerdictForeignHost)
		}
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/page", Status: 200,
		ResponseHeaders: []models.HeaderRecord{
			{Name: "cache-control", Present: true, Value: "public, max-age=60"},
		},
		ResponseBody: `{"next":"https://evil.example/x"}`,
	}})
	found := false
	for _, e := range es {
		if e.Verdict == VerdictForeignHost {
			found = true
		}
	}
	if !found {
		t.Errorf("plain foreign: got %v, want %s", es, VerdictForeignHost)
	}
}
