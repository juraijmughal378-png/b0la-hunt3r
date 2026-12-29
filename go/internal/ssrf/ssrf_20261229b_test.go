package ssrf

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AF second pass: duplicate JSON keys.
// Stacks disagree on first-vs-last duplicate keys, so a
// metadata destination in the first "url" copy is a real
// destination even when a public URL overwrites it in a
// last-wins parse (corspreflight already streams JSON
// for exactly this reason).
func TestLaneAFDuplicateJSONKeys20261229b(t *testing.T) {
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/fetch", Status: 200,
		RequestBody: `{"url":"http://169.254.169.254/latest/","url":"https://example.com/"}`,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictMetadataEndpointReferenced {
		t.Errorf("duplicate url keys: got %v, want one %s entry", es, VerdictMetadataEndpointReferenced)
	}
	// Positive controls: the reverse order (already caught
	// by last-wins parsing) and duplicate public copies.
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/fetch", Status: 200,
		RequestBody: `{"url":"https://example.com/","url":"http://169.254.169.254/latest/"}`,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictMetadataEndpointReferenced {
		t.Errorf("reverse duplicate: got %v, want %s", es, VerdictMetadataEndpointReferenced)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/fetch", Status: 200,
		RequestBody: `{"url":"https://example.com/","url":"https://example.org/"}`,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictURLParamServed {
		t.Errorf("duplicate public: got %v, want %s", es, VerdictURLParamServed)
	}
}
