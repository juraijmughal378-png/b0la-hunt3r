package smuggleguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AX third pass: encoding layers in a
// framing header name. A percent-encoded dash
// (transfer%2dencoding, content%2dlength) is the same
// obfuscated-spelling class as the underscore form: a
// layer that percent-decodes header names reads the
// framing header a stricter parser never sees.
func TestLaneAXPercentEncodedFramingName20261229c(t *testing.T) {
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/submit", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "content-length", Present: true},
			{Name: "transfer%2dencoding", Present: true},
		},
	}})
	found := false
	for _, e := range es {
		found = found || e.Verdict == VerdictTEObfuscatedName
	}
	if !found {
		t.Errorf("encoded TE name: got %v, want %s", es, VerdictTEObfuscatedName)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/submit", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "content%2dlength", Present: true},
		},
	}})
	if len(es) != 1 || es[0].Verdict != VerdictCLObfuscatedName {
		t.Errorf("encoded CL name: got %v, want one %s entry", es, VerdictCLObfuscatedName)
	}
	// Positive controls: a percent-encoded unrelated
	// header is not framing, and the canonical names
	// alone raise no obfuscation verdict.
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/submit", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "x%2dcustom", Present: true},
		},
	}})
	if len(es) != 0 {
		t.Errorf("unrelated encoded name: got %v, want none", es)
	}
}
