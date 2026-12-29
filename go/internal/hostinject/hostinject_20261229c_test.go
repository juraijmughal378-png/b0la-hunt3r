package hostinject

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AX third pass: encoding layers in a
// host-steering header name. A percent-encoded dash
// (x%2dforwarded%2dhost) is read as the forwarding
// header by a layer that percent-decodes header names,
// the same obfuscated-spelling class as the underscore
// and dot forms already folded.
func TestLaneAXPercentEncodedHeaderName20261229c(t *testing.T) {
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/reset", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "x%2dforwarded%2dhost", Present: true, Value: "evil.example"},
		},
	}})
	if len(es) != 1 || es[0].Verdict != VerdictHostParamServed {
		t.Errorf("encoded header name: got %v, want one %s entry", es, VerdictHostParamServed)
	}
	// Positive controls: a percent-encoded unrelated
	// header stays ignored, and the plain spelling counts.
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/reset", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "x%2dcustom", Present: true, Value: "evil.example"},
		},
	}})
	if len(es) != 0 {
		t.Errorf("unrelated encoded header: got %v, want none", es)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/reset", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "x-forwarded-host", Present: true, Value: "evil.example"},
		},
	}})
	if len(es) != 1 || es[0].Verdict != VerdictHostParamServed {
		t.Errorf("plain: got %v, want %s", es, VerdictHostParamServed)
	}
}
