package hostinject

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane K: host-steering header spellings
// (X-Host-Override, X-Real-Host, X-Original-Hostname,
// X-Forwarded-Domain, X-Virtual-Host) evaded the
// inventory while their X-Forwarded-Host kin were caught.
func TestLaneKHostSteeringHeaders20261229(t *testing.T) {
	for _, h := range []string{
		"x-host-override", "x-real-host",
		"x-original-hostname", "x-forwarded-domain", "x-virtual-host",
	} {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/reset", Status: 200,
			RequestHeaders: []models.HeaderRecord{{Name: h, Present: true}},
		}})
		if len(es) != 1 || es[0].Verdict != VerdictHostParamServed {
			t.Errorf("header %s: got %v, want one %s entry", h, es, VerdictHostParamServed)
		}
	}
	// Positive controls: X-Forwarded-For is not a host
	// carrier, and a no-boundary lookalike parameter stays
	// quiet.
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/reset", Status: 200,
		RequestHeaders: []models.HeaderRecord{{Name: "x-forwarded-for", Present: true}},
	}})
	if len(es) != 0 {
		t.Errorf("x-forwarded-for: got %v, want none", es)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL:    "https://app.example.test/reset?ghost=evil.example",
		Status: 200,
	}})
	if len(es) != 0 {
		t.Errorf("ghost param: got %v, want none", es)
	}
}
