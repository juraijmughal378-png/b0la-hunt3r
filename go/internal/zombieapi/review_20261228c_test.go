package zombieapi

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave AQ third pass (2026-12-28): API Gateway hosts
// (<api-id>.execute-api.<region>.amazonaws.com) are
// tenant-per-subdomain like the sharedSuffixes
// platforms, but registrableDomain pooled them under
// amazonaws.com, so v1 on one customer's API and v2
// on another's fabricated an old-version verdict
// across unrelated services.
func TestReview20261228cExecuteAPIHostsNotPooled(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://abc123.execute-api.us-east-1.amazonaws.com/v1/users", 200, `{}`),
		ex("alice", "GET", "https://xyz789.execute-api.us-east-1.amazonaws.com/v2/users", 200, `{}`),
		// Same api-id in another region is a different
		// API too.
		ex("alice", "GET", "https://abc123.execute-api.eu-west-1.amazonaws.com/v2/users", 200, `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("unrelated execute-api hosts must not pool: %+v", entries)
	}
	// Positive control: v1+v2 on the SAME execute-api
	// host is still the zombie shape.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://abc123.execute-api.us-east-1.amazonaws.com/v1/users", 200, `{}`),
		ex("alice", "GET", "https://abc123.execute-api.us-east-1.amazonaws.com/v2/users", 200, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed {
		t.Fatalf("same execute-api host v1+v2 must flag: %+v", entries)
	}
	// Positive control: ordinary subdomain sprawl on
	// one registrable domain still flags.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://staging.example.test/users", 200, `{}`),
		ex("alice", "GET", "https://api.example.test/users", 200, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictNonProdHost {
		t.Fatalf("staging/api sprawl must still flag: %+v", entries)
	}
}
