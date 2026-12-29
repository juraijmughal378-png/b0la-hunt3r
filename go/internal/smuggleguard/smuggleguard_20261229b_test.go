package smuggleguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AF second pass: host folding. The
// ideographic full stops U+3002 and U+FF61 are label
// separators under UTS46, so app。example。test and
// app｡example｡test are the same origin as
// app.example.test; grouping them apart split one
// origin's framing evidence into separate entries.
func TestLaneAFIdeographicHostGrouping20261229b(t *testing.T) {
	headers := []models.HeaderRecord{
		{Name: "content-length", Present: true},
		{Name: "transfer-encoding", Present: true},
	}
	for _, host := range []string{"app。example。test", "app｡example｡test"} {
		es := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST",
				URL: "https://app.example.test/submit", Status: 200,
				RequestHeaders: headers},
			{IdentityLabel: "alice", Method: "POST",
				URL: "https://" + host + "/submit", Status: 200,
				RequestHeaders: headers},
		})
		if len(es) != 1 || es[0].Verdict != VerdictCLTEBothServed || es[0].Hits != 2 {
			t.Errorf("host %s: got %v, want one %s entry with 2 hits", host, es, VerdictCLTEBothServed)
		}
	}
	// Positive controls: a genuinely different host stays
	// its own entry, and the plain spelling groups.
	es := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST",
			URL: "https://app.example.test/submit", Status: 200,
			RequestHeaders: headers},
		{IdentityLabel: "alice", Method: "POST",
			URL: "https://other。example。test/submit", Status: 200,
			RequestHeaders: headers},
	})
	if len(es) != 2 {
		t.Errorf("different host: got %v, want two entries", es)
	}
	es = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST",
			URL: "https://app.example.test/submit", Status: 200,
			RequestHeaders: headers},
		{IdentityLabel: "alice", Method: "POST",
			URL: "https://app.example.test/submit", Status: 200,
			RequestHeaders: headers},
	})
	if len(es) != 1 || es[0].Hits != 2 {
		t.Errorf("plain grouping: got %v, want one entry with 2 hits", es)
	}
}
