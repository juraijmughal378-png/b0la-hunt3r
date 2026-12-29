package ssrf

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AX third pass: host folding. The
// ideographic/fullwidth/halfwidth dots U+3002, U+FF0E
// and U+FF61 are label separators under UTS46, so the
// same origin spelled with them is one endpoint; grouping
// them apart split one origin's URL-parameter evidence.
func TestLaneAXIdeographicHostGrouping20261229c(t *testing.T) {
	for _, host := range []string{"app\u3002example\u3002test", "app\uff0eexample\uff0etest", "app\uff61example\uff61test"} {
		es := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET",
				URL: "https://app.example.test/fetch?url=https://example.com/", Status: 200},
			{IdentityLabel: "alice", Method: "GET",
				URL: "https://" + host + "/fetch?url=https://example.com/", Status: 200},
		})
		if len(es) != 1 || es[0].Verdict != VerdictURLParamServed || es[0].Hits != 2 {
			t.Errorf("host %s: got %v, want one %s entry with 2 hits", host, es, VerdictURLParamServed)
		}
	}
	// Positive controls: a genuinely different host stays
	// its own entry, and the plain spelling groups.
	es := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/fetch?url=https://example.com/", Status: 200},
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://other\u3002example\u3002test/fetch?url=https://example.com/", Status: 200},
	})
	if len(es) != 2 {
		t.Errorf("different host: got %v, want two entries", es)
	}
}
