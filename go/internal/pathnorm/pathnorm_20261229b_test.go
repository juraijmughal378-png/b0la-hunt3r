package pathnorm

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AF second pass: host folding. The
// ideographic full stops U+3002 and U+FF61 are label
// separators under UTS46, so app。example。test and
// app｡example｡test are the same host as
// app.example.test; scoping them apart split the
// canonical-refused evidence from the variant-served
// spelling and the loud verdict never fired.
func TestLaneAFIdeographicHostTwin20261229b(t *testing.T) {
	for _, host := range []string{"app。example。test", "app｡example｡test"} {
		es := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET",
				URL: "https://app.example.test/admin", Status: 403},
			{IdentityLabel: "alice", Method: "GET",
				URL: "https://" + host + "/%61dmin", Status: 200},
		})
		found := false
		for _, e := range es {
			if e.Verdict == VerdictVariantServedCanonicalRefused && e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("host %s: got %v, want loud %s", host, es, VerdictVariantServedCanonicalRefused)
		}
	}
	// Positive controls: a genuinely different host's
	// variant does not borrow the refusal, and the plain
	// same-host twin still counts.
	es := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/admin", Status: 403},
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://other。example。test/%61dmin", Status: 200},
	})
	for _, e := range es {
		if e.Verdict == VerdictVariantServedCanonicalRefused {
			t.Errorf("different host: got %v, want no %s", es, VerdictVariantServedCanonicalRefused)
		}
	}
	es = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/admin", Status: 403},
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/%61dmin", Status: 200},
	})
	found := false
	for _, e := range es {
		if e.Verdict == VerdictVariantServedCanonicalRefused {
			found = true
		}
	}
	if !found {
		t.Errorf("plain twin: got %v, want %s", es, VerdictVariantServedCanonicalRefused)
	}
}
