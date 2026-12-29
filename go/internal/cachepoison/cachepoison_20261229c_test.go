package cachepoison

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AX third pass: host folding in the
// reflected URL. The own host spelled with ideographic
// or halfwidth dots (app\u3002example\u3002test,
// app\uff61example\uff61test) is the same host under
// UTS46, not a foreign host poisoning the cache; the
// reflected-host scan stopped at those dots and judged
// a truncated label foreign.
func TestLaneAXIdeographicOwnHost20261229c(t *testing.T) {
	for _, host := range []string{"app\u3002example\u3002test", "app\uff61example\uff61test", "app\uff0eexample\uff0etest"} {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/page", Status: 200,
			ResponseHeaders: []models.HeaderRecord{
				{Name: "cache-control", Present: true, Value: "public, max-age=60"},
			},
			ResponseBody: `{"next":"https://` + host + `/x"}`,
		}})
		for _, e := range es {
			if e.Verdict == VerdictForeignHost {
				t.Errorf("own host %s: got %v, want no %s", host, es, VerdictForeignHost)
			}
		}
	}
	// Positive controls: a foreign host spelled with
	// ideographic dots still counts, and the plain own
	// host stays quiet.
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/page", Status: 200,
		ResponseHeaders: []models.HeaderRecord{
			{Name: "cache-control", Present: true, Value: "public, max-age=60"},
		},
		ResponseBody: "{\"next\":\"https://evil\u3002example/x\"}",
	}})
	found := false
	for _, e := range es {
		found = found || e.Verdict == VerdictForeignHost
	}
	if !found {
		t.Errorf("foreign ideographic: got %v, want %s", es, VerdictForeignHost)
	}
}
