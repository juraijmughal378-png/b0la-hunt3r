package smuggleguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane K: an h2c upgrade shape — Upgrade
// together with HTTP2-Settings on a served request — is
// the h2c-smuggling primitive (a front-end forwarding
// the upgrade while the back-end speaks HTTP/2 on the
// reused connection) and carried no verdict at all.
func TestLaneKH2CUpgrade20261229(t *testing.T) {
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/submit", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "Upgrade", Present: true},
			{Name: "HTTP2-Settings", Present: true},
			{Name: "Connection", Present: true},
		},
	}})
	if len(es) != 1 || es[0].Verdict != VerdictH2CUpgrade || !es[0].Loud {
		t.Fatalf("h2c upgrade: got %v, want one loud %s entry", es, VerdictH2CUpgrade)
	}
	if d := es[0].Detail(); !strings.Contains(d, "h2c") {
		t.Errorf("h2c detail: got %q, want it to name the shape", d)
	}
	// Positive controls: Upgrade alone (the websocket
	// shape), HTTP2-Settings alone, and a refused upgrade
	// attempt are not the served smuggling shape.
	for _, tc := range []struct {
		name    string
		status  int
		headers []models.HeaderRecord
	}{
		{"upgrade only", 200, []models.HeaderRecord{{Name: "Upgrade", Present: true}}},
		{"settings only", 200, []models.HeaderRecord{{Name: "HTTP2-Settings", Present: true}}},
		{"refused", 403, []models.HeaderRecord{
			{Name: "Upgrade", Present: true},
			{Name: "HTTP2-Settings", Present: true},
		}},
	} {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/submit", Status: tc.status,
			RequestHeaders: tc.headers,
		}})
		if len(es) != 0 {
			t.Errorf("%s: got %v, want none", tc.name, es)
		}
	}
}
