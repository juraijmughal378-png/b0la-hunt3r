package sensitivefile

// Lane AL wave5 (2026-12-30): false-signal and secret
// leakage probe. An OPTIONS preflight 2xx is protocol
// machinery that never returns the file, yet it judged
// sensitive_file_served; and dop_v1_/shpat_ shapes
// printed verbatim as identity, path segment and host
// label (the prefix lists lacked them).

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave5OptionsNotServed(t *testing.T) {
	for _, status := range []int{200, 204} {
		entries := Analyze([]models.Exchange{
			ex("alice", "OPTIONS", "https://app.example.test/.env", status)})
		if len(entries) != 1 || entries[0].Verdict == VerdictServed {
			t.Errorf("OPTIONS %d -> %+v, want inventoried but not served", status, entries)
		}
		if len(entries) == 1 && strings.Contains(entries[0].Detail(), "served a 2xx") {
			t.Errorf("OPTIONS %d detail claims serve: %q", status, entries[0].Detail())
		}
	}
	// Positive controls: GET and HEAD 2xx still judge
	// served (HEAD discloses existence and headers).
	for _, method := range []string{"GET", "HEAD"} {
		entries := Analyze([]models.Exchange{
			ex("alice", method, "https://app.example.test/.env", 200)})
		if len(entries) != 1 || entries[0].Verdict != VerdictServed {
			t.Errorf("%s positive control: %+v", method, entries)
		}
	}
}

func TestWave5SecretShapes(t *testing.T) {
	cases := []models.Exchange{
		ex("dop_v1_zz9", "GET", "https://app.example.test/.env", 200),
		ex("shpat_abcdef", "GET", "https://app.example.test/.env", 200),
		ex("alice", "GET", "https://app.example.test/shpat_abcdef/.env", 200),
		ex("alice", "GET", "https://dop_v1_zz9.example.test/.env", 200),
	}
	for _, c := range cases {
		entries := Analyze([]models.Exchange{c})
		if len(entries) != 1 || entries[0].Verdict != VerdictServed {
			t.Fatalf("%+v -> %+v", c, entries)
		}
		joined := entries[0].Endpoint + strings.Join(entries[0].Identities, ",") +
			entries[0].Detail()
		if strings.Contains(joined, "zz9") || strings.Contains(joined, "shpat_") {
			t.Errorf("LEAK %+v -> %+v", c, entries[0])
		}
	}
	// Positive control: ordinary segment and identity print.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/risk-management/.env", 200)})
	if len(entries) != 1 ||
		entries[0].Endpoint != "https://app.example.test/risk-management/.env" ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Errorf("positive control: %+v", entries)
	}
}
