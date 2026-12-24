package sarif

import (
	"strings"
	"testing"
)

// Lane AG 2026-12-24: signals SARIF results must be
// machine-readably not findings and not authenticated,
// whatever the signal verdict/loudness.
func TestSignalSARIFHonestyProperties(t *testing.T) {
	log := BuildSignalLog([]SignalInput{
		{Module: "adminpath", Verdict: "privileged_route_open", Subject: "/admin", Loud: true},
		{Module: "ids", Verdict: "sequential_ids", Subject: "/api/notes/1"},
	})
	if len(log.Runs) != 1 || len(log.Runs[0].Results) != 2 {
		t.Fatalf("results = %+v, want 2", log.Runs)
	}
	for _, res := range log.Runs[0].Results {
		if res.Level == "error" {
			t.Fatalf("signal %s at error level — signals are not findings", res.RuleID)
		}
		if got, ok := res.Properties["isFinding"].(bool); !ok || got {
			t.Fatalf("%s isFinding = %v, want false", res.RuleID, res.Properties["isFinding"])
		}
		if got, ok := res.Properties["authenticatedFinding"].(bool); !ok || got {
			t.Fatalf("%s authenticatedFinding = %v, want false", res.RuleID, res.Properties["authenticatedFinding"])
		}
	}
	// Marshal round-trip keeps the honesty properties.
	raw, err := log.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if got := string(raw); !strings.Contains(got, `"isFinding": false`) ||
		!strings.Contains(got, `"authenticatedFinding": false`) {
		t.Fatalf("marshalled SARIF lost honesty properties:\n%s", got)
	}
}
