package evidence

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Lane AG 2026-12-24: SARIF must carry the binding rule
// verbatim, the per-run timestamps, and honest
// authenticity/attestation labels — a dashboard consumer
// must not read the result as an authenticated finding.
func TestPackSARIFIntegrityAndTimestamps(t *testing.T) {
	in, _ := confirmedInput(t)
	gen := time.Date(2026, 12, 24, 10, 5, 0, 0, time.UTC)
	in.GeneratedAt = gen
	in.RunTimestamps = []time.Time{
		time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 24, 10, 1, 0, 0, time.UTC),
	}
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pack.SARIF()
	if err != nil {
		t.Fatal(err)
	}
	var log sarifTestLog
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	props := log.Runs[0].Results[0].Properties

	if got, _ := props["oracleRule"].(string); got != pack.Contract.Oracle.Rule || got == "" {
		t.Fatalf("oracleRule = %v, want verbatim %q", props["oracleRule"], pack.Contract.Oracle.Rule)
	}
	stamps, ok := props["reproductionRunTimestamps"].([]any)
	if !ok || len(stamps) != 2 {
		t.Fatalf("reproductionRunTimestamps = %v, want 2 stamps", props["reproductionRunTimestamps"])
	}
	if stamps[0] != "2026-12-24T10:00:00Z" || stamps[1] != "2026-12-24T10:01:00Z" {
		t.Fatalf("stamps = %v, want the two run times in order", stamps)
	}
	auth, _ := props["packAuthenticity"].(string)
	if !strings.Contains(auth, "not verified by this export") ||
		!strings.Contains(auth, "verify-pack") {
		t.Fatalf("packAuthenticity = %q, want not-verified label with verify-pack route", auth)
	}
	att, _ := props["timestampsAttestation"].(string)
	if !strings.Contains(att, "not independently verified") {
		t.Fatalf("timestampsAttestation = %q, want attestation label", att)
	}
	if strings.Contains(string(raw), `"authenticatedFinding": true`) ||
		strings.Contains(string(raw), "authenticity is verified") {
		t.Fatal("SARIF must never claim verified authenticity")
	}
}

// Without timestamps the attestation label is absent, but
// the authenticity label is always present.
func TestPackSARIFAuthenticityAlwaysPresent(t *testing.T) {
	in, _ := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	// Strip generated-at to exercise the no-timestamps path.
	pack.Contract.GeneratedAt = ""
	pack.Contract.Reproduction.RunTimestamps = nil
	raw, err := pack.SARIF()
	if err != nil {
		t.Fatal(err)
	}
	var log sarifTestLog
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	props := log.Runs[0].Results[0].Properties
	if _, ok := props["packAuthenticity"]; !ok {
		t.Fatal("packAuthenticity missing without timestamps")
	}
	if _, ok := props["timestampsAttestation"]; ok {
		t.Fatal("timestampsAttestation present with no timestamps recorded")
	}
	if _, ok := props["reproductionRunTimestamps"]; ok {
		t.Fatal("reproductionRunTimestamps present when none recorded")
	}
}
