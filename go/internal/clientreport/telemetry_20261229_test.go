package clientreport

import (
	"strings"
	"testing"
)

func TestTelemetrySection20261229(t *testing.T) {
	rep := Report{Title: "T", Telemetry: &TelemetrySummary{
		Total: 6, Violations: 2, ReadViolations: 1, StateChanging: 1,
		ExpectedOwn: 1, ExpectedShared: 1, Public: 1, Refused: 1,
		DistinctReaders: 1, DistinctOwners: 1,
		ViolationLines: []string{"#1 GET /orders/101 object 101 reader bob owner alice status 200 state_changing=false"},
	}}
	md := Markdown(rep)
	if !strings.Contains(md, "Passive telemetry BOLA join (telemetry-bola)") || !strings.Contains(md, "violations: 2") {
		t.Fatalf("md missing telemetry:\n%s", md)
	}
	if !strings.Contains(HTML(rep), "telemetry-heading") {
		t.Fatal("html missing telemetry")
	}
	bad := Report{Title: "T", Telemetry: &TelemetrySummary{Total: 6, Violations: 2}}
	if !strings.Contains(Markdown(bad), "Telemetry summary omitted") {
		t.Fatal("invalid summary rendered")
	}
}
