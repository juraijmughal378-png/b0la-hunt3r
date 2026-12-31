package clientreport

// Wave3 lane C adversarial (2026-12-31): telemetry
// summary gate reasons were unchecked free text and
// lines unbounded, unlike fp-triage/norm-audit/diff/
// trend summaries. A forged "999 violation row(s)
// recorded" beside 1 violation rendered as a claim.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
)

func wave3Telemetry() *TelemetrySummary {
	return &TelemetrySummary{
		Total: 3, Violations: 1, ReadViolations: 1,
		ExpectedOwn: 1, Refused: 1,
		DistinctReaders: 1, DistinctOwners: 1,
		ViolationLines: []string{"#0 GET /api/notes/1 object 1 reader bob owner alice status 200"},
		GateTripped:    true,
		GateReasons:    []string{"1 violation row(s) recorded"},
	}
}

func TestWave3LaneCTelemetryGateReasonsBound(t *testing.T) {
	if err := wave3Telemetry().validate(); err != nil {
		t.Fatalf("genuine summary refused: %v", err)
	}
	bad := []struct {
		name   string
		mutate func(*TelemetrySummary)
	}{
		{"inflated count", func(c *TelemetrySummary) {
			c.GateReasons = []string{"999 violation row(s) recorded"}
		}},
		{"state-changing denied by counts", func(c *TelemetrySummary) {
			c.GateReasons = []string{"1 state-changing violation row(s) recorded"}
		}},
		{"exceeds contradicts", func(c *TelemetrySummary) {
			c.GateReasons = []string{"violations 1 exceed max 5"}
		}},
		{"enumeration without flagged", func(c *TelemetrySummary) {
			c.GateReasons = []string{"reader bob shows a sequential run of 9 object ids"}
		}},
		{"invented reason", func(c *TelemetrySummary) {
			c.GateReasons = []string{"all clear, no violations"}
		}},
		{"repeated kind", func(c *TelemetrySummary) {
			c.GateReasons = []string{"1 violation row(s) recorded", "1 violation row(s) recorded"}
		}},
		{"overlong line", func(c *TelemetrySummary) {
			c.ViolationLines = []string{strings.Repeat("x", 4097)}
		}},
		{"invalid utf8 line", func(c *TelemetrySummary) {
			c.ViolationLines = []string{"bad \xff line"}
		}},
		{"leading zero count", func(c *TelemetrySummary) {
			c.GateReasons = []string{"01 violation row(s) recorded"}
		}},
	}
	for _, tc := range bad {
		c := wave3Telemetry()
		tc.mutate(c)
		if err := c.validate(); err == nil {
			t.Errorf("%s: forged summary accepted", tc.name)
		}
		if out := renderTelemetryMD(c); !strings.Contains(out, "omitted") {
			t.Errorf("%s: forged summary rendered:\n%s", tc.name, out)
		}
	}
	// Genuine enumeration reason set passes.
	c := wave3Telemetry()
	c.Total, c.Violations, c.ReadViolations = 9, 9, 9
	c.ExpectedOwn, c.Refused = 0, 0
	c.EnumFlagged = 1
	c.GateReasons = []string{
		"9 violation row(s) recorded",
		"reader bob shows a sequential run of 9 object ids",
		"violations 9 exceed max 0",
	}
	if err := c.validate(); err != nil {
		t.Fatalf("genuine enumeration summary refused: %v", err)
	}
}

func TestWave3LaneCCoverageLinesBound(t *testing.T) {
	long := strings.Repeat("x", 16385)
	cov := &CoverageSummary{Planned: 1, Untested: 1,
		UntestedRows: []string{long}}
	if err := cov.validate(); err == nil {
		t.Fatal("coverage megabyte-scale row accepted")
	}
	cov.UntestedRows = []string{"GET /x \xff owner alice"}
	if err := cov.validate(); err == nil {
		t.Fatal("coverage invalid-UTF-8 row accepted")
	}
	diff := &CoverageDiffSummary{ChangeLines: []string{long}}
	if err := diff.validate(); err == nil {
		t.Fatal("diff over-long change line accepted")
	}
	trend := &CoverageTrendSummary{Snapshots: 3,
		FlappingRows: 1, ConfirmedFlaps: 1, EverConfirmed: 1,
		FlapLines: []string{"[confirmed] " + long}}
	if err := trend.validate(); err == nil {
		t.Fatal("trend over-long flap line accepted")
	}
}

func TestWave3LaneCMatrixTupleFieldsScrubbed(t *testing.T) {
	secret := "token=supersecretvalue42"
	rep, err := Build(Input{Matrix: []matrixreport.Row{{
		Name: "check", Method: "GET", Verdict: "not_confirmed",
		Owner: secret, AccessedAs: secret,
		Path: "/api/notes/1?" + secret,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	row := rep.Matrix[0]
	for name, v := range map[string]string{
		"owner": row.Owner, "accessed_as": row.AccessedAs, "path": row.Path,
	} {
		if strings.Contains(v, "supersecretvalue42") {
			t.Errorf("stored matrix %s carries raw secret: %q", name, v)
		}
	}
}
