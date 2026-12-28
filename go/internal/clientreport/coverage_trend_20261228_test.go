package clientreport

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
	"strings"
	"testing"
)

func trendFixture() *CoverageTrendSummary {
	return &CoverageTrendSummary{Snapshots: 3, FinalCoverage: 11.11111111111111, MinCoverage: 11.11111111111111, MaxCoverage: 16.666666666666668, CoverageDrops: 1, Regressions: 4, Improvements: 3, NewConfirmed: 2, FlappingRows: 1, ConfirmedFlaps: 1, EverConfirmed: 2, FinalConfirmed: 1, GateEvaluated: []string{"fail-on-flap"}, GateTripped: true, GateReasons: []string{"1 flapping row(s) recorded"}, FlapLines: []string{"[confirmed] GET /api/notes/{noteId} owner=alice as=bob states=confirmed -> not_confirmed -> confirmed"}}
}
func TestCoverageTrendRendersBothFormats(t *testing.T) {
	rep, err := Build(Input{Matrix: []matrixreport.Row{{Name: "check", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true}}, CoverageTrend: trendFixture()})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(Markdown(rep), "Coverage trend across snapshots (perm-trend)") {
		t.Fatal("md missing")
	}
	if !strings.Contains(HTML(rep), "coverage-trend-heading") {
		t.Fatal("html missing")
	}
}
func TestCoverageTrendInvalidRefused(t *testing.T) {
	bad := trendFixture()
	bad.GateTripped = false
	bad.GateReasons = nil
	if _, err := Build(Input{Matrix: []matrixreport.Row{{Name: "check", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true}}, CoverageTrend: bad}); err == nil {
		t.Fatal("gate pass beside flap accepted")
	}
}
