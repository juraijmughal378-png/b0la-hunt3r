package clientreport

import (
	"strings"
	"testing"
)

// Lane J 2026-12-31: the client-report scrub folded only
// fullwidth/NBSP disguises, so a secret label spelled
// with homoglyph, mathematical, circled, accented or
// combining-mark letters shipped its value; and the
// NBSP "password is …" form redacted the word "is" and
// left the actual secret standing.
func TestLaneJClientReportHomoglyphSecretLabels(t *testing.T) {
	leaks := []string{
		"passwo\u0301rd=LaneJSecret99",
		"𝐩𝐚𝐬𝐬𝐰𝐨𝐫𝐝=LaneJSecret99",
		"ⓟⓐⓢⓢⓦⓞⓡⓓ=LaneJSecret99",
		"pàssword=LaneJSecret99",
		"passworԁ=LaneJSecret99",
		"pаssword=LaneJSecret99",
		"tokeη=LaneJSecret99",
		"password\u00a0is\u00a0LaneJSecret99",
		"password is LaneJSecret99",
		"passw0rd=LaneJSecret99",
		"p@ssword=LaneJSecret99",
		"$ecret=LaneJSecret99",
		"t0ken=LaneJSecret99",
		"pass-word=LaneJSecret99",
		"pass word=LaneJSecret99",
		"pass_phrase=LaneJSecret99",
	}
	for _, in := range leaks {
		if out := scrub(in); strings.Contains(out, "LaneJSecret99") {
			t.Errorf("scrub(%q) = %q, secret value leaked", in, out)
		}
	}
	for _, prose := range []string{
		"café menu checked, no findings",
		"the token is never stored by the client",
	} {
		if out := scrub(prose); out != prose {
			t.Errorf("scrub(%q) = %q, prose mangled", prose, out)
		}
	}
}

// Lane J 2026-12-31 (wave 2): partial row lists in the
// coverage, coverage-diff, coverage-trend and telemetry
// sections rendered under a plain heading with no
// "showing X of Y" disclosure — the fp-triage section
// already discloses its subset, so a reader comparing
// sections read these lists as complete.
func TestLaneJPartialListDisclosure(t *testing.T) {
	cov := coverageFixture() // 1 untested row listed of 32
	for name, out := range map[string]string{
		"md": renderCoverageMD(cov), "html": renderCoverageHTML(cov)} {
		if !strings.Contains(out, "showing 1 of 32") {
			t.Errorf("coverage %s partial list not disclosed", name)
		}
	}
	diff := coverageDiffFixture() // 1 change line of 4 changes
	for name, out := range map[string]string{
		"md": renderCoverageDiffMD(diff), "html": renderCoverageDiffHTML(diff)} {
		if !strings.Contains(out, "showing 1 of 4") {
			t.Errorf("coverage diff %s partial list not disclosed", name)
		}
	}
	trend := trendFixture()
	trend.FlappingRows, trend.ConfirmedFlaps = 3, 3
	trend.GateReasons = []string{"3 flapping row(s) recorded"}
	trend.EverConfirmed = 3
	for name, out := range map[string]string{
		"md": renderCoverageTrendMD(trend), "html": renderCoverageTrendHTML(trend)} {
		if !strings.Contains(out, "showing 1 of 3") {
			t.Errorf("coverage trend %s partial list not disclosed: %s", name, out)
		}
	}
	tel := &TelemetrySummary{Total: 3, Violations: 2, ReadViolations: 2,
		Refused: 1, DistinctReaders: 1, DistinctOwners: 1,
		ViolationLines: []string{"GET /api/notes/1 reader=bob owner=alice"}}
	for name, out := range map[string]string{
		"md": renderTelemetryMD(tel), "html": renderTelemetryHTML(tel)} {
		if !strings.Contains(out, "showing 1 of 2") {
			t.Errorf("telemetry %s partial list not disclosed", name)
		}
	}
	// Positive control: a complete list carries no subset
	// claim.
	full := &TelemetrySummary{Total: 1, Violations: 1, ReadViolations: 1,
		DistinctReaders: 1, DistinctOwners: 1,
		ViolationLines: []string{"GET /api/notes/1 reader=bob owner=alice"}}
	if out := renderTelemetryMD(full); strings.Contains(out, "showing") {
		t.Errorf("complete list falsely claims a subset: %s", out)
	}
}
