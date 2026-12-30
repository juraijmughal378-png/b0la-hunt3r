package clientreport

// Review 2026-12-28b (wave AF): CoverageTrendSummary
// validation let internally impossible counts render as
// fact. FinalConfirmed > EverConfirmed hit an empty if
// block (final is a subset of ever), Sawtooth claimed a
// drop-then-rise with zero drops, FlappingRows exceeded
// confirmed+coverage flaps (it is their union), and more
// flap lines were listed than flapping rows counted —
// including lines beside a zero count, so the report
// printed "flapping rows: 0" above a flapping row.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
)

func TestReview20261228bTrendImpossibleCountsRefused(t *testing.T) {
	cases := map[string]func(*CoverageTrendSummary){
		"final confirmed exceeds ever confirmed": func(c *CoverageTrendSummary) {
			c.EverConfirmed, c.FinalConfirmed = 1, 2
		},
		"sawtooth without a drop": func(c *CoverageTrendSummary) {
			c.Sawtooth, c.CoverageDrops = true, 0
		},
		"flapping exceeds confirmed plus coverage flaps": func(c *CoverageTrendSummary) {
			c.FlappingRows, c.ConfirmedFlaps, c.CoverageFlaps = 2, 1, 0
		},
		"flap lines beside zero flapping rows": func(c *CoverageTrendSummary) {
			c.FlappingRows, c.ConfirmedFlaps = 0, 0
		},
		"more flap lines than flapping rows": func(c *CoverageTrendSummary) {
			c.FlapLines = append(c.FlapLines,
				"[coverage] GET /api/other/{id} owner=alice as=bob states=confirmed -> absent -> confirmed")
		},
	}
	matrix := []matrixreport.Row{{Name: "check", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true}}
	for name, mutate := range cases {
		bad := trendFixture()
		mutate(bad)
		if _, err := Build(Input{Matrix: matrix, CoverageTrend: bad}); err == nil {
			t.Errorf("%s: Build accepted impossible trend counts", name)
		}
		// Hand-built Report route: renderers must omit,
		// not print, the impossible counts.
		rep := Report{CoverageTrend: bad}
		if md := Markdown(rep); !strings.Contains(md, "Coverage trend summary omitted") {
			t.Errorf("%s: markdown rendered impossible trend counts", name)
		}
		if page := HTML(rep); !strings.Contains(page, "Coverage trend summary omitted") {
			t.Errorf("%s: HTML rendered impossible trend counts", name)
		}
	}
	// Positive controls: the fixture, and a union flap
	// count with one line per flapping row, still render.
	union := trendFixture()
	union.FlappingRows, union.CoverageFlaps = 2, 1
	union.GateReasons = []string{"2 flapping row(s) recorded"}
	union.FlapLines = append(union.FlapLines,
		"[coverage] GET /api/other/{id} owner=alice as=bob states=confirmed -> absent -> confirmed")
	for name, trend := range map[string]*CoverageTrendSummary{
		"fixture": trendFixture(), "union flaps": union,
	} {
		rep, err := Build(Input{Matrix: matrix, CoverageTrend: trend})
		if err != nil {
			t.Errorf("%s: Build refused a consistent trend: %v", name, err)
			continue
		}
		if !strings.Contains(Markdown(rep), "Coverage trend across snapshots") ||
			strings.Contains(Markdown(rep), "summary omitted") {
			t.Errorf("%s: consistent trend not rendered in markdown", name)
		}
	}
}

// Second pass (wave AR): subset and shape relations the
// first pass missed. State-changing final confirmed is a
// subset of state-changing ever confirmed; a confirmed
// flap row was ever confirmed; coverage with no drops is
// non-decreasing so final is the max, coverage dropping
// at every step ends at the min, sawtooth needs a rise
// step as well as a drop, and equal min/max means no drop
// happened. Gate reasons cannot outnumber evaluated
// gates, duplicate lines are refused with or without a
// states= suffix, and a [confirmed] flap line cannot
// appear beside zero confirmed flaps (likewise coverage).
func TestReview20261228bTrendSecondPassRefused(t *testing.T) {
	cases := map[string]func(*CoverageTrendSummary){
		"state-changing final exceeds state-changing ever": func(c *CoverageTrendSummary) {
			c.StateChangingEver, c.StateChangingFinal = 0, 1
		},
		"confirmed flaps exceed ever confirmed": func(c *CoverageTrendSummary) {
			c.FlappingRows, c.ConfirmedFlaps, c.CoverageFlaps = 2, 2, 0
			c.EverConfirmed, c.FinalConfirmed = 1, 1
		},
		"no drops but final below max": func(c *CoverageTrendSummary) {
			c.CoverageDrops, c.Sawtooth = 0, false
		},
		"every step drops but final above min": func(c *CoverageTrendSummary) {
			c.CoverageDrops, c.MinCoverage = 2, 0
		},
		"sawtooth with no rise step": func(c *CoverageTrendSummary) {
			c.CoverageDrops, c.Sawtooth = 2, true
		},
		"drop beside equal min and max": func(c *CoverageTrendSummary) {
			c.MinCoverage, c.MaxCoverage = c.FinalCoverage, c.FinalCoverage
		},
		"gate reasons exceed evaluated gates": func(c *CoverageTrendSummary) {
			c.GateReasons = append(c.GateReasons, "another reason")
		},
		"duplicate flap lines without states suffix": func(c *CoverageTrendSummary) {
			c.FlappingRows, c.CoverageFlaps = 2, 1
			line := "[confirmed] GET /api/notes/{id} owner=alice as=bob"
			c.FlapLines = []string{line, line}
		},
		"confirmed flap line beside zero confirmed flaps": func(c *CoverageTrendSummary) {
			c.ConfirmedFlaps, c.CoverageFlaps = 0, 1
		},
		"coverage flap line beside zero coverage flaps": func(c *CoverageTrendSummary) {
			c.FlapLines = []string{"[coverage] GET /api/notes/{id} owner=alice as=bob states=confirmed -> absent -> confirmed"}
		},
		"flap line without a kind prefix": func(c *CoverageTrendSummary) {
			c.FlapLines = []string{"GET /api/notes/{id} owner=alice as=bob states=confirmed -> not_confirmed -> confirmed"}
		},
	}
	matrix := []matrixreport.Row{{Name: "check", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true}}
	for name, mutate := range cases {
		bad := trendFixture()
		mutate(bad)
		if _, err := Build(Input{Matrix: matrix, CoverageTrend: bad}); err == nil {
			t.Errorf("%s: Build accepted impossible trend counts", name)
		}
		rep := Report{CoverageTrend: bad}
		if md := Markdown(rep); !strings.Contains(md, "Coverage trend summary omitted") {
			t.Errorf("%s: markdown rendered impossible trend counts", name)
		}
		if page := HTML(rep); !strings.Contains(page, "Coverage trend summary omitted") {
			t.Errorf("%s: HTML rendered impossible trend counts", name)
		}
	}
	// Positive controls: monotone rise (no drops, final is
	// max), monotone fall (every step drops, final is
	// min), and a real sawtooth (drop then rise) render.
	rise := trendFixture()
	rise.CoverageDrops, rise.FinalCoverage = 0, rise.MaxCoverage
	fall := trendFixture()
	fall.CoverageDrops, fall.MinCoverage = 2, fall.FinalCoverage
	saw := trendFixture()
	saw.Sawtooth = true
	for name, trend := range map[string]*CoverageTrendSummary{
		"monotone rise": rise, "monotone fall": fall, "sawtooth": saw,
	} {
		rep, err := Build(Input{Matrix: matrix, CoverageTrend: trend})
		if err != nil {
			t.Errorf("%s: Build refused a consistent trend: %v", name, err)
			continue
		}
		if !strings.Contains(Markdown(rep), "Coverage trend across snapshots") ||
			strings.Contains(Markdown(rep), "summary omitted") {
			t.Errorf("%s: consistent trend not rendered in markdown", name)
		}
	}
}
