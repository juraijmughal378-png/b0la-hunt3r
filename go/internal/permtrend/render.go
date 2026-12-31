package permtrend

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permdiff"
)

func RenderText(t Trend) string {
	var b strings.Builder
	b.WriteString("B0LA-HUNT3R permutation coverage trend\n")
	b.WriteString(Notice + "\n\n")
	fmt.Fprintf(&b, "snapshots: %d  final coverage: %.2f%%  min: %.2f%%  max: %.2f%%  drops: %d  sawtooth: %v\n",
		len(t.Snapshots), t.FinalCoverage, t.MinCoverage, t.MaxCoverage, t.CoverageDrops, t.Sawtooth)
	fmt.Fprintf(&b, "regressions (never netted): %d  improvements: %d  new confirmed: %d\n",
		t.TotalRegressions, t.TotalImprovements, t.TotalNewConfirmed)
	fmt.Fprintf(&b, "flapping rows: %d (confirmed %d, coverage %d)  unstable (3+ transitions): %d\n",
		t.FlappingRows, t.ConfirmedFlaps, t.CoverageFlaps, t.UnstableRows)
	fmt.Fprintf(&b, "ever confirmed: %d  final confirmed: %d  state-changing ever/final confirmed: %d/%d\n\n",
		t.EverConfirmedRows, t.FinalConfirmedRows, t.StateChangingEverConfirmed, t.StateChangingFinalConfirmed)
	b.WriteString("SNAPSHOTS\n")
	for _, s := range t.Snapshots {
		fmt.Fprintf(&b, "  [%d] planned %d executed %d untested %d coverage %.2f%% confirmed %d unknown %d untestable %d complete %v\n",
			s.Index, s.Planned, s.Executed, s.Untested, s.Coverage, s.Confirmed, s.Unknown, s.Untestable, s.Complete)
	}
	b.WriteString("\nSTEPS\n")
	for _, s := range t.Steps {
		fmt.Fprintf(&b, "  %d->%d coverage %+.2f points regressions %d improvements %d ambiguous %d drift %d added %d removed %d new-confirmed %d\n",
			s.From, s.To, s.CoverageDelta, s.Regressions, s.Improvements, s.Ambiguous, s.Drift, s.Added, s.Removed, s.NewConfirmed)
	}
	flaps := 0
	for _, h := range t.Histories {
		if h.ConfirmedFlap || h.CoverageFlap {
			flaps++
		}
	}
	fmt.Fprintf(&b, "\nFLAPPING ROWS (%d)\n", flaps)
	for _, h := range t.Histories {
		if !h.ConfirmedFlap && !h.CoverageFlap {
			continue
		}
		kind := "coverage"
		if h.ConfirmedFlap {
			kind = "confirmed"
		}
		ch := permdiff.ScrubChange(permdiff.Change{
			Method: h.Method, Path: h.Path, Owner: h.Owner,
			AccessedAs: h.AccessedAs, Class: h.Class,
		})
		states := make([]string, len(h.States))
		for i, st := range h.States {
			states[i] = cleanField(st)
		}
		fmt.Fprintf(&b, "  [%s] %s %s owner=%s as=%s class=%s states=%s\n",
			kind, ch.Method, ch.Path, ch.Owner, ch.AccessedAs, ch.Class,
			strings.Join(states, " -> "))
	}
	if len(t.Gate.Evaluated) == 0 {
		b.WriteString("\ngate: not evaluated (informational)\n")
	} else if t.Gate.Tripped {
		fmt.Fprintf(&b, "\ngate: TRIPPED (%s)\n", cleanField(strings.Join(t.Gate.Reasons, "; ")))
	} else {
		fmt.Fprintf(&b, "\ngate: PASS (%s)\n", cleanField(strings.Join(t.Gate.Evaluated, ", ")))
	}
	return b.String()
}

// cleanField strips terminal control/format characters and
// redacts secret-shaped values whole, like the other
// renderers (lane G, 2026-12-31): a hand-built trend
// must not inject escapes or leak credential material
// through RenderText.
func cleanField(s string) string {
	if i := strings.IndexAny(s, "?#"); i >= 0 &&
		(strings.HasPrefix(s, "/") || strings.Contains(s, "://")) {
		s = s[:i]
	}
	lower := strings.ToLower(s)
	for _, hint := range []string{
		"bearer ", "token=", "token:", "password", "passwd",
		"secret", "api_key", "apikey", "api-key", "cookie=",
		"authorization", "b0la-canary-", "ghp_", "gho_",
		"github_pat_", "sk_live_", "rk_live_", "whsec_",
		"npm_", "hf_", "glpat-", "xoxb-", "xoxp-", "akia",
		"-----begin", "session=", "access_token",
		"auth_token", "eyj",
	} {
		if strings.Contains(lower, hint) {
			return "(redacted)"
		}
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return '?'
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "…"
	}
	return s
}
