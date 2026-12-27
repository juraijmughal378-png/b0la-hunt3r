package permdiff

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
)

// RenderText renders the diff deterministically: notice
// first, headline counts, gate verdict, then every
// change section — present even when empty, so an absent
// section can never be mistaken for "nothing regressed".
// Colour is the CLI's job; this stays diffable.
func RenderText(d Diff) string {
	var b strings.Builder
	b.WriteString("B0LA-HUNT3R permutation coverage diff\n")
	b.WriteString(Notice + "\n\n")
	deltaPct := d.Delta.CoveragePercent
	if deltaPct > -0.05 && deltaPct < 0.05 {
		deltaPct = 0
	}
	fmt.Fprintf(&b, "planned rows: %d -> %d (%+d)  executed rows: %d -> %d (%+d)  coverage: %.1f%% -> %.1f%% (%+.1f)\n",
		d.BaselinePlanned, d.CurrentPlanned, d.Delta.Planned,
		d.BaselineExecuted, d.CurrentExecuted, d.Delta.ExecutedRows,
		d.BaselineCoverage, d.CurrentCoverage, deltaPct)
	fmt.Fprintf(&b, "confirmed: %+d  candidate: %+d  not_confirmed: %+d  inconclusive: %+d  demoted: %+d  conflicting: %+d  expected_access: %+d\n",
		d.Delta.Confirmed, d.Delta.Candidate, d.Delta.NotConfirmed, d.Delta.Inconclusive,
		d.Delta.Demoted, d.Delta.Conflicting, d.Delta.ExpectedAccess)
	fmt.Fprintf(&b, "untested: %+d  unknown executions: %d -> %d (%+d)  untestable operations: %d -> %d (%+d)\n",
		d.Delta.Untested, d.UnknownBaseline, d.UnknownCurrent, d.Delta.UnknownExecs,
		d.UntestableBaseline, d.UntestableCurrent, d.Delta.UntestableOps)
	fmt.Fprintf(&b, "complete: %v -> %v  matched rows: %d  added: %d (untested %d)  removed: %d  drift: %d\n",
		d.BaselineComplete, d.CurrentComplete, d.MatchedRows, d.Added, d.AddedUntested, d.Removed, d.Drift)
	fmt.Fprintf(&b, "regressions: %d  improvements: %d  ambiguous: %d  new confirmed: %d\n",
		d.Regressions, d.Improvements, d.Ambiguous, d.NewConfirmed)
	if len(d.Gate.Evaluated) == 0 {
		b.WriteString("gate: not evaluated (informational diff; pass a --fail-on-* flag or --min-coverage to gate)\n")
	} else if d.Gate.Tripped {
		fmt.Fprintf(&b, "gate: TRIPPED — %s\n", clean(strings.Join(d.Gate.Reasons, "; ")))
	} else {
		fmt.Fprintf(&b, "gate: PASS (%s)\n", strings.Join(d.Gate.Evaluated, ", "))
	}
	if len(d.UnknownReasonDelta) > 0 {
		keys := make([]string, 0, len(d.UnknownReasonDelta))
		for k := range d.UnknownReasonDelta {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s:%+d", clean(k), d.UnknownReasonDelta[k]))
		}
		fmt.Fprintf(&b, "unknown reasons: %s\n", strings.Join(parts, " "))
	}
	for _, u := range d.UntestableAdded {
		fmt.Fprintf(&b, "untestable added: %s\n", clean(u))
	}
	for _, u := range d.UntestableRemoved {
		fmt.Fprintf(&b, "untestable removed: %s\n", clean(u))
	}
	fmt.Fprintf(&b, "by class: %s\n", renderBreakdowns(d.ByClass))
	fmt.Fprintf(&b, "by relation: %s\n", renderBreakdowns(d.ByRelation))
	fmt.Fprintf(&b, "by tier: %s\n", renderBreakdowns(d.ByTier))

	sections := []struct {
		kind  string
		title string
	}{
		{KindRegression, "REGRESSIONS"},
		{KindDrift, "PLAN DRIFT (incomparable)"},
		{KindRemoved, "REMOVED ROWS"},
		{KindAdded, "ADDED ROWS"},
		{KindAmbiguous, "AMBIGUOUS"},
		{KindImprovement, "IMPROVEMENTS"},
		{KindNeutral, "NEUTRAL"},
	}
	for _, sec := range sections {
		var rows []Change
		for _, ch := range d.Changes {
			if ch.Kind == sec.kind {
				rows = append(rows, ch)
			}
		}
		fmt.Fprintf(&b, "\n%s (%d)\n", sec.title, len(rows))
		if len(rows) == 0 {
			b.WriteString("(none)\n")
			continue
		}
		for _, ch := range rows {
			fmt.Fprintf(&b, "  %s [%s %s] %s %s owner=%s accessed-as=%s %s -> %s\n",
				clean(ch.RowID), clean(ch.Tier), clean(ch.Class),
				clean(ch.Method), clean(ch.Path), clean(ch.Owner),
				clean(ch.AccessedAs), stateOrDash(ch.BaselineState), stateOrDash(ch.CurrentState))
			fmt.Fprintf(&b, "    %s\n", clean(ch.Reason))
		}
	}
	return b.String()
}

func stateOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return clean(s)
}

func renderBreakdowns(ds []BreakdownDelta) string {
	if len(ds) == 0 {
		return "(none)"
	}
	parts := make([]string, 0, len(ds))
	for _, d := range ds {
		parts = append(parts, fmt.Sprintf("%s=%d/%d->%d/%d",
			clean(d.Key), d.BaselineExecuted, d.BaselinePlanned,
			d.CurrentExecuted, d.CurrentPlanned))
	}
	return strings.Join(parts, " ")
}

// secretHints mark a value as credential-shaped wherever
// it appears. Wider than permcoverage's list: diff output
// lands in CI logs, so cookie/authorization/passwd and
// URL-userinfo shapes redact too.
var secretHints = []string{
	"bearer ", "token=", "token:", "password=", "password:",
	"passwd", "pwd=", "secret=", "secret:", "client_secret",
	"api_key", "apikey", "api-key", "cookie=", "sig=",
	"signature=", "key=", "auth=", "pass=", "private_key",
	"authorization:", "authorization=", "b0la-canary-",
	"ghp_", "gho_", "ghu_", "github_pat_", "sk_live_",
	"rk_live_", "whsec_", "npm_", "hf_", "glpat-",
	"xoxb-", "xoxp-", "akia", "-----begin", "session=",
	"access_token", "auth_token", "eyj",
}

func secretShaped(s string) bool {
	lower := strings.ToLower(s)
	for _, hint := range secretHints {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	// URL userinfo: scheme://user:pass@host
	if i := strings.Index(s, "://"); i >= 0 {
		rest := s[i+3:]
		if at := strings.Index(rest, "@"); at > 0 && strings.Contains(rest[:at], ":") {
			return true
		}
	}
	return false
}

// clean strips terminal control/format/line-separator
// characters so a hand-edited report cannot inject escape
// sequences or spoof log lines, drops query/fragment from
// paths, redacts secret-shaped values whole, and bounds
// length so one hostile label cannot flood a CI log.
func clean(s string) string {
	if strings.HasPrefix(s, "/") || strings.Contains(s, "://") {
		if i := strings.IndexAny(s, "?#"); i >= 0 {
			s = s[:i]
		}
	}
	if secretShaped(s) {
		return "(redacted)"
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return '?'
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 160 {
		s = string(r[:160]) + "…"
	}
	return s
}

// ScrubChange returns the change with every echoed field
// cleaned. Compare applies it to every change so JSON
// output is as safe as the text rendering.
func ScrubChange(ch Change) Change {
	ch.RowID = clean(ch.RowID)
	ch.BaselineID = clean(ch.BaselineID)
	ch.Method = clean(ch.Method)
	ch.Path = clean(ch.Path)
	ch.Owner = clean(ch.Owner)
	ch.AccessedAs = clean(ch.AccessedAs)
	ch.Class = clean(ch.Class)
	ch.Relation = clean(ch.Relation)
	ch.Tier = clean(ch.Tier)
	return ch
}
