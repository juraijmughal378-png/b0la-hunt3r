package permcoverage

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
)

// RenderText renders the accounting deterministically:
// notice first, headline coverage, verdict states,
// breakdowns, then untested rows in execution-priority
// order, unknown executions and untestable operations —
// every section present even when empty, so an absent
// section can never be mistaken for "nothing untested".
// Colour is the CLI's job; this stays diffable.
func RenderText(rep Report) string {
	var b strings.Builder
	s := rep.Summary
	b.WriteString("B0LA-HUNT3R permutation coverage\n")
	// The canonical notice, never the report's own copy:
	// a hand-edited notice must not replace the honesty
	// statement (review 2026-12-28).
	b.WriteString(Notice + "\n\n")
	fmt.Fprintf(&b, "planned rows: %d  executed rows: %d  untested: %d  coverage: %.1f%%\n",
		s.Planned, s.ExecutedRows, s.Untested, s.CoveragePercent)
	fmt.Fprintf(&b, "confirmed: %d  candidate: %d  not_confirmed: %d  inconclusive: %d  demoted: %d  conflicting: %d  expected_access: %d\n",
		s.Confirmed, s.Candidate, s.NotConfirmed, s.Inconclusive, s.Demoted, s.Conflicting, s.ExpectedAccess)
	fmt.Fprintf(&b, "duplicate-executed rows: %d  unknown executions: %d  untestable operations: %d\n",
		s.DuplicateRows, s.UnknownExecs, s.UntestableOps)
	if s.Complete {
		b.WriteString("complete: every planned row executed exactly accounted, no conflicts, no unknown executions\n")
	} else {
		b.WriteString("complete: NO — untested, conflicting or unknown rows remain (see below)\n")
	}
	fmt.Fprintf(&b, "by class: %s\n", renderBreakdown(s.ByClass))
	fmt.Fprintf(&b, "by relation: %s\n", renderBreakdown(s.ByRelation))
	fmt.Fprintf(&b, "by tier: %s\n\n", renderBreakdown(s.ByTier))

	fmt.Fprintf(&b, "UNTESTED ROWS (%d) — planned attempts with no executed record, priority order\n", len(rep.Untested))
	if len(rep.Untested) == 0 {
		b.WriteString("(none)\n")
	}
	for _, r := range rep.Untested {
		fmt.Fprintf(&b, "%s [%s %s] %s %s owner=%s accessed-as=%s relation=%s\n",
			clean(r.Row.ID), clean(r.Row.Tier), clean(r.Row.Class),
			clean(r.Row.Method), clean(r.Row.Path), clean(r.Row.Owner),
			clean(r.Row.AccessedAs), clean(r.Row.Relation))
	}

	fmt.Fprintf(&b, "\nROW STATES (%d)\n", len(rep.Rows))
	if len(rep.Rows) == 0 {
		b.WriteString("(none)\n")
	}
	for _, r := range rep.Rows {
		fmt.Fprintf(&b, "%s %s %s owner=%s accessed-as=%s state=%s executions=%d\n",
			clean(r.Row.ID), clean(r.Row.Method), clean(r.Row.Path),
			clean(r.Row.Owner), clean(r.Row.AccessedAs), clean(r.State), r.Executions)
		if r.Detail != "" {
			fmt.Fprintf(&b, "    %s\n", clean(r.Detail))
		}
	}

	fmt.Fprintf(&b, "\nUNKNOWN EXECUTIONS (%d) — executed records matching no planned row\n", len(rep.Unknown))
	if len(rep.Unknown) == 0 {
		b.WriteString("(none)\n")
	}
	for _, u := range rep.Unknown {
		fmt.Fprintf(&b, "record %d [%s] %s %s owner=%s accessed-as=%s verdict=%s\n",
			u.Index, clean(u.Reason), clean(u.Record.Method), clean(u.Record.Path),
			clean(u.Record.Owner), clean(u.Record.AccessedAs), clean(u.Record.Verdict))
	}

	if s.UntestableOps != len(rep.Untestable) {
		fmt.Fprintf(&b, "\nUNTESTABLE BY SWAP (%d claimed, %d listed — list incomplete) — not in the coverage denominator, not covered by this report\n",
			s.UntestableOps, len(rep.Untestable))
	} else {
		fmt.Fprintf(&b, "\nUNTESTABLE BY SWAP (%d) — not in the coverage denominator, not covered by this report\n", len(rep.Untestable))
	}
	if len(rep.Untestable) == 0 {
		b.WriteString("(none)\n")
	}
	for _, u := range rep.Untestable {
		fmt.Fprintf(&b, "%s %s [%s] %s\n", clean(u.Method), clean(u.Path), clean(u.Reason), clean(u.Detail))
	}
	return b.String()
}

func renderBreakdown(m map[string]Breakdown) string {
	if len(m) == 0 {
		return "(none)"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		b := m[k]
		parts = append(parts, fmt.Sprintf("%s=%d/%d", clean(k), b.Executed, b.Planned))
	}
	return strings.Join(parts, " ")
}

// clean strips terminal control/format characters so a
// hand-edited plan or record cannot inject escape
// sequences into a terminal or log through RenderText,
// and never renders credential material: query strings
// are dropped and secret-shaped values redacted whole.
func clean(s string) string {
	if i := strings.IndexAny(s, "?#"); i >= 0 &&
		(strings.HasPrefix(s, "/") || strings.Contains(s, "://")) {
		s = s[:i]
	}
	if secretShaped(s) {
		return "(redacted)"
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, s)
}
