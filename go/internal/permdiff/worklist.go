package permdiff

import (
	"sort"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
)

// EmitWorkList builds an authz-matrix plan skeleton for
// the rows that need work because of this diff: added
// rows still untested, and rows that lost coverage
// (executed in baseline, untested in current). Rows
// untested in both snapshots are not repeated — they
// were already on the baseline work list. The skeleton
// is not runnable as-is and sends no traffic; see
// permcoverage.EmitUntestedPlan for the operator steps.
func EmitWorkList(current permcoverage.Report, d Diff) permcoverage.UntestedPlan {
	want := map[string]bool{}
	for _, ch := range d.Changes {
		if ch.CurrentState != permcoverage.StateUntested {
			continue
		}
		// Added untested rows, and rows that lost coverage
		// since baseline — including under plan drift,
		// whose kind is drift rather than regression
		// (review 2026-12-28). Rows untested in both
		// snapshots stay on the baseline work list only.
		if ch.Kind == KindAdded ||
			ch.BaselineState != "" && ch.BaselineState != permcoverage.StateUntested {
			// RowID is part of the match: rows differing
			// only in scrubbed material (a path query)
			// share a scrubbed tuple, and matching on
			// the tuple alone repeated a row untested in
			// both snapshots (lane G, 2026-12-30).
			want[ch.RowID+"\x00"+ch.Method+"\x00"+ch.Path+"\x00"+ch.Owner+"\x00"+ch.AccessedAs] = true
		}
	}
	rep := permcoverage.Report{}
	for _, r := range current.Rows {
		if r.State != permcoverage.StateUntested {
			continue
		}
		key := clean(r.Row.ID) + "\x00" + clean(r.Row.Method) + "\x00" + clean(r.Row.Path) + "\x00" +
			clean(r.Row.Owner) + "\x00" + clean(r.Row.AccessedAs)
		// Change fields are scrubbed; match on the
		// scrubbed tuple so a secret-shaped label still
		// finds its row without echoing the raw value.
		if want[key] {
			rep.Untested = append(rep.Untested, r)
		}
	}
	sort.SliceStable(rep.Untested, func(i, j int) bool {
		if rep.Untested[i].Row.Priority != rep.Untested[j].Row.Priority {
			return rep.Untested[i].Row.Priority > rep.Untested[j].Row.Priority
		}
		return rep.Untested[i].Row.ID < rep.Untested[j].Row.ID
	})
	plan := permcoverage.EmitUntestedPlan(rep)
	for i := range plan.Checks {
		plan.Checks[i].Name = clean(plan.Checks[i].Name)
		plan.Checks[i].WriteURL = clean(plan.Checks[i].WriteURL)
		plan.Checks[i].Owner = clean(plan.Checks[i].Owner)
		plan.Checks[i].AccessedAs = clean(plan.Checks[i].AccessedAs)
		plan.Checks[i].RowID = clean(plan.Checks[i].RowID)
		plan.Checks[i].Todo = clean(plan.Checks[i].Todo)
	}
	return plan
}
