package permcoverage

import (
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permplan"
)

// ValidateReport checks a coverage report against every
// invariant Account establishes, so a report that was
// hand-edited after generation is refused instead of
// trusted. It is the gate perm-diff (CLI 201) puts in
// front of both snapshots: a diff of two unverified
// summaries would be arithmetic on claims, not evidence.
//
// Checked: the exact honesty notice; planned/executed/
// untested arithmetic; per-state counts against the rows
// themselves; the untested list naming exactly the
// untested rows; duplicate-row, unknown and untestable
// counts; coverage percent recomputed; the complete flag
// recomputed; class/relation/tier breakdowns recomputed;
// row IDs and tuples unique; states from the closed enum;
// executions consistent with state (untested = 0, every
// other state >= 1); verdict lists canonical, sorted and
// unique, and consistent with the state family; unknown
// indexes unique and reasons from the closed set Account
// emits. Errors name counts and indexes only, never
// values from the report.
func ValidateReport(rep Report) error {
	if rep.Notice != Notice {
		return fmt.Errorf("permcoverage: coverage report notice does not match the generated honesty notice — refusing a hand-edited report")
	}
	if len(rep.Rows) > maxPlanRows {
		return fmt.Errorf("permcoverage: coverage report carries %d rows, over the %d bound", len(rep.Rows), maxPlanRows)
	}
	if len(rep.Unknown) > maxExecuted {
		return fmt.Errorf("permcoverage: coverage report carries %d unknown executions, over the %d bound", len(rep.Unknown), maxExecuted)
	}
	if len(rep.Untestable) > maxPlanRows {
		return fmt.Errorf("permcoverage: coverage report carries %d untestable operations, over the %d bound", len(rep.Untestable), maxPlanRows)
	}
	s := rep.Summary
	if s.Planned != len(rep.Rows) {
		return fmt.Errorf("permcoverage: coverage summary claims %d planned rows but carries %d — refusing a hand-edited report", s.Planned, len(rep.Rows))
	}
	if s.ExecutedRows < 0 || s.Untested < 0 || s.ExecutedRows+s.Untested != s.Planned {
		return fmt.Errorf("permcoverage: coverage summary executed+untested does not equal planned — refusing a hand-edited report")
	}
	stateCounts := map[string]int{}
	ids := map[string]bool{}
	tuples := map[string]bool{}
	untestedIDs := map[string]bool{}
	duplicateRows := 0
	byClass := map[string]Breakdown{}
	byRelation := map[string]Breakdown{}
	byTier := map[string]Breakdown{}
	bump := func(m map[string]Breakdown, key string, untested bool) {
		b := m[key]
		b.Planned++
		if untested {
			b.Untested++
		} else {
			b.Executed++
		}
		m[key] = b
	}
	for i, r := range rep.Rows {
		row := r.Row
		if row.ID == "" {
			return fmt.Errorf("permcoverage: coverage row %d has no id", i)
		}
		if ids[row.ID] {
			return fmt.Errorf("permcoverage: coverage row %d duplicates a row id", i)
		}
		ids[row.ID] = true
		k := tupleKey(row.Method, row.Path, row.Owner, row.AccessedAs)
		if tuples[k] {
			return fmt.Errorf("permcoverage: coverage row %d duplicates a method/path/owner/accessed-as tuple", i)
		}
		tuples[k] = true
		if foldLabel(row.Owner) == foldLabel(row.AccessedAs) {
			return fmt.Errorf("permcoverage: coverage row %d is a self-pair baseline, not a cross-identity row", i)
		}
		if strings.TrimSpace(row.Method) == "" || strings.TrimSpace(row.Path) == "" ||
			strings.TrimSpace(row.Owner) == "" || strings.TrimSpace(row.AccessedAs) == "" {
			return fmt.Errorf("permcoverage: coverage row %d has an empty method/path/owner/accessed-as field", i)
		}
		// Canonical spellings only: a disguised class,
		// relation, tier or expectation ("Delete",
		// "expected-denied") would split breakdown
		// buckets and fake a coverage change in a diff.
		switch row.Class {
		case "read", "write", "delete":
		default:
			return fmt.Errorf("permcoverage: coverage row %d has a non-canonical class", i)
		}
		// The class must recompute from method and path
		// (review 2026-12-30), as in Account's plan gate.
		if class, _, supported := permplan.Classify(row.Method, row.Path); !supported ||
			row.Class != class {
			return fmt.Errorf("permcoverage: coverage row %d class does not recompute from its method and path", i)
		}
		switch row.Relation {
		case "equal_privilege", "lower_privilege_access",
			"higher_privilege_access", "unknown_privilege":
		default:
			return fmt.Errorf("permcoverage: coverage row %d has a non-canonical relation", i)
		}
		switch row.Tier {
		case "P1", "P2", "P3", "P4":
		default:
			return fmt.Errorf("permcoverage: coverage row %d has a non-canonical tier", i)
		}
		switch row.Expectation {
		case "expected_denied", "expected_allowed_or_policy_dependent",
			"unknown":
		default:
			return fmt.Errorf("permcoverage: coverage row %d has a non-canonical expectation", i)
		}
		// Relation/expectation consistency (review
		// 2026-12-29): without it a confirmed finding
		// hides as expected_access on an equal pair, or
		// is invented on a higher pair.
		if !relationExpectationOK(row.Relation, row.Expectation) {
			return fmt.Errorf("permcoverage: coverage row %d expectation disagrees with its relation", i)
		}
		// State/expectation consistency from classify:
		// confirmed/candidate only arise where access was
		// expected denied; expected_access only where it
		// was not. Demoted is checked first in classify
		// and may arise under any expectation.
		switch r.State {
		case StateConfirmed, StateCandidate:
			if row.Expectation != "expected_denied" {
				return fmt.Errorf("permcoverage: coverage row %d state disagrees with its expectation", i)
			}
		case StateExpectedAccess:
			if row.Expectation == "expected_denied" {
				return fmt.Errorf("permcoverage: coverage row %d state disagrees with its expectation", i)
			}
		}
		if row.Priority < 0 || row.Priority > 1000 {
			return fmt.Errorf("permcoverage: coverage row %d priority outside the accepted bound", i)
		}
		for _, ch := range row.Method {
			if !(ch >= 'A' && ch <= 'Z' || ch == '-') {
				return fmt.Errorf("permcoverage: coverage row %d method is not a canonical verb token", i)
			}
		}
		if duplicateRef(row) {
			return fmt.Errorf("permcoverage: coverage row %d duplicates an object ref", i)
		}
		if row.OwnerLevel != nil && row.AccessedLevel != nil {
			wantRelation := "equal_privilege"
			if *row.AccessedLevel < *row.OwnerLevel {
				wantRelation = "lower_privilege_access"
			} else if *row.AccessedLevel > *row.OwnerLevel {
				wantRelation = "higher_privilege_access"
			}
			if row.Relation != wantRelation {
				return fmt.Errorf("permcoverage: coverage row %d relation disagrees with its privilege levels", i)
			}
		}
		switch r.State {
		case StateUntested, StateConfirmed, StateCandidate, StateNotConfirmed,
			StateInconclusive, StateDemoted, StateConflicting, StateExpectedAccess:
		default:
			return fmt.Errorf("permcoverage: coverage row %d has an unknown state", i)
		}
		if r.Executions < 0 || r.Executions > maxExecuted {
			return fmt.Errorf("permcoverage: coverage row %d has executions outside the accepted bound", i)
		}
		if r.State == StateUntested && r.Executions != 0 {
			return fmt.Errorf("permcoverage: coverage row %d is untested but claims executions", i)
		}
		if r.State != StateUntested && r.Executions == 0 {
			return fmt.Errorf("permcoverage: coverage row %d claims an executed state with zero executions", i)
		}
		if r.Executions < len(r.Verdicts) {
			return fmt.Errorf("permcoverage: coverage row %d claims fewer executions than verdicts", i)
		}
		if r.State == StateConflicting && r.Executions < 2 {
			return fmt.Errorf("permcoverage: coverage row %d is conflicting with fewer than two executions", i)
		}
		if err := validateVerdicts(i, r); err != nil {
			return err
		}
		stateCounts[r.State]++
		if r.State == StateUntested {
			untestedIDs[row.ID] = true
		}
		if r.Executions > 1 {
			duplicateRows++
		}
		bump(byClass, row.Class, r.State == StateUntested)
		bump(byRelation, row.Relation, r.State == StateUntested)
		bump(byTier, row.Tier, r.State == StateUntested)
	}
	want := map[string]int{
		StateUntested: s.Untested, StateConfirmed: s.Confirmed,
		StateCandidate: s.Candidate, StateNotConfirmed: s.NotConfirmed,
		StateInconclusive: s.Inconclusive, StateDemoted: s.Demoted,
		StateConflicting: s.Conflicting, StateExpectedAccess: s.ExpectedAccess,
	}
	for state, n := range want {
		if n < 0 || stateCounts[state] != n {
			return fmt.Errorf("permcoverage: coverage summary %s count disagrees with its rows — refusing a hand-edited report", state)
		}
	}
	if s.DuplicateRows < 0 || s.UnknownExecs < 0 || s.UntestableOps < 0 {
		return fmt.Errorf("permcoverage: coverage summary carries a negative count — refusing a hand-edited report")
	}
	if s.DuplicateRows != duplicateRows {
		return fmt.Errorf("permcoverage: coverage summary duplicate-row count disagrees with its rows — refusing a hand-edited report")
	}
	if s.UnknownExecs != len(rep.Unknown) {
		return fmt.Errorf("permcoverage: coverage summary claims %d unknown executions but lists %d — refusing a hand-edited report", s.UnknownExecs, len(rep.Unknown))
	}
	if s.UntestableOps > maxPlanRows {
		return fmt.Errorf("permcoverage: coverage summary untestable claim exceeds the accepted bound — refusing a hand-edited report")
	}
	if s.UntestableOps < len(rep.Untestable) {
		return fmt.Errorf("permcoverage: coverage summary claims fewer untestable operations than it lists — refusing a hand-edited report")
	}
	var wantPercent float64
	if s.Planned > 0 {
		wantPercent = float64(s.ExecutedRows) * 100 / float64(s.Planned)
	}
	if math.IsNaN(s.CoveragePercent) || math.IsInf(s.CoveragePercent, 0) ||
		math.Abs(s.CoveragePercent-wantPercent) > 1e-9 {
		return fmt.Errorf("permcoverage: coverage summary percent disagrees with its counts — refusing a hand-edited report")
	}
	wantComplete := s.Untested == 0 && s.Conflicting == 0 && s.UnknownExecs == 0 && s.Planned > 0
	if s.Complete != wantComplete {
		return fmt.Errorf("permcoverage: coverage summary complete flag disagrees with its counts — refusing a hand-edited report")
	}
	if !breakdownsEqual(s.ByClass, byClass) || !breakdownsEqual(s.ByRelation, byRelation) ||
		!breakdownsEqual(s.ByTier, byTier) {
		return fmt.Errorf("permcoverage: coverage summary breakdowns disagree with its rows — refusing a hand-edited report")
	}
	if len(rep.Untested) != len(untestedIDs) {
		return fmt.Errorf("permcoverage: coverage untested list disagrees with its rows — refusing a hand-edited report")
	}
	byID := map[string]RowResult{}
	for _, r := range rep.Rows {
		byID[r.Row.ID] = r
	}
	seenUntested := map[string]bool{}
	for i, r := range rep.Untested {
		row, ok := byID[r.Row.ID]
		// Exact copy of an actually-untested row, in
		// Account's priority order (review 2026-12-29;
		// membership added 2026-12-30 second pass):
		// tuple-only matching let the copy's
		// class/tier/priority be forged, turning a DELETE
		// skeleton check into a read check, and without
		// the membership check an executed row's exact
		// copy could replace a genuinely untested row at
		// the same list length, hiding it from the
		// untested list and the skeleton plan.
		if !ok || !untestedIDs[r.Row.ID] || seenUntested[r.Row.ID] || !reflect.DeepEqual(r, row) {
			return fmt.Errorf("permcoverage: coverage untested entry %d does not match its row in this report", i)
		}
		if i > 0 {
			prev := rep.Untested[i-1].Row
			if prev.Priority < r.Row.Priority ||
				prev.Priority == r.Row.Priority && prev.ID > r.Row.ID {
				return fmt.Errorf("permcoverage: coverage untested list is not in priority order")
			}
		}
		seenUntested[r.Row.ID] = true
	}
	unknownIdx := map[int]bool{}
	for i, u := range rep.Unknown {
		if u.Index < 0 || u.Index > maxExecuted || unknownIdx[u.Index] {
			return fmt.Errorf("permcoverage: coverage unknown entry %d has a duplicate or negative index", i)
		}
		unknownIdx[u.Index] = true
		switch u.Reason {
		case "unrecognised_verdict", "row_id_not_in_plan", "row_id_tuple_mismatch",
			"class_mismatch", "tuple_ambiguous_template", "tuple_not_in_plan":
		default:
			return fmt.Errorf("permcoverage: coverage unknown entry %d has an unknown reason", i)
		}
	}
	for i, u := range rep.Unknown {
		if u.Matched != "" && !ids[u.Matched] {
			return fmt.Errorf("permcoverage: coverage unknown entry %d matched_row_id is not a row of this report", i)
		}
	}
	for i, u := range rep.Untestable {
		// Genuine invalid operations carry an empty method
		// and a redacted path, and several of them are
		// identical entries — the count is the accounting
		// (review 2026-12-28). Every other untestable
		// entry names its method; path and reason are
		// always stated.
		if strings.TrimSpace(u.Path) == "" ||
			strings.TrimSpace(u.Reason) == "" ||
			strings.TrimSpace(u.Method) == "" && u.Reason != "invalid_operation" {
			return fmt.Errorf("permcoverage: coverage untestable entry %d has an empty method/path/reason field", i)
		}
	}
	return nil
}

// validateVerdicts keeps the verdict list canonical:
// Account emits sorted unique canonical verdicts, and
// the state family must agree with them — a CONFIRMED
// verdict cannot hide under a not_confirmed state, and a
// conflicting row must actually carry two verdicts.
func validateVerdicts(i int, r RowResult) error {
	if !slices.IsSorted(r.Verdicts) {
		return fmt.Errorf("permcoverage: coverage row %d verdicts are not in canonical sorted order", i)
	}
	seen := map[string]bool{}
	for _, v := range r.Verdicts {
		switch v {
		case "CONFIRMED", "NOT_CONFIRMED", "INCONCLUSIVE":
		default:
			return fmt.Errorf("permcoverage: coverage row %d carries a non-canonical verdict", i)
		}
		if seen[v] {
			return fmt.Errorf("permcoverage: coverage row %d duplicates a verdict", i)
		}
		seen[v] = true
	}
	switch r.State {
	case StateUntested:
		if len(r.Verdicts) != 0 {
			return fmt.Errorf("permcoverage: coverage row %d is untested but carries verdicts", i)
		}
	case StateConflicting:
		if len(r.Verdicts) < 2 {
			return fmt.Errorf("permcoverage: coverage row %d is conflicting but carries fewer than two verdicts", i)
		}
	case StateConfirmed, StateCandidate, StateDemoted, StateExpectedAccess:
		if len(r.Verdicts) != 1 || r.Verdicts[0] != "CONFIRMED" {
			return fmt.Errorf("permcoverage: coverage row %d state disagrees with its verdicts", i)
		}
	case StateNotConfirmed:
		if len(r.Verdicts) != 1 || r.Verdicts[0] != "NOT_CONFIRMED" {
			return fmt.Errorf("permcoverage: coverage row %d state disagrees with its verdicts", i)
		}
	case StateInconclusive:
		if len(r.Verdicts) != 1 || r.Verdicts[0] != "INCONCLUSIVE" {
			return fmt.Errorf("permcoverage: coverage row %d state disagrees with its verdicts", i)
		}
	}
	return nil
}

// duplicateRef reports whether a row repeats an object
// ref under the folded spelling permplan.Verify uses
// (review 2026-12-30): {path,Id} and {path,id} are one
// ref, not two.
func duplicateRef(row permplan.Row) bool {
	seen := map[string]bool{}
	for _, ref := range row.ObjectRefs {
		k := strings.ToLower(ref.Location) + "\x00" + strings.ToLower(ref.Name)
		if seen[k] {
			return true
		}
		seen[k] = true
	}
	return false
}

func breakdownsEqual(a, b map[string]Breakdown) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range b {
		if a[k] != v {
			return false
		}
	}
	return true
}
