// Package permdiff diffs two perm-coverage reports
// (baseline vs current) so change in the recorded tested
// surface is accounted instead of eyeballed.
//
// Why this exists (research 2026-12-27): permplan
// enumerates the role-pair surface and perm-coverage
// accounts one executed snapshot, but nothing compared
// two snapshots over time. A client/CI team could not
// gate on coverage dropping, a previously executed row
// becoming untested, a new CONFIRMED row, unknown
// executions growing, or plan drift silently shrinking
// the denominator. This package is that regression gate.
//
// Honesty rules, enforced here:
//   - Both reports are operator-supplied records. This
//     package accounts change in the recorded surface; it
//     does not verify the underlying traffic happened and
//     sends no traffic itself. Evidence packs carry proof.
//   - A row leaving the plan is not evidence the endpoint
//     was removed or fixed. A confirmed row moving to
//     not_confirmed is a change in the recorded verdict,
//     not proof of remediation.
//   - Transitions are never netted: one row fixed and one
//     new confirmed row is a regression, not zero change.
//   - Plan drift (same tuple, changed class / relation /
//     expectation / privilege) is incomparable, never
//     scored as improvement or regression.
//   - Rising coverage does not mean the application is
//     safer, and "no regression" is not a clean bill of
//     health.
package permdiff

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Notice is printed on every surface.
const Notice = "Coverage diff only: no traffic was sent. " +
	"Both coverage records are operator-supplied and their authenticity is not verified by this diff; " +
	"evidence packs carry the proof. Plan coverage is not app coverage. " +
	"A row leaving the plan is not evidence it was removed or fixed, and a confirmed row becoming not_confirmed is a recorded-verdict change, not proof of remediation. " +
	"No regression is not a clean bill of health."

// Change kinds.
const (
	KindRegression  = "regression"
	KindImprovement = "improvement"
	KindAmbiguous   = "ambiguous"
	KindDrift       = "drift"
	KindAdded       = "added"
	KindRemoved     = "removed"
	KindNeutral     = "neutral"
)

// Change is one row-level difference. Row identity is the
// (method, path, owner, accessed_as) tuple; IDs are
// carried for display and cross-checked, never trusted
// alone. Free-text fields from the reports (notes,
// detail, operation_id) are never echoed.
type Change struct {
	Kind          string   `json:"kind"`
	Reason        string   `json:"reason"`
	RowID         string   `json:"row_id,omitempty"`
	BaselineID    string   `json:"baseline_row_id,omitempty"`
	Method        string   `json:"method"`
	Path          string   `json:"path"`
	Owner         string   `json:"owner"`
	AccessedAs    string   `json:"accessed_as"`
	Class         string   `json:"class"`
	Relation      string   `json:"relation"`
	Tier          string   `json:"tier"`
	Priority      int      `json:"priority"`
	BaselineState string   `json:"baseline_state,omitempty"`
	CurrentState  string   `json:"current_state,omitempty"`
	DriftFields   []string `json:"drift_fields,omitempty"`
}

// SummaryDelta is current minus baseline for every
// headline count. Counts first; percent second.
type SummaryDelta struct {
	Planned         int     `json:"planned"`
	ExecutedRows    int     `json:"executed_rows"`
	Untested        int     `json:"untested"`
	CoveragePercent float64 `json:"coverage_percent"`
	Confirmed       int     `json:"confirmed"`
	Candidate       int     `json:"candidate"`
	NotConfirmed    int     `json:"not_confirmed"`
	Inconclusive    int     `json:"inconclusive"`
	Demoted         int     `json:"demoted"`
	Conflicting     int     `json:"conflicting"`
	ExpectedAccess  int     `json:"expected_access"`
	DuplicateRows   int     `json:"duplicate_rows"`
	UnknownExecs    int     `json:"unknown_executions"`
	UntestableOps   int     `json:"untestable_operations"`
	CompleteChanged bool    `json:"complete_changed"`
}

// BreakdownDelta is one class/relation/tier bucket in
// both snapshots with its deltas.
type BreakdownDelta struct {
	Key              string `json:"key"`
	BaselinePlanned  int    `json:"baseline_planned"`
	CurrentPlanned   int    `json:"current_planned"`
	BaselineExecuted int    `json:"baseline_executed"`
	CurrentExecuted  int    `json:"current_executed"`
	BaselineUntested int    `json:"baseline_untested"`
	CurrentUntested  int    `json:"current_untested"`
}

// Gate is the evaluated CI gate verdict.
type Gate struct {
	Evaluated []string `json:"evaluated"`
	Tripped   bool     `json:"tripped"`
	Reasons   []string `json:"reasons"`
}

// Options selects gate conditions. The zero value is an
// informational diff that never trips.
type Options struct {
	FailOnRegression   bool
	FailOnNewUntested  bool
	FailOnNewConfirmed bool
	// MinCoverage is a current-coverage floor in percent,
	// evaluated only when MinCoverageSet is true, so the
	// zero Options value is a purely informational diff.
	MinCoverage    float64
	MinCoverageSet bool
	// MaxChangePercent, when MaxChangeSet, trips when
	// changed rows (excluding neutral) exceed this share
	// of the larger plan — mass state mutation usually
	// means snapshot corruption or a policy reset, not
	// ordinary progress.
	MaxChangePercent float64
	MaxChangeSet     bool
}

// Diff is the full comparison.
type Diff struct {
	SchemaVersion int    `json:"schema_version"`
	Notice        string `json:"notice"`

	BaselinePlanned  int     `json:"baseline_planned"`
	CurrentPlanned   int     `json:"current_planned"`
	BaselineExecuted int     `json:"baseline_executed_rows"`
	CurrentExecuted  int     `json:"current_executed_rows"`
	BaselineCoverage float64 `json:"baseline_coverage_percent"`
	CurrentCoverage  float64 `json:"current_coverage_percent"`
	BaselineComplete bool    `json:"baseline_complete"`
	CurrentComplete  bool    `json:"current_complete"`

	Delta SummaryDelta `json:"delta"`

	MatchedRows   int `json:"matched_rows"`
	Regressions   int `json:"regressions"`
	Improvements  int `json:"improvements"`
	Ambiguous     int `json:"ambiguous"`
	Drift         int `json:"drift"`
	Added         int `json:"added_rows"`
	AddedUntested int `json:"added_untested_rows"`
	Removed       int `json:"removed_rows"`
	NewConfirmed  int `json:"new_confirmed_rows"`

	Changes []Change `json:"changes"`

	ByClass    []BreakdownDelta `json:"by_class"`
	ByRelation []BreakdownDelta `json:"by_relation"`
	ByTier     []BreakdownDelta `json:"by_tier"`

	UnknownBaseline    int `json:"unknown_executions_baseline"`
	UnknownCurrent     int `json:"unknown_executions_current"`
	UntestableBaseline int `json:"untestable_baseline"`
	UntestableCurrent  int `json:"untestable_current"`
	// UntestableListed counts listed entries; the summary
	// claim may exceed the list (claimed-but-unlisted).
	UntestableListedBaseline int `json:"untestable_listed_baseline"`
	UntestableListedCurrent  int `json:"untestable_listed_current"`
	// UnknownReasonDelta is current minus baseline per
	// unknown-execution reason, so a same-count swap of
	// reasons is visible instead of netting to zero.
	UnknownReasonDelta map[string]int `json:"unknown_reason_delta"`
	// UntestableAdded/Removed list operations entering
	// or leaving the untestable-by-swap set (method,
	// path, reason; scrubbed, detail never echoed).
	UntestableAdded   []string `json:"untestable_added"`
	UntestableRemoved []string `json:"untestable_removed"`

	Gate Gate `json:"gate"`
}

// Compare diffs baseline against current. Both reports
// are validated first (hand-edited arithmetic refused),
// so the diff is never arithmetic on unverified claims.
func Compare(baseline, current permcoverage.Report, opts Options) (Diff, error) {
	if err := permcoverage.ValidateReport(baseline); err != nil {
		return Diff{}, fmt.Errorf("permdiff: baseline: %w", err)
	}
	if err := permcoverage.ValidateReport(current); err != nil {
		return Diff{}, fmt.Errorf("permdiff: current: %w", err)
	}
	if opts.MinCoverageSet && (math.IsNaN(opts.MinCoverage) || math.IsInf(opts.MinCoverage, 0) || opts.MinCoverage < 0 || opts.MinCoverage > 100) {
		return Diff{}, fmt.Errorf("permdiff: min-coverage outside 0-100 percent")
	}
	if opts.MaxChangeSet && (math.IsNaN(opts.MaxChangePercent) || math.IsInf(opts.MaxChangePercent, 0) || opts.MaxChangePercent < 0 || opts.MaxChangePercent > 100) {
		return Diff{}, fmt.Errorf("permdiff: max-change-percent outside 0-100 percent")
	}

	baseByTuple := map[string]permcoverage.RowResult{}
	for _, r := range baseline.Rows {
		baseByTuple[tupleKey(r)] = r
	}
	curByTuple := map[string]permcoverage.RowResult{}
	for _, r := range current.Rows {
		curByTuple[tupleKey(r)] = r
	}

	d := Diff{
		SchemaVersion:            1,
		Notice:                   Notice,
		BaselinePlanned:          baseline.Summary.Planned,
		CurrentPlanned:           current.Summary.Planned,
		BaselineExecuted:         baseline.Summary.ExecutedRows,
		CurrentExecuted:          current.Summary.ExecutedRows,
		BaselineCoverage:         baseline.Summary.CoveragePercent,
		CurrentCoverage:          current.Summary.CoveragePercent,
		BaselineComplete:         baseline.Summary.Complete,
		CurrentComplete:          current.Summary.Complete,
		Changes:                  []Change{},
		UnknownBaseline:          baseline.Summary.UnknownExecs,
		UnknownCurrent:           current.Summary.UnknownExecs,
		UntestableBaseline:       baseline.Summary.UntestableOps,
		UntestableCurrent:        current.Summary.UntestableOps,
		UntestableListedBaseline: len(baseline.Untestable),
		UntestableListedCurrent:  len(current.Untestable),
	}
	bs, cs := baseline.Summary, current.Summary
	d.Delta = SummaryDelta{
		Planned: cs.Planned - bs.Planned, ExecutedRows: cs.ExecutedRows - bs.ExecutedRows,
		Untested: cs.Untested - bs.Untested, CoveragePercent: cs.CoveragePercent - bs.CoveragePercent,
		Confirmed: cs.Confirmed - bs.Confirmed, Candidate: cs.Candidate - bs.Candidate,
		NotConfirmed: cs.NotConfirmed - bs.NotConfirmed, Inconclusive: cs.Inconclusive - bs.Inconclusive,
		Demoted: cs.Demoted - bs.Demoted, Conflicting: cs.Conflicting - bs.Conflicting,
		ExpectedAccess: cs.ExpectedAccess - bs.ExpectedAccess, DuplicateRows: cs.DuplicateRows - bs.DuplicateRows,
		UnknownExecs: cs.UnknownExecs - bs.UnknownExecs, UntestableOps: cs.UntestableOps - bs.UntestableOps,
		CompleteChanged: bs.Complete != cs.Complete,
	}
	d.ByClass = breakdownDeltas(bs.ByClass, cs.ByClass)
	d.ByRelation = breakdownDeltas(bs.ByRelation, cs.ByRelation)
	d.ByTier = breakdownDeltas(bs.ByTier, cs.ByTier)

	for key, cur := range curByTuple {
		base, ok := baseByTuple[key]
		if !ok {
			ch := changeFor(KindAdded, cur, "", cur.State)
			switch cur.State {
			case permcoverage.StateUntested:
				ch.Reason = "new planned row is untested — new surface shipped without a recorded attempt"
				d.AddedUntested++
			case permcoverage.StateConfirmed:
				ch.Kind = KindRegression
				ch.Reason = "new planned row is already confirmed — a finding on surface the baseline never planned"
				d.NewConfirmed++
			case permcoverage.StateConflicting:
				ch.Kind = KindRegression
				ch.Reason = "new planned row is conflicting — executions disagree on surface the baseline never planned"
				if carriesConfirmed(cur) {
					d.NewConfirmed++
				}
			case permcoverage.StateCandidate, permcoverage.StateDemoted, permcoverage.StateInconclusive:
				ch.Kind = KindAmbiguous
				ch.Reason = "new planned row executed but verdict is not clean — judgement not settled"
				// Candidate/demoted carry a CONFIRMED
				// verdict: a new confirmed leg on new
				// surface counts exactly as the same leg
				// gained on a matched row (lane BU
				// wave10 second pass, 2026-12-30), or
				// shipping it passed both confirmed gates.
				if carriesConfirmed(cur) {
					d.NewConfirmed++
				}
			case permcoverage.StateExpectedAccess:
				ch.Kind = KindAmbiguous
				ch.Reason = "new planned row recorded as expected access — policy-dependent, not scored"
				if carriesConfirmed(cur) {
					d.NewConfirmed++
				}
			default:
				ch.Reason = "new planned row, executed in current"
			}
			d.Added++
			d.Changes = append(d.Changes, ch)
			continue
		}
		d.MatchedRows++
		if drift := driftFields(base, cur); len(drift) > 0 {
			ch := changeFor(KindDrift, cur, base.State, cur.State)
			ch.BaselineID = base.Row.ID
			ch.DriftFields = drift
			ch.Reason = "same tuple but plan meaning changed (" + strings.Join(drift, ", ") +
				") — incomparable, not scored as improvement or regression"
			d.Drift++
			// A confirmed leg gained under drift counts
			// exactly as on a matched row (review
			// 2026-12-28): incomparable plan meaning must
			// not hide new confirmed proof from the gate.
			if carriesConfirmed(cur) && !carriesConfirmed(base) {
				d.NewConfirmed++
			}
			d.Changes = append(d.Changes, ch)
			continue
		}
		if base.State == cur.State {
			if strings.Join(base.Verdicts, ",") != strings.Join(cur.Verdicts, ",") {
				ch := changeFor(KindAmbiguous, cur, base.State, cur.State)
				ch.BaselineID = base.Row.ID
				ch.Reason = "same state but verdict set changed — disagreement shape moved; re-run and resolve"
				if carriesConfirmed(cur) && !carriesConfirmed(base) {
					d.NewConfirmed++
				}
				d.Changes = append(d.Changes, ch)
				continue
			}
			if base.Detail != cur.Detail {
				ch := changeFor(KindAmbiguous, cur, base.State, cur.State)
				ch.BaselineID = base.Row.ID
				ch.Reason = "same state but recorded detail changed (for example cleanup verification) — detail text is not echoed; inspect the evidence pack"
				d.Changes = append(d.Changes, ch)
				continue
			}
			if base.Executions != cur.Executions {
				ch := changeFor(KindNeutral, cur, base.State, cur.State)
				ch.BaselineID = base.Row.ID
				ch.Reason = fmt.Sprintf("same state, executions %d -> %d", base.Executions, cur.Executions)
				d.Changes = append(d.Changes, ch)
			}
			continue
		}
		kind, reason := classifyTransition(base.State, cur.State)
		ch := changeFor(kind, cur, base.State, cur.State)
		ch.BaselineID = base.Row.ID
		ch.Reason = reason
		if carriesConfirmed(cur) && !carriesConfirmed(base) {
			d.NewConfirmed++
		}
		d.Changes = append(d.Changes, ch)
	}
	for key, base := range baseByTuple {
		if _, ok := curByTuple[key]; ok {
			continue
		}
		ch := changeFor(KindRemoved, base, base.State, "")
		switch base.State {
		case permcoverage.StateConfirmed:
			ch.Kind = KindRegression
			ch.Reason = "confirmed row left the plan — not evidence it was fixed; the finding leaves the denominator"
		case permcoverage.StateCandidate, permcoverage.StateDemoted,
			permcoverage.StateConflicting:
			// Wave3 lane C: these states carry a CONFIRMED
			// leg (added/drift/same-state paths already
			// count gaining one as new confirmed proof);
			// removing the row must not score softer than
			// removing a confirmed row, or the trend
			// regression total — which sums Regressions,
			// not Removed — waves the finding out.
			ch.Kind = KindRegression
			ch.Reason = "row carrying a confirmed leg left the plan — not evidence it was fixed; the unsettled finding leaves the denominator"
		case permcoverage.StateUntested:
			ch.Reason = "untested row left the plan — denominator shrank; not evidence the surface was removed"
		default:
			ch.Reason = "executed row left the plan — tested surface dropped from the denominator"
		}
		d.Removed++
		d.Changes = append(d.Changes, ch)
	}

	sortChanges(d.Changes)
	for i := range d.Changes {
		d.Changes[i] = ScrubChange(d.Changes[i])
	}
	for _, ch := range d.Changes {
		switch ch.Kind {
		case KindRegression:
			d.Regressions++
		case KindImprovement:
			d.Improvements++
		case KindAmbiguous:
			d.Ambiguous++
		}
	}
	d.UnknownReasonDelta = unknownReasonDelta(baseline, current)
	d.UntestableAdded, d.UntestableRemoved = untestableMovement(baseline, current)
	d.Gate = evaluateGate(d, baseline, current, opts)
	return d, nil
}

func tupleKey(r permcoverage.RowResult) string {
	return strings.ToUpper(strings.TrimSpace(r.Row.Method)) + "\x00" +
		r.Row.Path + "\x00" + foldLabel(r.Row.Owner) + "\x00" + foldLabel(r.Row.AccessedAs)
}

// foldLabel is the duplicate/matching form of an identity
// label (review 2026-12-29 second pass): permplan treats
// case-variant labels as the same account, so tuple keys
// fold case, padding, fullwidth ASCII and the long-s /
// Kelvin folds instead of splitting one identity into
// two rows, histories or snapshot entries.
func foldLabel(s string) string {
	// The proof-contract fold, not a weaker local one:
	// zero-width, lookalike, mathematical and combining
	// spellings are the same identity on every other
	// surface, so they must not split rows here either
	// (lane AQ third pass, 2026-12-29).
	return proofcontract.FoldIdentityLabel(s)
}

func changeFor(kind string, r permcoverage.RowResult, baseState, curState string) Change {
	return Change{
		Kind: kind, RowID: r.Row.ID, Method: r.Row.Method, Path: r.Row.Path,
		Owner: r.Row.Owner, AccessedAs: r.Row.AccessedAs, Class: r.Row.Class,
		Relation: r.Row.Relation, Tier: r.Row.Tier, Priority: r.Row.Priority,
		BaselineState: baseState, CurrentState: curState,
	}
}

// driftFields names plan-meaning changes on a matched
// tuple. ID change alone (object-ref rename) is drift
// too: the tuple matched, but the planned attempt is not
// provably the same attempt.
func driftFields(base, cur permcoverage.RowResult) []string {
	var out []string
	if base.Row.ID != cur.Row.ID {
		out = append(out, "row_id")
	}
	if base.Row.Class != cur.Row.Class {
		out = append(out, "class")
	}
	if base.Row.Relation != cur.Row.Relation {
		out = append(out, "relation")
	}
	if base.Row.Expectation != cur.Row.Expectation {
		out = append(out, "expectation")
	}
	if !intPtrEqual(base.Row.OwnerLevel, cur.Row.OwnerLevel) {
		out = append(out, "owner_privilege")
	}
	if !intPtrEqual(base.Row.AccessedLevel, cur.Row.AccessedLevel) {
		out = append(out, "accessed_as_privilege")
	}
	if base.Row.RequiresRestore != cur.Row.RequiresRestore {
		out = append(out, "requires_restore")
	}
	if refsKey(base) != refsKey(cur) {
		out = append(out, "object_refs")
	}
	if base.Row.Tier != cur.Row.Tier {
		out = append(out, "tier")
	}
	if base.Row.Priority != cur.Row.Priority {
		out = append(out, "priority")
	}
	if base.Row.OperationID != cur.Row.OperationID {
		out = append(out, "operation_id")
	}
	if base.Row.AuthzMatrixKind != cur.Row.AuthzMatrixKind {
		out = append(out, "authz_matrix_kind")
	}
	if base.Row.ClassReason != cur.Row.ClassReason {
		out = append(out, "class_reason")
	}
	return out
}

func refsKey(r permcoverage.RowResult) string {
	parts := make([]string, 0, len(r.Row.ObjectRefs))
	for _, ref := range r.Row.ObjectRefs {
		parts = append(parts, ref.Location+":"+ref.Name)
	}
	sort.Strings(parts)
	return strings.Join(parts, "\x00")
}

func intPtrEqual(a, b *int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// ClassifyTransition is classifyTransition's kind for
// other surfaces recounting a diff from recorded states
// (permtrend step validation, review 2026-12-29), so the
// scoring table lives in exactly one place.
func ClassifyTransition(from, to string) string {
	kind, _ := classifyTransition(from, to)
	return kind
}

// classifyTransition scores one matched-row state change.
// The dangerous misclassifications are refused by
// construction: confirmed -> untested is a regression
// (finding merely unretested), never a fix; anything ->
// confirmed is a regression even when coverage rose;
// confirmed -> candidate/demoted/inconclusive is
// ambiguous, never resolved.
func classifyTransition(from, to string) (string, string) {
	const (
		untested  = permcoverage.StateUntested
		confirmed = permcoverage.StateConfirmed
		candidate = permcoverage.StateCandidate
		notConf   = permcoverage.StateNotConfirmed
		inconc    = permcoverage.StateInconclusive
		demoted   = permcoverage.StateDemoted
		conflict  = permcoverage.StateConflicting
		expected  = permcoverage.StateExpectedAccess
	)
	switch {
	case to == confirmed:
		return KindRegression, "new confirmed row since baseline — recorded proof of cross-identity access (evidence pack carries the proof)"
	case from == confirmed && to == notConf:
		return KindImprovement, "confirmed -> not_confirmed: recorded verdict changed; remediation is proven only by clean retest, not by this diff"
	case from == confirmed && to == untested:
		return KindRegression, "confirmed row became untested — finding merely unretested, not fixed"
	case to == untested:
		return KindRegression, "executed row became untested — tested surface lost"
	case to == conflict:
		return KindRegression, "row became conflicting — executions disagree; neither verdict is counted"
	case from == conflict && to == notConf:
		return KindImprovement, "conflicting -> not_confirmed: disagreement resolved to a clean recorded verdict"
	case from == untested && to == notConf:
		return KindImprovement, "untested -> not_confirmed: new surface exercised, access not confirmed"
	case from == inconc && to == notConf:
		return KindImprovement, "inconclusive -> not_confirmed: determinacy gained"
	case from == untested && (to == candidate || to == demoted || to == inconc || to == expected):
		return KindAmbiguous, "untested row executed but verdict is not clean — coverage gained, judgement not settled"
	case from == confirmed && (to == candidate || to == demoted || to == inconc):
		return KindRegression, "confirmed finding weakened to " + to + " — the finding left the confirmed count without a clean not_confirmed retest"
	case to == candidate || to == demoted || to == inconc:
		return KindAmbiguous, "verdict weakened or unsettled — not a resolution and not a new finding"
	case from == candidate && to == notConf:
		return KindAmbiguous, "candidate -> not_confirmed: candidate cleared in the record; confirm by clean retest"
	case from == expected || to == expected:
		return KindAmbiguous, "expected-access boundary moved — policy-dependent, not scored"
	default:
		return KindAmbiguous, "state changed without a clean improvement or regression reading"
	}
}

func breakdownDeltas(base, cur map[string]permcoverage.Breakdown) []BreakdownDelta {
	keys := map[string]bool{}
	for k := range base {
		keys[k] = true
	}
	for k := range cur {
		keys[k] = true
	}
	out := make([]BreakdownDelta, 0, len(keys))
	for k := range keys {
		b, c := base[k], cur[k]
		out = append(out, BreakdownDelta{
			Key: k, BaselinePlanned: b.Planned, CurrentPlanned: c.Planned,
			BaselineExecuted: b.Executed, CurrentExecuted: c.Executed,
			BaselineUntested: b.Untested, CurrentUntested: c.Untested,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// sortChanges orders regressions first, then drift,
// removed, added, ambiguous, improvements, neutral;
// inside a kind, priority desc then tuple asc — the same
// execution-priority reading as perm-coverage.
func sortChanges(changes []Change) {
	rank := map[string]int{
		KindRegression: 0, KindDrift: 1, KindRemoved: 2, KindAdded: 3,
		KindAmbiguous: 4, KindImprovement: 5, KindNeutral: 6,
	}
	sort.SliceStable(changes, func(i, j int) bool {
		a, b := changes[i], changes[j]
		if rank[a.Kind] != rank[b.Kind] {
			return rank[a.Kind] < rank[b.Kind]
		}
		if a.Priority != b.Priority {
			return a.Priority > b.Priority
		}
		ka := a.Method + "\x00" + a.Path + "\x00" + a.Owner + "\x00" + a.AccessedAs
		kb := b.Method + "\x00" + b.Path + "\x00" + b.Owner + "\x00" + b.AccessedAs
		return ka < kb
	})
}

func evaluateGate(d Diff, baseline, current permcoverage.Report, opts Options) Gate {
	g := Gate{Evaluated: []string{}, Reasons: []string{}}
	trip := func(cond bool, name, reason string) {
		g.Evaluated = append(g.Evaluated, name)
		if cond {
			g.Tripped = true
			g.Reasons = append(g.Reasons, reason)
		}
	}
	if opts.FailOnRegression {
		reasons := []string{}
		if d.Regressions > 0 {
			reasons = append(reasons, fmt.Sprintf("%d regression row(s)", d.Regressions))
		}
		if d.NewConfirmed > 0 {
			// A conflicting row gaining a CONFIRMED leg
			// is ambiguous-kind but new confirmed proof;
			// the headline gate must not wave it through
			// (review 2026-12-27).
			reasons = append(reasons, fmt.Sprintf("%d new confirmed row(s)", d.NewConfirmed))
		}
		if d.Delta.CoveragePercent < -1e-9 {
			reasons = append(reasons, "coverage percent dropped")
		}
		if d.Delta.Untested > 0 {
			reasons = append(reasons, fmt.Sprintf("untested rows grew by %d", d.Delta.Untested))
		}
		if d.Delta.UnknownExecs > 0 {
			reasons = append(reasons, fmt.Sprintf("unknown executions grew by %d", d.Delta.UnknownExecs))
		}
		if d.Delta.UntestableOps > 0 {
			reasons = append(reasons, fmt.Sprintf("untestable operations grew by %d", d.Delta.UntestableOps))
		}
		if d.UntestableListedCurrent > d.UntestableListedBaseline {
			reasons = append(reasons, "listed untestable operations grew")
		}
		if len(d.UntestableAdded) > 0 {
			reasons = append(reasons, fmt.Sprintf("%d operation(s) entered the untestable set", len(d.UntestableAdded)))
		}
		for reason, delta := range d.UnknownReasonDelta {
			if delta > 0 {
				reasons = append(reasons, fmt.Sprintf("unknown executions of reason %s grew by %d", reason, delta))
			}
		}
		if baseline.Summary.Complete && !current.Summary.Complete {
			reasons = append(reasons, "complete coverage was lost")
		}
		if d.Removed > 0 {
			reasons = append(reasons, fmt.Sprintf("%d row(s) left the plan — denominator shrink is not a pass", d.Removed))
		}
		if d.Drift > 0 {
			reasons = append(reasons, fmt.Sprintf("%d row(s) drifted in plan meaning — incomparable rows cannot pass a regression gate", d.Drift))
		}
		if d.CurrentPlanned == 0 {
			reasons = append(reasons, "current plan is empty — an empty denominator is not a pass")
		}
		sort.Strings(reasons)
		trip(len(reasons) > 0, "fail-on-regression",
			"fail-on-regression: "+strings.Join(reasons, "; "))
	}
	if opts.FailOnNewUntested {
		newUntested := d.AddedUntested
		for _, ch := range d.Changes {
			if ch.CurrentState == permcoverage.StateUntested &&
				ch.BaselineState != "" && ch.BaselineState != permcoverage.StateUntested {
				newUntested++
			}
		}
		trip(newUntested > 0, "fail-on-new-untested",
			fmt.Sprintf("fail-on-new-untested: %d row(s) newly untested (added or coverage lost)", newUntested))
	}
	if opts.FailOnNewConfirmed {
		trip(d.NewConfirmed > 0, "fail-on-new-confirmed",
			fmt.Sprintf("fail-on-new-confirmed: %d new confirmed row(s)", d.NewConfirmed))
	}
	if opts.MaxChangeSet {
		changed := 0
		for _, ch := range d.Changes {
			if ch.Kind != KindNeutral {
				changed++
			}
		}
		denom := d.BaselinePlanned
		if d.CurrentPlanned > denom {
			denom = d.CurrentPlanned
		}
		var pct float64
		if denom > 0 {
			pct = float64(changed) * 100 / float64(denom)
		}
		trip(pct > opts.MaxChangePercent, "max-change-percent",
			fmt.Sprintf("max-change-percent: %.1f%% of planned rows changed, above the %.1f%% volatility ceiling",
				pct, opts.MaxChangePercent))
	}
	if opts.MinCoverageSet {
		trip(d.CurrentCoverage < opts.MinCoverage, "min-coverage",
			fmt.Sprintf("min-coverage: current coverage %.1f%% is below the %.1f%% floor",
				d.CurrentCoverage, opts.MinCoverage))
	}
	return g
}

func unknownReasonDelta(baseline, current permcoverage.Report) map[string]int {
	out := map[string]int{}
	for _, u := range baseline.Unknown {
		out[u.Reason]--
	}
	for _, u := range current.Unknown {
		out[u.Reason]++
	}
	for k, v := range out {
		if v == 0 {
			delete(out, k)
		}
	}
	return out
}

func untestableMovement(baseline, current permcoverage.Report) (added, removed []string) {
	key := func(method, path, reason string) string {
		return clean(method) + " " + clean(path) + " [" + clean(reason) + "]"
	}
	base := map[string]bool{}
	for _, u := range baseline.Untestable {
		base[key(u.Method, u.Path, u.Reason)] = true
	}
	cur := map[string]bool{}
	for _, u := range current.Untestable {
		cur[key(u.Method, u.Path, u.Reason)] = true
	}
	added, removed = []string{}, []string{}
	for k := range cur {
		if !base[k] {
			added = append(added, k)
		}
	}
	for k := range base {
		if !cur[k] {
			removed = append(removed, k)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

// carriesConfirmed reports whether a row's verdict set
// contains CONFIRMED, including a conflicting row whose
// executions disagree with one confirmed leg.
func carriesConfirmed(r permcoverage.RowResult) bool {
	for _, v := range r.Verdicts {
		if v == "CONFIRMED" {
			return true
		}
	}
	return false
}
