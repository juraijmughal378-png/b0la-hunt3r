package permdiff

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permplan"
)

const maxDiffBytes = 16 << 20

// ParseDiff decodes a perm-diff --json artefact strictly
// and validates its internal arithmetic, so a consumer
// (client-report --coverage-diff) never renders a
// hand-edited diff whose headline counts disagree with
// its change list. Unknown/credential fields, duplicate
// keys and trailing data are refused; errors never echo
// values.
func ParseDiff(raw []byte) (Diff, error) {
	if len(raw) > maxDiffBytes {
		return Diff{}, fmt.Errorf("permdiff: diff exceeds the %d-byte bound", maxDiffBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return Diff{}, fmt.Errorf("permdiff: diff is empty")
	}
	if !utf8.Valid(raw) {
		return Diff{}, fmt.Errorf("permdiff: diff is not valid UTF-8")
	}
	if err := requireDiffShape(raw); err != nil {
		return Diff{}, err
	}
	if key, dup := duplicateKey(raw); dup {
		return Diff{}, fmt.Errorf("permdiff: diff has duplicate or case-variant JSON key %s", fieldEcho(key))
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var d Diff
	if err := dec.Decode(&d); err != nil {
		if name, ok := unknownFieldName(err); ok {
			return Diff{}, fmt.Errorf("permdiff: diff is not valid JSON: unknown field %s (credential fields are never accepted)", fieldEcho(name))
		}
		return Diff{}, fmt.Errorf("permdiff: diff is not valid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Diff{}, fmt.Errorf("permdiff: diff has trailing data after the JSON value")
	}
	if err := ValidateDiff(d); err != nil {
		return Diff{}, err
	}
	return d, nil
}

// requireDiffShape rejects missing, null or case-variant
// top-level (and delta/gate) members before decoding
// (review 2026-12-28): genuine Compare output always
// emits every member, and a diff with its changes list
// deleted must not decode as a valid no-change diff.
// encoding/json alone would also accept "Changes" as a
// spelling of "changes".
func requireDiffShape(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil // the strict decode reports the syntax error
	}
	check := func(obj map[string]json.RawMessage, keys []string, what string) error {
		allowed := map[string]bool{}
		for _, key := range keys {
			allowed[key] = true
			v, ok := obj[key]
			if !ok {
				return fmt.Errorf("permdiff: diff %s is missing its %s member", what, key)
			}
			if string(v) == "null" {
				return fmt.Errorf("permdiff: diff %s %s member is null", what, key)
			}
		}
		for key := range obj {
			if !allowed[key] {
				return fmt.Errorf("permdiff: diff %s has a non-canonical key %s", what, fieldEcho(key))
			}
		}
		return nil
	}
	if err := check(top, []string{
		"schema_version", "notice", "baseline_planned", "current_planned",
		"baseline_executed_rows", "current_executed_rows",
		"baseline_coverage_percent", "current_coverage_percent",
		"baseline_complete", "current_complete", "delta", "matched_rows",
		"regressions", "improvements", "ambiguous", "drift", "added_rows",
		"added_untested_rows", "removed_rows", "new_confirmed_rows",
		"changes", "by_class", "by_relation", "by_tier",
		"unknown_executions_baseline", "unknown_executions_current",
		"untestable_baseline", "untestable_current",
		"untestable_listed_baseline", "untestable_listed_current",
		"unknown_reason_delta", "untestable_added", "untestable_removed",
		"gate",
	}, "document"); err != nil {
		return err
	}
	var delta map[string]json.RawMessage
	if err := json.Unmarshal(top["delta"], &delta); err == nil {
		if err := check(delta, []string{
			"planned", "executed_rows", "untested", "coverage_percent",
			"confirmed", "candidate", "not_confirmed", "inconclusive",
			"demoted", "conflicting", "expected_access", "duplicate_rows",
			"unknown_executions", "untestable_operations", "complete_changed",
		}, "delta"); err != nil {
			return err
		}
	}
	var gate map[string]json.RawMessage
	if err := json.Unmarshal(top["gate"], &gate); err == nil {
		if err := check(gate, []string{"evaluated", "tripped", "reasons"}, "gate"); err != nil {
			return err
		}
	}
	// Nested members (lane G, 2026-12-31): a deleted
	// change/breakdown member must not decode as zero.
	for _, spec := range []struct {
		key  string
		keys []string
		what string
	}{
		{"changes", []string{"kind", "reason", "method", "path", "owner",
			"accessed_as", "class", "relation", "tier", "priority"}, "change"},
		{"by_class", breakdownKeys, "breakdown"},
		{"by_relation", breakdownKeys, "breakdown"},
		{"by_tier", breakdownKeys, "breakdown"},
	} {
		var arr []json.RawMessage
		if err := json.Unmarshal(top[spec.key], &arr); err != nil {
			continue
		}
		for _, el := range arr {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(el, &obj); err != nil {
				continue
			}
			for _, key := range spec.keys {
				v, ok := obj[key]
				if !ok {
					return fmt.Errorf("permdiff: diff %s is missing its %s member", spec.what, key)
				}
				if string(v) == "null" {
					return fmt.Errorf("permdiff: diff %s %s member is null", spec.what, key)
				}
			}
			for key, v := range obj {
				if string(v) == "null" {
					return fmt.Errorf("permdiff: diff %s %s member is null", spec.what, key)
				}
			}
		}
	}
	return nil
}

var breakdownKeys = []string{
	"key", "baseline_planned", "current_planned",
	"baseline_executed", "current_executed",
	"baseline_untested", "current_untested",
}

// ValidateDiff recounts a diff against its own change
// list and headline numbers.
func ValidateDiff(d Diff) error {
	if d.SchemaVersion != 1 {
		return fmt.Errorf("permdiff: unsupported diff schema_version %d", d.SchemaVersion)
	}
	if d.Notice != Notice {
		return fmt.Errorf("permdiff: diff notice does not match the generated honesty notice — refusing a hand-edited diff")
	}
	for name, v := range map[string]int{
		"baseline_planned": d.BaselinePlanned, "current_planned": d.CurrentPlanned,
		"baseline_executed": d.BaselineExecuted, "current_executed": d.CurrentExecuted,
		"matched": d.MatchedRows, "regressions": d.Regressions,
		"improvements": d.Improvements, "ambiguous": d.Ambiguous,
		"drift": d.Drift, "added": d.Added, "added_untested": d.AddedUntested,
		"removed": d.Removed, "new_confirmed": d.NewConfirmed,
		"unknown_baseline": d.UnknownBaseline, "unknown_current": d.UnknownCurrent,
		"untestable_baseline": d.UntestableBaseline, "untestable_current": d.UntestableCurrent,
		"untestable_listed_baseline": d.UntestableListedBaseline,
		"untestable_listed_current":  d.UntestableListedCurrent,
	} {
		// Bounds mirror permcoverage's 100000 plan/executed
		// caps (review 2026-12-29): unbounded counts let
		// breakdown sums wrap int64 back to the headline.
		if v < 0 || v > 100000 {
			return fmt.Errorf("permdiff: diff %s count is outside the accepted bound", name)
		}
	}
	if len(d.Changes) > 200000 {
		return fmt.Errorf("permdiff: diff carries more changes than two bounded plans can produce")
	}
	for _, delta := range []int{
		d.Delta.Planned, d.Delta.ExecutedRows, d.Delta.Untested,
		d.Delta.Confirmed, d.Delta.Candidate, d.Delta.NotConfirmed,
		d.Delta.Inconclusive, d.Delta.Demoted, d.Delta.Conflicting,
		d.Delta.ExpectedAccess, d.Delta.DuplicateRows,
		d.Delta.UnknownExecs, d.Delta.UntestableOps,
	} {
		if delta < -100000 || delta > 100000 {
			return fmt.Errorf("permdiff: diff delta outside the accepted bound — refusing a hand-edited diff")
		}
	}
	// Duplicate-row delta bound (lane AQ third pass):
	// each snapshot's duplicate-row count lies within
	// [0, planned], so the delta lies within
	// [-baselinePlanned, currentPlanned]; beyond that it
	// is hand-edited, however plausible the rest looks.
	if d.Delta.DuplicateRows < -d.BaselinePlanned || d.Delta.DuplicateRows > d.CurrentPlanned {
		return fmt.Errorf("permdiff: diff duplicate_rows delta disagrees with its planned counts — refusing a hand-edited diff")
	}
	if d.BaselineExecuted > d.BaselinePlanned || d.CurrentExecuted > d.CurrentPlanned {
		return fmt.Errorf("permdiff: diff executed rows exceed planned rows")
	}
	if d.MatchedRows+d.Added != d.CurrentPlanned {
		return fmt.Errorf("permdiff: diff matched+added does not equal current planned")
	}
	if d.MatchedRows+d.Removed != d.BaselinePlanned {
		return fmt.Errorf("permdiff: diff matched+removed does not equal baseline planned")
	}
	if d.Delta.Planned != d.CurrentPlanned-d.BaselinePlanned ||
		d.Delta.ExecutedRows != d.CurrentExecuted-d.BaselineExecuted ||
		d.Delta.UnknownExecs != d.UnknownCurrent-d.UnknownBaseline ||
		d.Delta.UntestableOps != d.UntestableCurrent-d.UntestableBaseline ||
		// Untested is planned-executed on each side, so
		// its delta is derivable too (review 2026-12-28).
		d.Delta.Untested != (d.CurrentPlanned-d.CurrentExecuted)-
			(d.BaselinePlanned-d.BaselineExecuted) ||
		d.Delta.CompleteChanged != (d.BaselineComplete != d.CurrentComplete) {
		return fmt.Errorf("permdiff: diff deltas disagree with its headline counts")
	}
	// Listed untestable entries can never exceed the
	// claimed untestable count they are listed from.
	if d.UntestableListedBaseline > d.UntestableBaseline ||
		d.UntestableListedCurrent > d.UntestableCurrent ||
		len(d.UntestableAdded) > d.UntestableListedCurrent ||
		len(d.UntestableRemoved) > d.UntestableListedBaseline {
		return fmt.Errorf("permdiff: diff listed untestable counts disagree with its claims — refusing a hand-edited diff")
	}
	// Complete implies a non-empty plan fully executed
	// with no unknown executions (the conflicting count
	// is not stored, so this is the derivable half).
	for _, snap := range []struct {
		complete          bool
		planned, executed int
		unknown           int
	}{
		{d.BaselineComplete, d.BaselinePlanned, d.BaselineExecuted, d.UnknownBaseline},
		{d.CurrentComplete, d.CurrentPlanned, d.CurrentExecuted, d.UnknownCurrent},
	} {
		if snap.complete && (snap.planned == 0 || snap.executed != snap.planned || snap.unknown != 0) {
			return fmt.Errorf("permdiff: diff complete flag disagrees with its counts — refusing a hand-edited diff")
		}
	}
	for _, pct := range []float64{d.BaselineCoverage, d.CurrentCoverage, d.Delta.CoveragePercent} {
		if math.IsNaN(pct) || math.IsInf(pct, 0) {
			return fmt.Errorf("permdiff: diff coverage percent is not finite")
		}
	}
	if math.Abs(d.Delta.CoveragePercent-(d.CurrentCoverage-d.BaselineCoverage)) > 1e-9 {
		return fmt.Errorf("permdiff: diff coverage delta disagrees with its percents")
	}
	kindCounts := map[string]int{}
	matchedChanges := 0
	currentIDs := map[string]bool{}
	baselineIDs := map[string]bool{}
	kindRank := map[string]int{
		KindRegression: 0, KindDrift: 1, KindRemoved: 2, KindAdded: 3,
		KindAmbiguous: 4, KindImprovement: 5, KindNeutral: 6,
	}
	lastKindRank := -1
	stateDelta := map[string]int{}
	newConfirmed := 0
	conflictingNew := 0
	addedUntested := 0
	for i, ch := range d.Changes {
		// Compare emits at most one change per matched
		// row and orders kinds by rank (lane G,
		// 2026-12-31): invented neutral changes net to
		// zero in every headline, so only the matched
		// bound recounts them.
		if ch.BaselineState != "" && ch.CurrentState != "" {
			matchedChanges++
		}
		if rank, ok := kindRank[ch.Kind]; ok {
			if rank < lastKindRank {
				return fmt.Errorf("permdiff: diff changes are not in kind-rank order")
			}
			lastKindRank = rank
		}
		if !changeReasonOK(ch) {
			return fmt.Errorf("permdiff: diff change %d reason is not the derived reason for its kind and states", i)
		}
		// Row IDs are unique per side (lane G,
		// 2026-12-31): coverage ids are unique in each
		// snapshot, so a duplicated change invents a
		// second row however the headlines are adjusted.
		// Scrubbed "(redacted)" ids may legitimately
		// collide and are exempt.
		if ch.CurrentState != "" && ch.RowID != "(redacted)" {
			if currentIDs[ch.RowID] {
				return fmt.Errorf("permdiff: diff change %d duplicates a current row id", i)
			}
			currentIDs[ch.RowID] = true
		}
		if ch.BaselineState != "" {
			baseID := ch.BaselineID
			if ch.CurrentState == "" {
				baseID = ch.RowID
			}
			if baseID != "" && baseID != "(redacted)" {
				if baselineIDs[baseID] {
					return fmt.Errorf("permdiff: diff change %d duplicates a baseline row id", i)
				}
				baselineIDs[baseID] = true
			}
		}
		switch ch.Kind {
		case KindRegression, KindImprovement, KindAmbiguous, KindDrift,
			KindAdded, KindRemoved, KindNeutral:
		default:
			return fmt.Errorf("permdiff: diff change %d has an unknown kind", i)
		}
		// Kind/state consistency (review 2026-12-27): an
		// "improvement" into confirmed/untested, or a
		// neutral change across states, is hand-edited.
		for _, st := range []string{ch.BaselineState, ch.CurrentState} {
			switch st {
			case "", "confirmed", "candidate", "not_confirmed",
				"inconclusive", "demoted", "conflicting",
				"expected_access", "untested":
			default:
				return fmt.Errorf("permdiff: diff change %d has an unknown state", i)
			}
		}
		if ch.Kind == KindImprovement &&
			(ch.CurrentState == "confirmed" || ch.CurrentState == "untested") {
			return fmt.Errorf("permdiff: diff change %d is an improvement into %s — refusing a hand-edited diff", i, ch.CurrentState)
		}
		if ch.Kind == KindNeutral && ch.BaselineState != ch.CurrentState {
			return fmt.Errorf("permdiff: diff change %d is neutral across states — refusing a hand-edited diff", i)
		}
		// Canonical row fields, one change per tuple, and
		// the kind/state shapes Compare emits (review
		// 2026-12-28).
		if ch.RowID == "" || ch.Reason == "" ||
			strings.TrimSpace(ch.Method) == "" || strings.TrimSpace(ch.Path) == "" ||
			strings.TrimSpace(ch.Owner) == "" || strings.TrimSpace(ch.AccessedAs) == "" ||
			ch.Priority < 0 || ch.Priority > 1000 {
			return fmt.Errorf("permdiff: diff change %d has an empty or out-of-bound row field", i)
		}
		switch ch.Class {
		case "read", "write", "delete":
		default:
			return fmt.Errorf("permdiff: diff change %d has a non-canonical class", i)
		}
		switch ch.Relation {
		case "equal_privilege", "lower_privilege_access",
			"higher_privilege_access", "unknown_privilege":
		default:
			return fmt.Errorf("permdiff: diff change %d has a non-canonical relation", i)
		}
		switch ch.Tier {
		case "P1", "P2", "P3", "P4":
		default:
			return fmt.Errorf("permdiff: diff change %d has a non-canonical tier", i)
		}
		// Class recomputes from method and path (lane G,
		// 2026-12-31), as in the snapshots the change
		// came from; a redacted/truncated scrubbed path
		// cannot recompute its mutating-verb class.
		if ch.Path != "(redacted)" && !strings.HasSuffix(ch.Path, "…") {
			if class, _, supported := permplan.Classify(ch.Method, ch.Path); !supported || class != ch.Class {
				return fmt.Errorf("permdiff: diff change %d class does not recompute from its method and path", i)
			}
		}
		// No duplicate-tuple check: change fields are
		// scrubbed for display, so two genuine rows can
		// legitimately scrub to the same displayed tuple.
		if ch.BaselineState == "" && ch.CurrentState == "" {
			return fmt.Errorf("permdiff: diff change %d has no state on either side", i)
		}
		if ch.BaselineState == "" || ch.CurrentState == "" {
			// Added/removed rows carry no baseline_row_id;
			// their kind follows their one state.
			if ch.BaselineID != "" {
				return fmt.Errorf("permdiff: diff change %d is added/removed but carries a baseline_row_id", i)
			}
			wantKind := ""
			switch {
			case ch.BaselineState == "" && (ch.CurrentState == "confirmed" || ch.CurrentState == "conflicting"):
				wantKind = KindRegression
			case ch.BaselineState == "" && ch.CurrentState != "untested" && ch.CurrentState != "not_confirmed":
				wantKind = KindAmbiguous
			case ch.BaselineState == "":
				wantKind = KindAdded
			case ch.BaselineState == "confirmed" ||
				ch.BaselineState == "candidate" ||
				ch.BaselineState == "demoted" ||
				ch.BaselineState == "conflicting":
				wantKind = KindRegression
			default:
				wantKind = KindRemoved
			}
			if ch.Kind != wantKind {
				return fmt.Errorf("permdiff: diff change %d kind disagrees with its added/removed state", i)
			}
		} else if ch.BaselineID == "" {
			return fmt.Errorf("permdiff: diff change %d is matched but carries no baseline_row_id", i)
		} else {
			// Matched kind recount (review 2026-12-29):
			// relabelling a regression "ambiguous" erased
			// it from the headline and passed the gate.
			// A state change scores exactly
			// ClassifyTransition, or drift when plan
			// meaning changed; same state is neutral,
			// ambiguous (verdict/detail moved) or drift.
			if ch.BaselineState == ch.CurrentState {
				switch ch.Kind {
				case KindNeutral, KindAmbiguous, KindDrift:
				default:
					return fmt.Errorf("permdiff: diff change %d kind disagrees with its matched states", i)
				}
			} else if ch.Kind != KindDrift &&
				ch.Kind != ClassifyTransition(ch.BaselineState, ch.CurrentState) {
				return fmt.Errorf("permdiff: diff change %d kind disagrees with its matched states", i)
			}
		}
		// Identity fields must be in the scrubbed form
		// Compare emits, and the reason must carry no
		// secret-shaped or control material (review
		// 2026-12-29): the parsed artefact is handed to
		// consumers, not only rendered as text.
		if scrubbed := ScrubChange(ch); scrubbed.RowID != ch.RowID ||
			scrubbed.BaselineID != ch.BaselineID || scrubbed.Method != ch.Method ||
			scrubbed.Path != ch.Path || scrubbed.Owner != ch.Owner ||
			scrubbed.AccessedAs != ch.AccessedAs {
			return fmt.Errorf("permdiff: diff change %d identity fields are not in scrubbed form", i)
		}
		if secretShaped(ch.Reason) || strings.ContainsFunc(ch.Reason, func(r rune) bool {
			return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
				unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
		}) {
			return fmt.Errorf("permdiff: diff change %d reason carries secret-shaped or control material", i)
		}
		if ch.Kind == KindDrift {
			if len(ch.DriftFields) == 0 {
				return fmt.Errorf("permdiff: diff change %d is drift without drift fields", i)
			}
			seenField := map[string]bool{}
			lastFieldRank := -1
			fieldRank := map[string]int{
				"row_id": 0, "class": 1, "relation": 2, "expectation": 3,
				"owner_privilege": 4, "accessed_as_privilege": 5,
				"requires_restore": 6, "object_refs": 7, "tier": 8,
				"priority": 9, "operation_id": 10, "authz_matrix_kind": 11,
				"class_reason": 12,
			}
			for _, field := range ch.DriftFields {
				if rank, ok := fieldRank[field]; ok {
					if rank <= lastFieldRank {
						return fmt.Errorf("permdiff: diff change %d drift fields are not in canonical order", i)
					}
					lastFieldRank = rank
				}
				switch field {
				case "row_id", "class", "relation", "expectation",
					"owner_privilege", "accessed_as_privilege",
					"requires_restore", "object_refs", "tier",
					"priority", "operation_id", "authz_matrix_kind",
					"class_reason":
				default:
					return fmt.Errorf("permdiff: diff change %d carries an unknown drift field", i)
				}
				if seenField[field] {
					return fmt.Errorf("permdiff: diff change %d duplicates a drift field", i)
				}
				seenField[field] = true
			}
		} else if len(ch.DriftFields) > 0 {
			return fmt.Errorf("permdiff: diff change %d carries drift fields but is not drift", i)
		}
		kindCounts[ch.Kind]++
		// Per-state deltas are derivable from the change
		// list: unchanged matched rows cancel, every
		// added/removed/transitioned row is listed.
		if ch.BaselineState != "" {
			stateDelta[ch.BaselineState]--
		}
		if ch.CurrentState != "" {
			stateDelta[ch.CurrentState]++
		}
		// New-confirmed recount mirrors Compare's
		// carriesConfirmed arithmetic (lane G,
		// 2026-12-30): candidate/demoted/expected_access
		// rows already carry a CONFIRMED verdict, so
		// candidate -> confirmed gains nothing while
		// not_confirmed -> candidate gains a leg. The
		// old recount (current confirmed, plus any
		// current conflicting as possible) refused both
		// genuine shapes and accepted their hand edits.
		carriesCertain := func(st string) bool {
			switch st {
			case "confirmed", "candidate", "demoted", "expected_access":
				return true
			}
			return false
		}
		carriesNever := func(st string) bool {
			switch st {
			case "untested", "not_confirmed", "inconclusive":
				return true
			}
			return false
		}
		switch {
		case ch.BaselineState == "":
			// Added rows: Compare counts every added row
			// carrying a CONFIRMED verdict fixed
			// (confirmed/candidate/demoted/
			// expected_access, lane BU wave10 second
			// pass) and added conflicting only when it
			// carries the leg (possible here).
			if carriesCertain(ch.CurrentState) {
				newConfirmed++
			} else if ch.CurrentState == "conflicting" {
				conflictingNew++
			}
		case ch.CurrentState == "":
			// Removed rows gain nothing.
		case carriesCertain(ch.CurrentState) && carriesNever(ch.BaselineState):
			newConfirmed++
		case ch.CurrentState == "conflicting" && carriesNever(ch.BaselineState),
			carriesCertain(ch.CurrentState) && ch.BaselineState == "conflicting",
			ch.CurrentState == "conflicting" && ch.BaselineState == "conflicting" &&
				ch.Kind != KindNeutral:
			// A conflicting side may or may not carry the
			// leg; the change list does not store
			// verdicts. Neutral same-state rows keep
			// their verdict set, so they gain nothing.
			conflictingNew++
		}
		if ch.Kind == KindAdded && ch.CurrentState == "untested" {
			addedUntested++
		}
	}
	for state, delta := range map[string]int{
		"confirmed": d.Delta.Confirmed, "candidate": d.Delta.Candidate,
		"not_confirmed": d.Delta.NotConfirmed, "inconclusive": d.Delta.Inconclusive,
		"demoted": d.Delta.Demoted, "conflicting": d.Delta.Conflicting,
		"expected_access": d.Delta.ExpectedAccess,
	} {
		if stateDelta[state] != delta {
			return fmt.Errorf("permdiff: diff %s delta disagrees with its change list — refusing a hand-edited diff", state)
		}
	}
	// Added/removed rows whose state made them a
	// regression/ambiguous change still count as added/
	// removed in the headline; recount those from the
	// state fields, not the kind alone.
	added, removed, drift := 0, 0, 0
	for _, ch := range d.Changes {
		if ch.BaselineState == "" && ch.CurrentState != "" {
			added++
		}
		if ch.CurrentState == "" && ch.BaselineState != "" {
			removed++
		}
		if ch.Kind == KindDrift {
			drift++
		}
	}
	if matchedChanges > d.MatchedRows {
		return fmt.Errorf("permdiff: diff carries more matched changes than matched rows — refusing a hand-edited diff")
	}
	if kindCounts[KindRegression] != d.Regressions ||
		kindCounts[KindImprovement] != d.Improvements ||
		kindCounts[KindAmbiguous] != d.Ambiguous ||
		drift != d.Drift || added != d.Added || removed != d.Removed ||
		addedUntested != d.AddedUntested ||
		d.NewConfirmed < newConfirmed || d.NewConfirmed > newConfirmed+conflictingNew {
		return fmt.Errorf("permdiff: diff headline counts disagree with its change list — refusing a hand-edited diff")
	}
	for _, snap := range []struct {
		planned, executed int
		pct               float64
	}{
		{d.BaselinePlanned, d.BaselineExecuted, d.BaselineCoverage},
		{d.CurrentPlanned, d.CurrentExecuted, d.CurrentCoverage},
	} {
		var want float64
		if snap.planned > 0 {
			want = float64(snap.executed) * 100 / float64(snap.planned)
		}
		if math.Abs(snap.pct-want) > 1e-9 {
			return fmt.Errorf("permdiff: diff coverage percent disagrees with its counts — refusing a hand-edited diff")
		}
	}
	// Breakdown buckets partition each snapshot: keys are
	// canonical and unique, counts non-negative with
	// planned = executed + untested, and the bucket sums
	// recount the headline planned/executed (review
	// 2026-12-28).
	for _, breakdown := range []struct {
		name string
		rows []BreakdownDelta
		keys map[string]bool
	}{
		{"by_class", d.ByClass, map[string]bool{"read": true, "write": true, "delete": true}},
		{"by_relation", d.ByRelation, map[string]bool{
			"equal_privilege": true, "lower_privilege_access": true,
			"higher_privilege_access": true, "unknown_privilege": true}},
		{"by_tier", d.ByTier, map[string]bool{"P1": true, "P2": true, "P3": true, "P4": true}},
	} {
		seenKey := map[string]bool{}
		var basePlanned, curPlanned, baseExecuted, curExecuted int
		for _, row := range breakdown.rows {
			// breakdownDeltas emits buckets sorted by key
			// and only for buckets a snapshot carries
			// (lane G, 2026-12-31).
			if row.BaselinePlanned == 0 && row.CurrentPlanned == 0 {
				return fmt.Errorf("permdiff: diff %s breakdown carries an all-zero bucket", breakdown.name)
			}
			if !breakdown.keys[row.Key] || seenKey[row.Key] ||
				row.BaselinePlanned < 0 || row.BaselinePlanned > 100000 ||
				row.CurrentPlanned < 0 || row.CurrentPlanned > 100000 ||
				row.BaselineExecuted < 0 || row.BaselineExecuted > 100000 ||
				row.CurrentExecuted < 0 || row.CurrentExecuted > 100000 ||
				row.BaselineUntested < 0 || row.BaselineUntested > 100000 ||
				row.CurrentUntested < 0 || row.CurrentUntested > 100000 ||
				row.BaselinePlanned != row.BaselineExecuted+row.BaselineUntested ||
				row.CurrentPlanned != row.CurrentExecuted+row.CurrentUntested {
				return fmt.Errorf("permdiff: diff %s breakdown disagrees with itself — refusing a hand-edited diff", breakdown.name)
			}
			if len(seenKey) > 0 {
				for prev := range seenKey {
					if prev > row.Key {
						return fmt.Errorf("permdiff: diff %s breakdown is not in key order", breakdown.name)
					}
				}
			}
			seenKey[row.Key] = true
			basePlanned += row.BaselinePlanned
			curPlanned += row.CurrentPlanned
			baseExecuted += row.BaselineExecuted
			curExecuted += row.CurrentExecuted
		}
		if basePlanned != d.BaselinePlanned || curPlanned != d.CurrentPlanned ||
			baseExecuted != d.BaselineExecuted || curExecuted != d.CurrentExecuted {
			return fmt.Errorf("permdiff: diff %s breakdown does not recount its headline counts — refusing a hand-edited diff", breakdown.name)
		}
	}
	// Unknown-reason deltas use the closed reason set,
	// carry no zero entries, and sum to the unknown delta.
	reasonSum := 0
	for reason, delta := range d.UnknownReasonDelta {
		switch reason {
		case "unrecognised_verdict", "row_id_not_in_plan", "row_id_tuple_mismatch",
			"class_mismatch", "tuple_ambiguous_template", "tuple_not_in_plan":
		default:
			return fmt.Errorf("permdiff: diff unknown-reason delta carries an unknown reason")
		}
		if delta == 0 || delta < -100000 || delta > 100000 {
			return fmt.Errorf("permdiff: diff unknown-reason delta carries a zero or out-of-bound entry")
		}
		// A reason cannot grow by more than the current
		// unknown total, nor shrink by more than the
		// baseline total it splits (lane G, 2026-12-31).
		if delta > d.UnknownCurrent || delta < -d.UnknownBaseline {
			return fmt.Errorf("permdiff: diff unknown-reason delta exceeds the unknown totals it splits")
		}
		reasonSum += delta
	}
	if reasonSum != d.Delta.UnknownExecs {
		return fmt.Errorf("permdiff: diff unknown-reason delta does not sum to its unknown delta — refusing a hand-edited diff")
	}
	{
		// Movement is a sorted set difference (lane G,
		// 2026-12-31): no entry both enters and leaves,
		// and the net movement equals the listed-count
		// delta it summarises.
		addedSet := map[string]bool{}
		for _, movement := range [][]string{d.UntestableAdded, d.UntestableRemoved} {
			seen := map[string]bool{}
			for i, entry := range movement {
				if entry == "" || seen[entry] || secretShaped(entry) ||
					strings.ContainsFunc(entry, func(r rune) bool {
						return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
					}) {
					return fmt.Errorf("permdiff: diff untestable movement carries an empty, duplicate or secret-shaped entry")
				}
				if i > 0 && movement[i-1] > entry {
					return fmt.Errorf("permdiff: diff untestable movement is not in sorted order")
				}
				if !movementEntryOK(entry) {
					return fmt.Errorf("permdiff: diff untestable movement entry is not in derived form")
				}
				seen[entry] = true
			}
		}
		for _, entry := range d.UntestableAdded {
			addedSet[entry] = true
		}
		for _, entry := range d.UntestableRemoved {
			if addedSet[entry] {
				return fmt.Errorf("permdiff: diff untestable movement entry both enters and leaves")
			}
		}
		if len(d.UntestableAdded)-len(d.UntestableRemoved) !=
			d.UntestableListedCurrent-d.UntestableListedBaseline {
			return fmt.Errorf("permdiff: diff untestable movement disagrees with its listed counts")
		}
	}
	for _, reason := range d.Gate.Reasons {
		if reason == "" || secretShaped(reason) ||
			strings.ContainsFunc(reason, func(r rune) bool {
				return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
					unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
			}) {
			return fmt.Errorf("permdiff: diff gate reason carries secret-shaped or control material")
		}
	}
	seenGate := map[string]bool{}
	for _, name := range d.Gate.Evaluated {
		switch name {
		case "fail-on-regression", "fail-on-new-untested",
			"fail-on-new-confirmed", "min-coverage", "max-change-percent":
		default:
			return fmt.Errorf("permdiff: diff gate carries an unknown gate name")
		}
		if seenGate[name] {
			return fmt.Errorf("permdiff: diff gate evaluates %s twice", name)
		}
		seenGate[name] = true
	}
	// Gate reasons are canonical (lane G, 2026-12-30):
	// evaluateGate emits evaluated names and reasons in
	// one fixed order, with reason text derived from
	// the counts carried. An invented, omitted or
	// count-mismatched reason is a hand edit. The
	// min-coverage/max-change thresholds are not
	// stored, so those two reasons are parsed and
	// checked against the figures they cite, allowing
	// the one-decimal rounding evaluateGate applies.
	canonicalOrder := []string{"fail-on-regression", "fail-on-new-untested",
		"fail-on-new-confirmed", "max-change-percent", "min-coverage"}
	var wantEvaluated []string
	for _, name := range canonicalOrder {
		if seenGate[name] {
			wantEvaluated = append(wantEvaluated, name)
		}
	}
	if strings.Join(wantEvaluated, "\x00") != strings.Join(d.Gate.Evaluated, "\x00") {
		return fmt.Errorf("permdiff: diff gate evaluated order is not canonical — refusing a hand-edited diff")
	}
	type reasonMatcher struct {
		optional bool
		match    func(string) bool
	}
	exact := func(want string) reasonMatcher {
		return reasonMatcher{match: func(got string) bool { return got == want }}
	}
	var matchers []reasonMatcher
	for _, name := range d.Gate.Evaluated {
		switch name {
		case "fail-on-regression":
			var sub []string
			if d.Regressions > 0 {
				sub = append(sub, fmt.Sprintf("%d regression row(s)", d.Regressions))
			}
			if d.NewConfirmed > 0 {
				sub = append(sub, fmt.Sprintf("%d new confirmed row(s)", d.NewConfirmed))
			}
			if d.Delta.CoveragePercent < -1e-9 {
				sub = append(sub, "coverage percent dropped")
			}
			if d.Delta.Untested > 0 {
				sub = append(sub, fmt.Sprintf("untested rows grew by %d", d.Delta.Untested))
			}
			if d.Delta.UnknownExecs > 0 {
				sub = append(sub, fmt.Sprintf("unknown executions grew by %d", d.Delta.UnknownExecs))
			}
			if d.Delta.UntestableOps > 0 {
				sub = append(sub, fmt.Sprintf("untestable operations grew by %d", d.Delta.UntestableOps))
			}
			if d.UntestableListedCurrent > d.UntestableListedBaseline {
				sub = append(sub, "listed untestable operations grew")
			}
			if len(d.UntestableAdded) > 0 {
				sub = append(sub, fmt.Sprintf("%d operation(s) entered the untestable set", len(d.UntestableAdded)))
			}
			for reason, delta := range d.UnknownReasonDelta {
				if delta > 0 {
					sub = append(sub, fmt.Sprintf("unknown executions of reason %s grew by %d", reason, delta))
				}
			}
			if d.BaselineComplete && !d.CurrentComplete {
				sub = append(sub, "complete coverage was lost")
			}
			if d.Removed > 0 {
				sub = append(sub, fmt.Sprintf("%d row(s) left the plan — denominator shrink is not a pass", d.Removed))
			}
			if d.Drift > 0 {
				sub = append(sub, fmt.Sprintf("%d row(s) drifted in plan meaning — incomparable rows cannot pass a regression gate", d.Drift))
			}
			if d.CurrentPlanned == 0 {
				sub = append(sub, "current plan is empty — an empty denominator is not a pass")
			}
			if len(sub) > 0 {
				sort.Strings(sub)
				matchers = append(matchers, exact("fail-on-regression: "+strings.Join(sub, "; ")))
			}
		case "fail-on-new-untested":
			newUntested := d.AddedUntested
			for _, ch := range d.Changes {
				if ch.CurrentState == "untested" && ch.BaselineState != "" &&
					ch.BaselineState != "untested" {
					newUntested++
				}
			}
			if newUntested > 0 {
				matchers = append(matchers, exact(fmt.Sprintf(
					"fail-on-new-untested: %d row(s) newly untested (added or coverage lost)", newUntested)))
			}
		case "fail-on-new-confirmed":
			if d.NewConfirmed > 0 {
				matchers = append(matchers, exact(fmt.Sprintf(
					"fail-on-new-confirmed: %d new confirmed row(s)", d.NewConfirmed)))
			}
		case "max-change-percent":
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
			matchers = append(matchers, reasonMatcher{optional: true, match: func(got string) bool {
				var gotPct, ceiling float64
				if n, err := fmt.Sscanf(got, "max-change-percent: %f%% of planned rows changed, above the %f%% volatility ceiling", &gotPct, &ceiling); err != nil || n != 2 {
					return false
				}
				return got == fmt.Sprintf("max-change-percent: %.1f%% of planned rows changed, above the %.1f%% volatility ceiling", gotPct, ceiling) &&
					fmt.Sprintf("%.1f", gotPct) == fmt.Sprintf("%.1f", pct) &&
					ceiling >= 0 && ceiling <= 100 && pct > 0 && ceiling-0.05 < pct
			}})
		case "min-coverage":
			matchers = append(matchers, reasonMatcher{optional: true, match: func(got string) bool {
				var gotCurrent, floor float64
				if n, err := fmt.Sscanf(got, "min-coverage: current coverage %f%% is below the %f%% floor", &gotCurrent, &floor); err != nil || n != 2 {
					return false
				}
				return got == fmt.Sprintf("min-coverage: current coverage %.1f%% is below the %.1f%% floor", gotCurrent, floor) &&
					fmt.Sprintf("%.1f", gotCurrent) == fmt.Sprintf("%.1f", d.CurrentCoverage) &&
					floor >= 0 && floor <= 100 && d.CurrentCoverage < 100 &&
					floor+0.05 > d.CurrentCoverage
			}})
		}
	}
	consumed := 0
	for _, m := range matchers {
		if consumed < len(d.Gate.Reasons) && m.match(d.Gate.Reasons[consumed]) {
			consumed++
		} else if !m.optional {
			return fmt.Errorf("permdiff: diff gate reason does not match the counts carried — refusing a hand-edited diff")
		}
	}
	if consumed != len(d.Gate.Reasons) {
		return fmt.Errorf("permdiff: diff gate carries a reason no evaluated gate emits — refusing a hand-edited diff")
	}
	if d.Gate.Tripped != (len(d.Gate.Reasons) > 0) {
		return fmt.Errorf("permdiff: diff gate tripped flag disagrees with its reasons")
	}
	return nil
}

// changeReasonOK reports whether ch.Reason is exactly
// the derived reason Compare emits for its kind and
// states (lane G, 2026-12-31). Free-text reasons could
// reassure ("all fixed") beside a regression headline.
func changeReasonOK(ch Change) bool {
	switch {
	case ch.BaselineState == "":
		switch ch.CurrentState {
		case "untested":
			return ch.Reason == "new planned row is untested — new surface shipped without a recorded attempt"
		case "confirmed":
			return ch.Reason == "new planned row is already confirmed — a finding on surface the baseline never planned"
		case "conflicting":
			return ch.Reason == "new planned row is conflicting — executions disagree on surface the baseline never planned"
		case "candidate", "demoted", "inconclusive":
			return ch.Reason == "new planned row executed but verdict is not clean — judgement not settled"
		case "expected_access":
			return ch.Reason == "new planned row recorded as expected access — policy-dependent, not scored"
		case "not_confirmed":
			return ch.Reason == "new planned row, executed in current"
		}
		return false
	case ch.CurrentState == "":
		switch ch.BaselineState {
		case "confirmed":
			return ch.Reason == "confirmed row left the plan — not evidence it was fixed; the finding leaves the denominator"
		case "candidate", "demoted", "conflicting":
			return ch.Reason == "row carrying a confirmed leg left the plan — not evidence it was fixed; the unsettled finding leaves the denominator"
		case "untested":
			return ch.Reason == "untested row left the plan — denominator shrank; not evidence the surface was removed"
		default:
			return ch.Reason == "executed row left the plan — tested surface dropped from the denominator"
		}
	case ch.Kind == KindDrift:
		return ch.Reason == "same tuple but plan meaning changed ("+
			strings.Join(ch.DriftFields, ", ")+
			") — incomparable, not scored as improvement or regression"
	case ch.BaselineState == ch.CurrentState:
		if ch.Kind == KindNeutral {
			var from, to int
			if n, err := fmt.Sscanf(ch.Reason, "same state, executions %d -> %d", &from, &to); err != nil || n != 2 {
				return false
			}
			return from >= 0 && to >= 0 && from != to &&
				ch.Reason == fmt.Sprintf("same state, executions %d -> %d", from, to)
		}
		return ch.Reason == "same state but verdict set changed — disagreement shape moved; re-run and resolve" ||
			ch.Reason == "same state but recorded detail changed (for example cleanup verification) — detail text is not echoed; inspect the evidence pack"
	default:
		_, want := classifyTransition(ch.BaselineState, ch.CurrentState)
		return ch.Reason == want
	}
}

// movementEntryOK reports whether an untestable
// movement entry is the derived "METHOD path [reason]"
// form untestableMovement emits (lane G, 2026-12-31).
// An invalid operation carries an empty method and the
// redacted path; scrubbed fields may be "(redacted)".
func movementEntryOK(entry string) bool {
	if !strings.HasSuffix(entry, "]") {
		return false
	}
	i := strings.LastIndex(entry, " [")
	if i < 0 {
		return false
	}
	reason := entry[i+2 : len(entry)-1]
	switch reason {
	case "no_object_reference", "no_object_ref",
		"options_no_object_access", "unsupported_method",
		"invalid_operation":
	default:
		return false
	}
	head := entry[:i]
	sp := strings.Index(head, " ")
	if sp < 0 {
		return false
	}
	method, path := head[:sp], head[sp+1:]
	if path == "" || strings.ContainsAny(path, "?#") {
		return false
	}
	if method == "" {
		return reason == "invalid_operation" && path == "<redacted>"
	}
	if method == "(redacted)" {
		return true
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r == '-') {
			return false
		}
	}
	return true
}

func unknownFieldName(err error) (string, bool) {
	msg := err.Error()
	const prefix = `json: unknown field "`
	i := strings.Index(msg, prefix)
	if i < 0 {
		return "", false
	}
	rest := msg[i+len(prefix):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		return "", false
	}
	return rest[:j], true
}

// fieldEcho echoes only known schema or credential
// field names: a raw token pasted as a JSON key must
// never land in stderr or CI logs.
var echoableFields = map[string]bool{
	"schema_version": true, "notice": true, "delta": true,
	"changes": true, "gate": true, "by_class": true,
	"by_relation": true, "by_tier": true, "summary": true,
	"rows": true, "untested_rows": true,
	"unknown_executions": true, "untestable_operations": true,
	"token": true, "password": true, "secret": true,
	"authorization": true, "cookie": true, "api_key": true,
	"apikey": true, "access_token": true, "refresh_token": true,
	"private_key": true, "credentials": true, "auth": true,
	"session": true, "jwt": true, "bearer": true,
}

func fieldEcho(name string) string {
	if !echoableFields[strings.ToLower(name)] {
		return "(redacted)"
	}
	return fmt.Sprintf("%q", name)
}

// exactDiffKeys is every key the diff schema spells,
// at any nesting depth.
var exactDiffKeys = map[string]bool{
	"schema_version": true, "notice": true,
	"baseline_planned": true, "current_planned": true,
	"baseline_executed_rows": true, "current_executed_rows": true,
	"baseline_coverage_percent": true, "current_coverage_percent": true,
	"baseline_complete": true, "current_complete": true,
	"delta": true, "matched_rows": true, "regressions": true,
	"improvements": true, "ambiguous": true, "drift": true,
	"added_rows": true, "added_untested_rows": true,
	"removed_rows": true, "new_confirmed_rows": true,
	"changes": true, "by_class": true, "by_relation": true,
	"by_tier": true, "unknown_executions_baseline": true,
	"unknown_executions_current": true, "untestable_baseline": true,
	"untestable_current": true, "untestable_listed_baseline": true,
	"untestable_listed_current": true, "unknown_reason_delta": true,
	"untestable_added": true, "untestable_removed": true,
	"gate": true, "planned": true, "executed_rows": true,
	"untested": true, "coverage_percent": true, "confirmed": true,
	"candidate": true, "not_confirmed": true, "inconclusive": true,
	"demoted": true, "conflicting": true, "expected_access": true,
	"duplicate_rows": true, "unknown_executions": true,
	"untestable_operations": true, "complete_changed": true,
	"evaluated": true, "tripped": true, "reasons": true,
	"kind": true, "reason": true, "row_id": true,
	"baseline_row_id": true, "method": true, "path": true,
	"owner": true, "accessed_as": true, "class": true,
	"relation": true, "tier": true, "priority": true,
	"baseline_state": true, "current_state": true,
	"drift_fields": true, "key": true, "baseline_executed": true,
	"current_executed": true, "baseline_untested": true,
	"current_untested": true,
}

// duplicateKey mirrors permcoverage's iterative scan:
// first repeated object key, case-folded as encoding/json
// matches struct fields.
func duplicateKey(raw []byte) (string, bool) {
	type frame struct {
		object       bool
		expectingKey bool
		keys         map[string]bool
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var stack []frame
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].expectingKey = true
		}
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", false
		}
		switch tok := tok.(type) {
		case json.Delim:
			switch tok {
			case '{', '[':
				if len(stack) >= 10000 {
					return "", false
				}
				f := frame{object: tok == '{', expectingKey: tok == '{'}
				if f.object {
					f.keys = make(map[string]bool)
				}
				stack = append(stack, f)
			case '}', ']':
				if len(stack) == 0 {
					return "", false
				}
				stack = stack[:len(stack)-1]
				valueDone()
			}
		case string:
			if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].expectingKey {
				folded := strings.Map(func(r rune) rune {
					switch r {
					case 'ſ':
						return 's'
					case 'K':
						return 'k'
					}
					return unicode.ToLower(r)
				}, tok)
				if stack[n-1].keys[folded] {
					return tok, true
				}
				// A lone case-variant spelling of a schema
				// key fills the field in Go but names a
				// different member to other readers, at any
				// nesting depth (lane G, 2026-12-30).
				if exactDiffKeys[folded] && tok != folded {
					return tok, true
				}
				stack[n-1].keys[folded] = true
				stack[n-1].expectingKey = false
			} else {
				valueDone()
			}
		default:
			valueDone()
		}
	}
}
