package permtrend

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permdiff"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permplan"
)

// permdiffScrub returns h with identity fields scrubbed
// exactly as Build scrubs them, for equality checking.
func permdiffScrub(h RowHistory) RowHistory {
	ch := permdiff.ScrubChange(permdiff.Change{RowID: h.RowID, Method: h.Method, Path: h.Path, Owner: h.Owner, AccessedAs: h.AccessedAs, Class: h.Class, Relation: h.Relation, Tier: h.Tier})
	h.RowID, h.Method, h.Path, h.Owner, h.AccessedAs, h.Class, h.Relation, h.Tier = ch.RowID, ch.Method, ch.Path, ch.Owner, ch.AccessedAs, ch.Class, ch.Relation, ch.Tier
	return h
}

const maxTrendBytes = 32 << 20

// ParseTrend strictly decodes a perm-trend --json artefact
// and recounts it; hand-edited headlines are refused.
func ParseTrend(raw []byte) (Trend, error) {
	if len(raw) > maxTrendBytes {
		return Trend{}, fmt.Errorf("permtrend: trend exceeds the %d-byte bound", maxTrendBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return Trend{}, fmt.Errorf("permtrend: trend is empty")
	}
	if !utf8.Valid(raw) {
		return Trend{}, fmt.Errorf("permtrend: trend is not valid UTF-8")
	}
	if err := requireTrendShape(raw); err != nil {
		return Trend{}, err
	}
	if duplicateKey(raw) {
		return Trend{}, fmt.Errorf("permtrend: trend has a duplicate or case-variant JSON key")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var t Trend
	if err := dec.Decode(&t); err != nil {
		msg := err.Error()
		if strings.Contains(msg, "unknown field") {
			return Trend{}, fmt.Errorf("permtrend: trend is not valid JSON: unknown field (credential fields are never accepted)")
		}
		return Trend{}, fmt.Errorf("permtrend: trend is not valid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Trend{}, fmt.Errorf("permtrend: trend has trailing data")
	}
	if err := ValidateTrend(t); err != nil {
		return Trend{}, err
	}
	return t, nil
}

// requireTrendShape rejects missing, null or
// case-variant top-level (and gate) members before
// decoding, mirroring permdiff (review 2026-12-29):
// genuine Build output always emits every member, and a
// trend with its gate deleted must not decode as
// not-evaluated.
func requireTrendShape(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil // strict decode reports the syntax error
	}
	check := func(obj map[string]json.RawMessage, keys []string, what string) error {
		allowed := map[string]bool{}
		for _, key := range keys {
			allowed[key] = true
			v, ok := obj[key]
			if !ok {
				return fmt.Errorf("permtrend: trend %s is missing its %s member", what, key)
			}
			if string(v) == "null" {
				return fmt.Errorf("permtrend: trend %s %s member is null", what, key)
			}
		}
		for key := range obj {
			if !allowed[key] {
				return fmt.Errorf("permtrend: trend %s has a non-canonical key", what)
			}
		}
		return nil
	}
	if err := check(top, []string{
		"schema_version", "notice", "snapshots", "steps", "row_histories",
		"total_regressions_never_netted", "total_improvements_never_netted",
		"total_new_confirmed_never_netted", "coverage_drops",
		"largest_coverage_drop_percent", "coverage_sawtooth",
		"min_coverage_percent", "max_coverage_percent", "final_coverage_percent",
		"flapping_rows", "confirmed_flap_rows", "coverage_flap_rows",
		"ever_confirmed_rows", "final_confirmed_rows",
		"state_changing_ever_confirmed_rows",
		"state_changing_final_confirmed_rows",
		"unstable_rows_3plus_transitions", "gate",
	}, "document"); err != nil {
		return err
	}
	var gate map[string]json.RawMessage
	if err := json.Unmarshal(top["gate"], &gate); err == nil {
		if err := check(gate, []string{"evaluated", "tripped", "reasons"}, "gate"); err != nil {
			return err
		}
	}
	// Nested members (lane G, 2026-12-31): a deleted
	// snapshot/step/history member must not decode as
	// its zero value.
	for _, spec := range []struct {
		key  string
		keys []string
		what string
	}{
		{"snapshots", []string{"index", "planned", "executed_rows",
			"untested", "coverage_percent", "confirmed", "candidate",
			"conflicting", "unknown_executions",
			"untestable_operations", "complete"}, "snapshot"},
		{"steps", []string{"from_index", "to_index",
			"coverage_delta_percent", "regressions", "improvements",
			"ambiguous", "drift", "added_rows", "removed_rows",
			"new_confirmed_rows"}, "step"},
		{"row_histories", []string{"method", "path", "owner",
			"accessed_as", "class", "relation", "tier", "priority",
			"state_changing", "states", "transitions",
			"confirmed_flap", "coverage_flap", "ever_confirmed",
			"final_state"}, "history"},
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
					return fmt.Errorf("permtrend: trend %s is missing its %s member", spec.what, key)
				}
				if string(v) == "null" {
					return fmt.Errorf("permtrend: trend %s %s member is null", spec.what, key)
				}
			}
			for key, v := range obj {
				if string(v) == "null" {
					return fmt.Errorf("permtrend: trend %s %s member is null", spec.what, key)
				}
			}
		}
	}
	return nil
}

func ValidateTrend(t Trend) error {
	if t.SchemaVersion != 1 {
		return fmt.Errorf("permtrend: unsupported schema_version %d", t.SchemaVersion)
	}
	if t.Notice != Notice {
		return fmt.Errorf("permtrend: notice mismatch — refusing a hand-edited trend")
	}
	if len(t.Snapshots) < 3 || len(t.Snapshots) > MaxSnapshots {
		return fmt.Errorf("permtrend: snapshot count out of range")
	}
	if len(t.Steps) != len(t.Snapshots)-1 {
		return fmt.Errorf("permtrend: steps do not match snapshots")
	}
	for i, s := range t.Snapshots {
		// Bounds mirror permcoverage (100000 plan rows /
		// executed records): without them the sums below
		// could overflow instead of refusing.
		if s.Index != i || s.Planned < 0 || s.Planned > 100000 || s.Executed < 0 || s.Executed > s.Planned || s.Untested != s.Planned-s.Executed ||
			s.Confirmed < 0 || s.Candidate < 0 || s.Conflicting < 0 || s.Unknown < 0 || s.Unknown > 100000 ||
			s.Untestable < 0 || s.Untestable > 100000 ||
			s.Confirmed+s.Candidate+s.Conflicting > s.Executed {
			return fmt.Errorf("permtrend: snapshot %d arithmetic invalid", i)
		}
		if wantComplete := s.Untested == 0 && s.Conflicting == 0 && s.Unknown == 0 && s.Planned > 0; s.Complete != wantComplete {
			return fmt.Errorf("permtrend: snapshot %d complete flag disagrees with its counts", i)
		}
		var want float64
		if s.Planned > 0 {
			want = float64(s.Executed) * 100 / float64(s.Planned)
		}
		if math.IsNaN(s.Coverage) || math.IsInf(s.Coverage, 0) || math.Abs(s.Coverage-want) > 1e-9 {
			return fmt.Errorf("permtrend: snapshot %d coverage disagrees with counts", i)
		}
	}
	reg, imp, nc, drops := 0, 0, 0, 0
	var largest float64
	for i, st := range t.Steps {
		if st.From != i || st.To != i+1 {
			return fmt.Errorf("permtrend: step %d indices invalid", i)
		}
		if math.IsNaN(st.CoverageDelta) || math.IsInf(st.CoverageDelta, 0) ||
			math.Abs(st.CoverageDelta-(t.Snapshots[i+1].Coverage-t.Snapshots[i].Coverage)) > 1e-9 {
			return fmt.Errorf("permtrend: step %d coverage delta disagrees", i)
		}
		if st.Regressions < 0 || st.Improvements < 0 || st.Ambiguous < 0 || st.Drift < 0 ||
			st.Added < 0 || st.Removed < 0 || st.NewConfirmed < 0 {
			return fmt.Errorf("permtrend: step %d carries a negative count", i)
		}
		reg += st.Regressions
		imp += st.Improvements
		nc += st.NewConfirmed
		if st.CoverageDelta < -1e-9 {
			drops++
			if -st.CoverageDelta > largest {
				largest = -st.CoverageDelta
			}
		}
	}
	// NaN percents pass every > tolerance comparison, so
	// finiteness is checked explicitly (lane G).
	for _, pct := range []float64{t.LargestDrop, t.MinCoverage, t.MaxCoverage, t.FinalCoverage} {
		if math.IsNaN(pct) || math.IsInf(pct, 0) {
			return fmt.Errorf("permtrend: headline coverage percent is not finite")
		}
	}
	if reg != t.TotalRegressions || imp != t.TotalImprovements || nc != t.TotalNewConfirmed || drops != t.CoverageDrops || math.Abs(largest-t.LargestDrop) > 1e-9 {
		return fmt.Errorf("permtrend: headline totals disagree with steps — refusing a hand-edited trend")
	}
	cf, covf, flapN, ever, final, scEver, scFinal, unstable := 0, 0, 0, 0, 0, 0, 0, 0
	seenTuple := map[string]bool{}
	// Per-snapshot counts recounted from the histories
	// themselves (review 2026-12-28b): snapshots and
	// histories were each internally consistent yet could
	// disagree with each other.
	type snapCounts struct{ planned, executed, untested, confirmed, candidate, conflicting int }
	perSnap := make([]snapCounts, len(t.Snapshots))
	added := make([]int, len(t.Steps))
	removed := make([]int, len(t.Steps))
	// Step-kind bounds recounted from the histories
	// (review 2026-12-29): bounding step counts by the
	// history count alone let a hand edit erase a step's
	// regressions/new-confirmed or invent them on a
	// steady trend. Added/removed kinds are fixed by the
	// states; a matched row whose state changed carries
	// exactly one of regression/improvement/ambiguous/
	// drift (drift can replace the scored kind, so those
	// are upper bounds); a same-state matched row carries
	// at most one ambiguous/drift. New-confirmed is fixed
	// where the recorded states prove a CONFIRMED verdict
	// was gained, possible where a conflicting row's
	// unrecorded verdict set could have gained the leg.
	type stepBounds struct {
		regFixed, regPossible, impPossible int
		ambFixed, ambPossible              int
		matchedDiff, sameState             int
		ncFixed, ncPossible                int
	}
	bounds := make([]stepBounds, len(t.Steps))
	carriesCertain := func(s string) bool {
		switch s {
		case "confirmed", "candidate", "demoted", "expected_access":
			return true
		}
		return false
	}
	carriesNever := func(s string) bool {
		switch s {
		case "untested", "not_confirmed", "inconclusive":
			return true
		}
		return false
	}
	for i, h := range t.Histories {
		if len(h.States) != len(t.Snapshots) {
			return fmt.Errorf("permtrend: history %d state count mismatch", i)
		}
		tr := 0
		for j := 1; j < len(h.States); j++ {
			if h.States[j] != h.States[j-1] {
				tr++
			}
		}
		if tr != h.Transitions {
			return fmt.Errorf("permtrend: history %d transitions disagree", i)
		}
		tuple := strings.ToUpper(strings.TrimSpace(h.Method)) + "\x00" + h.Path + "\x00" + foldLabel(h.Owner) + "\x00" + foldLabel(h.AccessedAs)
		if seenTuple[tuple] {
			return fmt.Errorf("permtrend: history %d duplicates a row tuple", i)
		}
		seenTuple[tuple] = true
		// Identity fields must be the canonical, scrubbed
		// forms Build emits: a hand-edited secret query,
		// newline or disguised class/relation/tier is
		// refused, never rendered. Errors name no values.
		if h.RowID == "" || h.Path == "" || h.Owner == "" || h.AccessedAs == "" {
			return fmt.Errorf("permtrend: history %d has an empty identity field", i)
		}
		if foldLabel(h.Owner) == foldLabel(h.AccessedAs) && h.Owner != "(redacted)" {
			return fmt.Errorf("permtrend: history %d is a self-pair, not a cross-identity row", i)
		}
		switch h.Class {
		case "read", "write", "delete":
		default:
			return fmt.Errorf("permtrend: history %d has a non-canonical class", i)
		}
		// Class recomputes from method and path (lane G,
		// 2026-12-31), as ValidateReport already demands
		// of the snapshots: a GET read relabelled write
		// (or a non-verb method) is hand-edited. A
		// redacted/truncated scrubbed path cannot
		// recompute its mutating-verb class, so only the
		// method's supportedness is checked there.
		if h.Path == "(redacted)" || strings.HasSuffix(h.Path, "…") {
			if _, _, supported := permplan.Classify(h.Method, "/x/{id}"); !supported {
				return fmt.Errorf("permtrend: history %d method is not a supported verb", i)
			}
		} else if class, _, supported := permplan.Classify(h.Method, h.Path); !supported || class != h.Class {
			return fmt.Errorf("permtrend: history %d class does not recompute from its method and path", i)
		}
		switch h.Relation {
		case "equal_privilege", "lower_privilege_access", "higher_privilege_access", "unknown_privilege":
		default:
			return fmt.Errorf("permtrend: history %d has a non-canonical relation", i)
		}
		switch h.Tier {
		case "P1", "P2", "P3", "P4":
		default:
			return fmt.Errorf("permtrend: history %d has a non-canonical tier", i)
		}
		if h.Priority < 0 || h.Priority > 1000 {
			return fmt.Errorf("permtrend: history %d priority outside the accepted bound", i)
		}
		for _, ch := range h.Method {
			if !(ch >= 'A' && ch <= 'Z' || ch == '-') {
				return fmt.Errorf("permtrend: history %d method is not a canonical verb token", i)
			}
		}
		if h.Method == "" {
			return fmt.Errorf("permtrend: history %d method is not a canonical verb token", i)
		}
		scrubbed := permdiffScrub(h)
		if scrubbed.RowID != h.RowID || scrubbed.Method != h.Method || scrubbed.Path != h.Path ||
			scrubbed.Owner != h.Owner || scrubbed.AccessedAs != h.AccessedAs ||
			scrubbed.Class != h.Class || scrubbed.Relation != h.Relation || scrubbed.Tier != h.Tier {
			return fmt.Errorf("permtrend: history %d identity fields are not in scrubbed form", i)
		}
		present := false
		for j, st := range h.States {
			if st == "absent" {
				continue
			}
			present = true
			perSnap[j].planned++
			if st == "untested" {
				perSnap[j].untested++
			} else {
				perSnap[j].executed++
			}
			switch st {
			case "confirmed":
				perSnap[j].confirmed++
			case "candidate":
				perSnap[j].candidate++
			case "conflicting":
				perSnap[j].conflicting++
			}
		}
		if !present {
			return fmt.Errorf("permtrend: history %d is absent from every snapshot", i)
		}
		for j := 1; j < len(h.States); j++ {
			a, b := h.States[j-1], h.States[j]
			bd := &bounds[j-1]
			switch {
			case a == "absent" && b == "absent":
				// Not in either snapshot: no change kind.
			case a == "absent" && b != "absent":
				added[j-1]++
				switch b {
				case "confirmed", "conflicting":
					bd.regFixed++
				case "candidate", "demoted", "inconclusive", "expected_access":
					bd.ambFixed++
				}
				// Added candidate/demoted/expected_access rows
				// carry a CONFIRMED verdict too (permdiff counts
				// the leg, lane BU wave10 2026-12-30), so the
				// fixed bound is every certain-carrying state.
				if carriesCertain(b) {
					bd.ncFixed++
				} else if b == "conflicting" {
					bd.ncPossible++
				}
			case a != "absent" && b == "absent":
				removed[j-1]++
				if a == "confirmed" {
					bd.regFixed++
				}
			case a == b:
				bd.sameState++
				if a == "conflicting" {
					bd.ncPossible++
				}
			default:
				bd.matchedDiff++
				switch permdiff.ClassifyTransition(a, b) {
				case permdiff.KindRegression:
					bd.regPossible++
				case permdiff.KindImprovement:
					bd.impPossible++
				default:
					bd.ambPossible++
				}
				if carriesCertain(b) && carriesNever(a) {
					bd.ncFixed++
				} else if carriesCertain(b) && a == "conflicting" ||
					b == "conflicting" && carriesNever(a) {
					bd.ncPossible++
				}
			}
		}
		everWant := false
		for _, st := range h.States {
			switch st {
			case "absent", "untested", "confirmed", "candidate", "not_confirmed", "inconclusive", "demoted", "conflicting", "expected_access":
			default:
				return fmt.Errorf("permtrend: history %d has an unknown state", i)
			}
			if st == "confirmed" {
				everWant = true
			}
		}
		if everWant != h.EverConfirmed {
			return fmt.Errorf("permtrend: history %d ever_confirmed disagrees", i)
		}
		if isStateChanging(h.Method) != h.StateChanging {
			return fmt.Errorf("permtrend: history %d state_changing disagrees with method", i)
		}
		if h.FinalState != h.States[len(h.States)-1] {
			return fmt.Errorf("permtrend: history %d final state disagrees", i)
		}
		wantCF := flap(h.States, func(s string) bool { return s == "confirmed" }, func(s string) bool { return s != "confirmed" && s != "absent" && s != "untested" })
		wantCov := flap(h.States, func(s string) bool { return s != "untested" && s != "absent" }, func(s string) bool { return s == "untested" || s == "absent" })
		if wantCF != h.ConfirmedFlap || wantCov != h.CoverageFlap {
			return fmt.Errorf("permtrend: history %d flap flags disagree", i)
		}
		if h.ConfirmedFlap {
			cf++
		}
		if h.CoverageFlap {
			covf++
		}
		if h.ConfirmedFlap || h.CoverageFlap {
			flapN++
		}
		if h.EverConfirmed {
			ever++
			if h.StateChanging {
				scEver++
			}
		}
		if h.FinalState == "confirmed" {
			final++
			if h.StateChanging {
				scFinal++
			}
		}
		if h.Transitions >= 3 {
			unstable++
		}
	}
	// Histories stay in Build's canonical order (lane G,
	// 2026-12-31): flap rows first, then transitions,
	// priority and tuple.
	for i := 1; i < len(t.Histories); i++ {
		if historyLess(t.Histories[i], t.Histories[i-1]) {
			return fmt.Errorf("permtrend: histories are not in canonical order at index %d", i)
		}
	}
	if cf != t.ConfirmedFlaps || covf != t.CoverageFlaps || flapN != t.FlappingRows || ever != t.EverConfirmedRows || final != t.FinalConfirmedRows || scEver != t.StateChangingEverConfirmed || scFinal != t.StateChangingFinalConfirmed || unstable != t.UnstableRows {
		return fmt.Errorf("permtrend: row headline counts disagree with histories — refusing a hand-edited trend")
	}
	for i, s := range t.Snapshots {
		c := perSnap[i]
		if s.Planned != c.planned || s.Executed != c.executed || s.Untested != c.untested ||
			s.Confirmed != c.confirmed || s.Candidate != c.candidate || s.Conflicting != c.conflicting {
			return fmt.Errorf("permtrend: snapshot %d counts disagree with row histories — refusing a hand-edited trend", i)
		}
	}
	for i, st := range t.Steps {
		if st.Added != added[i] || st.Removed != removed[i] {
			return fmt.Errorf("permtrend: step %d added/removed disagree with row histories", i)
		}
		// Step kinds recounted as bounds from the
		// histories (review 2026-12-29, see stepBounds).
		bd := bounds[i]
		kindSum := st.Regressions + st.Improvements + st.Ambiguous + st.Drift
		// Joint allocation (review 2026-12-30b): the
		// per-kind bounds alone let a matched regression
		// be relabelled ambiguous on same-state slack.
		// Some split of ambiguous between changed rows
		// (aDiff) and same-state rows must leave the
		// remaining changed rows exactly the drift count
		// allows: changed rows not scored regression /
		// improvement / ambiguous drifted, so drift must
		// cover them before any same-state drift.
		ambMatched := st.Ambiguous - bd.ambFixed
		lo := max(0, ambMatched-bd.sameState,
			bd.matchedDiff-(st.Regressions-bd.regFixed)-st.Improvements-st.Drift)
		hi := min(bd.ambPossible, ambMatched,
			bd.matchedDiff-(st.Regressions-bd.regFixed)-st.Improvements)
		if st.Regressions < bd.regFixed || st.Regressions > bd.regFixed+bd.regPossible ||
			st.Improvements > bd.impPossible ||
			st.Ambiguous < bd.ambFixed || st.Ambiguous > bd.ambFixed+bd.ambPossible+bd.sameState ||
			st.Drift > bd.matchedDiff+bd.sameState ||
			st.NewConfirmed < bd.ncFixed || st.NewConfirmed > bd.ncFixed+bd.ncPossible ||
			kindSum < bd.regFixed+bd.ambFixed+bd.matchedDiff ||
			kindSum > bd.regFixed+bd.ambFixed+bd.matchedDiff+bd.sameState ||
			lo > hi {
			return fmt.Errorf("permtrend: step %d counts disagree with row histories — refusing a hand-edited trend", i)
		}
	}
	{
		mn, mx := t.Snapshots[0].Coverage, t.Snapshots[0].Coverage
		dropped, saw := false, false
		for i, s := range t.Snapshots {
			if s.Coverage < mn {
				mn = s.Coverage
			}
			if s.Coverage > mx {
				mx = s.Coverage
			}
			if i > 0 {
				d := s.Coverage - t.Snapshots[i-1].Coverage
				if d < -1e-9 {
					dropped = true
				} else if d > 1e-9 && dropped {
					saw = true
				}
			}
		}
		if math.Abs(t.MinCoverage-mn) > 1e-9 || math.Abs(t.MaxCoverage-mx) > 1e-9 || t.Sawtooth != saw {
			return fmt.Errorf("permtrend: min/max/sawtooth disagree with snapshots — refusing a hand-edited trend")
		}
	}
	if math.Abs(t.FinalCoverage-t.Snapshots[len(t.Snapshots)-1].Coverage) > 1e-9 {
		return fmt.Errorf("permtrend: final coverage disagrees")
	}
	evaluated := map[string]bool{}
	gateRank := map[string]int{"fail-on-flap": 0, "fail-on-any-regression": 1,
		"fail-on-coverage-drop": 2, "fail-on-final-confirmed": 3, "min-final-coverage": 4}
	lastRank := -1
	for _, name := range t.Gate.Evaluated {
		switch name {
		case "fail-on-flap", "fail-on-any-regression", "fail-on-coverage-drop", "fail-on-final-confirmed", "min-final-coverage":
		default:
			return fmt.Errorf("permtrend: unknown gate name")
		}
		if evaluated[name] {
			return fmt.Errorf("permtrend: gate name repeated")
		}
		// evaluate emits names in one fixed order.
		if gateRank[name] <= lastRank {
			return fmt.Errorf("permtrend: gate evaluated order is not canonical")
		}
		lastRank = gateRank[name]
		evaluated[name] = true
	}
	// Reasons must be exactly the strings evaluate emits
	// for the counts carried (review 2026-12-28b): an
	// invented reason — secret-bearing or reassuring —
	// beside a tripped gate is a hand edit. The min-final
	// threshold is not stored, so its reason is parsed
	// and its final-coverage figure must match.
	if len(t.Gate.Reasons) > len(t.Gate.Evaluated) {
		return fmt.Errorf("permtrend: gate reasons exceed evaluated gates")
	}
	wantReason := map[string]string{}
	if t.FlappingRows > 0 {
		wantReason["fail-on-flap"] = fmt.Sprintf("%d flapping row(s) recorded", t.FlappingRows)
	}
	if t.TotalRegressions > 0 {
		wantReason["fail-on-any-regression"] = fmt.Sprintf("%d regression(s) across steps, never netted", t.TotalRegressions)
	}
	if t.CoverageDrops > 0 {
		wantReason["fail-on-coverage-drop"] = fmt.Sprintf("coverage dropped in %d step(s), largest %.2f points", t.CoverageDrops, t.LargestDrop)
	}
	if t.FinalConfirmedRows > 0 {
		wantReason["fail-on-final-confirmed"] = fmt.Sprintf("%d confirmed row(s) in final snapshot", t.FinalConfirmedRows)
	}
	seenReason := map[string]bool{}
	for _, reason := range t.Gate.Reasons {
		if seenReason[reason] {
			return fmt.Errorf("permtrend: gate reason repeated")
		}
		seenReason[reason] = true
		matched := false
		for name, want := range wantReason {
			if evaluated[name] && reason == want {
				matched = true
			}
		}
		if !matched && evaluated["min-final-coverage"] {
			var finalPct, minPct float64
			if n, err := fmt.Sscanf(reason, "final coverage %f%% below %f%%", &finalPct, &minPct); err == nil && n == 2 &&
				reason == fmt.Sprintf("final coverage %.2f%% below %.2f%%", finalPct, minPct) &&
				fmt.Sprintf("%.2f", finalPct) == fmt.Sprintf("%.2f", t.FinalCoverage) &&
				// The reason rounds both figures to two
				// decimals: a threshold just above final
				// coverage renders equal to it (50.001 vs
				// 50 -> "50.00% below 50.00%"), so the
				// parsed threshold may sit up to half a
				// cent below the true one (lane G).
				minPct+0.005 > t.FinalCoverage && minPct <= 100 {
				matched = true
			}
		}
		if !matched {
			return fmt.Errorf("permtrend: gate reason does not match the counts carried — refusing a hand-edited trend")
		}
	}
	// Reasons follow the same fixed gate order.
	lastReasonRank := -1
	for _, reason := range t.Gate.Reasons {
		rank := 4 // min-final-coverage reason
		for name, want := range wantReason {
			if reason == want {
				rank = gateRank[name]
			}
		}
		if rank <= lastReasonRank {
			return fmt.Errorf("permtrend: gate reason order is not canonical")
		}
		lastReasonRank = rank
	}
	for name, want := range wantReason {
		if evaluated[name] && !seenReason[want] {
			return fmt.Errorf("permtrend: gate omits the reason its counts require")
		}
	}
	if t.Gate.Tripped && (len(t.Gate.Evaluated) == 0 || len(t.Gate.Reasons) == 0) {
		return fmt.Errorf("permtrend: gate tripped without evaluation/reasons")
	}
	if !t.Gate.Tripped && len(t.Gate.Reasons) > 0 {
		return fmt.Errorf("permtrend: gate reasons without trip")
	}
	if !t.Gate.Tripped {
		for _, name := range t.Gate.Evaluated {
			if name == "fail-on-flap" && t.FlappingRows > 0 || name == "fail-on-any-regression" && t.TotalRegressions > 0 ||
				name == "fail-on-coverage-drop" && t.CoverageDrops > 0 || name == "fail-on-final-confirmed" && t.FinalConfirmedRows > 0 {
				return fmt.Errorf("permtrend: gate claims pass beside counts that trip it — refusing a hand-edited trend")
			}
		}
	}
	return nil
}

// historyLess is Build's history sort order, shared by
// validation so a reordered artefact refuses.
func historyLess(a, b RowHistory) bool {
	if a.ConfirmedFlap != b.ConfirmedFlap {
		return a.ConfirmedFlap
	}
	if a.CoverageFlap != b.CoverageFlap {
		return a.CoverageFlap
	}
	if a.Transitions != b.Transitions {
		return a.Transitions > b.Transitions
	}
	if a.Priority != b.Priority {
		// Priority orders execution higher-first on
		// every other surface (permplan, permcoverage
		// untested, permdiff changes); ascending here
		// buried P1 delete rows below P3 reads
		// (wave3 lane C).
		return a.Priority > b.Priority
	}
	ka := a.Method + " " + a.Path + " " + a.Owner + " " + a.AccessedAs
	kb := b.Method + " " + b.Path + " " + b.Owner + " " + b.AccessedAs
	return ka < kb
}

// exactTrendKeys is every key the trend schema spells,
// at any nesting depth.
var exactTrendKeys = map[string]bool{
	"schema_version": true, "notice": true, "snapshots": true,
	"steps": true, "row_histories": true,
	"total_regressions_never_netted":   true,
	"total_improvements_never_netted":  true,
	"total_new_confirmed_never_netted": true,
	"coverage_drops":                   true, "largest_coverage_drop_percent": true,
	"coverage_sawtooth": true, "min_coverage_percent": true,
	"max_coverage_percent": true, "final_coverage_percent": true,
	"flapping_rows": true, "confirmed_flap_rows": true,
	"coverage_flap_rows": true, "ever_confirmed_rows": true,
	"final_confirmed_rows":                true,
	"state_changing_ever_confirmed_rows":  true,
	"state_changing_final_confirmed_rows": true,
	"unstable_rows_3plus_transitions":     true, "gate": true,
	"index": true, "planned": true, "executed_rows": true,
	"untested": true, "coverage_percent": true, "confirmed": true,
	"candidate": true, "conflicting": true,
	"unknown_executions": true, "untestable_operations": true,
	"complete": true, "from_index": true, "to_index": true,
	"coverage_delta_percent": true, "regressions": true,
	"improvements": true, "ambiguous": true, "drift": true,
	"added_rows": true, "removed_rows": true,
	"new_confirmed_rows": true, "row_id": true, "method": true,
	"path": true, "owner": true, "accessed_as": true,
	"class": true, "relation": true, "tier": true,
	"priority": true, "state_changing": true, "states": true,
	"transitions": true, "confirmed_flap": true,
	"coverage_flap": true, "ever_confirmed": true,
	"final_state": true, "evaluated": true, "tripped": true,
	"reasons": true,
}

// duplicateKey scans object keys case-folded, mirroring
// permcoverage/permdiff: encoding/json would silently
// take the last duplicate.
func duplicateKey(raw []byte) bool {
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
			return false
		}
		switch tok := tok.(type) {
		case json.Delim:
			switch tok {
			case '{', '[':
				if len(stack) >= 10000 {
					return false
				}
				f := frame{object: tok == '{', expectingKey: tok == '{'}
				if f.object {
					f.keys = make(map[string]bool)
				}
				stack = append(stack, f)
			case '}', ']':
				if len(stack) == 0 {
					return false
				}
				stack = stack[:len(stack)-1]
				valueDone()
			}
		case string:
			if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].expectingKey {
				// Fold as encoding/json matches fields,
				// including long-s and Kelvin sign.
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
					return true
				}
				// A lone case-variant spelling of a schema
				// key fills the field in Go but names a
				// different member to other readers, at any
				// nesting depth (lane G, 2026-12-30).
				if exactTrendKeys[folded] && tok != folded {
					return true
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
