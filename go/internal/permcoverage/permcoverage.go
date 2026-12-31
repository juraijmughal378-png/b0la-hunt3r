// Package permcoverage accounts execution coverage of a
// permplan permutation plan: which planned cross-identity
// attempts were actually executed, which remain untested,
// which executions match no planned row, and which rows
// were executed more than once with agreeing or
// conflicting verdicts.
//
// Why this exists (research 2026-12-26): replay tools in
// the Autorize family only test traffic the operator
// happened to generate, and the untested remainder is
// invisible — "authorization was tested" becomes an
// unverifiable claim. permplan (CLI 199) enumerates the
// full role-pair permutation surface from a spec; this
// package closes the loop by diffing that plan against
// the executed-results record, so untested surface is
// stated explicitly instead of hidden.
//
// Honesty rules, enforced here:
//   - The executed-results file is operator-supplied.
//     This package accounts it; it does not verify that
//     the traffic really happened (authenticity is not
//     verified — evidence packs carry the proof).
//   - Plan coverage is not app coverage: operations the
//     planner marked untestable-by-swap are carried into
//     the report, never dropped from the denominator
//     story.
//   - A CONFIRMED + reportable execution beside a known
//     non-confirming oracle rule is demoted, never
//     counted as a finding (shared rule set in
//     proofcontract, same as every other surface).
//   - Conflicting verdicts for one row are reported as
//     conflicting, never resolved by picking the scarier
//     one.
//
// Pure and offline: no traffic is sent.
package permcoverage

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permplan"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Notice is printed on every surface.
const Notice = "Coverage accounting only: no traffic was sent. " +
	"The executed-results record is operator-supplied and its authenticity is not verified by this report; " +
	"evidence packs carry the proof. Plan coverage is not app coverage — untestable-by-swap operations are listed separately."

// Executed is one executed-results record. A record
// matches a plan row by RowID when present, otherwise by
// the (method, path, owner, accessed_as) tuple. Name is
// an operator label carried for unknown-row reporting.
type Executed struct {
	RowID           string `json:"row_id,omitempty"`
	Name            string `json:"name,omitempty"`
	Method          string `json:"method,omitempty"`
	Path            string `json:"path,omitempty"`
	Owner           string `json:"owner,omitempty"`
	AccessedAs      string `json:"accessed_as,omitempty"`
	Verdict         string `json:"verdict"`
	Class           string `json:"class,omitempty"`
	Rule            string `json:"rule,omitempty"`
	Reportable      bool   `json:"reportable,omitempty"`
	Candidate       bool   `json:"candidate,omitempty"`
	CleanupVerified *bool  `json:"cleanup_verified,omitempty"`
}

// Row states.
const (
	StateUntested     = "untested"
	StateConfirmed    = "confirmed"
	StateCandidate    = "candidate"
	StateNotConfirmed = "not_confirmed"
	StateInconclusive = "inconclusive"
	StateDemoted      = "demoted"
	StateConflicting  = "conflicting"
	// StateExpectedAccess: proof recorded on a row whose
	// planning expectation is allowed/policy-dependent
	// (higher-privilege access). Access there is not a
	// BOLA finding without a policy saying otherwise.
	StateExpectedAccess = "expected_access"
)

// RowResult is one plan row with its execution state.
type RowResult struct {
	Row        permplan.Row `json:"row"`
	State      string       `json:"state"`
	Executions int          `json:"executions"`
	Verdicts   []string     `json:"verdicts,omitempty"`
	Detail     string       `json:"detail,omitempty"`
}

// Unknown is an execution matching no plan row.
type Unknown struct {
	Index   int      `json:"index"`
	Reason  string   `json:"reason"`
	Record  Executed `json:"record"`
	Matched string   `json:"matched_row_id,omitempty"`
}

// Breakdown counts planned vs executed for one bucket.
type Breakdown struct {
	Planned  int `json:"planned"`
	Executed int `json:"executed"`
	Untested int `json:"untested"`
}

// Summary is the coverage accounting. Invariant:
// ExecutedRows + Untested == Planned, and
// Confirmed+Candidate+NotConfirmed+Inconclusive+
// Demoted+Conflicting+ExpectedAccess == ExecutedRows.
type Summary struct {
	Planned         int                  `json:"planned"`
	ExecutedRows    int                  `json:"executed_rows"`
	Untested        int                  `json:"untested"`
	CoveragePercent float64              `json:"coverage_percent"`
	Confirmed       int                  `json:"confirmed"`
	Candidate       int                  `json:"candidate"`
	NotConfirmed    int                  `json:"not_confirmed"`
	Inconclusive    int                  `json:"inconclusive"`
	Demoted         int                  `json:"demoted"`
	Conflicting     int                  `json:"conflicting"`
	ExpectedAccess  int                  `json:"expected_access"`
	DuplicateRows   int                  `json:"duplicate_rows"`
	UnknownExecs    int                  `json:"unknown_executions"`
	UntestableOps   int                  `json:"untestable_operations"`
	ByClass         map[string]Breakdown `json:"by_class"`
	ByRelation      map[string]Breakdown `json:"by_relation"`
	ByTier          map[string]Breakdown `json:"by_tier"`
	Complete        bool                 `json:"complete"`
}

// Report is the full accounting.
type Report struct {
	Notice     string                `json:"notice"`
	Summary    Summary               `json:"summary"`
	Rows       []RowResult           `json:"rows"`
	Untested   []RowResult           `json:"untested_rows"`
	Unknown    []Unknown             `json:"unknown_executions"`
	Untestable []permplan.Untestable `json:"untestable_operations"`
}

// maxExecuted bounds the executed record count;
// maxPlanRows bounds the plan the same way, so template
// matching work stays bounded on both sides.
const (
	maxExecuted = 100000
	maxPlanRows = 100000
)

// Account diffs executed records against the plan. The
// plan itself is validated first: a hand-edited plan
// whose summary disagrees with its rows, or with
// duplicate row IDs/tuples, is refused — shrinking the
// denominator must not inflate coverage.
func Account(plan permplan.Plan, executed []Executed) (Report, error) {
	if len(executed) > maxExecuted {
		return Report{}, fmt.Errorf("permcoverage: %d executed records exceeds the %d bound", len(executed), maxExecuted)
	}
	if err := validatePlan(plan); err != nil {
		return Report{}, err
	}
	byID := map[string]int{}
	byTuple := map[string]int{}
	// Template index keyed by method/owner/accessed-as/
	// segment-count so concrete-path matching never scans
	// the whole plan per record.
	byTemplate := map[string][]int{}
	for i, row := range plan.Rows {
		byID[row.ID] = i
		byTuple[tupleKey(row.Method, row.Path, row.Owner, row.AccessedAs)] = i
		k := templateKey(row.Method, row.Owner, row.AccessedAs, row.Path)
		byTemplate[k] = append(byTemplate[k], i)
	}
	perRow := make([][]Executed, len(plan.Rows))
	var unknown []Unknown
	for idx, rec := range executed {
		rec.Name = redactRecordName(rec.Name)
		verdict := normalizeVerdict(rec.Verdict)
		if verdict == "" {
			unknown = append(unknown, Unknown{Index: idx, Reason: "unrecognised_verdict", Record: rec})
			continue
		}
		rec.Verdict = verdict
		if rec.RowID != "" {
			i, ok := byID[rec.RowID]
			if !ok {
				unknown = append(unknown, Unknown{Index: idx, Reason: "row_id_not_in_plan", Record: rec})
				continue
			}
			row := plan.Rows[i]
			if rec.Method != "" && !strings.EqualFold(rec.Method, row.Method) ||
				rec.Path != "" && rec.Path != row.Path ||
				rec.Owner != "" && foldLabel(rec.Owner) != foldLabel(row.Owner) ||
				rec.AccessedAs != "" && foldLabel(rec.AccessedAs) != foldLabel(row.AccessedAs) {
				unknown = append(unknown, Unknown{Index: idx, Reason: "row_id_tuple_mismatch", Record: rec, Matched: row.ID})
				continue
			}
			if classMismatch(row, rec) {
				unknown = append(unknown, Unknown{Index: idx, Reason: "class_mismatch", Record: rec, Matched: row.ID})
				continue
			}
			perRow[i] = append(perRow[i], rec)
			continue
		}
		i, ok := byTuple[tupleKey(rec.Method, rec.Path, rec.Owner, rec.AccessedAs)]
		if !ok {
			// Concrete-path fallback: a real run records
			// /api/notes/123, the plan carries the template
			// /api/notes/{noteId}. A template segment
			// matches exactly one concrete segment; more
			// than one matching row is ambiguous and
			// counts as unknown, never guessed.
			matches := templateMatches(plan.Rows, byTemplate[templateKey(rec.Method, rec.Owner, rec.AccessedAs, rec.Path)], rec)
			if len(matches) == 1 {
				i, ok = matches[0], true
			} else if len(matches) > 1 {
				unknown = append(unknown, Unknown{Index: idx, Reason: "tuple_ambiguous_template", Record: rec})
				continue
			}
		}
		if !ok {
			unknown = append(unknown, Unknown{Index: idx, Reason: "tuple_not_in_plan", Record: rec})
			continue
		}
		if classMismatch(plan.Rows[i], rec) {
			unknown = append(unknown, Unknown{Index: idx, Reason: "class_mismatch", Record: rec, Matched: plan.Rows[i].ID})
			continue
		}
		perRow[i] = append(perRow[i], rec)
	}

	rep := Report{Notice: Notice, Untestable: plan.Untestable, Unknown: unknown}
	if rep.Untestable == nil {
		rep.Untestable = []permplan.Untestable{}
	}
	if rep.Unknown == nil {
		rep.Unknown = []Unknown{}
	}
	for i := range unknown {
		unknown[i].Record = scrubRecord(unknown[i].Record)
	}
	untestableOps := len(plan.Untestable)
	if plan.Summary.Untestable > untestableOps {
		// The plan summary claims more untestable
		// operations than it lists: state the claim,
		// never hide the missing remainder.
		untestableOps = plan.Summary.Untestable
	}
	sum := Summary{
		Planned:       len(plan.Rows),
		UnknownExecs:  len(unknown),
		UntestableOps: untestableOps,
		ByClass:       map[string]Breakdown{},
		ByRelation:    map[string]Breakdown{},
		ByTier:        map[string]Breakdown{},
	}
	for i, row := range plan.Rows {
		// Canonicalise folded spellings so the emitted
		// report passes ValidateReport (review 2026-12-29).
		row.Class = normalizeClass(row.Class)
		row.Expectation = normalizeClass(row.Expectation)
		res := classify(row, perRow[i])
		rep.Rows = append(rep.Rows, res)
		bump := func(m map[string]Breakdown, key string) {
			b := m[key]
			b.Planned++
			if res.State == StateUntested {
				b.Untested++
			} else {
				b.Executed++
			}
			m[key] = b
		}
		bump(sum.ByClass, row.Class)
		bump(sum.ByRelation, row.Relation)
		bump(sum.ByTier, row.Tier)
		if res.Executions > 1 {
			sum.DuplicateRows++
		}
		switch res.State {
		case StateUntested:
			sum.Untested++
			rep.Untested = append(rep.Untested, res)
		case StateConfirmed:
			sum.Confirmed++
		case StateCandidate:
			sum.Candidate++
		case StateNotConfirmed:
			sum.NotConfirmed++
		case StateInconclusive:
			sum.Inconclusive++
		case StateDemoted:
			sum.Demoted++
		case StateConflicting:
			sum.Conflicting++
		case StateExpectedAccess:
			sum.ExpectedAccess++
		}
	}
	sum.ExecutedRows = sum.Planned - sum.Untested
	if sum.Planned > 0 {
		sum.CoveragePercent = float64(sum.ExecutedRows) * 100 / float64(sum.Planned)
	}
	sum.Complete = sum.Untested == 0 && sum.Conflicting == 0 && sum.UnknownExecs == 0 && sum.Planned > 0
	// Untested in execution order: priority first.
	sort.SliceStable(rep.Untested, func(a, b int) bool {
		if rep.Untested[a].Row.Priority != rep.Untested[b].Row.Priority {
			return rep.Untested[a].Row.Priority > rep.Untested[b].Row.Priority
		}
		return rep.Untested[a].Row.ID < rep.Untested[b].Row.ID
	})
	if rep.Untested == nil {
		rep.Untested = []RowResult{}
	}
	if rep.Rows == nil {
		rep.Rows = []RowResult{}
	}
	rep.Summary = sum
	return rep, nil
}

func validatePlan(plan permplan.Plan) error {
	if len(plan.Rows) > maxPlanRows {
		return fmt.Errorf("permcoverage: plan carries %d rows, over the %d bound", len(plan.Rows), maxPlanRows)
	}
	if plan.Summary.Rows != len(plan.Rows) {
		return fmt.Errorf("permcoverage: plan summary claims %d rows but carries %d — refusing to account a hand-edited plan", plan.Summary.Rows, len(plan.Rows))
	}
	ids := map[string]bool{}
	tuples := map[string]bool{}
	for i, row := range plan.Rows {
		if row.ID == "" {
			return fmt.Errorf("permcoverage: plan row %d has no id", i)
		}
		if ids[row.ID] {
			return fmt.Errorf("permcoverage: plan row %d duplicates a row id", i)
		}
		ids[row.ID] = true
		k := tupleKey(row.Method, row.Path, row.Owner, row.AccessedAs)
		if tuples[k] {
			return fmt.Errorf("permcoverage: plan row %d duplicates a method/path/owner/accessed-as tuple", i)
		}
		tuples[k] = true
		if foldLabel(row.Owner) == foldLabel(row.AccessedAs) {
			return fmt.Errorf("permcoverage: plan row %d is a self-pair baseline, not a cross-identity row", i)
		}
		if strings.TrimSpace(row.Method) == "" || strings.TrimSpace(row.Path) == "" ||
			strings.TrimSpace(row.Owner) == "" || strings.TrimSpace(row.AccessedAs) == "" {
			return fmt.Errorf("permcoverage: plan row %d has an empty method/path/owner/accessed-as field", i)
		}
		// Canonical spellings only (review 2026-12-29):
		// Account previously accepted bogus relation/
		// tier/method/priority and emitted a report its
		// own ValidateReport rejected. Class/expectation
		// keep their disguised-spelling folding (review
		// 2026-12-26) and are canonicalised in the report.
		switch normalizeClass(row.Class) {
		case "read", "write", "delete":
		default:
			return fmt.Errorf("permcoverage: plan row %d has an unknown class", i)
		}
		// The class must recompute from method and path
		// (review 2026-12-30): a GET delete-action row or
		// a DELETE row relabelled "read" would otherwise
		// account as a read and emit a read skeleton
		// check with no restore leg.
		if class, _, supported := permplan.Classify(row.Method, row.Path); !supported ||
			normalizeClass(row.Class) != class {
			return fmt.Errorf("permcoverage: plan row %d class does not recompute from its method and path", i)
		}
		if duplicateRef(row) {
			return fmt.Errorf("permcoverage: plan row %d duplicates an object ref", i)
		}
		switch row.Relation {
		case "equal_privilege", "lower_privilege_access",
			"higher_privilege_access", "unknown_privilege":
		default:
			return fmt.Errorf("permcoverage: plan row %d has a non-canonical relation", i)
		}
		switch row.Tier {
		case "P1", "P2", "P3", "P4":
		default:
			return fmt.Errorf("permcoverage: plan row %d has a non-canonical tier", i)
		}
		switch normalizeClass(row.Expectation) {
		case "expected_denied", "expected_allowed_or_policy_dependent", "unknown":
		default:
			return fmt.Errorf("permcoverage: plan row %d has an unknown expectation", i)
		}
		if !relationExpectationOK(row.Relation, normalizeClass(row.Expectation)) {
			return fmt.Errorf("permcoverage: plan row %d expectation disagrees with its relation", i)
		}
		if row.Priority < 0 || row.Priority > 1000 {
			return fmt.Errorf("permcoverage: plan row %d priority outside the accepted bound", i)
		}
		for _, ch := range row.Method {
			if !(ch >= 'A' && ch <= 'Z' || ch == '-') {
				return fmt.Errorf("permcoverage: plan row %d method is not a canonical verb token", i)
			}
		}
		if row.OwnerLevel != nil && row.AccessedLevel != nil {
			wantRelation := "equal_privilege"
			if *row.AccessedLevel < *row.OwnerLevel {
				wantRelation = "lower_privilege_access"
			} else if *row.AccessedLevel > *row.OwnerLevel {
				wantRelation = "higher_privilege_access"
			}
			if row.Relation != wantRelation {
				return fmt.Errorf("permcoverage: plan row %d relation disagrees with its privilege levels", i)
			}
		}
	}
	return nil
}

// relationExpectationOK mirrors permplan's relate:
// equal/lower pairs are expected-denied, higher pairs
// expected-allowed-or-policy-dependent, unknown pairs
// denied-or-unknown (review 2026-12-29).
func relationExpectationOK(relation, expectation string) bool {
	switch relation {
	case "equal_privilege", "lower_privilege_access":
		return expectation == "expected_denied"
	case "higher_privilege_access":
		return expectation == "expected_allowed_or_policy_dependent"
	case "unknown_privilege":
		return expectation == "expected_denied" || expectation == "unknown"
	}
	return false
}

func tupleKey(method, path, owner, accessedAs string) string {
	return strings.ToUpper(strings.TrimSpace(method)) + "\x00" + path + "\x00" + foldLabel(owner) + "\x00" + foldLabel(accessedAs)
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

// normalizeVerdict folds spelling variants (case,
// separators, zero-width/format characters) to the
// canonical verdict, or "" when unrecognised. A
// disguised CONFIRMED must not slip past demotion, and
// a disguised anything must not count as executed
// proof of a different verdict.
func normalizeVerdict(v string) string {
	var b strings.Builder
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r - 'a' + 'A')
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r)
		case r == '_' || r == '-' || r == ' ':
			b.WriteRune('_')
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r):
			// Drop format/control/combining characters.
		default:
			// Digits, punctuation, homoglyphs: not a
			// spelling variant — unrecognised, never
			// silently trimmed into a verdict.
			return ""
		}
	}
	s := strings.Trim(b.String(), "_")
	for strings.Contains(s, "__") {
		s = strings.ReplaceAll(s, "__", "_")
	}
	switch s {
	case "CONFIRMED", "NOT_CONFIRMED", "INCONCLUSIVE":
		return s
	}
	return ""
}

// classify folds all executions of one row into a state.
func classify(row permplan.Row, recs []Executed) RowResult {
	res := RowResult{Row: row, Executions: len(recs)}
	if len(recs) == 0 {
		res.State = StateUntested
		res.Detail = "planned but no executed record — untested surface, not a pass"
		return res
	}
	seen := map[string]bool{}
	for _, rec := range recs {
		if !seen[rec.Verdict] {
			seen[rec.Verdict] = true
			res.Verdicts = append(res.Verdicts, rec.Verdict)
		}
	}
	sort.Strings(res.Verdicts)
	if len(seen) > 1 {
		res.State = StateConflicting
		res.Detail = "executions disagree on verdict — re-run and resolve; neither verdict is counted"
		return res
	}
	rec := recs[0]
	switch rec.Verdict {
	case "CONFIRMED":
		// Every record must stand: one demoting rule or
		// one non-reportable record in the set keeps the
		// row out of the confirmed count.
		anyDemoting, allReportable := false, true
		for _, r := range recs {
			// A known non-confirming rule is a downgrade
			// the oracle already made (review 2026-12-29):
			// it demotes whether or not the record also
			// claims reportable — with reportable false it
			// previously resurfaced as a candidate.
			// field_stripped_read / cache_leak are likewise
			// non-reportable classes on every other surface
			// (matrixreport effectiveReportable/Candidate);
			// field_stripped_read matches a read row's class
			// here, so without this it promoted to confirmed.
			if proofcontract.IsNonConfirmingRule(proofcontract.NormalizeRuleName(r.Rule)) {
				anyDemoting = true
			}
			switch strings.ToLower(strings.TrimSpace(r.Class)) {
			case "field_stripped_read", "cache_leak":
				anyDemoting = true
			}
			if !r.Reportable {
				allReportable = false
			}
		}
		if anyDemoting {
			res.State = StateDemoted
			res.Detail = "CONFIRMED beside a known non-confirming rule or non-reportable class — demoted, not a finding"
			return res
		}
		if normalizeClass(row.Expectation) != "expected_denied" {
			res.State = StateExpectedAccess
			res.Detail = "proof recorded where the plan expects access to be allowed or policy-dependent — not counted as a finding without a policy saying otherwise"
			return res
		}
		if allReportable {
			res.State = StateConfirmed
			res.Detail = "reportable confirmed execution recorded (authenticity not verified here; evidence pack carries the proof)"
			if cleanupUnverified(recs) {
				res.Detail += "; cleanup unverified for this finding"
			}
			return res
		}
		res.State = StateCandidate
		res.Detail = "confirmed but not reportable in every record — candidate, needs a clean second run"
		return res
	case "NOT_CONFIRMED":
		res.State = StateNotConfirmed
		res.Detail = "executed; cross-identity access not confirmed"
		return res
	default:
		res.State = StateInconclusive
		res.Detail = "executed; verdict inconclusive — authorization may never have been judged"
		return res
	}
}

// classMismatch reports whether an executed record's
// finding class contradicts the plan row's class (a
// read proof filed against a delete row is a filing
// error, not coverage of that row). Absent class never
// mismatches; unknown class spellings mismatch rather
// than silently covering the row.
func classMismatch(row permplan.Row, rec Executed) bool {
	if rec.Class == "" {
		return false
	}
	allowed := map[string]map[string]bool{
		// cache_leak is a read-shaped class (matrixreport
		// agrees): without it here a cache_leak record
		// became unknown+untested and classify's demotion
		// for it was dead code (wave3 lane C).
		// function_level is orthogonal to the plan
		// class (derived from method): a BFLA proof on
		// GET/PUT/DELETE admin operations carries that
		// class, and the tuple match already binds the
		// exact method/path/identities. Without it a
		// genuine function-level execution accounted as
		// unknown + untested on every row.
		"read":   {"object_read": true, "field_stripped_read": true, "cache_leak": true, "function_level": true},
		"write":  {"object_write": true, "state_transition": true, "function_level": true},
		"delete": {"object_delete": true, "function_level": true},
	}
	set, ok := allowed[normalizeClass(row.Class)]
	if !ok {
		// Unknown plan class: a classed record cannot
		// be shown to belong to this row.
		return true
	}
	return !set[strings.ToLower(strings.TrimSpace(rec.Class))]
}

func cleanupUnverified(recs []Executed) bool {
	for _, r := range recs {
		if r.CleanupVerified != nil && !*r.CleanupVerified {
			return true
		}
	}
	return false
}

// templateKey buckets rows for concrete-path matching.
func templateKey(method, owner, accessedAs, path string) string {
	segs := 0
	if trimmed := strings.Trim(path, "/"); trimmed != "" {
		segs = strings.Count(trimmed, "/") + 1
	}
	return strings.ToUpper(strings.TrimSpace(method)) + "\x00" + foldLabel(owner) +
		"\x00" + foldLabel(accessedAs) + "\x00" + fmt.Sprint(segs)
}

// templateMatches returns candidate plan rows (already
// bucketed by method/owner/accessed-as/segment-count)
// whose path template matches the record's concrete
// path segment by segment. A parameter may be embedded
// in a segment ({id}.json, prefix-{id}, {id}:delete,
// :id.json — the spellings permplan plans), matching a
// non-empty capture between the literal affixes; literal
// text must be equal and a typed constraint ({id:int})
// must hold for the capture. A record path that itself
// contains a template segment never template-matches —
// that is the exact-tuple path above.
func templateMatches(rows []permplan.Row, candidates []int, rec Executed) []int {
	if rec.Path == "" || len(rec.Path) > 16384 ||
		strings.ContainsAny(rec.Path, "{}?#\\") {
		return nil
	}
	recSegs := strings.Split(strings.Trim(rec.Path, "/"), "/")
	var out []int
	for _, i := range candidates {
		row := rows[i]
		segs := strings.Split(strings.Trim(row.Path, "/"), "/")
		if len(segs) != len(recSegs) {
			continue
		}
		match := true
		for j, seg := range segs {
			if !segmentTemplateMatch(seg, recSegs[j]) {
				match = false
				break
			}
		}
		if match {
			out = append(out, i)
		}
	}
	return out
}

// segmentPart is one literal or parameter piece of a
// template segment.
type segmentPart struct {
	literal    string
	constraint string
	param      bool
}

// segmentParts splits a template segment into literal and
// parameter pieces, or reports the segment is a plain
// literal (including malformed brace shapes, which then
// only match themselves — the exact-tuple path).
func segmentParts(seg string) ([]segmentPart, bool) {
	var parts []segmentPart
	literal := func(s string) {
		if s != "" {
			parts = append(parts, segmentPart{literal: s})
		}
	}
	for i := 0; i < len(seg); {
		switch {
		case seg[i] == '{':
			j := strings.IndexByte(seg[i:], '}')
			if j < 0 {
				return nil, false
			}
			inner := seg[i+1 : i+j]
			name, constraint := inner, ""
			if k := strings.IndexByte(inner, ':'); k >= 0 {
				name, constraint = inner[:k], inner[k+1:]
			}
			name = strings.TrimPrefix(name, "*")
			for _, marker := range []string{"...", "?", "*", "+"} {
				name = strings.TrimSuffix(name, marker)
			}
			if !validTemplateParamName(name) {
				return nil, false
			}
			parts = append(parts, segmentPart{param: true, constraint: constraint})
			i += j + 1
		case seg[i] == ':' && i == 0, seg[i] == '*' && i == 0:
			j := i + 1
			for j < len(seg) {
				r, size := utf8.DecodeRuneInString(seg[j:])
				if !isTemplateParamRune(r) {
					break
				}
				j += size
			}
			if !validTemplateParamName(seg[i+1 : j]) {
				return nil, false
			}
			constraint := ""
			end := j
			if end < len(seg) && seg[end] == '(' {
				if k := strings.IndexByte(seg[end:], ')'); k >= 0 {
					constraint = seg[end+1 : end+k]
					end += k + 1
				}
			}
			if end < len(seg) && seg[end] == '?' {
				end++
			}
			parts = append(parts, segmentPart{param: true, constraint: constraint})
			i = end
		default:
			j := i + 1
			for j < len(seg) && seg[j] != '{' {
				j++
			}
			literal(seg[i:j])
			i = j
		}
	}
	for _, part := range parts {
		if part.param {
			return parts, true
		}
	}
	return nil, false
}

func isTemplateParamRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
}

func validTemplateParamName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if !isTemplateParamRune(r) && r != '-' {
			return false
		}
	}
	return true
}

// segmentTemplateMatch matches one concrete segment
// against one template segment. Captures are non-empty,
// never traversal spellings, and must satisfy a typed
// constraint when the template declares a known one.
func segmentTemplateMatch(template, concrete string) bool {
	parts, hasParam := segmentParts(template)
	if !hasParam {
		return template == concrete
	}
	if concrete == "" || isTraversalSegment(concrete) {
		return false
	}
	type key struct{ part, pos int }
	seen := map[key]bool{}
	var match func(part, pos int) bool
	match = func(part, pos int) bool {
		if seen[key{part, pos}] {
			return false
		}
		seen[key{part, pos}] = true
		if part == len(parts) {
			return pos == len(concrete)
		}
		p := parts[part]
		if !p.param {
			return strings.HasPrefix(concrete[pos:], p.literal) &&
				match(part+1, pos+len(p.literal))
		}
		for end := pos + 1; end <= len(concrete); end++ {
			capture := concrete[pos:end]
			if isTraversalSegment(capture) || !constraintHolds(p.constraint, capture) {
				continue
			}
			if match(part+1, end) {
				return true
			}
		}
		return false
	}
	return match(0, 0)
}

// constraintHolds judges the typed constraints with an
// obvious concrete reading; an unknown (regex) constraint
// accepts any non-empty capture, as before.
func constraintHolds(constraint, capture string) bool {
	switch strings.ToLower(strings.TrimSpace(constraint)) {
	case "", "*", "...", "?", "+", "str", "string", "path", ".*", ".+":
		return capture != ""
	case "int", "integer", "long", "uint", `\d+`, "[0-9]+":
		for _, r := range capture {
			if r < '0' || r > '9' {
				return false
			}
		}
		return capture != ""
	case "uuid", "guid":
		if len(capture) != 36 {
			return false
		}
		for i, r := range capture {
			switch i {
			case 8, 13, 18, 23:
				if r != '-' {
					return false
				}
			default:
				if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
					return false
				}
			}
		}
		return true
	}
	if strings.Contains(constraint, `\d`) || strings.Contains(constraint, "[0-9]") {
		return constraintHolds("int", capture)
	}
	return capture != ""
}

// normalizeClass folds case and separators so a
// disguised plan class/expectation ("Delete",
// "expected-denied") is judged as what it spells.
func normalizeClass(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", "_")
	s = strings.ReplaceAll(s, " ", "_")
	return s
}

// isTraversalSegment reports whether a concrete segment
// is a dot-segment or an encoded traversal spelling; it
// never proves the templated object was addressed.
func isTraversalSegment(seg string) bool {
	lower := strings.ToLower(seg)
	switch lower {
	case ".", "..", "%2e", "%2e%2e", ".%2e", "%2e.":
		return true
	}
	return strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c")
}

// secretHints are substrings that mark a value as
// credential-shaped wherever it appears.
var secretHints = []string{
	"bearer ", "token=", "token:", "password", "secret",
	"api_key", "apikey", "api-key", "b0la-canary-",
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
	return false
}

// redactRecordName keeps operator labels readable but
// never echoes a secret-shaped name into the report
// JSON (a pasted token as a check name must not ship).
func redactRecordName(name string) string {
	if len(name) > 80 || secretShaped(name) {
		return "(redacted)"
	}
	return name
}

// scrubRecord removes credential material from an
// unknown execution before it is stored in the report:
// query/fragment stripped from the path, secret-shaped
// or oversized values redacted whole — including the
// verdict, which reaches here unnormalised exactly when
// it was unrecognised (review 2026-12-28).
func scrubRecord(rec Executed) Executed {
	rec.Name = redactRecordName(rec.Name)
	if i := strings.IndexAny(rec.Path, "?#"); i >= 0 {
		rec.Path = rec.Path[:i]
	}
	if secretShaped(rec.Path) || len(rec.Path) > 8192 {
		rec.Path = "(redacted)"
	}
	for _, f := range []*string{&rec.Method, &rec.Owner, &rec.AccessedAs, &rec.Rule, &rec.Class, &rec.RowID, &rec.Verdict} {
		if secretShaped(*f) || len(*f) > 160 {
			*f = "(redacted)"
		}
	}
	return rec
}
