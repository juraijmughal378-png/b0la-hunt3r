package permdiff

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
	"unicode"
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
	if key, dup := duplicateKey(raw); dup {
		return Diff{}, fmt.Errorf("permdiff: diff has duplicate JSON key %s", fieldEcho(key))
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
	} {
		if v < 0 {
			return fmt.Errorf("permdiff: diff %s count is negative", name)
		}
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
		d.Delta.UntestableOps != d.UntestableCurrent-d.UntestableBaseline {
		return fmt.Errorf("permdiff: diff deltas disagree with its headline counts")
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
	newConfirmed := 0
	conflictingNew := 0
	addedUntested := 0
	for i, ch := range d.Changes {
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
		kindCounts[ch.Kind]++
		if ch.CurrentState == "confirmed" && ch.BaselineState != "confirmed" {
			newConfirmed++
		}
		if ch.CurrentState == "conflicting" && ch.BaselineState != "conflicting" {
			// A conflicting row may carry a CONFIRMED leg;
			// the change list does not store verdicts, so
			// new_confirmed may include these.
			conflictingNew++
		}
		if ch.Kind == KindAdded && ch.CurrentState == "untested" {
			addedUntested++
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
	for _, name := range d.Gate.Evaluated {
		switch name {
		case "fail-on-regression", "fail-on-new-untested",
			"fail-on-new-confirmed", "min-coverage", "max-change-percent":
		default:
			return fmt.Errorf("permdiff: diff gate carries an unknown gate name")
		}
		if !d.Gate.Tripped {
			// Every trip condition evaluateGate applies
			// must be rechecked here (review 2026-12-27):
			// a pass beside removed/drift/coverage-drop/
			// growth counts is hand-edited.
			becameUntested := 0
			for _, ch := range d.Changes {
				if ch.CurrentState == "untested" && ch.BaselineState != "" &&
					ch.BaselineState != "untested" {
					becameUntested++
				}
			}
			regressionTrips := d.Regressions > 0 || d.NewConfirmed > 0 ||
				d.Removed > 0 || d.Drift > 0 || d.CurrentPlanned == 0 ||
				d.Delta.CoveragePercent < -1e-9 || d.Delta.Untested > 0 ||
				d.Delta.UnknownExecs > 0 || d.Delta.UntestableOps > 0 ||
				d.UntestableListedCurrent > d.UntestableListedBaseline ||
				len(d.UntestableAdded) > 0 ||
				(d.BaselineComplete && !d.CurrentComplete)
			for _, delta := range d.UnknownReasonDelta {
				if delta > 0 {
					regressionTrips = true
				}
			}
			if name == "fail-on-regression" && regressionTrips ||
				name == "fail-on-new-confirmed" && d.NewConfirmed > 0 ||
				name == "fail-on-new-untested" && (d.AddedUntested > 0 || becameUntested > 0) {
				return fmt.Errorf("permdiff: diff gate claims pass beside counts that trip it — refusing a hand-edited diff")
			}
		}
	}
	if d.Gate.Tripped && len(d.Gate.Evaluated) == 0 {
		return fmt.Errorf("permdiff: diff gate tripped without an evaluated gate")
	}
	if d.Gate.Tripped && len(d.Gate.Reasons) == 0 {
		return fmt.Errorf("permdiff: diff gate tripped without reasons")
	}
	if !d.Gate.Tripped && len(d.Gate.Reasons) > 0 {
		return fmt.Errorf("permdiff: diff gate carries reasons but did not trip")
	}
	return nil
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
