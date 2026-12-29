// Package permtrend accounts coverage across three or
// more perm-coverage snapshots in chronological order.
//
// Why (research 2026-12-28): a two-snapshot diff cannot
// see flapping. A row confirmed, then not_confirmed,
// then confirmed again nets to "no change" between the
// endpoints, yet the middle verdict was either a false
// fix claim or an unstable oracle — exactly what a
// client must not be sold as remediation. Coverage can
// likewise sawtooth (rise, drop, rise) while endpoints
// look healthy. State-changing BOLA is 41.7% of
// confirmed cases in arXiv:2605.25865, so mutating rows
// are counted separately, never buried in reads.
//
// Honesty: snapshots are operator-supplied records in
// the order given; this package cannot verify the order
// or that traffic happened. Absent is not fixed,
// not_confirmed is not proof of remediation, a flap is
// a recorded-verdict instability, not proof the bug
// returned. Evidence packs carry proof. No traffic.
package permtrend

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permcoverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permdiff"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

const Notice = "Coverage trend only: no traffic was sent. " +
	"Snapshots are operator-supplied records taken in the order given; their authenticity and chronological order are not verified by this trend; " +
	"evidence packs carry the proof. Plan coverage is not app coverage. " +
	"Absent is not fixed, not_confirmed is not proof of remediation, and a flapping row is recorded-verdict instability, not proof a bug returned. " +
	"A rising endpoint is not a clean bill of health."

const MaxSnapshots = 52

type Snapshot struct {
	Index       int     `json:"index"`
	Planned     int     `json:"planned"`
	Executed    int     `json:"executed_rows"`
	Untested    int     `json:"untested"`
	Coverage    float64 `json:"coverage_percent"`
	Confirmed   int     `json:"confirmed"`
	Candidate   int     `json:"candidate"`
	Conflicting int     `json:"conflicting"`
	Unknown     int     `json:"unknown_executions"`
	Untestable  int     `json:"untestable_operations"`
	Complete    bool    `json:"complete"`
}
type Step struct {
	From          int     `json:"from_index"`
	To            int     `json:"to_index"`
	CoverageDelta float64 `json:"coverage_delta_percent"`
	Regressions   int     `json:"regressions"`
	Improvements  int     `json:"improvements"`
	Ambiguous     int     `json:"ambiguous"`
	Drift         int     `json:"drift"`
	Added         int     `json:"added_rows"`
	Removed       int     `json:"removed_rows"`
	NewConfirmed  int     `json:"new_confirmed_rows"`
}
type RowHistory struct {
	RowID         string   `json:"row_id,omitempty"`
	Method        string   `json:"method"`
	Path          string   `json:"path"`
	Owner         string   `json:"owner"`
	AccessedAs    string   `json:"accessed_as"`
	Class         string   `json:"class"`
	Relation      string   `json:"relation"`
	Tier          string   `json:"tier"`
	Priority      int      `json:"priority"`
	StateChanging bool     `json:"state_changing"`
	States        []string `json:"states"`
	Transitions   int      `json:"transitions"`
	ConfirmedFlap bool     `json:"confirmed_flap"`
	CoverageFlap  bool     `json:"coverage_flap"`
	EverConfirmed bool     `json:"ever_confirmed"`
	FinalState    string   `json:"final_state"`
}
type Options struct {
	FailOnFlap           bool
	FailOnAnyRegression  bool
	FailOnCoverageDrop   bool
	FailOnFinalConfirmed bool
	MinFinalCoverage     float64
	MinFinalSet          bool
}
type Gate struct {
	Evaluated []string `json:"evaluated"`
	Tripped   bool     `json:"tripped"`
	Reasons   []string `json:"reasons"`
}
type Trend struct {
	SchemaVersion               int          `json:"schema_version"`
	Notice                      string       `json:"notice"`
	Snapshots                   []Snapshot   `json:"snapshots"`
	Steps                       []Step       `json:"steps"`
	Histories                   []RowHistory `json:"row_histories"`
	TotalRegressions            int          `json:"total_regressions_never_netted"`
	TotalImprovements           int          `json:"total_improvements_never_netted"`
	TotalNewConfirmed           int          `json:"total_new_confirmed_never_netted"`
	CoverageDrops               int          `json:"coverage_drops"`
	LargestDrop                 float64      `json:"largest_coverage_drop_percent"`
	Sawtooth                    bool         `json:"coverage_sawtooth"`
	MinCoverage                 float64      `json:"min_coverage_percent"`
	MaxCoverage                 float64      `json:"max_coverage_percent"`
	FinalCoverage               float64      `json:"final_coverage_percent"`
	FlappingRows                int          `json:"flapping_rows"`
	ConfirmedFlaps              int          `json:"confirmed_flap_rows"`
	CoverageFlaps               int          `json:"coverage_flap_rows"`
	EverConfirmedRows           int          `json:"ever_confirmed_rows"`
	FinalConfirmedRows          int          `json:"final_confirmed_rows"`
	StateChangingEverConfirmed  int          `json:"state_changing_ever_confirmed_rows"`
	StateChangingFinalConfirmed int          `json:"state_changing_final_confirmed_rows"`
	UnstableRows                int          `json:"unstable_rows_3plus_transitions"`
	Gate                        Gate         `json:"gate"`
}

func Build(reports []permcoverage.Report, opts Options) (Trend, error) {
	if len(reports) < 3 {
		return Trend{}, fmt.Errorf("permtrend: need at least 3 snapshots in chronological order (use perm-diff for two)")
	}
	if len(reports) > MaxSnapshots {
		return Trend{}, fmt.Errorf("permtrend: %d snapshots exceeds the %d bound", len(reports), MaxSnapshots)
	}
	if opts.MinFinalSet && (math.IsNaN(opts.MinFinalCoverage) || math.IsInf(opts.MinFinalCoverage, 0) || opts.MinFinalCoverage < 0 || opts.MinFinalCoverage > 100) {
		return Trend{}, fmt.Errorf("permtrend: min-final-coverage outside 0-100 percent")
	}
	for i, r := range reports {
		if err := permcoverage.ValidateReport(r); err != nil {
			return Trend{}, fmt.Errorf("permtrend: snapshot %d: %w", i, err)
		}
	}
	t := Trend{SchemaVersion: 1, Notice: Notice, Snapshots: []Snapshot{}, Steps: []Step{}, Histories: []RowHistory{}}
	for i, r := range reports {
		s := r.Summary
		t.Snapshots = append(t.Snapshots, Snapshot{i, s.Planned, s.ExecutedRows, s.Untested, s.CoveragePercent, s.Confirmed, s.Candidate, s.Conflicting, s.UnknownExecs, s.UntestableOps, s.Complete})
		if i == 0 || s.CoveragePercent < t.MinCoverage {
			t.MinCoverage = s.CoveragePercent
		}
		if i == 0 || s.CoveragePercent > t.MaxCoverage {
			t.MaxCoverage = s.CoveragePercent
		}
	}
	t.FinalCoverage = reports[len(reports)-1].Summary.CoveragePercent
	dropped, roseAfterDrop := false, false
	for i := 1; i < len(reports); i++ {
		d, err := permdiff.Compare(reports[i-1], reports[i], permdiff.Options{})
		if err != nil {
			return Trend{}, err
		}
		step := Step{From: i - 1, To: i, CoverageDelta: d.Delta.CoveragePercent, Regressions: d.Regressions, Improvements: d.Improvements, Ambiguous: d.Ambiguous, Drift: d.Drift, Added: d.Added, Removed: d.Removed, NewConfirmed: d.NewConfirmed}
		t.Steps = append(t.Steps, step)
		t.TotalRegressions += d.Regressions
		t.TotalImprovements += d.Improvements
		t.TotalNewConfirmed += d.NewConfirmed
		if step.CoverageDelta < -1e-9 {
			t.CoverageDrops++
			dropped = true
			if -step.CoverageDelta > t.LargestDrop {
				t.LargestDrop = -step.CoverageDelta
			}
		} else if step.CoverageDelta > 1e-9 && dropped {
			roseAfterDrop = true
		}
	}
	t.Sawtooth = dropped && roseAfterDrop
	// Row histories keyed by tuple.
	type acc struct{ h RowHistory }
	byKey := map[string]*RowHistory{}
	var order []string
	for i, r := range reports {
		seen := map[string]bool{}
		for _, row := range r.Rows {
			key := strings.ToUpper(strings.TrimSpace(row.Row.Method)) + "\x00" + row.Row.Path + "\x00" + foldLabel(row.Row.Owner) + "\x00" + foldLabel(row.Row.AccessedAs)
			seen[key] = true
			h, ok := byKey[key]
			if !ok {
				nh := RowHistory{RowID: row.Row.ID, Method: row.Row.Method, Path: row.Row.Path, Owner: row.Row.Owner, AccessedAs: row.Row.AccessedAs, Class: row.Row.Class, Relation: row.Row.Relation, Tier: row.Row.Tier, Priority: row.Row.Priority, StateChanging: isStateChanging(row.Row.Method), States: make([]string, len(reports))}
				for j := range nh.States {
					nh.States[j] = "absent"
				}
				byKey[key] = &nh
				order = append(order, key)
				h = &nh
			}
			_ = i
			h.States[i] = row.State
			// Latest identity fields win for display.
			h.RowID = row.Row.ID
			h.Class = row.Row.Class
			h.Relation = row.Row.Relation
			h.Tier = row.Row.Tier
			h.Priority = row.Row.Priority
		}
		_ = seen
	}
	scrubbedTuples := map[string]bool{}
	for _, key := range order {
		h := *byKey[key]
		for i := 1; i < len(h.States); i++ {
			if h.States[i] != h.States[i-1] {
				h.Transitions++
			}
		}
		h.ConfirmedFlap = flap(h.States, func(s string) bool { return s == "confirmed" }, func(s string) bool { return s != "confirmed" && s != "absent" && s != "untested" })
		h.CoverageFlap = flap(h.States, func(s string) bool { return s != "untested" && s != "absent" }, func(s string) bool { return s == "untested" || s == "absent" })
		for _, s := range h.States {
			if s == "confirmed" {
				h.EverConfirmed = true
			}
		}
		h.FinalState = h.States[len(h.States)-1]
		// Scrub free-text identity fields via permdiff scrubber.
		ch := permdiff.ScrubChange(permdiff.Change{RowID: h.RowID, Method: h.Method, Path: h.Path, Owner: h.Owner, AccessedAs: h.AccessedAs, Class: h.Class, Relation: h.Relation, Tier: h.Tier})
		h.RowID, h.Method, h.Path, h.Owner, h.AccessedAs, h.Class, h.Relation, h.Tier = ch.RowID, ch.Method, ch.Path, ch.Owner, ch.AccessedAs, ch.Class, ch.Relation, ch.Tier
		// Rows differing only in redacted material scrub
		// to one tuple (review 2026-12-28b): refuse
		// plainly instead of emitting an artefact
		// ParseTrend rejects as a duplicate.
		scrubbedKey := strings.ToUpper(strings.TrimSpace(h.Method)) + "\x00" + h.Path + "\x00" + foldLabel(h.Owner) + "\x00" + foldLabel(h.AccessedAs)
		if scrubbedTuples[scrubbedKey] {
			return Trend{}, fmt.Errorf("permtrend: row identities collide after redaction — refusing an ambiguous trend")
		}
		scrubbedTuples[scrubbedKey] = true
		t.Histories = append(t.Histories, h)
	}
	sort.Slice(t.Histories, func(i, j int) bool {
		a, b := t.Histories[i], t.Histories[j]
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
			return a.Priority < b.Priority
		}
		ka := a.Method + " " + a.Path + " " + a.Owner + " " + a.AccessedAs
		kb := b.Method + " " + b.Path + " " + b.Owner + " " + b.AccessedAs
		return ka < kb
	})
	for _, h := range t.Histories {
		if h.ConfirmedFlap {
			t.ConfirmedFlaps++
		}
		if h.CoverageFlap {
			t.CoverageFlaps++
		}
		if h.ConfirmedFlap || h.CoverageFlap {
			t.FlappingRows++
		}
		if h.EverConfirmed {
			t.EverConfirmedRows++
			if h.StateChanging {
				t.StateChangingEverConfirmed++
			}
		}
		if h.FinalState == "confirmed" {
			t.FinalConfirmedRows++
			if h.StateChanging {
				t.StateChangingFinalConfirmed++
			}
		}
		if h.Transitions >= 3 {
			t.UnstableRows++
		}
	}
	t.Gate = evaluate(t, opts)
	return t, nil
}

// flap: a -> b -> a pattern in order.
func flap(states []string, isA, isB func(string) bool) bool {
	phase := 0
	for _, s := range states {
		switch phase {
		case 0:
			if isA(s) {
				phase = 1
			}
		case 1:
			if isB(s) {
				phase = 2
			}
		case 2:
			if isA(s) {
				return true
			}
		}
	}
	return false
}
func isStateChanging(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS", "":
		return false
	default:
		return true
	}
}
func evaluate(t Trend, opts Options) Gate {
	g := Gate{Evaluated: []string{}, Reasons: []string{}}
	add := func(name string, trip bool, reason string) {
		g.Evaluated = append(g.Evaluated, name)
		if trip {
			g.Tripped = true
			g.Reasons = append(g.Reasons, reason)
		}
	}
	if opts.FailOnFlap {
		add("fail-on-flap", t.FlappingRows > 0, fmt.Sprintf("%d flapping row(s) recorded", t.FlappingRows))
	}
	if opts.FailOnAnyRegression {
		add("fail-on-any-regression", t.TotalRegressions > 0, fmt.Sprintf("%d regression(s) across steps, never netted", t.TotalRegressions))
	}
	if opts.FailOnCoverageDrop {
		add("fail-on-coverage-drop", t.CoverageDrops > 0, fmt.Sprintf("coverage dropped in %d step(s), largest %.2f points", t.CoverageDrops, t.LargestDrop))
	}
	if opts.FailOnFinalConfirmed {
		add("fail-on-final-confirmed", t.FinalConfirmedRows > 0, fmt.Sprintf("%d confirmed row(s) in final snapshot", t.FinalConfirmedRows))
	}
	if opts.MinFinalSet {
		add("min-final-coverage", t.FinalCoverage < opts.MinFinalCoverage-1e-9, fmt.Sprintf("final coverage %.2f%% below %.2f%%", t.FinalCoverage, opts.MinFinalCoverage))
	}
	return g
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
