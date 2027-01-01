package main

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/mutation"
)

// cmdMutationPlan prints the round-2 mutation plan
// (verb swaps + content-type swaps, internal/mutation
// Round2Plan) for every exchange in the recorded
// exports. Planning only: it sends no traffic, and the
// output is a redacted summary — kind, methods, media
// type, safety class, oracle judge and ID field NAMES
// only. URLs, bodies and ID values never appear, so
// the plan can be pasted into a report or ticket.
// Destructive entries are counted separately and carry
// requires_allow_writes; executing any entry is the
// replay engine's job under the operator's write gate.
//
// Exit codes: 0 plan printed (even when empty), 2
// usage/input error.
const mutationPlanUsage = "usage: b0la-hunt3r round2-plan [--json] <export.json> [...] | --shape --method M --path P [--content-type CT] [--body-kind K] [--allowlisted] [--omit-destructive]"

type mutationPlanEntry struct {
	Kind                string   `json:"kind"`
	OriginalMethod      string   `json:"original_method"`
	Method              string   `json:"method"`
	TargetMethod        string   `json:"target_method,omitempty"`
	Carrier             string   `json:"carrier,omitempty"`
	MediaType           string   `json:"media_type,omitempty"`
	SafetyClass         string   `json:"safety_class"`
	RequiresAllowWrites bool     `json:"requires_allow_writes"`
	OracleJudge         string   `json:"oracle_judge"`
	Fields              []string `json:"fields,omitempty"`
}

type mutationPlanExchange struct {
	Index          int                 `json:"index"`
	IdentityLabel  string              `json:"identity_label"`
	OriginalMethod string              `json:"original_method"`
	Entries        []mutationPlanEntry `json:"entries"`
}

type mutationPlanReport struct {
	PlanningOnly       bool                   `json:"planning_only"`
	Exchanges          int                    `json:"exchanges"`
	TotalEntries       int                    `json:"total_entries"`
	SafeEntries        int                    `json:"safe_entries"`
	DestructiveEntries int                    `json:"destructive_entries"`
	ByKind             map[string]int         `json:"by_kind"`
	Plans              []mutationPlanExchange `json:"plans"`
	Note               string                 `json:"note"`
}

func cmdMutationPlan(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	for _, arg := range argv {
		if arg == "--shape" {
			return cmdMutationShapePlan(argv, stdout, stderr)
		}
	}
	asJSON := false
	var paths []string
	for _, arg := range argv {
		switch {
		case arg == "--json" && !asJSON:
			asJSON = true
		case strings.HasPrefix(arg, "-"):
			// Never echo the argument: an unknown
			// --flag=value would write the value to
			// stderr/logs.
			fmt.Fprintln(stderr, mutationPlanUsage)
			return 2
		default:
			paths = append(paths, arg)
		}
	}
	if len(paths) == 0 {
		fmt.Fprintln(stderr, mutationPlanUsage)
		return 2
	}
	exchanges := loadExports(paths, stderr)
	if exchanges == nil {
		return 2
	}
	report := mutationPlanReport{
		PlanningOnly: true,
		Exchanges:    len(exchanges),
		ByKind:       map[string]int{},
		Plans:        []mutationPlanExchange{},
		Note:         "planning only — no traffic sent; destructive entries require the operator write gate and write-oracle judging, never status alone",
	}
	for i, ex := range exchanges {
		plan := mutation.Round2Plan(ex)
		if len(plan) == 0 {
			continue
		}
		px := mutationPlanExchange{
			Index:          i,
			IdentityLabel:  reportLintCell(ex.IdentityLabel),
			OriginalMethod: reportLintCell(strings.ToUpper(strings.TrimSpace(ex.Method))),
			Entries:        []mutationPlanEntry{},
		}
		for _, e := range plan {
			media := safeMediaType(e.ContentType)
			entry := mutationPlanEntry{
				Kind:                e.Kind,
				OriginalMethod:      e.OriginalMethod,
				Method:              e.Method,
				TargetMethod:        e.TargetMethod,
				Carrier:             reportLintCell(e.Carrier),
				MediaType:           media,
				SafetyClass:         e.SafetyClass,
				RequiresAllowWrites: e.RequiresAllowWrites,
				OracleJudge:         e.OracleJudge,
			}
			if len(e.Fields) > 0 {
				entry.Fields = append([]string{}, e.Fields...)
				sort.Strings(entry.Fields)
			}
			px.Entries = append(px.Entries, entry)
			report.TotalEntries++
			report.ByKind[e.Kind]++
			if e.SafetyClass == mutation.SafetyDestructive {
				report.DestructiveEntries++
			} else {
				report.SafeEntries++
			}
		}
		report.Plans = append(report.Plans, px)
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(stderr, "ERROR: cannot encode plan")
			return 2
		}
		return 0
	}
	fmt.Fprintln(stdout, "Mutation plan (round 2, planning only — no traffic sent)")
	fmt.Fprintf(stdout, "  exchanges=%d total_entries=%d safe=%d destructive=%d\n",
		report.Exchanges, report.TotalEntries, report.SafeEntries, report.DestructiveEntries)
	kinds := make([]string, 0, len(report.ByKind))
	for k := range report.ByKind {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		fmt.Fprintf(stdout, "  kind %s=%d\n", reportLintCell(k), report.ByKind[k])
	}
	for _, px := range report.Plans {
		fmt.Fprintf(stdout, "  exchange %d identity=%s method=%s entries=%d\n",
			px.Index, px.IdentityLabel, px.OriginalMethod, len(px.Entries))
		for _, e := range px.Entries {
			line := fmt.Sprintf("    - %s %s->%s safety=%s judge=%s requires_allow_writes=%v",
				e.Kind, e.OriginalMethod, e.Method, e.SafetyClass, e.OracleJudge, e.RequiresAllowWrites)
			if e.MediaType != "" {
				line += " media=" + e.MediaType
			}
			if len(e.Fields) > 0 {
				line += " fields=" + strings.Join(e.Fields, ",")
			}
			fmt.Fprintln(stdout, line)
		}
	}
	fmt.Fprintf(stdout, "  note: %s\n", report.Note)
	return 0
}

// safeMediaType echoes only a well-formed media-type
// essence (token/token, bounded, lower-cased). The
// recorded Content-Type is attacker-influenced text; a
// secret-shaped or malformed essence must not ride into
// a report through this summary, so anything else is
// reported as "other" (parameters are never echoed).
func safeMediaType(contentType string) string {
	essence := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	if essence == "" {
		return ""
	}
	if len(essence) > 128 {
		return "other"
	}
	typ, subtype, found := strings.Cut(essence, "/")
	if !found || typ == "" || subtype == "" || strings.Contains(subtype, "/") {
		return "other"
	}
	// Only registered top-level types echo; an invented
	// type token is where a secret-shaped value would
	// hide. Subtypes with a long digit run are likewise
	// folded — real subtypes do not carry one.
	switch typ {
	case "application", "audio", "example", "font", "image",
		"message", "model", "multipart", "text", "video":
	default:
		return "other"
	}
	if len(subtype) > 64 {
		return "other"
	}
	digits := 0
	for _, r := range subtype {
		if r >= '0' && r <= '9' {
			digits++
			if digits >= 8 {
				return "other"
			}
		} else {
			digits = 0
		}
	}
	for _, part := range []string{typ, subtype} {
		for _, r := range part {
			ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' ||
				strings.ContainsRune("!#$&^_.+-", r)
			if !ok {
				return "other"
			}
		}
	}
	return essence
}

// Shape mode: plan from a recorded request shape
// (method/path/content-type/body-kind) instead of
// exports, via mutation.PlanShapeMutations. The path
// is never echoed (it carries the object ID); entries
// print kind, methods, target media type, body action,
// safety tier, gates and oracle kind. Refusals print
// code + detail (details are folded at the source).
type shapePlanEntryOut struct {
	Kind            string `json:"kind"`
	OriginalMethod  string `json:"original_method"`
	Method          string `json:"method"`
	MediaType       string `json:"media_type,omitempty"`
	BodyKind        string `json:"body_kind"`
	BodyAction      string `json:"body_action"`
	Safety          string `json:"safety"`
	AutoSafe        bool   `json:"auto_safe"`
	OperatorGate    bool   `json:"operator_gate"`
	RequiresCleanup bool   `json:"requires_cleanup"`
	Oracle          string `json:"oracle"`
}

type shapePlanReport struct {
	PlanningOnly bool                `json:"planning_only"`
	TotalEntries int                 `json:"total_entries"`
	Entries      []shapePlanEntryOut `json:"entries"`
	Refusals     []shapeRefusalOut   `json:"refusals"`
	Note         string              `json:"note"`
}

type shapeRefusalOut struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

func cmdMutationShapePlan(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	shape := mutation.RequestShape{BodyKind: mutation.BodyNone}
	opts := mutation.ShapePlanOptions{}
	asJSON := false
	seen := map[string]bool{}
	valueFlags := map[string]*string{
		"--method":       &shape.Method,
		"--path":         &shape.Path,
		"--content-type": &shape.ContentType,
	}
	var bodyKind string
	valueFlags["--body-kind"] = &bodyKind
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		// Value flags accept --name=value (house
		// rule, wave 12; glued form lane I
		// 2026-12-31); a glued bool value or an
		// empty glued value is a usage error.
		name, gluedValue, glued := strings.Cut(arg, "=")
		if seen[name] {
			fmt.Fprintln(stderr, mutationPlanUsage)
			return 2
		}
		seen[name] = true
		if dst, ok := valueFlags[name]; ok {
			if glued {
				if gluedValue == "" {
					fmt.Fprintln(stderr, mutationPlanUsage)
					return 2
				}
				*dst = gluedValue
				continue
			}
			if i+1 >= len(argv) || strings.HasPrefix(argv[i+1], "--") {
				fmt.Fprintln(stderr, mutationPlanUsage)
				return 2
			}
			*dst = argv[i+1]
			i++
			continue
		}
		if glued {
			fmt.Fprintln(stderr, mutationPlanUsage)
			return 2
		}
		switch arg {
		case "--shape":
		case "--json":
			asJSON = true
		case "--allowlisted":
			shape.Allowlisted = true
		case "--omit-destructive":
			opts.OmitDestructive = true
		default:
			fmt.Fprintln(stderr, mutationPlanUsage)
			return 2
		}
	}
	if shape.Method == "" || shape.Path == "" {
		fmt.Fprintln(stderr, mutationPlanUsage)
		return 2
	}
	if bodyKind != "" {
		shape.BodyKind = mutation.BodyKind(bodyKind)
	}
	plan := mutation.PlanShapeMutations(shape, opts)
	report := shapePlanReport{
		PlanningOnly: true,
		Entries:      []shapePlanEntryOut{},
		Refusals:     []shapeRefusalOut{},
		Note:         "planning only — no traffic sent; destructive entries are operator-gated, require cleanup, and confirm only on owner-side absence",
	}
	for _, e := range plan.Entries {
		report.Entries = append(report.Entries, shapePlanEntryOut{
			Kind: e.Kind, OriginalMethod: e.OriginalMethod, Method: e.Method,
			MediaType: safeMediaType(e.ContentType), BodyKind: string(e.BodyKind),
			BodyAction: e.BodyAction, Safety: string(e.Safety), AutoSafe: e.AutoSafe,
			OperatorGate: e.OperatorGate, RequiresCleanup: e.RequiresCleanup,
			Oracle: string(e.Oracle.Kind),
		})
	}
	report.TotalEntries = len(report.Entries)
	for _, r := range plan.Refusals {
		report.Refusals = append(report.Refusals, shapeRefusalOut{Code: r.Code, Detail: reportLintCell(r.Detail)})
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(stderr, "ERROR: cannot encode plan")
			return 2
		}
		return 0
	}
	fmt.Fprintln(stdout, "Mutation shape plan (round 2, planning only — no traffic sent)")
	fmt.Fprintf(stdout, "  total_entries=%d refusals=%d\n", report.TotalEntries, len(report.Refusals))
	for _, e := range report.Entries {
		line := fmt.Sprintf("  - %s %s->%s safety=%s oracle=%s auto_safe=%v operator_gate=%v requires_cleanup=%v body=%s/%s",
			e.Kind, e.OriginalMethod, e.Method, e.Safety, e.Oracle, e.AutoSafe, e.OperatorGate, e.RequiresCleanup, e.BodyKind, e.BodyAction)
		if e.MediaType != "" {
			line += " media=" + e.MediaType
		}
		fmt.Fprintln(stdout, line)
	}
	for _, r := range report.Refusals {
		fmt.Fprintf(stdout, "  refusal %s: %s\n", r.Code, r.Detail)
	}
	fmt.Fprintf(stdout, "  note: %s\n", report.Note)
	return 0
}
