package permcoverage

import "fmt"

// UntestedCheck is one authz-matrix plan skeleton entry
// for an untested permplan row. It is a skeleton, not a
// runnable plan: the operator must replace TARGET with
// the authorised host, substitute a real owned object
// ID for the path template, and supply read/restore
// URLs and a marker file before any traffic.
type UntestedCheck struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	WriteMethod string `json:"write_method"`
	WriteURL    string `json:"write_url"`
	Owner       string `json:"owner"`
	AccessedAs  string `json:"accessed_as"`
	RowID       string `json:"row_id"`
	Tier        string `json:"tier"`
	Todo        string `json:"todo"`
}

// UntestedPlan is the skeleton document.
type UntestedPlan struct {
	Notice string          `json:"notice"`
	Checks []UntestedCheck `json:"checks"`
}

const untestedPlanNotice = "Skeleton only — NOT runnable as-is: replace TARGET with the authorised host, " +
	"substitute a real owned object ID for each path template, and supply read_url, restore and marker_file per check. " +
	"Generated from untested permplan rows; a skeleton check is not a finding and sends no traffic."

// EmitUntestedPlan builds the skeleton from a coverage
// report's untested rows, priority order preserved.
// Every echoed field is cleaned (review 2026-12-28): a
// hand-edited report must not smuggle a query string or
// credential-shaped label into the skeleton JSON.
func EmitUntestedPlan(rep Report) UntestedPlan {
	plan := UntestedPlan{Notice: untestedPlanNotice, Checks: []UntestedCheck{}}
	for _, r := range rep.Untested {
		kind := "write"
		if r.Row.Class == "read" {
			kind = "read"
		}
		plan.Checks = append(plan.Checks, UntestedCheck{
			Name: clean(fmt.Sprintf("untested %s %s as %s (owner %s)",
				r.Row.Method, r.Row.Path, r.Row.AccessedAs, r.Row.Owner)),
			Kind:        kind,
			WriteMethod: clean(r.Row.Method),
			WriteURL:    clean("https://TARGET" + r.Row.Path),
			Owner:       clean(r.Row.Owner),
			AccessedAs:  clean(r.Row.AccessedAs),
			RowID:       clean(r.Row.ID),
			Tier:        clean(r.Row.Tier),
			Todo:        clean("replace TARGET, substitute owned object ID, add read_url/restore/marker_file, run authz-matrix with --owner " + r.Row.Owner + " --as " + r.Row.AccessedAs),
		})
	}
	return plan
}
