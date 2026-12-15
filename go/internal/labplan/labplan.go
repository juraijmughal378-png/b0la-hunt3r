// Package labplan holds documented canary-planting recipes for the two
// benchmark lab targets (OWASP crAPI and OWASP Juice Shop) as plain data
// that the CLI and documentation can render.
//
// IMPORTANT — these recipes are NOT executed by this package, and the
// endpoints below are taken from the labs' public documentation and prior
// recordings, not from a live check in this session (the labs may be
// offline). Every endpoint, method, and body shape MUST be verified
// against the actually running lab instance before use; lab versions
// drift, routes move, and a recipe that 404s proves nothing. Treat a
// recipe as a starting hypothesis for planting a canary object, never as
// evidence about a target.
//
// Template placeholders:
//
//	{{marker}} — unique canary marker string planted in the created object
//	{{id}}     — identifier of the created object, learned from the create
//	             response or a collection read
package labplan

import (
	"fmt"
	"strings"
)

// WriteCheck describes one mutating cross-identity check against a planted
// canary object (e.g. PUT or DELETE by a non-owner identity), together with
// how to restore the object afterwards so later checks still see the marker.
type WriteCheck struct {
	// Name is a short human label, e.g. "update-post".
	Name string
	// Method is the HTTP method of the write attempt (PUT, PATCH, DELETE).
	Method string
	// URLTemplate is the target URL, containing {{id}}.
	URLTemplate string
	// BodyTemplate is the request body; empty for bodyless methods.
	BodyTemplate string
	// RestoreMethod / RestoreBodyTemplate describe how the OWNER identity
	// puts the object back after the check. RestoreBodyTemplate must
	// contain {{marker}} so the canary is recognisable again. For a
	// destructive check (DELETE) the restore is a re-create (POST) of an
	// equivalent object carrying the same marker; the new object will
	// have a new {{id}}.
	RestoreMethod       string
	RestoreBodyTemplate string
}

// Recipe is a documented canary-planting recipe for one lab target: how the
// owner identity creates an object carrying {{marker}}, how it is read back,
// and which write checks can then be attempted by other identities.
type Recipe struct {
	// Lab is the lab target name, e.g. "crAPI" or "Juice Shop".
	Lab string
	// Name is a short recipe label, e.g. "community-post".
	Name string
	// CreateMethod / CreateURLTemplate / CreateBodyTemplate describe the
	// owner-identity request that plants the canary. CreateBodyTemplate
	// must contain {{marker}}.
	CreateMethod       string
	CreateURLTemplate  string
	CreateBodyTemplate string
	// ReadURLTemplate reads the planted object back; it either contains
	// {{id}} or addresses the collection the object was created in.
	ReadURLTemplate string
	// Notes records provenance and caveats for whoever renders the recipe.
	Notes string
	// WriteChecks are the mutating checks to attempt cross-identity.
	WriteChecks []WriteCheck
}

// Recipes returns the documented canary-planting recipes for the two lab
// targets, in a deterministic order (crAPI first, then Juice Shop). Base
// URLs are loopback placeholders — crAPI on port 8888, Juice Shop on port
// 3000 — and must be pointed at the real lab instance before use.
func Recipes() []Recipe {
	return []Recipe{
		{
			Lab:               "crAPI",
			Name:              "community-post",
			CreateMethod:      "POST",
			CreateURLTemplate: "http://127.0.0.1:8888/identity/api/v2/community/posts",
			CreateBodyTemplate: `{"title":"canary {{marker}}",` +
				`"content":"B0LA-HUNT3R canary object {{marker}} — do not delete"}`,
			ReadURLTemplate: "http://127.0.0.1:8888/identity/api/v2/community/posts/{{id}}",
			Notes: "Endpoint from crAPI lab documentation/recordings; verify against " +
				"the running lab before use. Create as the owner identity, learn {{id}} " +
				"from the create response, then read/write as other identities. " +
				"Community posts may be intentionally public in some crAPI versions — " +
				"confirm the expected visibility in the running lab before treating a " +
				"cross-identity read as a finding.",
			WriteChecks: []WriteCheck{
				{
					Name:                "update-post",
					Method:              "PUT",
					URLTemplate:         "http://127.0.0.1:8888/identity/api/v2/community/posts/{{id}}",
					BodyTemplate:        `{"title":"tampered","content":"cross-identity write probe"}`,
					RestoreMethod:       "PUT",
					RestoreBodyTemplate: `{"title":"canary {{marker}}","content":"B0LA-HUNT3R canary object {{marker}} — do not delete"}`,
				},
				{
					Name:                "delete-post",
					Method:              "DELETE",
					URLTemplate:         "http://127.0.0.1:8888/identity/api/v2/community/posts/{{id}}",
					BodyTemplate:        "",
					RestoreMethod:       "POST",
					RestoreBodyTemplate: `{"title":"canary {{marker}}","content":"B0LA-HUNT3R canary object {{marker}} — do not delete"}`,
				},
			},
		},
		{
			Lab:               "Juice Shop",
			Name:              "feedback",
			CreateMethod:      "POST",
			CreateURLTemplate: "http://127.0.0.1:3000/api/Feedbacks",
			CreateBodyTemplate: `{"comment":"B0LA-HUNT3R canary object {{marker}} — do not delete",` +
				`"rating":5}`,
			ReadURLTemplate: "http://127.0.0.1:3000/api/Feedbacks/{{id}}",
			Notes: "Endpoint from Juice Shop lab documentation/recordings; verify " +
				"against the running lab before use. Create as the owner identity, " +
				"learn {{id}} from the create response, then read/write as other " +
				"identities. Feedback may be listable by design in some Juice Shop " +
				"versions — confirm the expected visibility in the running lab before " +
				"treating a cross-identity read as a finding.",
			WriteChecks: []WriteCheck{
				{
					Name:                "update-feedback",
					Method:              "PUT",
					URLTemplate:         "http://127.0.0.1:3000/api/Feedbacks/{{id}}",
					BodyTemplate:        `{"comment":"tampered cross-identity write probe","rating":1}`,
					RestoreMethod:       "PUT",
					RestoreBodyTemplate: `{"comment":"B0LA-HUNT3R canary object {{marker}} — do not delete","rating":5}`,
				},
				{
					Name:                "delete-feedback",
					Method:              "DELETE",
					URLTemplate:         "http://127.0.0.1:3000/api/Feedbacks/{{id}}",
					BodyTemplate:        "",
					RestoreMethod:       "POST",
					RestoreBodyTemplate: `{"comment":"B0LA-HUNT3R canary object {{marker}} — do not delete","rating":5}`,
				},
			},
		},
	}
}

// validWriteMethods are the HTTP methods a WriteCheck may use.
var validWriteMethods = map[string]bool{
	"PUT":    true,
	"PATCH":  true,
	"DELETE": true,
}

// validRestoreMethods are the HTTP methods a restore step may use: an
// in-place update, or a re-create after a destructive check.
var validRestoreMethods = map[string]bool{
	"POST":  true,
	"PUT":   true,
	"PATCH": true,
}

// Validate checks a Recipe for structural problems and returns them as a
// list of human-readable strings; an empty slice means the recipe is
// well-formed. It checks shape only — it cannot and does not verify that
// the endpoints exist on any running lab.
func Validate(r Recipe) []string {
	var problems []string

	if strings.TrimSpace(r.Lab) == "" {
		problems = append(problems, "lab is empty")
	}
	if strings.TrimSpace(r.Name) == "" {
		problems = append(problems, "name is empty")
	}
	if r.CreateMethod != "POST" {
		problems = append(problems, fmt.Sprintf("create method %q is not POST", r.CreateMethod))
	}
	if strings.TrimSpace(r.CreateURLTemplate) == "" {
		problems = append(problems, "create URL template is empty")
	}
	if !strings.Contains(r.CreateBodyTemplate, "{{marker}}") {
		problems = append(problems, "create body template does not contain {{marker}}")
	}

	// The read template must either address the created object via {{id}}
	// or address the collection it was created in (same URL as create).
	if strings.TrimSpace(r.ReadURLTemplate) == "" {
		problems = append(problems, "read URL template is empty")
	} else if !strings.Contains(r.ReadURLTemplate, "{{id}}") &&
		strings.TrimSuffix(r.ReadURLTemplate, "/") != strings.TrimSuffix(r.CreateURLTemplate, "/") {
		problems = append(problems,
			"read URL template contains neither {{id}} nor the create collection URL")
	}

	if len(r.WriteChecks) == 0 {
		problems = append(problems, "no write checks defined")
	}
	for i, wc := range r.WriteChecks {
		label := wc.Name
		if strings.TrimSpace(label) == "" {
			label = fmt.Sprintf("write check %d", i)
			problems = append(problems, label+": name is empty")
		}
		if !validWriteMethods[wc.Method] {
			problems = append(problems,
				fmt.Sprintf("%s: write method %q is not one of PUT, PATCH, DELETE", label, wc.Method))
		}
		if !strings.Contains(wc.URLTemplate, "{{id}}") {
			problems = append(problems, label+": URL template does not contain {{id}}")
		}
		if !validRestoreMethods[wc.RestoreMethod] {
			problems = append(problems,
				fmt.Sprintf("%s: restore method %q is not one of POST, PUT, PATCH", label, wc.RestoreMethod))
		}
		if !strings.Contains(wc.RestoreBodyTemplate, "{{marker}}") {
			problems = append(problems, label+": restore body template does not contain {{marker}}")
		}
	}

	return problems
}
