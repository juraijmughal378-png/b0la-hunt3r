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
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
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
			CreateURLTemplate: "http://127.0.0.1:8888/community/api/v2/community/posts",
			CreateBodyTemplate: `{"title":"canary {{marker}}",` +
				`"content":"B0LA-HUNT3R canary object {{marker}} — do not delete"}`,
			ReadURLTemplate: "http://127.0.0.1:8888/community/api/v2/community/posts/{{id}}",
			Notes: "Create endpoint live-verified 2026-12-16 on the native lab " +
				"(POST /community/api/v2/community/posts, owner read-back verified). " +
				"WARNING — shared by design: every authenticated identity receives " +
				"the post in the GET /community/api/v2/community/posts/recent feed, " +
				"so a cross-identity read of a community post is shared access, NOT " +
				"reportable BOLA (analyst downgrade, 2026-12-16). Use this recipe " +
				"only with the accessed-as identity's feed recording as baseline " +
				"(--baseline-export); the write checks remain meaningful because " +
				"shared readability does not imply shared writability.",
			WriteChecks: []WriteCheck{
				{
					Name:                "update-post",
					Method:              "PUT",
					URLTemplate:         "http://127.0.0.1:8888/community/api/v2/community/posts/{{id}}",
					BodyTemplate:        `{"title":"tampered","content":"cross-identity write probe"}`,
					RestoreMethod:       "PUT",
					RestoreBodyTemplate: `{"title":"canary {{marker}}","content":"B0LA-HUNT3R canary object {{marker}} — do not delete"}`,
				},
				{
					Name:                "delete-post",
					Method:              "DELETE",
					URLTemplate:         "http://127.0.0.1:8888/community/api/v2/community/posts/{{id}}",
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
//
// Beyond presence, it enforces the placeholder contract:
// {{marker}} belongs only in create/restore bodies (a marker
// must never travel in a URL, and a write-check body carrying
// it would re-plant the canary it is meant to tamper with),
// {{id}} only where the created object's id is already known,
// and no unknown or unbalanced placeholders anywhere. URL
// templates must be absolute http(s) URLs on one origin with
// no userinfo, query or fragment; bodies must be valid JSON
// once placeholders are substituted; a DELETE check must be
// restored by re-creating (POST) and an update check by an
// in-place PUT/PATCH, not the other way round.
func Validate(r Recipe) []string {
	var problems []string

	if strings.TrimSpace(r.Lab) == "" {
		problems = append(problems, "lab is empty")
	} else if hasControl(r.Lab) {
		problems = append(problems, "lab contains a control or format character")
	}
	if strings.TrimSpace(r.Name) == "" {
		problems = append(problems, "name is empty")
	} else if hasControl(r.Name) {
		problems = append(problems, "name contains a control or format character")
	}
	// Review 2026-12-26: placeholders belong only in the
	// templates that substitute them; a {{marker}} in a
	// label or the notes would leak the canary into
	// rendered names/reports, and format characters in
	// notes forge rendered text.
	problems = append(problems, checkPlaceholders("lab", r.Lab, nil)...)
	problems = append(problems, checkPlaceholders("name", r.Name, nil)...)
	// Notes are documentation and may mention {{id}} /
	// {{marker}} by name (the shipped recipes do).
	if strings.ContainsFunc(r.Notes, func(r rune) bool {
		// ANSI/other C0 controls forge rendered text
		// exactly like format characters (second
		// pass); plain newline/tab stay documentation.
		return unicode.Is(unicode.Cf, r) ||
			(unicode.IsControl(r) && r != '\n' && r != '\t')
	}) {
		problems = append(problems, "notes contain a control or format character")
	}
	if r.CreateMethod != "POST" {
		problems = append(problems, fmt.Sprintf("create method %q is not POST", safeEcho(r.CreateMethod)))
	}
	var createOrigin, createPath string
	if strings.TrimSpace(r.CreateURLTemplate) == "" {
		problems = append(problems, "create URL template is empty")
	} else {
		problems = append(problems,
			checkPlaceholders("create URL template", r.CreateURLTemplate, nil)...)
		if u, probs := parseTemplateURL("create URL template", r.CreateURLTemplate); len(probs) > 0 {
			problems = append(problems, probs...)
		} else {
			createOrigin = originOf(u)
			createPath = strings.TrimRight(u.Path, "/")
			if createPath == "" {
				// Root create disables object binding
				// (review 2026-12-27).
				problems = append(problems,
					"create URL template must name a collection path, not the origin root")
			}
		}
	}
	if !strings.Contains(r.CreateBodyTemplate, "{{marker}}") {
		problems = append(problems, "create body template does not contain {{marker}}")
	}
	problems = append(problems,
		checkPlaceholders("create body template", r.CreateBodyTemplate, map[string]bool{"marker": true})...)
	problems = append(problems, checkJSONBody("create body template", r.CreateBodyTemplate)...)
	problems = append(problems, checkBodyFields("create body template", r.CreateBodyTemplate)...)

	// The read template must either address the created object via {{id}}
	// or address the collection it was created in (same URL as create).
	if strings.TrimSpace(r.ReadURLTemplate) == "" {
		problems = append(problems, "read URL template is empty")
	} else {
		problems = append(problems,
			checkPlaceholders("read URL template", r.ReadURLTemplate, map[string]bool{"id": true})...)
		if u, probs := parseTemplateURL("read URL template", r.ReadURLTemplate); len(probs) > 0 {
			problems = append(problems, probs...)
		} else if createOrigin != "" && originOf(u) != createOrigin {
			problems = append(problems, "read URL template is not on the create origin")
		}
		if !strings.Contains(r.ReadURLTemplate, "{{id}}") &&
			strings.TrimRight(r.ReadURLTemplate, "/") != strings.TrimRight(r.CreateURLTemplate, "/") {
			problems = append(problems,
				"read URL template contains neither {{id}} nor the create collection URL")
		}
		// Review 2026-12-26: an {{id}} read/write leg must
		// address the created object itself (create
		// collection + /{{id}}, optional action suffix),
		// not any same-origin collection — a DELETE aimed
		// at /users/{{id}} from a /posts recipe validated
		// clean and would delete a user account.
		if strings.Contains(r.ReadURLTemplate, "{{id}}") && createPath != "" &&
			!boundToCreate(r.ReadURLTemplate, createPath) {
			problems = append(problems,
				"read URL template does not address the created object (create collection + /{{id}})")
		}
	}

	if len(r.WriteChecks) == 0 {
		problems = append(problems, "no write checks defined")
	}
	if len(r.WriteChecks) > 16 {
		problems = append(problems,
			fmt.Sprintf("too many write checks (%d, cap 16)", len(r.WriteChecks)))
	}
	seenNames := map[string]bool{}
	seenLegs := map[string]bool{}
	for i, wc := range r.WriteChecks {
		label := wc.Name
		if strings.TrimSpace(label) == "" {
			label = fmt.Sprintf("write check %d", i)
			problems = append(problems, label+": name is empty")
		} else {
			if safeEcho(label) != label {
				// A secret-shaped or oversized check name
				// must not echo into every problem string
				// (review 2026-12-29).
				problems = append(problems, fmt.Sprintf("write check %d: name is secret-shaped or oversized", i))
				label = fmt.Sprintf("write check %d", i)
			}
			if hasControl(label) {
				problems = append(problems, label+": name contains a control character")
			}
			key := strings.ToLower(strings.TrimSpace(label))
			if seenNames[key] {
				problems = append(problems, label+": duplicate write check name")
			}
			seenNames[key] = true
		}
		// Review 2026-12-28 second pass: lab/name
		// placeholders were policed, a write-check
		// name was not — {{marker}} there leaks the
		// canary into every rendered label.
		problems = append(problems,
			checkPlaceholders(label+" name", wc.Name, nil)...)
		legKey := wc.Method + " " + wc.URLTemplate
		if seenLegs[legKey] {
			problems = append(problems, label+": duplicate write check leg (same method and URL as an earlier check)")
		}
		seenLegs[legKey] = true
		if !validWriteMethods[wc.Method] {
			problems = append(problems,
				fmt.Sprintf("%s: write method %q is not one of PUT, PATCH, DELETE", label, safeEcho(wc.Method)))
		}
		if !strings.Contains(wc.URLTemplate, "{{id}}") {
			problems = append(problems, label+": URL template does not contain {{id}}")
		}
		problems = append(problems,
			checkPlaceholders(label+" URL template", wc.URLTemplate, map[string]bool{"id": true})...)
		if u, probs := parseTemplateURL(label+" URL template", wc.URLTemplate); len(probs) > 0 {
			problems = append(problems, probs...)
		} else if createOrigin != "" && originOf(u) != createOrigin {
			problems = append(problems, label+": URL template is not on the create origin")
		}
		if createPath != "" && !boundToCreate(wc.URLTemplate, createPath) {
			problems = append(problems,
				label+": URL template does not address the created object (create collection + /{{id}})")
		}
		// A tamper body must not carry the marker (it would
		// re-plant the canary), DELETE is bodyless, and an
		// update with no body tampers with nothing.
		problems = append(problems,
			checkPlaceholders(label+" body template", wc.BodyTemplate, map[string]bool{"id": true})...)
		if wc.Method == "DELETE" && strings.TrimSpace(wc.BodyTemplate) != "" {
			problems = append(problems, label+": DELETE write check must not have a body")
		}
		if (wc.Method == "PUT" || wc.Method == "PATCH") &&
			strings.TrimSpace(wc.BodyTemplate) == "" {
			problems = append(problems, label+": "+safeEcho(wc.Method)+" write check body is empty")
		}
		problems = append(problems, checkJSONBody(label+" body template", wc.BodyTemplate)...)
		problems = append(problems, checkBodyFields(label+" body template", wc.BodyTemplate)...)
		if !validRestoreMethods[wc.RestoreMethod] {
			problems = append(problems,
				fmt.Sprintf("%s: restore method %q is not one of POST, PUT, PATCH", label, safeEcho(wc.RestoreMethod)))
		} else if wc.Method == "DELETE" && wc.RestoreMethod != "POST" {
			problems = append(problems,
				label+": DELETE check must be restored by re-creating (POST), not "+safeEcho(wc.RestoreMethod))
		} else if (wc.Method == "PUT" || wc.Method == "PATCH") && wc.RestoreMethod == "POST" {
			problems = append(problems,
				label+": update check must be restored in place (PUT/PATCH), not by re-creating (POST)")
		}
		if !strings.Contains(wc.RestoreBodyTemplate, "{{marker}}") {
			problems = append(problems, label+": restore body template does not contain {{marker}}")
		}
		problems = append(problems, checkPlaceholders(label+" restore body template",
			wc.RestoreBodyTemplate, map[string]bool{"marker": true, "id": true})...)
		problems = append(problems,
			checkJSONBody(label+" restore body template", wc.RestoreBodyTemplate)...)
		problems = append(problems,
			checkBodyFields(label+" restore body template", wc.RestoreBodyTemplate)...)
	}

	return problems
}

// safeEcho returns s only when it looks like a short
// label/method/placeholder name; a secret-shaped,
// oversized or control-bearing value is redacted so
// Validate problems never echo credential material
// (review 2026-12-29).
func safeEcho(s string) string {
	if len(s) > 40 || hasControl(s) {
		return "(redacted)"
	}
	lower := strings.ToLower(s)
	for _, hint := range []string{
		"token=", "password=", "secret=", "api_key=",
		"sk-", "sk_live", "ghp_", "gho_",
		"github_pat_", "akia", "xoxb-", "xoxp-", "eyj",
		"session=", "access_token=", "b0la-canary-",
		"bearer ",
	} {
		if strings.Contains(lower, hint) {
			return "(redacted)"
		}
	}
	return s
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}

// boundToCreate reports whether a URL template addresses
// the created object: the create collection path, then
// a single {{id}} segment, then an optional action
// suffix naming no further placeholder.
func boundToCreate(rawTemplate, createPath string) bool {
	sub := strings.ReplaceAll(rawTemplate, "{{id}}", "b0la-id-placeholder")
	u, err := url.Parse(sub)
	if err != nil {
		return false
	}
	createSegs := strings.Split(strings.Trim(createPath, "/"), "/")
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) <= len(createSegs) {
		return false
	}
	for i, seg := range createSegs {
		if segs[i] != seg {
			return false
		}
	}
	if segs[len(createSegs)] != "b0la-id-placeholder" {
		return false
	}
	for _, seg := range segs[len(createSegs)+1:] {
		if seg == "b0la-id-placeholder" || strings.Contains(seg, "{{") {
			return false
		}
	}
	return true
}

// checkBodyFields refuses credential/privilege field
// names anywhere in a body template (review
// 2026-12-26): a canary recipe plants and tampers with
// an ordinary object; {"is_admin":true} on create or
// {"role":"admin"} on the write leg is privilege
// escalation, and a password/api-key field is
// credential-bearing traffic, not a canary check.
func checkBodyFields(label, body string) []string {
	if strings.TrimSpace(body) == "" {
		return nil
	}
	sub := strings.NewReplacer(
		"{{marker}}", "b0la-canary-00000000000000000000000000000000",
		"{{id}}", "123",
	).Replace(body)
	var v any
	if json.Unmarshal([]byte(sub), &v) != nil {
		return nil // checkJSONBody reports the shape
	}
	found := false
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, val := range t {
				if sensitiveBodyField(k) {
					found = true
				}
				walk(val)
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	if found {
		return []string{label + " contains a credential or privilege field; a canary recipe must not set passwords, tokens, roles or admin flags"}
	}
	return nil
}

func sensitiveBodyField(name string) bool {
	var words []string
	var cur []rune
	prevLower := false
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9') {
			flush()
			prevLower = false
			continue
		}
		if prevLower && r >= 'A' && r <= 'Z' {
			flush()
		}
		cur = append(cur, r)
		prevLower = r >= 'a' && r <= 'z'
	}
	flush()
	joined := strings.Join(words, "")
	switch joined {
	case "apikey", "accesskey", "privatekey", "secretkey",
		"isadmin", "issuperuser", "clientsecret",
		// Review 2026-12-28: camelCase splits passWord
		// into pass+word, and glued/privilege spellings
		// (sessionid, is_staff, access_level, owner_id)
		// matched neither list — all validated clean.
		"password", "passphrase", "sessionid",
		"jsessionid", "accesstoken", "authtoken",
		"isstaff", "accesslevel", "ownerid", "userid",
		"accountid", "authorization",
		// Review 2026-12-28 second pass: superUser
		// splits super+user, tenant_id/group_id glue
		// to forms no word list matched.
		"superuser", "tenantid", "groupid",
		// Review 2026-12-29: ownership/visibility/id
		// mass-assignment spellings of the same class;
		// visibility/is_public makes the canary shared
		// by design and undermines the read proof.
		"authorid", "createdby", "orgid",
		"organizationid", "organisationid", "ispublic",
		"id", "jwt", "visibility":
		return true
	}
	for _, w := range words {
		switch w {
		case "password", "passwd", "pwd", "passcode",
			"passphrase", "authorization",
			"secret", "token", "tokens", "credential",
			"credentials", "auth", "cookie", "session",
			"sessionid", "jsessionid",
			"otp", "role", "roles", "admin", "superuser",
			"permission", "permissions", "privilege",
			"privileges", "privileged", "administrator",
			"author", "visibility", "jwt", "groups",
			// Plain owner/tenant/staff assignment is
			// the same privilege move spelled short.
			"owner", "tenant", "staff":
			return true
		}
	}
	return false
}

// checkPlaceholders reports unknown, disallowed or
// unbalanced {{...}} placeholders in one template.
func checkPlaceholders(label, text string, allowed map[string]bool) []string {
	var problems []string
	rest := text
	for {
		open := strings.Index(rest, "{{")
		stray := strings.Index(rest, "}}")
		if stray >= 0 && (open < 0 || stray < open) {
			problems = append(problems, label+" contains an unbalanced }} placeholder")
			rest = rest[stray+2:]
			continue
		}
		if open < 0 {
			break
		}
		end := strings.Index(rest[open+2:], "}}")
		if end < 0 {
			problems = append(problems, label+" contains an unbalanced {{ placeholder")
			break
		}
		name := rest[open+2 : open+2+end]
		if !allowed[name] {
			problems = append(problems,
				fmt.Sprintf("%s contains disallowed placeholder {{%s}}", label, safeEcho(name)))
		}
		rest = rest[open+2+end+2:]
	}
	return problems
}

// parseTemplateURL parses a URL template (placeholders
// substituted with samples) and requires an absolute
// http(s) URL with a host and no userinfo, query or
// fragment — credentials and markers do not belong in
// a recipe URL.
func parseTemplateURL(label, raw string) (*url.URL, []string) {
	sub := strings.NewReplacer(
		"{{marker}}", "b0la-canary-00000000000000000000000000000000",
		"{{id}}", "123",
	).Replace(raw)
	u, err := url.Parse(sub)
	if err != nil {
		return nil, []string{label + " is not a parseable URL"}
	}
	var problems []string
	if u.Scheme != "http" && u.Scheme != "https" {
		problems = append(problems, label+" is not an absolute http(s) URL")
	}
	if u.Host == "" {
		problems = append(problems, label+" has no host")
	}
	if u.User != nil {
		problems = append(problems, label+" must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery {
		problems = append(problems, label+" must not contain a query string")
	}
	if u.Fragment != "" {
		problems = append(problems, label+" must not contain a fragment")
	}
	// Review 2026-12-28: a matrix parameter
	// (/posts;session=...) rides every rendered leg
	// exactly like a query credential; planlint already
	// refuses this shape, labplan never inspected it.
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		if strings.Contains(seg, ";") {
			problems = append(problems, label+" must not contain matrix parameters")
			break
		}
	}
	// Review 2026-12-26: out-of-range ports, backslash
	// or dot-segment path escapes, encoded separators
	// and cleartext http to a non-loopback host (identity
	// auth and the marker would travel in clear) all
	// validated clean.
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			problems = append(problems, label+" has a port outside 1-65535")
		}
	}
	if strings.Contains(raw, `\`) {
		problems = append(problems, label+" contains a backslash")
	}
	esc := strings.ToLower(u.EscapedPath())
	if strings.Contains(esc, "%2f") || strings.Contains(esc, "%5c") {
		problems = append(problems, label+" contains an encoded path separator")
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			problems = append(problems, label+" contains a dot path segment")
			break
		}
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		problems = append(problems,
			label+" is cleartext http to a non-loopback host; use https or a loopback lab address")
	}
	if len(problems) > 0 {
		return nil, problems
	}
	return u, nil
}

func isLoopbackHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func originOf(u *url.URL) string {
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

// checkJSONBody requires a non-empty body template to be
// valid JSON once placeholders are substituted with
// sample values of the right shape.
func checkJSONBody(label, body string) []string {
	if strings.TrimSpace(body) == "" {
		return nil
	}
	sub := strings.NewReplacer(
		"{{marker}}", "b0la-canary-00000000000000000000000000000000",
		"{{id}}", "123",
	).Replace(body)
	if !json.Valid([]byte(sub)) {
		return []string{label + " is not valid JSON"}
	}
	return nil
}
