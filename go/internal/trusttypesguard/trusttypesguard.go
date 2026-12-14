// Package trusttypesguard inventories Trusted Types
// CSP shapes in recorded traffic:
// require-trusted-types-for and trusted-types directives
// in meta-delivered policies, plus the header shape the
// recorder captures.
//
// Why it matters: Trusted Types is the browser-side
// defence that turns DOM XSS sinks (innerHTML,
// document.write, script src assignment) into type
// errors unless a named policy created the value.
// require-trusted-types-for 'script' is the switch that
// enforces it; a trusted-types directive without it only
// registers policy names, and trusted-types * lets any
// script mint a policy under any name, gutting the
// allowlist the enforcement relies on.
//
// Recorder adaptation, stated plainly: the CSP header
// value is not stored; the recorder's boolean shape
// (models.CSPShape.TrustedTypes) records only that
// require-trusted-types-for was present. The trusted-
// types policy list (wildcard, 'none', names) is NOT in
// the shape, so a header-side wildcard is unjudgeable
// from a normal recording; the wildcard verdict fires
// only where policy text survives — a meta-delivered
// policy in the body, or a header value present in the
// input despite redaction. cspguard judges general CSP
// quality and never reads the TrustedTypes shape field;
// this module owns it.
//
// Verdicts:
//   - trusttypes_wildcard_policy (loud): trusted-types *
//     in judgeable policy text.
//   - trusttypes_enforced (quiet): require-trusted-
//     types-for 'script' present (header shape or meta)
//     — the good shape.
//   - trusttypes_report_only (quiet): enforcement only
//     in a report-only policy — violations reported,
//     nothing blocked.
//   - trusttypes_policy_only (quiet): trusted-types list
//     present with no require-trusted-types-for beside
//     it in judgeable text.
//   - trusttypes_absent_on_html (quiet): HTML response,
//     headers captured, no Trusted Types shape anywhere.
//   - trusttypes_unjudgeable (quiet): HTML, headers not
//     captured and no meta policy — the blind spot.
//
// Shapes carry source:directive:category only — policy
// names are never recorded. Signals, not findings:
// absence is the common case today and enforcement is a
// migration, not a switch.
package trusttypesguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictWildcardPolicy = "trusttypes_wildcard_policy"
	VerdictEnforced       = "trusttypes_enforced"
	VerdictReportOnly     = "trusttypes_report_only"
	VerdictPolicyOnly     = "trusttypes_policy_only"
	VerdictAbsentOnHTML   = "trusttypes_absent_on_html"
	VerdictUnjudgeable    = "trusttypes_unjudgeable"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var (
	metaCSPRe = regexp.MustCompile(`(?is)<meta\b[^>]*http-equiv\s*=\s*["']content-security-policy["'][^>]*>`)
	contentRe = regexp.MustCompile(`(?is)\bcontent\s*=\s*"([^"]*)"|\bcontent\s*=\s*'([^']*)'`)
)

// Entry is one aggregated trusttypesguard signal. Shapes
// carries "source:directive:category" only — never
// policy names.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Shapes     []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictWildcardPolicy:
		return fmt.Sprintf("%s %s CSP allows trusted-types * (%s) — any script may mint a Trusted Types policy under any name, gutting the policy allowlist; %d hit(s), identities %s, statuses %v — signal only: confirm no framework requires the wildcard; fix if not: enumerate policy names (or 'none')",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictEnforced:
		return fmt.Sprintf("%s %s enforces Trusted Types for script sinks (%s) — DOM XSS sinks require policy-created values; the good shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictReportOnly:
		return fmt.Sprintf("%s %s carries Trusted Types enforcement in a report-only policy only (%s) — violations are reported, sinks are not blocked; %d hit(s), identities %s, statuses %v — signal only: confirm the trial has an enforcement date",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictPolicyOnly:
		return fmt.Sprintf("%s %s CSP names trusted-types policies without require-trusted-types-for beside them (%s) — policies may register but sinks are not forced to use them; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictAbsentOnHTML:
		return fmt.Sprintf("%s %s serves HTML with no Trusted Types enforcement recorded (%s) — DOM sinks accept plain strings; %d hit(s), identities %s, statuses %v — signal only: enforcement is a migration; start report-only if adopting",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s Trusted Types unjudgeable (%s) — headers were not captured and no meta policy is present; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories Trusted Types shapes in served
// responses, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shape string) {
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				shapes:     map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[ex.IdentityLabel] = true
		g.statuses[ex.Status] = true
		if shape != "" {
			g.shapes[shape] = true
		}
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		template := templateOf(ex.URL)
		enforced := false // require-... in enforcing policy
		anyShape := false // any Trusted Types shape seen
		metaSeen := false

		for _, tag := range metaCSPRe.FindAllString(body, -1) {
			m := contentRe.FindStringSubmatch(tag)
			if m == nil {
				continue
			}
			content := m[1]
			if content == "" {
				content = m[2]
			}
			metaSeen = true
			req, shaped := judgePolicyText(ex, template, "meta", content, add)
			enforced = enforced || req
			anyShape = anyShape || shaped
		}

		for _, h := range ex.ResponseHeaders {
			if !h.Present {
				continue
			}
			name := strings.ToLower(strings.TrimSpace(h.Name))
			if name != "content-security-policy" &&
				name != "content-security-policy-report-only" {
				continue
			}
			ro := name == "content-security-policy-report-only"
			source := "header"
			if ro {
				source = "header-report-only"
			}
			if h.Value != "" {
				// Unredacted input: full text judgeable.
				req, shaped := judgePolicyText(ex, template, source, h.Value, add)
				anyShape = anyShape || shaped
				if req && !ro {
					enforced = true
				}
				continue
			}
			if h.CSP != nil && h.CSP.TrustedTypes {
				anyShape = true
				if ro {
					add(ex, template, VerdictReportOnly, false,
						"header-report-only:require-trusted-types-for")
				} else {
					enforced = true
					add(ex, template, VerdictEnforced, false,
						"header:require-trusted-types-for")
				}
			}
		}

		if enforced || anyShape {
			continue
		}
		if !isHTML(ex, body) {
			continue
		}
		switch {
		case ex.ResponseHeaders == nil && !metaSeen:
			add(ex, template, VerdictUnjudgeable, false,
				"html:headers-not-captured")
		default:
			add(ex, template, VerdictAbsentOnHTML, false,
				"html:no-trusted-types")
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		out = append(out, g.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

type addFunc func(models.Exchange, string, string, bool, string)

// judgePolicyText judges the two Trusted Types
// directives in one policy text, emitting wildcard /
// enforced / policy-only entries. It returns whether
// require-trusted-types-for 'script' was present and
// whether any Trusted Types shape was present. A
// report-only source downgrades enforced to the
// report-only verdict.
func judgePolicyText(ex models.Exchange, template, source, policy string,
	add addFunc) (requireScript, shaped bool) {
	seen := map[string]bool{}
	var listCategory string // "", "wildcard", "none", "named"
	for _, part := range strings.Split(policy, ";") {
		fields := strings.Fields(strings.TrimSpace(part))
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		if seen[name] {
			continue // CSP: first occurrence wins
		}
		seen[name] = true
		switch name {
		case "require-trusted-types-for":
			for _, v := range fields[1:] {
				if strings.EqualFold(v, "'script'") {
					requireScript = true
				}
			}
			if requireScript {
				shaped = true
			}
		case "trusted-types":
			shaped = true
			for _, v := range fields[1:] {
				switch {
				case v == "*":
					listCategory = "wildcard"
				case strings.EqualFold(v, "'none'"):
					if listCategory == "" {
						listCategory = "none"
					}
				case strings.EqualFold(v, "'allow-duplicates'"):
					// Keyword, not a policy name.
				default:
					if listCategory == "" {
						listCategory = "named"
					}
				}
			}
			if listCategory == "" {
				listCategory = "empty"
			}
		}
	}
	if listCategory == "wildcard" {
		add(ex, template, VerdictWildcardPolicy, true,
			source+":trusted-types:wildcard")
	}
	switch {
	case requireScript && source == "header-report-only":
		add(ex, template, VerdictReportOnly, false,
			source+":require-trusted-types-for")
	case requireScript:
		shape := source + ":require-trusted-types-for"
		if listCategory != "" && listCategory != "wildcard" {
			shape += "+trusted-types:" + listCategory
		}
		add(ex, template, VerdictEnforced, false, shape)
	case listCategory != "" && listCategory != "wildcard":
		add(ex, template, VerdictPolicyOnly, false,
			source+":trusted-types:"+listCategory)
	}
	return requireScript, shaped
}

func isHTML(ex models.Exchange, body string) bool {
	if ct, ok := models.HeaderValue(ex.ResponseHeaders, "content-type"); ok {
		return strings.Contains(strings.ToLower(ct), "text/html")
	}
	lower := strings.ToLower(body)
	return strings.Contains(lower, "<html") ||
		strings.Contains(lower, "<!doctype html")
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" {
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, models.FoldPathSegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func isIDShaped(seg string) bool {
	if isAllDigits(seg) {
		return true
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' &&
		seg[18] == '-' && seg[23] == '-' {
		return true
	}
	if len(seg) == 24 {
		for _, r := range seg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
