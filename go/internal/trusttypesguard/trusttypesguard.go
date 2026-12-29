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

var htmlSniffRe = regexp.MustCompile(`(?is)^\x{feff}?\s*(?:<!--.*?-->\s*)*(?:<!doctype\s+html(?:\s|>)|<html(?:\s|>|$)|<head(?:\s|>|$)|<body(?:\s|>|$))`)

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
	e = reviewCleanEntry(e)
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
	case VerdictUnjudgeable:
		return fmt.Sprintf("%s %s Trusted Types unjudgeable (%s) — headers were not captured and no meta policy is present; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s Trusted Types verdict unjudgeable (unjudged) (%s) — signal only; %d hit(s), identities %s, statuses %v",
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
		method := reviewMethod(ex.Method)
		key := strings.Join([]string{method, template, verdict, reviewOriginKey(ex.URL)}, "\x00")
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
		if id := reviewLabel(ex.IdentityLabel); id != "" {
			g.identities[id] = true
		}
		g.statuses[ex.Status] = true
		if shape != "" {
			g.shapes[shape] = true
		}
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		page, err := parsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		template := templateOf(ex.URL)
		var policies []policyResult
		metaSeen := false

		// Meta markup in a body served as a non-HTML type
		// is data, not a delivered policy (wave 40). Only
		// real meta elements count (htmlscan.go).
		if !explicitNonHTML(ex) && strings.Contains(asciiLower(body), "<meta") {
			scanTags(body, func(tag htmlTag) {
				// A meta CSP outside the head (in body
				// content) is ignored by browsers: it
				// neither enforces nor suppresses the
				// absent verdict (wave 42).
				if tag.name != "meta" || !tag.inHead {
					return
				}
				if !strings.EqualFold(strings.TrimSpace(tag.attrs["http-equiv"]),
					"content-security-policy") {
					return
				}
				content := tag.attrs["content"]
				if strings.TrimSpace(content) == "" {
					return
				}
				metaSeen = true
				policies = append(policies,
					parsePolicyText("meta", content))
			})
		}

		for _, h := range ex.ResponseHeaders {
			if !h.Present {
				continue
			}
			name := strings.ToLower(strings.TrimSpace(reviewFoldString(h.Name)))
			if name != "content-security-policy" &&
				name != "content-security-policy-report-only" {
				continue
			}
			source := "header"
			if name == "content-security-policy-report-only" {
				source = "header-report-only"
			}
			if strings.TrimSpace(h.Value) != "" {
				// Unredacted input: full text judgeable.
				// A comma separates policies in a header
				// value (two policies intersect), unlike
				// in meta content where it is a token.
				for _, part := range strings.Split(h.Value, ",") {
					policies = append(policies,
						parsePolicyText(source, part))
				}
				continue
			}
			// Empty/whitespace value is not judgeable
			// text: fall through to the recorder shape.
			if h.CSP != nil && h.CSP.TrustedTypes {
				policies = append(policies, policyResult{
					source: source, require: true, shaped: true})
			}
		}
		enforced, anyShape := judgePolicies(ex, template, policies, add)

		if enforced || anyShape {
			continue
		}
		if ex.Status == 204 || ex.Status == 205 {
			continue // no document is served to judge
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

// policyResult is one delivered policy's Trusted Types
// shape: source, whether require-trusted-types-for
// 'script' was present, and the trusted-types list
// category ("", "wildcard", "none", "named", "empty").
type policyResult struct {
	source  string
	require bool
	list    string
	shaped  bool
}

func (p policyResult) reportOnly() bool {
	return p.source == "header-report-only"
}

// parsePolicyText reads the two Trusted Types directives
// from one policy text. First occurrence of a directive
// wins, as in CSP.
func parsePolicyText(source, policy string) policyResult {
	res := policyResult{source: source}
	seen := map[string]bool{}
	for _, part := range strings.Split(policy, ";") {
		fields := reviewPolicyFields(part)
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		if seen[name] {
			continue
		}
		seen[name] = true
		switch name {
		case "require-trusted-types-for":
			for _, v := range fields[1:] {
				if strings.EqualFold(v, "'script'") {
					res.require = true
				}
			}
			if res.require {
				res.shaped = true
			}
		case "trusted-types":
			res.shaped = true
			// Each token must match a keyword, the exact
			// wildcard, or a tt-policy-name in its entirety
			// (ALPHA / DIGIT / "-" / "#" / "=" / "_" / "/"
			// / "@" / "." / "%"); an invalid token (*X,
			// 'none'X, !!!) is ignored, leaving an empty
			// list that blocks policy creation — it is not
			// a named allowlist. 'none' counts only as the
			// sole valid expression; beside other valid
			// tokens browsers ignore it.
			none, other := false, false
			for _, v := range fields[1:] {
				switch {
				case v == "*":
					res.list = "wildcard"
					other = true
				case strings.EqualFold(v, "'none'"):
					none = true
				case strings.EqualFold(v, "'allow-duplicates'"):
					other = true
				case validPolicyName(v):
					if res.list == "" {
						res.list = "named"
					}
					other = true
				}
			}
			if res.list == "" {
				if none && !other {
					res.list = "none"
				} else {
					res.list = "empty"
				}
			}
		}
	}
	return res
}

// judgePolicies emits verdicts for one exchange's
// delivered policies and reports whether enforcement
// stands and whether any shape was seen. Enforcing
// policies intersect in the browser (wave 40): a
// wildcard list beside a named/'none' list in another
// enforcing policy is neutralised, and a report-only
// wildcard enforces nothing, so neither is loud.
// validPolicyName reports whether a token is a whole
// tt-policy-name: 1*( ALPHA / DIGIT / "-" / "#" / "=" /
// "_" / "/" / "@" / "." / "%" ).
func validPolicyName(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || strings.ContainsRune("-#=_/@.%", rune(c))) {
			return false
		}
	}
	return true
}

func judgePolicies(ex models.Exchange, template string,
	policies []policyResult, add addFunc) (enforced, anyShape bool) {
	restrictive := false
	for _, p := range policies {
		if p.shaped {
			anyShape = true
		}
		if p.reportOnly() {
			continue
		}
		if p.require {
			enforced = true
		}
		switch p.list {
		case "none", "named", "empty":
			restrictive = true
		}
	}
	for _, p := range policies {
		if p.reportOnly() {
			// Report-only: enforcement is a trial, a
			// wildcard list blocks nothing. Neither is
			// loud; an enforcing require beside it makes
			// the trial verdict redundant.
			switch {
			case p.require && !enforced:
				add(ex, template, VerdictReportOnly, false,
					p.source+":require-trusted-types-for")
			case p.list != "":
				add(ex, template, VerdictPolicyOnly, false,
					p.source+":trusted-types:"+p.list)
			}
			continue
		}
		if p.list == "wildcard" && !restrictive {
			add(ex, template, VerdictWildcardPolicy, true,
				p.source+":trusted-types:wildcard")
		}
		switch {
		case p.require:
			shape := p.source + ":require-trusted-types-for"
			if p.list != "" && p.list != "wildcard" {
				shape += "+trusted-types:" + p.list
			}
			add(ex, template, VerdictEnforced, false, shape)
		case !enforced && p.list != "" &&
			(p.list != "wildcard" || restrictive):
			// A lone wildcard is the loud verdict alone;
			// a neutralised wildcard still names a list
			// with no enforcement beside it.
			add(ex, template, VerdictPolicyOnly, false,
				p.source+":trusted-types:"+p.list)
		}
	}
	return enforced, anyShape
}

// contentTypeValue reads the single recorded
// Content-Type. Duplicate headers combine into one
// unparseable value in a browser, so sniffing decides
// instead of whichever header came first (2026-12-29,
// cspguard 2026-12-28b parity).
func contentTypeValue(ex models.Exchange) (string, bool) {
	value, count := "", 0
	for _, h := range ex.ResponseHeaders {
		if h.Present && h.Value != "" &&
			strings.ToLower(strings.TrimSpace(
				reviewFoldString(h.Name))) == "content-type" {
			value, count = h.Value, count+1
		}
	}
	if count != 1 {
		return "", false
	}
	return value, true
}

// explicitNonHTML reports whether a captured content type
// says this body is not an HTML document.
func explicitNonHTML(ex models.Exchange) bool {
	ct, ok := contentTypeValue(ex)
	if !ok {
		return false
	}
	essence, _, _ := strings.Cut(ct, ";")
	return !strings.EqualFold(strings.TrimSpace(essence), "text/html")
}

func isHTML(ex models.Exchange, body string) bool {
	if ct, ok := contentTypeValue(ex); ok {
		// The media-type essence decides: a parameter
		// mentioning text/html, or text/htmlx, is not an
		// HTML page (wave 40, as in cspguard).
		essence, _, _ := strings.Cut(ct, ";")
		return strings.EqualFold(strings.TrimSpace(essence), "text/html")
	}
	// Sniffing anchors at the document start, as browser
	// MIME sniffing does: "<html>" inside a JSON string
	// or prose is not a page.
	return htmlSniffRe.MatchString(body)
}

// parsePage parses a recorded page URL. Browsers
// percent-decode the host before resolving it; Go's
// parser rejects escapes there, so a host that only
// parses after decoding is decoded and re-parsed
// (the decoded host must be plain host characters).
// Without this a percent-spelled host was skipped
// entirely, meta policy and all (wave 42).
func parsePage(raw string) (*url.URL, error) {
	raw = review28bCleanPageURL(raw)
	page, err := url.Parse(raw)
	if err == nil {
		return page, nil
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		return page, err
	}
	rest := raw[i+3:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, derr := url.PathUnescape(hostport)
	if derr != nil || decoded == hostport {
		return page, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return page, err
		}
	}
	return url.Parse(raw[:i+3] + userinfo + decoded + suffix)
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := parsePage(raw)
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
			parts = append(parts, reviewSegment(seg))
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
