// Package cspreportguard inventories CSP violation-
// reporting endpoint shapes in recorded traffic:
// report-uri / report-to directives and the
// Reporting-Endpoints / Report-To response headers.
//
// Why it matters: violation reports carry the blocked
// URL and page URL; sending them to a plaintext http
// endpoint leaks that telemetry (and the report channel
// itself can be spoofed or stripped in transit), and a
// cross-origin collector is a third party receiving a
// feed of the site's blocked-content events — legitimate
// for a reporting service, worth knowing either way.
//
// Recorder adaptation, stated plainly: the recorder's
// header allowlist does NOT store values for
// Content-Security-Policy (it stores a boolean directive
// shape, models.CSPShape, which has no report fields),
// Reporting-Endpoints or Report-To (presence only). So
// in a normal recording the header-side endpoint scheme
// and origin are unjudgeable, and this module says so
// (quiet presence / unjudgeable verdicts) instead of
// guessing. Endpoint scheme/origin IS judged where the
// text survives: a meta-delivered policy in the recorded
// body, or a header value present in the input despite
// redaction (foreign/unredacted export). Note browsers
// ignore report-uri/report-to in meta-delivered CSP, so
// a meta shape is author intent or dead config — often a
// copy of the header policy — not proof reports flow.
//
// Verdicts:
//   - cspreport_http_endpoint (loud): a reporting
//     endpoint URL with an http scheme.
//   - cspreport_cross_origin_endpoint (quiet): https (or
//     protocol-relative) endpoint on another origin.
//   - cspreport_same_origin_endpoint (quiet): endpoint
//     on the page origin, or a relative report-uri.
//   - cspreport_other_scheme_endpoint (quiet): endpoint
//     with a non-http(s) scheme.
//   - cspreport_report_to_group (quiet): report-to group
//     named; its endpoint lives in a redacted header.
//   - cspreport_reporting_header_present (quiet):
//     Reporting-Endpoints/Report-To header present, value
//     redacted by the recorder.
//   - cspreport_unjudgeable (quiet): CSP header present
//     (or headers not captured on HTML) with no judgeable
//     reporting shape — the blind spot, sized.
//
// Shapes carry source:directive:category only — endpoint
// URLs, hosts and group names are never recorded.
// Signals, not findings.
package cspreportguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictHTTPEndpoint           = "cspreport_http_endpoint"
	VerdictCrossOriginEndpoint    = "cspreport_cross_origin_endpoint"
	VerdictSameOriginEndpoint     = "cspreport_same_origin_endpoint"
	VerdictOtherSchemeEndpoint    = "cspreport_other_scheme_endpoint"
	VerdictReportToGroup          = "cspreport_report_to_group"
	VerdictReportingHeaderPresent = "cspreport_reporting_header_present"
	VerdictUnjudgeable            = "cspreport_unjudgeable"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var (
	metaCSPRe  = regexp.MustCompile(`(?is)<meta\b[^>]*http-equiv\s*=\s*["']content-security-policy["'][^>]*>`)
	contentRe  = regexp.MustCompile(`(?is)\bcontent\s*=\s*"([^"]*)"|\bcontent\s*=\s*'([^']*)'`)
	endpointRe = regexp.MustCompile(`(?i)https?://[^\s"',;]+`)
)

// Entry is one aggregated cspreportguard signal. Shapes
// carries "source:directive:category" only — never
// endpoint URLs, hosts or group names.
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
	case VerdictHTTPEndpoint:
		return fmt.Sprintf("%s %s names a CSP reporting endpoint over plaintext http (%s) — violation reports (blocked/page URLs) leak in transit and the channel can be stripped; %d hit(s), identities %s, statuses %v — signal only: a meta-delivered shape is ignored by browsers and may be dead config, a header shape is live; fix if live: https endpoint on an origin you control",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginEndpoint:
		return fmt.Sprintf("%s %s sends CSP violation reports to a cross-origin endpoint (%s) — a third party receives blocked-content telemetry; %d hit(s), identities %s, statuses %v — signal only: confirm the collector is your reporting service",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameOriginEndpoint:
		return fmt.Sprintf("%s %s sends CSP violation reports to a same-origin endpoint (%s) — the contained shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictOtherSchemeEndpoint:
		return fmt.Sprintf("%s %s names a CSP reporting endpoint with a non-http(s) scheme (%s); %d hit(s), identities %s, statuses %v — signal only: confirm it is not a template placeholder",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictReportToGroup:
		return fmt.Sprintf("%s %s CSP names a report-to group (%s); the group's endpoint is in a header whose value the recorder redacts, so its scheme/origin are unjudgeable here; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictReportingHeaderPresent:
		return fmt.Sprintf("%s %s sends a reporting-endpoints header (%s) whose value the recorder does not store (not on the header allowlist) — endpoint scheme/origin unjudgeable from this recording; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s CSP reporting unjudgeable (%s) — the recorded CSP shape carries no report directives and no judgeable reporting text survives; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories CSP reporting endpoint shapes in
// served responses, loud first, then method, template
// and verdict.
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
		judged := false // any judgeable/presence shape seen
		metaSeen := false

		// Meta-delivered policies: the policy text
		// survives in the body.
		for _, tag := range metaCSPRe.FindAllString(body, -1) {
			metaSeen = true
			m := contentRe.FindStringSubmatch(tag)
			if m == nil {
				continue
			}
			content := m[1]
			if content == "" {
				content = m[2]
			}
			if judgePolicy(ex, template, page, "meta", content, add) {
				judged = true
			}
		}

		cspHeader := false
		for _, h := range ex.ResponseHeaders {
			if !h.Present {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(h.Name)) {
			case "content-security-policy",
				"content-security-policy-report-only":
				cspHeader = true
				// Value is redacted in real recordings;
				// judge it only if present in the input.
				if h.Value != "" &&
					judgePolicy(ex, template, page, "header", h.Value, add) {
					judged = true
				}
			case "reporting-endpoints", "report-to":
				name := strings.ToLower(strings.TrimSpace(h.Name))
				if h.Value != "" {
					// Unredacted input: judge the
					// endpoint URLs it carries.
					for _, ep := range endpointRe.FindAllString(h.Value, -1) {
						judgeEndpoint(ex, template, page,
							"header:"+name, ep, add)
						judged = true
					}
				}
				if !judged || h.Value == "" {
					add(ex, template, VerdictReportingHeaderPresent,
						false, "header:"+name+":present-redacted")
					judged = true
				}
			}
		}

		if !judged {
			switch {
			case cspHeader:
				add(ex, template, VerdictUnjudgeable, false,
					"header:csp:report-directives-not-recorded")
			case ex.ResponseHeaders == nil && !metaSeen && isHTML(ex, body):
				add(ex, template, VerdictUnjudgeable, false,
					"html:headers-not-captured")
			}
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

// judgePolicy judges report-uri/report-to directives in
// one policy text; reports whether any was present.
func judgePolicy(ex models.Exchange, template string, page *url.URL,
	source, policy string, add addFunc) bool {
	seen := map[string]bool{}
	judged := false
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
		case "report-uri":
			for _, ep := range fields[1:] {
				judgeEndpoint(ex, template, page,
					source+":report-uri", ep, add)
				judged = true
			}
		case "report-to":
			if len(fields) > 1 {
				// Group name is not recorded.
				add(ex, template, VerdictReportToGroup, false,
					source+":report-to:group")
				judged = true
			}
		}
	}
	return judged
}

// judgeEndpoint classifies one endpoint URL by scheme
// and origin relation to the page.
func judgeEndpoint(ex models.Exchange, template string, page *url.URL,
	shapePrefix, raw string, add addFunc) {
	u, err := url.Parse(strings.Trim(raw, `"'`))
	if err != nil {
		add(ex, template, VerdictOtherSchemeEndpoint, false,
			shapePrefix+":unparseable")
		return
	}
	scheme := strings.ToLower(u.Scheme)
	switch {
	case scheme == "http":
		rel := "cross-origin"
		if strings.EqualFold(page.Hostname(), u.Hostname()) {
			rel = "same-host"
		}
		add(ex, template, VerdictHTTPEndpoint, true,
			shapePrefix+":http-"+rel)
	case scheme == "https":
		if sameOrigin(page, u) {
			add(ex, template, VerdictSameOriginEndpoint, false,
				shapePrefix+":https-same-origin")
		} else {
			add(ex, template, VerdictCrossOriginEndpoint, false,
				shapePrefix+":https-cross-origin")
		}
	case scheme == "" && u.Host != "":
		// Protocol-relative: inherits the page scheme,
		// and its port when none is named.
		if strings.EqualFold(page.Hostname(), u.Hostname()) &&
			(u.Port() == "" || u.Port() == effectivePort(page)) {
			add(ex, template, VerdictSameOriginEndpoint, false,
				shapePrefix+":protocol-relative-same-origin")
		} else {
			add(ex, template, VerdictCrossOriginEndpoint, false,
				shapePrefix+":protocol-relative-cross-origin")
		}
	case scheme == "":
		add(ex, template, VerdictSameOriginEndpoint, false,
			shapePrefix+":relative")
	default:
		add(ex, template, VerdictOtherSchemeEndpoint, false,
			shapePrefix+":other-scheme")
	}
}

func sameOrigin(page, u *url.URL) bool {
	return strings.EqualFold(page.Scheme, u.Scheme) &&
		sameHostPort(page, u)
}

func sameHostPort(page, u *url.URL) bool {
	return strings.EqualFold(page.Hostname(), u.Hostname()) &&
		effectivePort(page) == effectivePort(u)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		return "443"
	case "http", "ws":
		return "80"
	}
	return ""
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
