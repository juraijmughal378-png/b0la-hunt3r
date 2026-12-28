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
//     endpoint URL with an http scheme to a non-loopback
//     host, including a relative or protocol-relative
//     endpoint on an http page (plaintext inherited).
//   - cspreport_http_loopback_endpoint (quiet): an http
//     endpoint on a loopback host in any spelling
//     browsers accept; reports stay on the local machine.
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
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

const (
	VerdictHTTPEndpoint           = "cspreport_http_endpoint"
	VerdictHTTPLoopbackEndpoint   = "cspreport_http_loopback_endpoint"
	VerdictCrossOriginEndpoint    = "cspreport_cross_origin_endpoint"
	VerdictSameOriginEndpoint     = "cspreport_same_origin_endpoint"
	VerdictOtherSchemeEndpoint    = "cspreport_other_scheme_endpoint"
	VerdictReportToGroup          = "cspreport_report_to_group"
	VerdictReportingHeaderPresent = "cspreport_reporting_header_present"
	VerdictUnjudgeable            = "cspreport_unjudgeable"
)

// maxBodyScan bounds the HTML scanned per response;
// maxHeaderScan bounds one recorded header/policy value
// scanned for reporting shapes.
const (
	maxBodyScan   = 256 * 1024
	maxHeaderScan = 64 * 1024
)

// Anchored HTML sniff (wave15, cspguard parity): a
// "<html" spelled inside JSON/text is data, not a page,
// and head/body fragments are pages. Comments and an
// XML prolog may interleave before the root element.
var htmlSniffRe = regexp.MustCompile(`(?is)^\x{feff}?(?:\s*(?:<!--.*?-->|<\?xml[^>]*\?>))*\s*(?:<!doctype\s+html(?:\s|>)|<(?:html|head|body)(?:\s|>|/|$))`)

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
	// Scrub every rendered field (wave15): a hand-built
	// entry gets the same treatment as Analyze output,
	// so a credential recorded as method/template/
	// identity/shape cannot leak through Detail.
	seen := map[string]bool{}
	cleanIDs := []string{}
	for _, id := range e.Identities {
		if cleaned := cleanIdentity(id); cleaned != "" && !seen[cleaned] {
			seen[cleaned] = true
			cleanIDs = append(cleanIDs, cleaned)
			if len(cleanIDs) == 64 {
				break
			}
		}
	}
	ids := strings.Join(cleanIDs, ", ")
	seen = map[string]bool{}
	cleanShapes := []string{}
	for _, shape := range e.Shapes {
		if cleaned := cleanShape(shape); !seen[cleaned] {
			seen[cleaned] = true
			cleanShapes = append(cleanShapes, cleaned)
			if len(cleanShapes) == 64 {
				break
			}
		}
	}
	shapes := strings.Join(cleanShapes, ", ")
	// Cap and clamp, so a hand-built entry cannot mint an
	// unbounded or negative Detail line (2026-12-28).
	if len(e.Statuses) > 64 {
		e.Statuses = e.Statuses[:64]
	}
	if e.Hits < 0 {
		e.Hits = 0
	}
	if method := cleanMethod(e.Method); method != "" {
		e.Method = method
	} else {
		e.Method = "{redacted}"
	}
	e.Template = displayTemplate(e.Template)
	switch e.Verdict {
	case VerdictHTTPEndpoint:
		return fmt.Sprintf("%s %s names a CSP reporting endpoint over plaintext http (%s) — violation reports (blocked/page URLs) leak in transit and the channel can be stripped; %d hit(s), identities %s, statuses %v — signal only: a meta-delivered shape is ignored by browsers and may be dead config, a header shape is live; fix if live: https endpoint on an origin you control",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictHTTPLoopbackEndpoint:
		return fmt.Sprintf("%s %s names a CSP reporting endpoint over http to a loopback host (%s) — reports stay on the local machine, so this is not loud; %d hit(s), identities %s, statuses %v",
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
		if strings.Contains(shapes, ":present-no-endpoint") &&
			!strings.Contains(shapes, ":present-redacted") {
			return fmt.Sprintf("%s %s sends a reporting-endpoints header (%s) whose recorded value names no parseable endpoint — endpoint scheme/origin unjudgeable from this recording; %d hit(s), identities %s, statuses %v",
				e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
		}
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
		origin     string
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	// curSeen dedupes hits within one exchange: naming
	// the same verdict in meta and header (or twice in
	// one directive) is one hit carrying both shapes,
	// not two. Reset per exchange below.
	curSeen := map[string]bool{}
	curOrigin := ""
	add := func(ex models.Exchange, template, verdict string, loud bool, shape string) {
		method := cleanMethod(ex.Method)
		key := strings.Join([]string{curOrigin, method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				origin:     curOrigin,
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				shapes:     map[string]bool{},
			}
			groups[key] = g
		}
		if !curSeen[key] {
			curSeen[key] = true
			g.entry.Hits++
		}
		if id := cleanIdentity(ex.IdentityLabel); id != "" {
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
		// Browser URL spellings of the page itself:
		// backslash separators, tab/CR/LF bytes removed,
		// leading/trailing C0/space stripped. Without
		// this a backslash-spelled page URL has no host
		// to url.Parse and the exchange was skipped
		// whole (wave15).
		pageRaw := perfReplacer1.
			Replace(strings.ReplaceAll(ex.URL, "\\", "/"))
		pageRaw = strings.Trim(pageRaw,
			"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f"+
				"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b"+
				"\x1c\x1d\x1e\x1f ")
		if i := strings.Index(pageRaw, "://"); i > 0 {
			pageRaw = pageRaw[:i+3] + decodeHostAuthority(pageRaw[i+3:])
		} else if strings.HasPrefix(pageRaw, "//") {
			pageRaw = "//" + decodeHostAuthority(pageRaw[2:])
		}
		page, err := url.Parse(pageRaw)
		if err != nil || page.Host == "" {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		template := templateOf(ex.URL)
		curOrigin = originKey(page)
		judged := false // any judgeable/presence shape seen
		metaSeen := false
		curSeen = map[string]bool{}

		// Meta-delivered policies: the policy text
		// survives in the body. Only real meta elements
		// count (see htmlscan.go); meta markup served
		// as a non-HTML type is data, not a policy.
		// Keyword prefilter before the tag scan.
		if !explicitNonHTML(ex) && containsFold(body, "<meta") {
			scanTags(body, func(tag htmlTag) {
				if tag.name != "meta" ||
					!strings.EqualFold(strings.TrimSpace(tag.attrs["http-equiv"]),
						"content-security-policy") {
					return
				}
				metaSeen = true
				if content := tag.attrs["content"]; strings.TrimSpace(content) != "" &&
					judgePolicy(ex, template, page, "meta", content, false, add) {
					judged = true
				}
			})
		}

		cspHeaderRedacted := false
		var reportingValues []string
		for _, h := range ex.ResponseHeaders {
			if !h.Present {
				continue
			}
			name := normalizeHeaderName(h.Name)
			switch name {
			case "content-security-policy",
				"content-security-policy-report-only":
				// Value is redacted in real recordings;
				// judge it only if present in the input.
				// A present value with no report
				// directive is known-quiet, not
				// unjudgeable.
				if strings.TrimSpace(h.Value) == "" {
					cspHeaderRedacted = true
				} else if judgePolicy(ex, template, page, "header", h.Value, true, add) {
					judged = true
				}
			case "reporting-endpoints":
				// Duplicate headers combine as one
				// structured-fields dictionary (last
				// key wins), judged after the loop.
				reportingValues = append(reportingValues, h.Value)
			case "report-to":
				var eps []string
				if strings.TrimSpace(h.Value) != "" {
					// Unredacted input: judge the
					// endpoint URLs it carries,
					// parsed as its real grammar.
					eps = reportingHeaderEndpoints(name, h.Value)
				}
				if len(eps) == 0 {
					shape := "header:" + name + ":present-redacted"
					if strings.TrimSpace(h.Value) != "" {
						shape = "header:" + name + ":present-no-endpoint"
					}
					add(ex, template, VerdictReportingHeaderPresent,
						false, shape)
				} else {
					for _, ep := range eps {
						judgeEndpoint(ex, template, page,
							"header:"+name, ep, add)
					}
				}
				judged = true
			}
		}

		if reportingValues != nil {
			judged = true
			var present []string
			for _, v := range reportingValues {
				if strings.TrimSpace(v) != "" {
					present = append(present, v)
				}
			}
			var eps []string
			if len(present) > 0 {
				eps = reportingHeaderEndpoints(
					"reporting-endpoints", strings.Join(present, ","))
			}
			if len(eps) == 0 {
				shape := "header:reporting-endpoints:present-redacted"
				if len(present) > 0 {
					shape = "header:reporting-endpoints:present-no-endpoint"
				}
				add(ex, template, VerdictReportingHeaderPresent,
					false, shape)
			} else {
				for _, ep := range eps {
					judgeEndpoint(ex, template, page,
						"header:reporting-endpoints", ep, add)
				}
			}
		}

		if !judged {
			switch {
			case cspHeaderRedacted:
				add(ex, template, VerdictUnjudgeable, false,
					"header:csp:report-directives-not-recorded")
			case ex.ResponseHeaders == nil && !metaSeen && isHTML(ex, body):
				add(ex, template, VerdictUnjudgeable, false,
					"html:headers-not-captured")
			}
		}
	}

	type ranked struct {
		entry  Entry
		origin string
	}
	rankedOut := make([]ranked, 0, len(groups))
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		rankedOut = append(rankedOut, ranked{g.entry, g.origin})
	}
	sort.Slice(rankedOut, func(i, j int) bool {
		a, b := rankedOut[i], rankedOut[j]
		if a.entry.Loud != b.entry.Loud {
			return a.entry.Loud
		}
		if a.entry.Method != b.entry.Method {
			return a.entry.Method < b.entry.Method
		}
		if a.entry.Template != b.entry.Template {
			return a.entry.Template < b.entry.Template
		}
		if a.entry.Verdict != b.entry.Verdict {
			return a.entry.Verdict < b.entry.Verdict
		}
		return a.origin < b.origin
	})
	out := make([]Entry, 0, len(rankedOut))
	for _, r := range rankedOut {
		out = append(out, r.entry)
	}
	return out
}

type addFunc func(models.Exchange, string, string, bool, string)

// judgePolicy judges report-uri/report-to directives in
// one policy text; reports whether any was present. In a
// header value a comma separates whole policies (the
// header-list rule), each with its own first-directive-
// wins; a meta content is a single policy.
func judgePolicy(ex models.Exchange, template string, page *url.URL,
	source, policy string, commaPolicies bool, add addFunc) bool {
	if len(policy) > maxHeaderScan {
		policy = policy[:maxHeaderScan]
	}
	// Keyword prefilter before splitting the policy.
	if !containsFold(policy, "report-") {
		return false
	}
	policies := []string{policy}
	if commaPolicies {
		policies = strings.Split(policy, ",")
	}
	judged := false
	for _, pol := range policies {
		seen := map[string]bool{}
		for _, part := range strings.Split(pol, ";") {
			fields := strings.Fields(
				strings.Trim(part, " \t\r\n\f\v\ufeff"))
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
	}
	return judged
}

// reportingHeaderEndpoints extracts endpoint URLs from
// an unredacted Reporting-Endpoints (structured-fields
// dictionary) or Report-To (JSON) header value. Only
// member values / endpoints[].url strings count: URLs
// in parameters or other JSON fields are lookalikes,
// and relative or protocol-relative endpoints are real
// endpoints a bare https?:// scan would miss.
func reportingHeaderEndpoints(name, value string) []string {
	if len(value) > maxHeaderScan {
		value = value[:maxHeaderScan]
	}
	if name == "report-to" {
		return reportToEndpoints(value)
	}
	return structuredFieldEndpoints(value)
}

// structuredFieldEndpoints parses a Reporting-Endpoints
// value as the structured-fields dictionary browsers
// parse (wave15 grammar fidelity): keys are lower-case
// SF keys (an upper-case or otherwise invalid key fails
// the whole dictionary), only a quoted-string member
// value is an endpoint (a token/number value is ignored
// by the Reporting API, not fetched), a duplicate key's
// last member wins, and an unterminated or badly escaped
// string fails the whole value. Parameters are skipped,
// honouring quotes, so a URL spelled there is a
// lookalike.
func structuredFieldEndpoints(value string) []string {
	type member struct {
		ep    string
		hasEP bool
	}
	byKey := map[string]member{}
	var order []string
	i := 0
	for i < len(value) {
		for i < len(value) && (value[i] == ' ' || value[i] == '\t' ||
			value[i] == ',') {
			i++
		}
		if i >= len(value) {
			break
		}
		start := i
		for i < len(value) && isSFKeyChar(value[i]) {
			i++
		}
		if start == i || i < len(value) && isSFTokenChar(value[i]) ||
			!(value[start] >= 'a' && value[start] <= 'z' ||
				value[start] == '*') {
			return nil // not a dictionary; parse failure
		}
		key := value[start:i]
		for i < len(value) && (value[i] == ' ' || value[i] == '\t') {
			i++
		}
		var m member
		if i < len(value) && value[i] == '=' {
			i++
			for i < len(value) && (value[i] == ' ' || value[i] == '\t') {
				i++
			}
			if i < len(value) && value[i] == '"' {
				i++
				var b strings.Builder
				closed := false
				for i < len(value) {
					c := value[i]
					if c == '"' {
						closed = true
						i++
						break
					}
					if c == '\\' {
						if i+1 >= len(value) ||
							(value[i+1] != '"' && value[i+1] != '\\') {
							return nil // bad SF escape
						}
						i++
						c = value[i]
					}
					if c < 0x20 || c == 0x7f {
						return nil
					}
					b.WriteByte(c)
					i++
				}
				if !closed {
					return nil
				}
				m = member{ep: b.String(), hasEP: true}
			} else {
				// Non-string member value: consumed,
				// never an endpoint.
				for i < len(value) && value[i] != ';' &&
					value[i] != ',' && value[i] != ' ' &&
					value[i] != '\t' {
					i++
				}
			}
		}
		if _, dup := byKey[key]; !dup {
			order = append(order, key)
		}
		byKey[key] = m // duplicate key: last member wins
		// Skip parameters / rest of this member: up to
		// the next top-level comma, honouring quotes.
		for i < len(value) && value[i] != ',' {
			if value[i] == '"' {
				i++
				closed := false
				for i < len(value) {
					if value[i] == '\\' {
						i++
					} else if value[i] == '"' {
						closed = true
						break
					}
					i++
				}
				if !closed {
					return nil
				}
			}
			if i < len(value) {
				i++
			}
		}
	}
	var out []string
	for _, key := range order {
		if m := byKey[key]; m.hasEP &&
			strings.TrimSpace(m.ep) != "" {
			out = append(out, m.ep)
		}
	}
	return out
}

func isSFKeyChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
		c == '_' || c == '-' || c == '.' || c == '*'
}

func isSFTokenChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' ||
		strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c))
}

// reportToEndpoints extracts endpoints[].url from a
// Report-To value: a group object, or an array of group
// objects. Only the direct endpoints of a top-level
// group count — an endpoints array nested inside an
// endpoint or another field is a lookalike browsers do
// not fetch (wave15; the recursive walk invented loud
// endpoints from nested spellings).
func reportToEndpoints(value string) []string {
	var root any
	if err := json.Unmarshal([]byte(value), &root); err != nil {
		return nil
	}
	var groups []map[string]any
	switch n := root.(type) {
	case map[string]any:
		groups = []map[string]any{n}
	case []any:
		for _, item := range n {
			if m, ok := item.(map[string]any); ok {
				groups = append(groups, m)
			}
		}
	default:
		return nil
	}
	var out []string
	for _, group := range groups {
		eps, ok := group["endpoints"].([]any)
		if !ok {
			continue
		}
		for _, item := range eps {
			if m, ok := item.(map[string]any); ok {
				if u, ok := m["url"].(string); ok &&
					strings.TrimSpace(u) != "" {
					out = append(out, u)
				}
			}
		}
	}
	return out
}

// judgeEndpoint classifies one endpoint URL by resolved
// scheme and origin relation to the page. Resolution
// follows the browser URL parser for the spellings that
// matter here: backslash authority delimiters, surplus
// slashes after a special scheme, protocol-relative and
// relative references inheriting the page scheme (so a
// relative endpoint on an http page is plaintext), and
// tab/CR/LF bytes stripped from the URL. A quoted token
// is not a URL a browser would fetch as written, and an
// http(s) URL with no host or an out-of-range port is
// invalid: both are quiet unparseable, never loud.
func judgeEndpoint(ex models.Exchange, template string, page *url.URL,
	shapePrefix, raw string, add addFunc) {
	unparseable := func() {
		add(ex, template, VerdictOtherSchemeEndpoint, false,
			shapePrefix+":unparseable")
	}
	// The URL parser strips leading/trailing C0/space
	// before anything else: a control byte glued to an
	// http endpoint does not make it a relative path
	// (wave15).
	raw = strings.Trim(raw,
		"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"+
			"\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18"+
			"\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	if raw == "" || raw[0] == '\'' || raw[0] == '"' {
		unparseable()
		return
	}
	raw = wsStripReplacer.Replace(raw)
	pageScheme := strings.ToLower(page.Scheme)

	// Protocol-relative: //host, \\host, \/host, /\host.
	// Surplus slashes are ignored by the special-scheme
	// authority parser: ///host is //host.
	if len(raw) >= 2 && isSlashByte(raw[0]) && isSlashByte(raw[1]) {
		rest := strings.TrimLeft(
			strings.ReplaceAll(raw[2:], `\`, "/"), "/")
		u, ok := parseAuthority(pageScheme, rest)
		if !ok {
			unparseable()
			return
		}
		classifyEndpoint(ex, template, page, shapePrefix,
			pageScheme, u.Hostname(), u.Port(), "protocol-relative", add)
		return
	}

	if scheme, rest, ok := splitScheme(raw); ok {
		if scheme != "http" && scheme != "https" {
			add(ex, template, VerdictOtherSchemeEndpoint, false,
				shapePrefix+":other-scheme")
			return
		}
		rest = strings.ReplaceAll(rest, `\`, "/")
		switch {
		case strings.HasPrefix(rest, "//"):
			// Surplus slashes are ignored by the
			// special-scheme authority parser:
			// https:///host is https://host.
			u, ok := parseAuthority(scheme, strings.TrimLeft(rest, "/"))
			if !ok {
				unparseable()
				return
			}
			classifyEndpoint(ex, template, page, shapePrefix,
				scheme, u.Hostname(), u.Port(), "explicit", add)
		case strings.HasPrefix(rest, "/") || rest == "" ||
			rest[0] == '?' || rest[0] == '#':
			// Absolute path (or empty) with a named
			// scheme: the page host under that scheme.
			classifyEndpoint(ex, template, page, shapePrefix,
				scheme, page.Hostname(), page.Port(), "explicit", add)
		case scheme == pageScheme:
			// Same-scheme bare reference resolves as
			// a path on the page origin.
			classifyEndpoint(ex, template, page, shapePrefix,
				scheme, page.Hostname(), page.Port(), "relative", add)
		default:
			u, ok := parseAuthority(scheme, rest)
			if !ok {
				unparseable()
				return
			}
			classifyEndpoint(ex, template, page, shapePrefix,
				scheme, u.Hostname(), u.Port(), "explicit", add)
		}
		return
	}

	// Relative reference: inherits the page scheme/host.
	if _, err := url.Parse(strings.ReplaceAll(raw, `\`, "/")); err != nil {
		unparseable()
		return
	}
	classifyEndpoint(ex, template, page, shapePrefix,
		pageScheme, page.Hostname(), page.Port(), "relative", add)
}

func isSlashByte(c byte) bool { return c == '/' || c == '\\' }

// splitScheme splits a leading URL scheme, if present.
func splitScheme(raw string) (scheme, rest string, ok bool) {
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == ':':
			if i == 0 {
				return "", "", false
			}
			return strings.ToLower(raw[:i]), raw[i+1:], true
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' ||
			c == '-' || c == '.'):
		default:
			return "", "", false
		}
	}
	return "", "", false
}

// parseAuthority parses scheme://authority-and-rest,
// decoding percent-escapes in the host the way the
// browser host parser does, and rejecting an empty host
// or out-of-range port.
func parseAuthority(scheme, rest string) (*url.URL, bool) {
	if rest == "" || rest[0] == '?' || rest[0] == '#' {
		return nil, false
	}
	u, err := url.Parse(decodeHostEscapes(scheme + "://" + rest))
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	// A host no browser URL parser accepts (empty DNS
	// label, ends-in-a-number but not an IPv4 address,
	// bracketed non-IP, forbidden byte) or port 0 is
	// never fetched: quiet unparseable, never loud
	// (wave15).
	authority := rest
	if j := strings.IndexAny(authority, "/?#"); j >= 0 {
		authority = authority[:j]
	}
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	if !validEndpointHost(u.Hostname(),
		strings.HasPrefix(authority, "[")) {
		return nil, false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n == 0 || n > 65535 {
			return nil, false
		}
	}
	return u, true
}

// validEndpointHost reports whether a hostname is one
// the browser host parser accepts. Bracketed hosts must
// be IP literals; reg-names must have no empty label
// (one trailing root dot aside), no forbidden byte, and
// a last label that ends in a number must parse as an
// IPv4 address in some inet_aton spelling.
func validEndpointHost(host string, bracketed bool) bool {
	if host == "" {
		return false
	}
	if bracketed {
		return net.ParseIP(host) != nil
	}
	if strings.HasPrefix(host, ".") ||
		strings.Contains(host, "..") {
		return false
	}
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" || len(trimmed) > 253 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c == 0x7f ||
			strings.ContainsRune("#/:<>?@[\\]^|%", rune(c)) {
			return false
		}
	}
	labels := strings.Split(trimmed, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
	}
	last := labels[len(labels)-1]
	if endsInNumber(last) {
		_, ok := parseAton(trimmed)
		return ok
	}
	return true
}

// endsInNumber reports whether a host's last label is a
// number spelling (decimal, or 0x-prefixed hex), the
// WHATWG trigger for IPv4 parsing.
func endsInNumber(label string) bool {
	if label == "" {
		return false
	}
	if len(label) >= 2 && (label[:2] == "0x" || label[:2] == "0X") {
		for _, c := range label[2:] {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
				c >= 'A' && c <= 'F') {
				return false
			}
		}
		return true
	}
	return isAllDigits(label)
}

// decodeHostEscapes percent-decodes host bytes that
// decode to host-safe characters (app%2eexample.test is
// app.example.test to a browser); anything else is left
// escaped so it cannot smuggle a delimiter.
func decodeHostEscapes(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return raw
	}
	authority := raw[i+3:]
	end := len(authority)
	if j := strings.IndexAny(authority, "/?#"); j >= 0 {
		end = j
	}
	rest := authority[end:]
	authority = authority[:end]
	at := strings.LastIndex(authority, "@")
	hostport := authority[at+1:]
	decoded := ""
	for j := 0; j < len(hostport); j++ {
		if hostport[j] == '%' && j+2 < len(hostport) {
			if n, err := strconv.ParseUint(hostport[j+1:j+3], 16, 8); err == nil &&
				(n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z' ||
					n >= '0' && n <= '9' || n == '-' || n == '.' ||
					n >= 0x80) {
				decoded += string(rune(n))
				j += 2
				continue
			}
		}
		decoded += string(hostport[j])
	}
	if decoded == hostport {
		return raw
	}
	return raw[:i+3] + authority[:at+1] + decoded + rest
}

// classifyEndpoint emits the verdict for a resolved
// scheme/host/port. spelling is explicit,
// protocol-relative or relative, for the shape name.
func classifyEndpoint(ex models.Exchange, template string, page *url.URL,
	shapePrefix, scheme, host, port, spelling string, add addFunc) {
	pageScheme := strings.ToLower(page.Scheme)
	sameHost := canonicalHost(host) == canonicalHost(page.Hostname())
	sameOrigin := scheme == pageScheme && sameHost &&
		effectivePortOf(scheme, port) ==
			effectivePortOf(pageScheme, page.Port())
	switch scheme {
	case "http":
		if isLoopbackHost(host) {
			add(ex, template, VerdictHTTPLoopbackEndpoint, false,
				shapePrefix+":http-loopback")
			return
		}
		rel := "cross-origin"
		if sameHost {
			rel = "same-host"
		}
		shape := shapePrefix + ":http-" + rel
		switch spelling {
		case "protocol-relative":
			shape = shapePrefix + ":protocol-relative-http-" + rel
		case "relative":
			shape = shapePrefix + ":http-relative"
		}
		add(ex, template, VerdictHTTPEndpoint, true, shape)
	case "https":
		switch {
		case spelling == "relative":
			add(ex, template, VerdictSameOriginEndpoint, false,
				shapePrefix+":relative")
		case sameOrigin:
			shape := shapePrefix + ":https-same-origin"
			if spelling == "protocol-relative" {
				shape = shapePrefix + ":protocol-relative-same-origin"
			}
			add(ex, template, VerdictSameOriginEndpoint, false, shape)
		default:
			shape := shapePrefix + ":https-cross-origin"
			if spelling == "protocol-relative" {
				shape = shapePrefix + ":protocol-relative-cross-origin"
			}
			add(ex, template, VerdictCrossOriginEndpoint, false, shape)
		}
	default:
		add(ex, template, VerdictOtherSchemeEndpoint, false,
			shapePrefix+":other-scheme")
	}
}

// canonicalHost folds host spellings of one authority:
// case, trailing root dot, percent-escapes, IPv6 literal
// spellings and inet_aton IPv4 spellings. Distinct
// loopback hosts (localhost, 127.0.0.1, 127.0.0.2) are
// different origins and stay distinct.
func canonicalHost(host string) string {
	// At most one trailing root dot folds (wave15:
	// trimming before and after unescaping folded
	// "example.test.." onto "example.test").
	host = strings.ToLower(strings.TrimSpace(host))
	if decoded, err := url.PathUnescape(host); err == nil {
		host = strings.ToLower(decoded)
	}
	// IDNA-only fold (2026-12-28): fullwidth and unicode
	// full stops name the same host; a homograph host is
	// a different origin and must not fold to the Latin
	// host it imitates. Punycode labels decode so the
	// punycode and unicode spellings are one origin.
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3002 || r == 0xff0e || r == 0xff61:
			return '.'
		case isFormatRune(r):
			return -1
		}
		return r
	}, host)
	if strings.Contains(host, "xn--") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeLabel(label[4:]); ok {
					labels[i] = decoded
				}
			}
		}
		host = strings.Join(labels, ".")
	}
	host = strings.TrimSuffix(host, ".")
	// Loopback spellings are not one origin: localhost,
	// 127.0.0.1 and 127.0.0.2 stay distinct (only true
	// alternate spellings fold, via the IP rules below).
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if addr, ok := parseAton(host); ok {
		return net.IPv4(byte(addr>>24), byte(addr>>16),
			byte(addr>>8), byte(addr)).String()
	}
	return host
}

// isLoopbackHost reports whether a hostname (no port, no
// brackets) names loopback in any spelling browsers
// accept: localhost, *.localhost, 127/8 in dotted or
// inet_aton form, ::1 and IPv4-mapped loopback. A public
// name that merely resolves to loopback is not loopback
// here — offline, the name is all the recording proves.
func isLoopbackHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if decoded, err := url.PathUnescape(host); err == nil {
		host = strings.ToLower(decoded)
	}
	host = strings.TrimSuffix(host, ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	if addr, ok := parseAton(host); ok {
		return addr>>24 == 127
	}
	return false
}

// parseAton parses an inet_aton IPv4 spelling (127.1,
// 2130706433, 0x7f000001, 0177.0.0.1) to its 32-bit
// value.
func parseAton(host string) (uint32, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return 0, false
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return 0, false
		}
		base := 10
		digits := part
		switch {
		case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
			base, digits = 16, part[2:]
		case len(part) > 1 && part[0] == '0':
			base, digits = 8, part[1:]
		}
		v, err := strconv.ParseUint(digits, base, 64)
		if err != nil {
			return 0, false
		}
		vals[i] = v
	}
	for i := 0; i < len(vals)-1; i++ {
		if vals[i] > 255 {
			return 0, false
		}
	}
	last := vals[len(vals)-1]
	limit := uint64(1) << (8 * (4 - len(vals) + 1))
	if last >= limit {
		return 0, false
	}
	var addr uint32
	for i := 0; i < len(vals)-1; i++ {
		addr |= uint32(vals[i]) << (24 - 8*i)
	}
	addr |= uint32(last)
	return addr, true
}

func effectivePort(u *url.URL) string {
	return effectivePortOf(strings.ToLower(u.Scheme), u.Port())
}

// effectivePortOf folds a spelled port (leading zeros
// included) or the scheme default.
func effectivePortOf(scheme, port string) string {
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			return strconv.Itoa(n)
		}
		return port
	}
	switch scheme {
	case "https", "wss":
		return "443"
	case "http", "ws":
		return "80"
	}
	return ""
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	// Browsers treat backslash as a path separator in
	// special-scheme URLs; the recorded spelling must
	// template as the route it served (wave15).
	raw = perfReplacer1.
		Replace(strings.ReplaceAll(raw, "\\", "/"))
	raw = strings.Trim(raw,
		"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f"+
			"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b"+
			"\x1c\x1d\x1e\x1f ")
	if i := strings.Index(raw, "://"); i > 0 {
		raw = raw[:i+3] + decodeHostAuthority(raw[i+3:])
	} else if strings.HasPrefix(raw, "//") {
		raw = "//" + decodeHostAuthority(raw[2:])
	}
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
		parts = append(parts, displaySegment(seg))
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

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("\t", "", "\r", "", "\n", "")
