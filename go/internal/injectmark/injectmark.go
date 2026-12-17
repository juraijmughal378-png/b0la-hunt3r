// Package injectmark is the injection-processing marker
// inventory over recorded traffic: did the server appear
// to process injection-shaped input unsafely?
//
// errorleak already inventories detail leaked in >=400
// error bodies. This module asks the distinct question
// and stays out of that territory:
//
//   - a database/template/LDAP/XPath error signature in a
//     2xx response (a "soft error" — the application
//     caught the failure and answered 200 with the
//     engine's complaint inside), or
//   - an error signature correlated with injection-shaped
//     input in the same exchange (a quote/comment/UNION
//     probe, template braces), whatever the status — the
//     pairing is the processing evidence, or
//   - a NoSQL operator object ($where, $ne, $gt, $regex,
//     $exists as JSON keys) accepted in a served request
//     body, the classic operator-injection shape.
//
// Probe shapes are deliberately narrow. A lone apostrophe
// is a name, not a probe: quote probes require a keyword,
// comment or tautology alongside. Template probes require
// {{ }} or ${ } carrying an identifier or arithmetic.
// Operator probes require the operator as a JSON key, not
// a substring of prose.
//
// Verdicts, per (method, template, verdict):
//   - injectmark_probe_error (loud): injection-shaped
//     input and an error signature in the response of the
//     same exchange.
//   - injectmark_soft_error (loud): error signature in a
//     2xx response with no probe observed in that
//     exchange.
//   - injectmark_operator_accepted (loud): NoSQL operator
//     object in a request body that was served 2xx.
//   - injectmark_probe_refused (quiet): injection-shaped
//     input refused 4xx with no error signature —
//     validation working, inventoried quiet.
//
// Families (sql, nosql, ldap, xpath, template) and probe
// kinds (quote, comment, union, tautology, operator,
// template-braces) are recorded by name only. Body text,
// signature text and probe values are never copied into
// the inventory, so the report cannot re-leak what it
// found. A flag is a signal, not a finding: a signature
// may come from a health page, a probe may be a
// legitimate search string. Confirmation is a live,
// authorised injection probe and the Week 4 oracle.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated.
package injectmark

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictProbeError       = "injectmark_probe_error"
	VerdictSoftError        = "injectmark_soft_error"
	VerdictOperatorAccepted = "injectmark_operator_accepted"
	VerdictProbeRefused     = "injectmark_probe_refused"
)

// Entry is one (method, template, verdict) inventory row.
// Families and Probes are shape names only.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Families   []string
	Probes     []string
}

// Detail explains the entry in one sentence. It is
// value-free: family/probe names and counts only.
func (e Entry) Detail() string {
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictProbeError:
		return fmt.Sprintf("%s %s answered injection-shaped input (%s) with a %s error signature (%s) — signal only: the pairing suggests the input reached an interpreter unsanitised; fix if confirmed: parameterised queries/prepared statements, operator allowlists, and generic error responses",
			e.Method, e.Template, strings.Join(e.Probes, ", "), strings.Join(e.Families, ", "), seen)
	case VerdictSoftError:
		return fmt.Sprintf("%s %s served a %s error signature inside a 2xx response (%s) — signal only: soft errors hide failures from monitoring and hand attackers an oracle; fix if confirmed: return a generic error with a proper status and log detail server-side only",
			e.Method, e.Template, strings.Join(e.Families, ", "), seen)
	case VerdictOperatorAccepted:
		return fmt.Sprintf("%s %s accepted a NoSQL operator object (%s) in a served request body (%s) — signal only: operator injection can widen a query past its intended filter; fix if confirmed: validate body shapes against a schema and reject $-prefixed keys from clients",
			e.Method, e.Template, strings.Join(e.Probes, ", "), seen)
	default:
		return fmt.Sprintf("%s %s refused injection-shaped input (%s) with no error signature (%s) — validation working, inventoried quiet",
			e.Method, e.Template, strings.Join(e.Probes, ", "), seen)
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, s := range statuses {
		parts = append(parts, fmt.Sprintf("%d", s))
	}
	return strings.Join(parts, ", ")
}

// signatureFamilies maps an error-signature family to the
// body markers that name it. Markers are matched
// case-insensitively; only the family name is recorded.
var signatureFamilies = []struct {
	family  string
	markers []string
}{
	{"sql", []string{
		"you have an error in your sql syntax",
		"mysql_fetch", "mysql_num_rows", "er_parse_error",
		"ora-009", "ora-017", "ora-065",
		"syntax error at or near", "invalid input syntax for",
		"sqlstate", "psql:", "postgresql query failed",
		"sqlite3.operationalerror", "sqlite error",
		"unclosed quotation mark", "microsoft ole db",
		"odbc sql server driver", "java.sql.sqlexception", "sql syntax",
	}},
	{"nosql", []string{
		"mongoerror", "mongodb error", "cast to objectid failed",
		"e11000 duplicate key",
	}},
	{"ldap", []string{
		"invalid dn syntax", "bad search filter",
		"ldap_search", "javax.naming.directory",
	}},
	{"xpath", []string{
		"invalid xpath", "xpath error", "unterminated xpath",
		"xmlxpatheval", "net.sf.saxon", "saxonapiexception",
	}},
	{"template", []string{
		"jinja2.exceptions", "templatesyntaxerror", "templateerror",
		"twig_error", "freemarker.core", "velocity error",
		"handlebars exception", "mako.exceptions",
	}},
}

// probeShapes maps a probe kind to the request-side
// pattern that names it. Patterns run over the decoded
// URL plus request body.
var probeShapes = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"union", regexp.MustCompile(`(?i)\bunion[\s/*()]+(all[\s/*()]+)?select\b`)},
	{"tautology", regexp.MustCompile(`(?i)('|")\s*(or|and)\s+('|"|\d)`)},
	{"comment", regexp.MustCompile(`(--\s|/\*|#\s*$)`)},
	{"quote", regexp.MustCompile(`(?i)'\s*(or|and|union|--|;|=|#)`)},
	{"stacked", regexp.MustCompile(`(?i)['")\d]\s*;\s*(drop|delete|insert|update|select|union)\b`)},
	{"template-braces", regexp.MustCompile(`(\{\{|\$\{|#\{)\s*[A-Za-z0-9_]`)},
}

// operatorKeysSet are NoSQL query operators that count
// when they appear as actual JSON keys.
var operatorKeysSet = map[string]bool{
	"$where": true, "$ne": true, "$gt": true, "$gte": true,
	"$lt": true, "$lte": true, "$regex": true, "$exists": true,
	"$in": true, "$nin": true, "$or": true, "$and": true,
	"$nor": true, "$not": true, "$expr": true, "$text": true,
	"$elemmatch": true, "$all": true, "$size": true, "$mod": true,
	"$type": true, "$eq": true,
}

// maxBodyScan bounds the request/response text scanned
// per exchange, like the other inventory modules.
const maxBodyScan = 256 * 1024

// Analyze inventories injection-processing markers in
// recorded traffic, loud verdicts first, then method,
// template and verdict for a stable order.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		families   map[string]bool
		probes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, verdict string, loud bool, families, probes []string) {
		method := normalizeMethod(ex.Method)
		template := templateOf(ex.URL)
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				families:   map[string]bool{},
				probes:     map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[normalizeLabel(ex.IdentityLabel)] = true
		g.statuses[ex.Status] = true
		for _, f := range families {
			g.families[f] = true
		}
		for _, p := range probes {
			g.probes[p] = true
		}
	}

	for _, ex := range exchanges {
		probes := probeKinds(ex)
		families := signatureFamiliesIn(ex.ResponseBody)
		served := ex.Status >= 200 && ex.Status < 300
		operators := operatorKeys(ex)

		loud := false
		switch {
		case len(probes) > 0 && len(families) > 0 && ex.Status >= 200 && ex.Status < 600:
			add(ex, VerdictProbeError, true, families, probes)
			loud = true
		case served && len(families) > 0:
			add(ex, VerdictSoftError, true, families, probes)
			loud = true
		}
		// An accepted operator object is its own signal; a
		// soft error in the same exchange does not hide it.
		if served && len(operators) > 0 {
			add(ex, VerdictOperatorAccepted, true, []string{"nosql"}, operators)
			loud = true
		}
		if !loud && len(probes) > 0 && ex.Status >= 400 && ex.Status < 500 {
			add(ex, VerdictProbeRefused, false, nil, probes)
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Families = sortedKeys(g.families)
		g.entry.Probes = sortedKeys(g.probes)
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

// probeKinds names the injection-shaped input kinds in
// the decoded URL and request body. The URL fragment
// never reaches a server and is dropped; percent-decoding
// runs to a fixed point (bounded) so a double-encoded
// probe a second decode exposes still counts, and a
// form-encoded body is decoded like the query.
func probeKinds(ex models.Exchange) []string {
	// Only path and query reach a server as input: probe
	// shapes in userinfo, host or fragment are not probes,
	// and "+" is a space only in the query, not the path.
	path, query := urlPathQuery(ex.URL)
	text := decodePathRepeatedly(path) + "\n" + decodeRepeatedly(query)
	body := ex.RequestBody
	if len(body) > maxBodyScan {
		body = body[:maxBodyScan]
	}
	trimmed := strings.TrimSpace(body)
	if strings.Contains(body, "=") && !strings.HasPrefix(trimmed, "{") &&
		!strings.HasPrefix(trimmed, "[") {
		body = decodeRepeatedly(body)
	}
	text += "\n" + body
	found := map[string]bool{}
	for _, shape := range probeShapes {
		if shape.re.MatchString(text) {
			found[shape.kind] = true
		}
	}
	return sortedKeys(found)
}

func decodePathRepeatedly(s string) string {
	for i := 0; i < 3; i++ {
		decoded, err := url.PathUnescape(s)
		if err != nil || decoded == s {
			return s
		}
		s = decoded
	}
	return s
}

// urlPathQuery splits a recorded URL into path and query,
// dropping scheme, userinfo, host and fragment even when
// the host carries percent-escapes Go's parser rejects.
func urlPathQuery(raw string) (string, string) {
	if i := strings.Index(raw, "#"); i >= 0 {
		raw = raw[:i]
	}
	if parsed, err := url.Parse(raw); err == nil {
		return parsed.Path, parsed.RawQuery
	}
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
		if j := strings.IndexAny(rest, "/?"); j >= 0 {
			rest = rest[j:]
		} else {
			return "", ""
		}
	}
	if i := strings.Index(rest, "?"); i >= 0 {
		return rest[:i], rest[i+1:]
	}
	return rest, ""
}

func decodeRepeatedly(s string) string {
	for i := 0; i < 3; i++ {
		decoded, err := url.QueryUnescape(s)
		if err != nil || decoded == s {
			return s
		}
		s = decoded
	}
	return s
}

// operatorKeys names the NoSQL operator keys present as
// actual JSON keys in a request body, as a JSON parser
// reads them (unicode-escaped keys decode; the same text
// inside a string value or prose is not a key), or as
// bracket keys in the query / a form-encoded body
// (user[$ne]= is the classic operator-injection shape).
// Operators are case-sensitive: $NE is not an operator.
func operatorKeys(ex models.Exchange) []string {
	found := map[string]bool{}
	_, query := urlPathQuery(ex.URL)
	collectFormOperatorKeys(query, found)
	body := ex.RequestBody
	if len(body) > maxBodyScan {
		body = body[:maxBodyScan]
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		collectFormOperatorKeys(body, found)
		return sortedKeys(found)
	}
	parsed, err := jsonx.Parse([]byte(trimmed))
	if err != nil {
		return sortedKeys(found)
	}
	var walk func(value any, depth int)
	walk = func(value any, depth int) {
		if depth > 64 {
			return
		}
		switch v := value.(type) {
		case *jsonx.Object:
			for _, key := range v.Keys {
				if operatorKeysSet[key] {
					found[key] = true
				}
				walk(v.Values[key], depth+1)
			}
		case []any:
			for _, item := range v {
				walk(item, depth+1)
			}
		}
	}
	walk(parsed, 0)
	return sortedKeys(found)
}

var jsonUnicodeEscapeRe = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)

// signatureFamiliesIn names the error-signature families
// a response body carries. The scan is bounded, HTML
// entities and JSON unicode escapes decode first (a
// client reading the body sees the decoded text), and
// the short "bson" marker needs a word boundary so a
// surname like Gibson is not a MongoDB error.
func signatureFamiliesIn(body string) []string {
	if body == "" {
		return nil
	}
	if len(body) > maxBodyScan {
		body = body[:maxBodyScan]
	}
	decoded := jsonUnicodeEscapeRe.ReplaceAllStringFunc(body, func(m string) string {
		var code int
		fmt.Sscanf(m[2:], "%04x", &code)
		if code == 0 {
			return m
		}
		return string(rune(code))
	})
	lowered := strings.ToLower(html.UnescapeString(decoded))
	found := map[string]bool{}
	for _, fam := range signatureFamilies {
		for _, marker := range fam.markers {
			if containsMarker(lowered, marker) {
				found[fam.family] = true
				break
			}
		}
	}
	if containsWord(lowered, "bson") {
		found["nosql"] = true
	}
	return sortedKeys(found)
}

// containsWord reports whether word occurs bounded by
// non-letter bytes (or the string ends).
func containsWord(s, word string) bool {
	for from := 0; ; {
		i := strings.Index(s[from:], word)
		if i < 0 {
			return false
		}
		i += from
		beforeOK := i == 0 || !isASCIILetter(s[i-1])
		after := i + len(word)
		afterOK := after >= len(s) || !isASCIILetter(s[after])
		if beforeOK && afterOK {
			return true
		}
		from = i + 1
	}
}

func isASCIILetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments.
func templateOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		// Percent-escaped host: keep the path, drop the rest.
		path, _ := urlPathQuery(rawURL)
		parsed = &url.URL{Path: path}
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg)
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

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
	for s := range m {
		out = append(out, s)
	}
	sort.Ints(out)
	return out
}

// collectFormOperatorKeys records operator segments of
// form/query keys: user[$ne], $where. Values never count.
func collectFormOperatorKeys(form string, found map[string]bool) {
	if form == "" || len(form) > maxBodyScan {
		if len(form) > maxBodyScan {
			form = form[:maxBodyScan]
		} else {
			return
		}
	}
	values, err := url.ParseQuery(form)
	if err != nil {
		return
	}
	for key := range values {
		for _, segment := range strings.FieldsFunc(key, func(r rune) bool {
			return r == '[' || r == ']'
		}) {
			if operatorKeysSet[segment] {
				found[segment] = true
			}
		}
	}
}

// containsMarker reports whether marker occurs without
// being embedded in a longer identifier/word: a letter,
// digit or underscore before it, or a letter after it,
// means a lookalike (notsqlstate, sqlstates,
// mytemplateerrorhandler). Digits after are allowed so
// prefix markers like ora-009 still match ORA-00942.
func containsMarker(s, marker string) bool {
	for from := 0; ; {
		i := strings.Index(s[from:], marker)
		if i < 0 {
			return false
		}
		i += from
		beforeOK := i == 0 || !(isASCIILetter(s[i-1]) ||
			s[i-1] >= '0' && s[i-1] <= '9' || s[i-1] == '_')
		after := i + len(marker)
		afterOK := after >= len(s) || !isASCIILetter(s[after])
		if beforeOK && afterOK {
			return true
		}
		from = i + 1
	}
}

func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, label)
	return strings.TrimSpace(label)
}

func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}
