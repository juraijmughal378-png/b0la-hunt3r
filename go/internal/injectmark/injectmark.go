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
// kinds (quote, comment, union, tautology, stacked, ldap,
// operator, template-braces) are recorded by name only. Body text,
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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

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
// value-free: family/probe names and counts only. Every
// rendered field is scrubbed here too, so a hand-built
// entry carrying a secret-shaped method, template or
// identity cannot leak it through the sentence.
func (e Entry) Detail() string {
	method := displayMethod(normalizeMethod(e.Method))
	template := scrubTemplate(e.Template)
	identities := []string{}
	seenID := map[string]bool{}
	for _, id := range e.Identities {
		display := displayLabel(normalizeLabel(id))
		if !seenID[display] {
			seenID[display] = true
			identities = append(identities, display)
		}
	}
	if len(identities) == 0 {
		identities = []string{"(unlabelled)"}
	}
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		hits, strings.Join(identities, ", "),
		joinStatuses(cleanStatuses(e.Statuses)))
	families := scrubNames(e.Families)
	probes := scrubNames(e.Probes)
	switch e.Verdict {
	case VerdictProbeError:
		return fmt.Sprintf("%s %s answered injection-shaped input (%s) with a %s error signature (%s) — signal only: the pairing suggests the input reached an interpreter unsanitised; fix if confirmed: parameterised queries/prepared statements, operator allowlists, and generic error responses",
			method, template, strings.Join(probes, ", "), strings.Join(families, ", "), seen)
	case VerdictSoftError:
		return fmt.Sprintf("%s %s served a %s error signature inside a 2xx response (%s) — signal only: soft errors hide failures from monitoring and hand attackers an oracle; fix if confirmed: return a generic error with a proper status and log detail server-side only",
			method, template, strings.Join(families, ", "), seen)
	case VerdictOperatorAccepted:
		return fmt.Sprintf("%s %s accepted a NoSQL operator object (%s) in a served request body (%s) — signal only: operator injection can widen a query past its intended filter; fix if confirmed: validate body shapes against a schema and reject $-prefixed keys from clients",
			method, template, strings.Join(probes, ", "), seen)
	case VerdictProbeRefused:
		return fmt.Sprintf("%s %s refused injection-shaped input (%s) with no error signature (%s) — validation working, inventoried quiet",
			method, template, strings.Join(probes, ", "), seen)
	default:
		return fmt.Sprintf("%s %s injection-marker inventory entry (%s) — signal only, verdict unrecognised, no claim made",
			method, template, seen)
	}
}

// cleanStatuses dedupes and drops out-of-range statuses
// so a hand-built entry cannot inflate its Detail line.
func cleanStatuses(statuses []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, st := range statuses {
		if st >= 100 && st <= 599 && !seen[st] {
			seen[st] = true
			out = append(out, st)
		}
	}
	return out
}

// credentialPairLabel reports name=value / name:value
// labels whose name is a credential word.
func credentialPairLabel(label string) bool {
	for _, sep := range []string{"=", ":"} {
		if name, _, ok := strings.Cut(label, sep); ok &&
			credentialSegmentNames[strings.ToLower(name)] {
			return true
		}
	}
	return false
}

// scrubNames renders family/probe names safe to print: a
// secret-shaped, control-bearing or oversized name folds
// to {redacted}; ordinary shape names pass through.
func scrubNames(names []string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		cleaned := strings.Map(func(r rune) rune {
			if unicode.Is(unicode.Cf, r) || unicode.IsControl(r) {
				return -1
			}
			return foldLookalike(r)
		}, name)
		cleaned = strings.TrimSpace(cleaned)
		if cleaned == "" || containsSecretShape(cleaned) ||
			utf8.RuneCountInString(cleaned) > 64 {
			cleaned = "{redacted}"
		}
		out = append(out, cleaned)
	}
	return out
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
		"incorrect syntax near", "no such table", "no such column",
		"invalid object name", "conversion failed when converting",
		"sequelizedatabaseerror", "queryfailederror", "psqlexception",
		"sqlgrammarexception", "sqliteexception", "ora-018",
		"pls-00103", "db2 sql error", "sqlcode=-",
		"activerecord::statementinvalid", "pg::syntaxerror",
		"mysql2::error",
		// 2026-12-28: MySQL column errors.
		"unknown column", "column count doesn't match",
		"unterminated quoted string",
	}},
	{"nosql", []string{
		"mongoerror", "mongodb error", "cast to objectid",
		"e11000 duplicate key", "mongoservererror",
		"mongoparseerror", "mongooseerror", "bsontypeerror",
		"parsing_exception", "search_phase_execution_exception",
		"unknown operator",
	}},
	{"ldap", []string{
		"invalid dn syntax", "bad search filter",
		"ldap_search", "javax.naming.directory", "ldapexception",
		"invalidsearchfilter", "namingexception",
	}},
	{"xpath", []string{
		"invalid xpath", "xpath error", "unterminated xpath",
		"xmlxpatheval", "net.sf.saxon", "saxonapiexception",
		"xpathexception", "xpathsyntaxerror", "javax.xml.xpath",
	}},
	{"template", []string{
		"jinja2.exceptions", "templatesyntaxerror", "templateerror",
		"twig_error", `twig\error`, "freemarker.core", "velocity error",
		"handlebars exception", "mako.exceptions", "templatenotfound",
		"templateinputexception", "templateprocessingexception",
		"smartyexception", "mustacheexception",
		// 2026-12-28: Thymeleaf / Nunjucks phrasing.
		"error resolving template", "nunjucks render error",
		"liquid error",
	}},
	// 2026-12-28: XML parser / XXE refusal signatures.
	{"xml", []string{
		"org.xml.sax", "saxparseexception",
		"lxml.etree", "xmlsyntaxerror",
		"doctype is disallowed", "external entity",
		"expaterror", "not well-formed (invalid token)",
	}},
}

// probeShapes maps a probe kind to the request-side
// pattern that names it. Patterns run over the decoded
// URL plus request body.
var probeShapes = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"union", regexp.MustCompile(`(?i)\bunion[\s/*()]+(?:(?:all|distinct)[\s/*()]+)?select\b`)},
	{"tautology", regexp.MustCompile(`(?i)(?:('|")\s*(or|and)\s+('|"|\d)|\b(?:or|and)\s+\d{1,3}\s*=\s*\d{1,3}\b)`)},
	{"comment", regexp.MustCompile(`(?m)(--\s|/\*|#\s*$)`)},
	{"quote", regexp.MustCompile(`(?i)'\s*(or|and|union|--|;|=|#)`)},
	{"stacked", regexp.MustCompile(`(?i)['")\d]\s*;\s*(drop|delete|insert|update|select|union)\b`)},
	{"ldap", regexp.MustCompile(`\*\s*\)\s*\(|\)\s*\(\s*[|&]`)},
	{"template-braces", regexp.MustCompile("(\\{\\{|\\$\\{|#\\{|%\\{)\\s*[A-Za-z0-9_'\"(]|\\{%\\s*[A-Za-z]|<%[=#]?\\s*[A-Za-z0-9_]")},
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
	// Aggregation stages (2026-12-29 second pass):
	// $merge/$out write a collection, $lookup joins
	// one, $function runs server-side JS.
	"$merge": true, "$out": true, "$lookup": true,
	"$unionWith": true, "$function": true, "$accumulator": true,
	// Update operators (2026-12-29 third pass): a client
	// body accepted as an update document can rewrite
	// fields the endpoint never offered.
	"$set": true, "$unset": true, "$inc": true,
	"$push": true, "$pull": true, "$addToSet": true,
	"$rename": true, "$setOnInsert": true,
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
		origin     string
		identities map[string]string // full normalised label -> display form
		statuses   map[int]bool
		families   map[string]bool
		probes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, verdict string, loud bool, families, probes []string) {
		method := normalizeMethod(ex.Method)
		template := templateOf(ex.URL)
		// Origin scopes grouping: same path on two hosts
		// is different evidence and must not pool.
		origin := originKeyOf(ex.URL)
		key := strings.Join([]string{origin, method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: displayMethod(method), Verdict: verdict, Loud: loud},
				origin:     origin,
				identities: map[string]string{},
				statuses:   map[int]bool{},
				families:   map[string]bool{},
				probes:     map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		label := normalizeLabel(ex.IdentityLabel)
		g.identities[label] = displayLabel(label)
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

	type ranked struct {
		entry  Entry
		origin string
	}
	rankedOut := []ranked{}
	for _, g := range groups {
		displays := map[string]bool{}
		for _, display := range g.identities {
			displays[display] = true
		}
		g.entry.Identities = sortedKeys(displays)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Families = sortedKeys(g.families)
		g.entry.Probes = sortedKeys(g.probes)
		rankedOut = append(rankedOut, ranked{g.entry, g.origin})
	}
	sort.Slice(rankedOut, func(i, j int) bool {
		a, b := rankedOut[i].entry, rankedOut[j].entry
		if a.Loud != b.Loud {
			return a.Loud
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.Template != b.Template {
			return a.Template < b.Template
		}
		if a.Verdict != b.Verdict {
			return a.Verdict < b.Verdict
		}
		if rankedOut[i].origin != rankedOut[j].origin {
			return rankedOut[i].origin < rankedOut[j].origin
		}
		// Distinct full-form methods can share one display
		// form ({redacted}); tie-break on the rest of the
		// row so map order never decides.
		ta := strings.Join(a.Identities, ",") + joinStatuses(a.Statuses) +
			strings.Join(a.Families, ",") + strings.Join(a.Probes, ",")
		tb := strings.Join(b.Identities, ",") + joinStatuses(b.Statuses) +
			strings.Join(b.Families, ",") + strings.Join(b.Probes, ",")
		if ta != tb {
			return ta < tb
		}
		return a.Hits < b.Hits
	})
	out := make([]Entry, 0, len(rankedOut))
	for _, r := range rankedOut {
		out = append(out, r.entry)
	}
	return out
}

// originKeyOf scopes aggregation to one origin: scheme
// plus host with fullwidth/ideographic-dot folding only
// (a homoglyph host is a different host). Never rendered.
func originKeyOf(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return ""
	}
	host := strings.Map(func(r rune) rune {
		switch r {
		case '\u3002', '\uff0e', '\uff61':
			return '.'
		}
		if r >= '\uff01' && r <= '\uff5e' {
			return r - 0xfee0
		}
		return r
	}, parsed.Hostname())
	return strings.ToLower(parsed.Scheme) + "|" +
		strings.TrimRight(strings.ToLower(host), ".") + "|" + parsed.Port()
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
	trimmed := trimBOMSpace(body)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		// A JSON string value reaches the application
		// decoded: \u0027 is a quote probe, \/ a slash.
		body = decodeJSONEscapes(body)
	} else if strings.Contains(body, "=") {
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
// Every key occurrence counts, including one a duplicate
// key later overwrites — a first-wins server still saw
// the operator object. A malformed JSON body contributes
// nothing; a body cut by the scan bound contributes the
// operators inside the bound.
func operatorKeys(ex models.Exchange) []string {
	found := map[string]bool{}
	_, query := urlPathQuery(ex.URL)
	collectFormOperatorKeys(query, found)
	body := ex.RequestBody
	truncated := len(body) > maxBodyScan
	if truncated {
		body = body[:maxBodyScan]
	}
	trimmed := trimBOMSpace(body)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		collectFormOperatorKeys(body, found)
		return sortedKeys(found)
	}
	jsonFound := map[string]bool{}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	if err := collectJSONOperatorKeys(dec, 0, jsonFound); err != nil && !truncated {
		return sortedKeys(found)
	}
	if !truncated {
		// Trailing data after the document: not JSON a
		// server accepted as one body.
		if _, err := dec.Token(); err != io.EOF {
			return sortedKeys(found)
		}
	}
	for key := range jsonFound {
		found[key] = true
	}
	return sortedKeys(found)
}

// collectJSONOperatorKeys walks one JSON value from the
// token stream, recording operator keys at any depth.
func collectJSONOperatorKeys(dec *json.Decoder, depth int, found map[string]bool) error {
	if depth > 1000 {
		return fmt.Errorf("json nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			if key, ok := keyTok.(string); ok && operatorKeysSet[key] {
				found[key] = true
			}
			if err := collectJSONOperatorKeys(dec, depth+1, found); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := collectJSONOperatorKeys(dec, depth+1, found); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unexpected delimiter %v", delim)
	}
	_, err = dec.Token() // closing delimiter
	return err
}

// trimBOMSpace trims padding and BOMs in any order, so a
// body recorded as " \ufeff{...}" is still JSON-shaped.
func trimBOMSpace(s string) string {
	for {
		trimmed := strings.TrimSpace(strings.TrimPrefix(s, "\ufeff"))
		if trimmed == s {
			return s
		}
		s = trimmed
	}
}

var jsonUnicodeEscapeRe = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)

// signatureFamiliesIn names the error-signature families
// a response body carries. The scan is bounded, and the
// body is normalised the way a client reads it first:
// HTML entities (twice, for double-encoded text), JSON
// unicode/slash escapes and percent-escapes decode,
// lookalike/format characters fold, and whitespace runs
// collapse so a marker split across lines still matches.
// The short "bson" marker needs a word boundary so a
// surname like Gibson is not a MongoDB error.
func signatureFamiliesIn(body string) []string {
	if body == "" {
		return nil
	}
	if len(body) > maxBodyScan {
		body = body[:maxBodyScan]
	}
	decoded := decodeJSONEscapes(body)
	decoded = html.UnescapeString(html.UnescapeString(decoded))
	if unescaped, err := url.QueryUnescape(decoded); err == nil {
		decoded = unescaped
	}
	folded := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return -1
		}
		if unicode.IsControl(r) {
			return ' '
		}
		return foldLookalike(r)
	}, decoded)
	lowered := strings.ToLower(strings.Join(strings.Fields(folded), " "))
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

// decodeJSONEscapes decodes \uXXXX escapes and \/ the
// way a JSON parser reads a string value. A \u0000 stays
// literal: it is not text a signature hides behind.
func decodeJSONEscapes(s string) string {
	s = jsonUnicodeEscapeRe.ReplaceAllStringFunc(s, func(m string) string {
		var code int
		fmt.Sscanf(m[2:], "%04x", &code)
		if code == 0 {
			return m
		}
		return string(rune(code))
	})
	return strings.ReplaceAll(s, `\/`, "/")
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
// to {id} and folds token/secret-shaped segments. It
// works on the escaped path, decoding one segment at a
// time, so an encoded slash (%2F) inside a token does
// not split the token into two printable halves, and a
// matrix parameter (;jsessionid=…) never prints.
func templateOf(rawURL string) string {
	path := ""
	if parsed, err := url.Parse(rawURL); err == nil {
		path = parsed.EscapedPath()
	} else {
		// Percent-escaped host: keep the path, drop the rest.
		path, _ = urlPathQuery(rawURL)
	}
	raw := []string{}
	for _, seg := range strings.FieldsFunc(path, func(r rune) bool {
		return r == '/' || r == '\\'
	}) {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		// An encoded backslash (%5C) is a separator once
		// decoded, like a literal one; an encoded slash
		// (%2F) stays inside its segment. Either way a
		// token split into short chunks by encoded
		// separators stays one segment so displaySegment
		// can fold it joined (review 2026-12-29).
		decoded := decodePathRepeatedly(seg)
		if separatorJoinedToken(decoded) {
			raw = append(raw, decoded)
		} else {
			raw = append(raw, strings.Split(decoded, "\\")...)
		}
	}
	return renderSegments(raw)
}

// scrubTemplate renders a hand-built template through
// the same segment rules, so Detail cannot print what
// templateOf would have folded.
func scrubTemplate(template string) string {
	return renderSegments(strings.FieldsFunc(template, func(r rune) bool {
		return r == '/' || r == '\\'
	}))
}

// renderSegments folds decoded path segments into a
// template: dot segments resolve, ID shapes collapse,
// secret shapes redact, lookalikes fold to the plain
// route word.
func renderSegments(raw []string) string {
	segments := []string{}
	for _, seg := range raw {
		seg = cleanSegment(seg)
		switch seg {
		case "":
			continue
		case ".":
			continue
		case "..":
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		segments = append(segments, displaySegment(seg))
	}
	return "/" + strings.Join(segments, "/")
}

// cleanSegment folds lookalikes and drops format/control
// characters, so a bidi- or fullwidth-spelled route word
// aggregates with — and renders as — the plain spelling.
func cleanSegment(seg string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || unicode.IsControl(r) ||
			r == utf8.RuneError {
			return -1
		}
		return foldLookalike(r)
	}, seg)
}

// credentialSegmentNames are name=value / name:value
// segment names whose value is credential material
// however short it is.
var credentialSegmentNames = map[string]bool{
	"password": true, "passwd": true, "pwd": true,
	"passphrase": true, "passcode": true, "token": true,
	"secret": true, "api_key": true, "apikey": true,
	"access_token": true, "refresh_token": true,
	"client_secret": true, "private_key": true,
	"auth": true, "session": true, "cookie": true,
	"credential": true, "credentials": true,
	"user": true, "username": true, "root": true,
}

// separatorJoinedToken reports whether a segment
// carrying decoded separators (%2F/%5C) is one token
// value when the separators are removed: short chunks
// that each look like route words must not print a
// long token chunk by chunk.
func separatorJoinedToken(seg string) bool {
	if !strings.ContainsAny(seg, `/\`) {
		return false
	}
	joined := strings.NewReplacer("/", "", `\`, "").Replace(seg)
	return models.IsTokenPathSegment(joined) ||
		containsSecretShape(joined)
}

// displaySegment renders one cleaned segment safe to
// print as route structure.
func displaySegment(seg string) string {
	if separatorJoinedToken(seg) {
		return "{id}"
	}
	// name=value: a credential name or a secret-shaped
	// value never prints its value half.
	if i := strings.Index(seg, "="); i > 0 {
		name, value := seg[:i], seg[i+1:]
		if credentialSegmentNames[strings.ToLower(name)] ||
			containsSecretShape(value) {
			return name + "={redacted}"
		}
	}
	// name:value credential pairs fold whole; plain word
	// pairs (en:us) stay structure, and an ID with a
	// colon custom method keeps the action word.
	if i := strings.Index(seg, ":"); i > 0 {
		name, value := seg[:i], seg[i+1:]
		if isIDShaped(name) && isActionWord(value) {
			return "{id}:" + value
		}
		if credentialSegmentNames[strings.ToLower(name)] ||
			containsSecretShape(value) {
			return "{redacted}"
		}
	}
	if containsSecretShape(seg) {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			return "{id}"
		}
		return "{redacted}"
	}
	if isIDShaped(seg) {
		return "{id}"
	}
	if utf8.RuneCountInString(seg) > 128 {
		return "{redacted}"
	}
	return models.FoldPathSegment(seg)
}

// isActionWord reports whether a colon suffix is a plain
// custom-method word (cancel, reset) rather than a value.
func isActionWord(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			i > 0 && (r >= '0' && r <= '9' || r == '-' || r == '_')) {
			return false
		}
	}
	return true
}

func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) ||
		numericRe.MatchString(seg) || negativeNumericRe.MatchString(seg) ||
		numericExtRe.MatchString(seg) || prefixedIDRe.MatchString(seg)
}

var (
	uuidRe            = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe        = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe         = regexp.MustCompile(`^\d+$`)
	negativeNumericRe = regexp.MustCompile(`^-\d+$`)
	numericExtRe      = regexp.MustCompile(`^\d+\.[A-Za-z][A-Za-z0-9]*$`)
	prefixedIDRe      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*(?:[-_][A-Za-z0-9]+)*[-_]\d+$`)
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
// form/query keys: user[$ne], user.$ne, $where. Values
// never count. One malformed pair (note=100%) or a
// semicolon separator does not discard the well-formed
// pairs beside it: ParseQuery returns those with its
// error, and they are still what a server received.
func collectFormOperatorKeys(form string, found map[string]bool) {
	if form == "" {
		return
	}
	if len(form) > maxBodyScan {
		form = form[:maxBodyScan]
	}
	values, _ := url.ParseQuery(strings.ReplaceAll(form, ";", "&"))
	for key := range values {
		for _, segment := range strings.FieldsFunc(key, func(r rune) bool {
			return r == '[' || r == ']' || r == '.'
		}) {
			if operatorKeysSet[strings.TrimSpace(segment)] {
				found[strings.TrimSpace(segment)] = true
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

// normalizeLabel canonicalises an identity label for
// aggregation: lookalikes fold, format characters drop,
// padding collapses and case folds, so "Alice", the
// fullwidth spelling and a bidi-suffixed spelling are
// one identity. The display form is displayLabel's job.
func normalizeLabel(label string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return -1
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ' '
		}
		return foldLookalike(r)
	}, label)
	return strings.ToLower(strings.Join(strings.Fields(cleaned), " "))
}

// normalizeMethod canonicalises a recorded method the
// same way: padding and format characters drop and
// lookalikes fold, so a fullwidth POST aggregates with
// POST. GET2 stays distinct from GET.
func normalizeMethod(method string) string {
	var b strings.Builder
	for _, r := range method {
		if r == utf8.RuneError || unicode.IsSpace(r) ||
			unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(foldLookalike(r))
	}
	return strings.ToUpper(b.String())
}

// displayLabel renders a normalised label for output: a
// secret/email-shaped label redacts with a hash suffix
// so distinct labels stay distinct records, an oversized
// label caps with the same suffix, and an empty label is
// (unlabelled), never an empty identity.
func displayLabel(label string) string {
	if label == "" {
		return "(unlabelled)"
	}
	if strings.ContainsAny(label, "@,;") || containsSecretShape(label) ||
		credentialPairLabel(label) ||
		models.IsTokenPathSegment(label) {
		return "{redacted}~" + shortHash(label)
	}
	if utf8.RuneCountInString(label) > 128 {
		return capRunes(label, 128) + "~" + shortHash(label)
	}
	return label
}

// displayMethod renders a normalised method for output:
// a secret-shaped, oversized or non-method-shaped value
// redacts; real methods are short letter/digit/hyphen
// tokens (VERSION-CONTROL is the long end).
func displayMethod(method string) string {
	if method == "" {
		return ""
	}
	if containsSecretShape(method) ||
		models.IsTokenPathSegment(method) ||
		utf8.RuneCountInString(method) > 16 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%x", sum[:4])
}

func capRunes(s string, cap int) string {
	if utf8.RuneCountInString(s) <= cap {
		return s
	}
	return string([]rune(s)[:cap]) + "…"
}

// foldLookalike folds fullwidth ASCII and Cyrillic/Greek
// lookalike letters to the Latin letter they imitate.
func foldLookalike(r rune) rune {
	if r >= '！' && r <= '～' {
		return r - 0xFEE0
	}
	if folded, ok := lookalikes[r]; ok {
		return folded
	}
	return foldExtraRune(r)
}

var lookalikes = map[rune]rune{
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
	'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p',
	'с': 'c', 'х': 'x', 'у': 'y', 'к': 'k', 'і': 'i',
	'ѕ': 's', 'ј': 'j', 'һ': 'h',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I',
	'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P',
	'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z', 'α': 'a', 'ε': 'e',
	'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'χ': 'x', 'ω': 'w',
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled. The bare-letter
// prefixes (AKIA/ASIA/AIza key IDs) only count at key
// length, so asia-pacific stays a route word.
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin", "whsec_",
	"hf_", "npm_", "pypi-", "xoxe-", "glpat-", "dop_v1_",
	"shpat_",
}

func hasSecretPrefix(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.HasPrefix(lowered, prefix) {
			return true
		}
	}
	if len(s) >= 16 {
		for _, prefix := range []string{"akia", "asia", "aiza"} {
			if strings.HasPrefix(lowered, prefix) {
				return true
			}
		}
	}
	return false
}

// containsSecretShape reports whether a credential shape
// appears anywhere in s, not only as the whole string: a
// secret glued to a label, method or segment
// ("alice sk-live-…", "alice-sk-live-…") is still the
// secret. Fields are judged token-shaped individually,
// and the known credential prefixes count as substrings.
func containsSecretShape(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, prefix := range []string{"akia", "asia", "aiza"} {
		for i := strings.Index(lowered, prefix); i >= 0; {
			rest := s[i+len(prefix):]
			run := 0
			for run < len(rest) && isAlnumByte(rest[run]) {
				run++
			}
			if len(prefix)+run >= 16 {
				return true
			}
			next := strings.Index(lowered[i+1:], prefix)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`/:\\|,;{}`, r)
	}) {
		if hasSecretPrefix(field) || models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func isAlnumByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9'
}
