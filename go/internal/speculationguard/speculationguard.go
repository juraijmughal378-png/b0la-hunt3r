// Package speculationguard inventories speculation-rules
// shapes in recorded HTML: the prerender and prefetch
// targets a <script type="speculationrules"> declares.
// No other module reads speculation rules; unlike a
// passive hint, prerender actually loads and executes
// the target page, scripts included, before any click.
//
// Why it matters: a cross-origin prerender executes
// another origin's page in the background (browsers
// gate it behind that origin's opt-in, so its presence
// is a deliberate trust decision worth surfacing), an
// http target prerenders or prefetches over plaintext
// where a network attacker controls the bytes, and
// even a same-origin prefetch list reveals which pages
// the site expects next. Eagerness is recorded because
// "immediate" fires without any user signal at all.
//
// Verdicts (one judgement per target, loud wins):
//   - speculationguard_http_target (loud): prerender or
//     prefetch target resolves to http, including
//     relative targets on an http page.
//   - speculationguard_cross_origin_prerender (loud):
//     https cross-origin prerender target.
//   - speculationguard_cross_origin_prefetch (quiet):
//     https cross-origin prefetch target — request and
//     timing leak, no execution.
//   - speculationguard_same_origin_target (quiet):
//     relative or https same-origin prerender/prefetch
//     target — the expected shape.
//   - speculationguard_document_rules (quiet): a
//     source:"document" rule, whose targets are chosen
//     by selector at runtime and cannot be inventoried
//     offline; the rule's existence is the signal.
//   - speculationguard_malformed (quiet): unparseable
//     JSON, a non-string URL, or a non-http(s) scheme.
//
// Shapes carry kind:form:relation[:eagerness]
// categories only — URLs, hosts and selectors are never
// recorded. Signals, not findings: browsers may decline
// a prerender (no opt-in, data-saver, memory pressure),
// which the recording cannot show.
package speculationguard

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictHTTPTarget           = "speculationguard_http_target"
	VerdictCrossOriginPrerender = "speculationguard_cross_origin_prerender"
	VerdictCrossOriginPrefetch  = "speculationguard_cross_origin_prefetch"
	VerdictSameOriginTarget     = "speculationguard_same_origin_target"
	VerdictDocumentRules        = "speculationguard_document_rules"
	VerdictMalformed            = "speculationguard_malformed"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated speculationguard signal.
// Shapes carries "prerender:https:cross-origin:eager"
// style categories only — never URLs or selectors.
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
	case VerdictHTTPTarget:
		return fmt.Sprintf("%s %s carries speculation rules (%s) targeting plain http — the browser loads attacker-controllable bytes before any click; %d hit(s), identities %s, statuses %v — signal only: the browser may decline; fix if confirmed: speculate only over https",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginPrerender:
		return fmt.Sprintf("%s %s carries speculation rules (%s) prerendering a cross-origin page — another origin's scripts execute in the background; %d hit(s), identities %s, statuses %v — signal only: cross-origin prerender needs that origin's opt-in; fix if confirmed: prerender same-origin pages only",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginPrefetch:
		return fmt.Sprintf("%s %s carries speculation rules (%s) prefetching cross-origin targets — request and timing leak to another origin; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictDocumentRules:
		return fmt.Sprintf("%s %s carries document-source speculation rules (%s) — targets are picked by selector at runtime and cannot be inventoried offline; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictMalformed:
		return fmt.Sprintf("%s %s carries malformed speculation rules (%s) — browsers ignore them; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries speculation rules (%s) with same-origin targets — the expected shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// eagernessOf returns the eagerness category, or "" for
// a missing/unrecognised value (never the raw string).
func eagernessOf(raw string) string {
	// Exact enum match: "IMMEDIATE" or " eager " invalidates
	// the rule in a browser, it does not mean eager.
	switch raw {
	case "immediate", "eager", "moderate", "conservative":
		return raw
	}
	return ""
}

// Analyze inventories speculation-rules target shapes in
// served HTML responses, loud first, then method,
// template and verdict.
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
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !strings.Contains(strings.ToLower(body), "<script") {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		scanTags(body, func(tag htmlTag) {
			if tag.name != "script" {
				return
			}
			typ, ok := tag.attrs["type"]
			// Script type string: ASCII whitespace stripped,
			// ASCII case-insensitive match. NBSP is not stripped.
			if !ok || !strings.EqualFold(
				strings.Trim(typ, " \t\n\f\r"), "speculationrules") {
				return
			}
			judgeRules(tag.content, page, func(verdict string, loud bool, shape string) {
				add(ex, template, verdict, loud, shape)
			})
		})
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

// judgeRules parses one speculation-rules JSON document
// the way the HTML Standard does (7.6.1.2): parsing is
// conservative and per-rule — an invalid rule is discarded
// as malformed without discarding its siblings, and only
// a malformed top level discards the whole set.
func judgeRules(content string, page *url.URL,
	add func(verdict string, loud bool, shape string)) {
	trimmed := strings.TrimSpace(content)
	var top map[string]json.RawMessage
	if !strings.HasPrefix(trimmed, "{") ||
		json.Unmarshal([]byte(trimmed), &top) != nil {
		add(VerdictMalformed, false, "speculationrules:malformed-json")
		return
	}
	if raw, ok := top["tag"]; ok && !validRuleTag(raw) {
		add(VerdictMalformed, false, "speculationrules:malformed-json")
		return
	}
	for _, kind := range []struct{ key, name string }{
		{"prerender", "prerender"},
		{"prefetch", "prefetch"},
		{"prefetch_with_subresources", "prefetch-subresources"},
	} {
		raw, ok := top[kind.key]
		if !ok {
			continue
		}
		var rules []json.RawMessage
		if json.Unmarshal(raw, &rules) != nil {
			add(VerdictMalformed, false, kind.name+":malformed-rules")
			continue
		}
		for _, rawRule := range rules {
			judgeRule(kind.name, rawRule, page, add)
		}
	}
}

var ruleKeys = map[string]bool{
	"source": true, "urls": true, "where": true,
	"relative_to": true, "eagerness": true,
	"referrer_policy": true, "tag": true, "requires": true,
	"expects_no_vary_search": true, "target_hint": true,
}

func judgeRule(kind string, rawRule json.RawMessage, page *url.URL,
	add func(verdict string, loud bool, shape string)) {
	invalid := func() {
		add(VerdictMalformed, false, kind+":invalid-rule")
	}
	var rule map[string]json.RawMessage
	if !strings.HasPrefix(strings.TrimSpace(string(rawRule)), "{") ||
		json.Unmarshal(rawRule, &rule) != nil {
		invalid()
		return
	}
	for key := range rule {
		if !ruleKeys[key] {
			invalid()
			return
		}
	}
	// Source: exact "list"/"document", or inferred from
	// urls xor where.
	source := ""
	if raw, ok := rule["source"]; ok {
		if !jsonString(raw, &source) ||
			(source != "list" && source != "document") {
			invalid()
			return
		}
	} else {
		_, hasURLs := rule["urls"]
		_, hasWhere := rule["where"]
		switch {
		case hasURLs && !hasWhere:
			source = "list"
		case hasWhere && !hasURLs:
			source = "document"
		default:
			invalid()
			return
		}
	}
	suffix := ""
	if raw, ok := rule["eagerness"]; ok {
		var eagerness string
		if !jsonString(raw, &eagerness) || eagernessOf(eagerness) == "" {
			invalid()
			return
		}
		suffix = ":" + eagerness
	}
	if !validRuleExtras(rule) {
		invalid()
		return
	}
	if source == "document" {
		if _, has := rule["urls"]; has {
			invalid()
			return
		}
		if _, has := rule["relative_to"]; has {
			invalid()
			return
		}
		if raw, has := rule["where"]; has && !validPredicate(raw, 0) {
			invalid()
			return
		}
		add(VerdictDocumentRules, false, kind+":document"+suffix)
		return
	}
	// List source.
	if _, has := rule["where"]; has {
		invalid()
		return
	}
	if raw, has := rule["relative_to"]; has {
		var rel string
		if !jsonString(raw, &rel) || (rel != "ruleset" && rel != "document") {
			invalid()
			return
		}
	}
	rawURLs, has := rule["urls"]
	var urls []json.RawMessage
	if !has || json.Unmarshal(rawURLs, &urls) != nil {
		invalid()
		return
	}
	values := make([]string, 0, len(urls))
	for _, raw := range urls {
		var value string
		if !jsonString(raw, &value) {
			// One non-string URL discards the whole rule.
			add(VerdictMalformed, false, kind+":non-string-url")
			return
		}
		values = append(values, value)
	}
	for _, value := range values {
		t := classifyTarget(page, value)
		shape := kind + ":" + t.Form + ":" + t.Relation + suffix
		switch {
		case t.Relation == "opaque" || t.Relation == "malformed":
			add(VerdictMalformed, false, shape)
		case t.Scheme == "http":
			add(VerdictHTTPTarget, true, shape)
		case t.Relation == "cross-origin" && kind == "prerender":
			add(VerdictCrossOriginPrerender, true, shape)
		case t.Relation == "cross-origin":
			add(VerdictCrossOriginPrefetch, false, shape)
		default:
			add(VerdictSameOriginTarget, false, shape)
		}
	}
}

// validRuleExtras checks the optional fields whose
// invalid values discard the rule: referrer_policy, tag,
// requires and expects_no_vary_search.
func validRuleExtras(rule map[string]json.RawMessage) bool {
	if raw, ok := rule["referrer_policy"]; ok {
		var policy string
		if !jsonString(raw, &policy) || !validReferrerPolicy(policy) {
			return false
		}
	}
	if raw, ok := rule["tag"]; ok && !validRuleTag(raw) {
		return false
	}
	if raw, ok := rule["requires"]; ok {
		var reqs []json.RawMessage
		if json.Unmarshal(raw, &reqs) != nil {
			return false
		}
		for _, r := range reqs {
			var req string
			if !jsonString(r, &req) ||
				req != "anonymous-client-ip-when-cross-origin" {
				return false
			}
		}
	}
	if raw, ok := rule["expects_no_vary_search"]; ok {
		var hint string
		if !jsonString(raw, &hint) {
			return false
		}
	}
	return true
}

func validReferrerPolicy(policy string) bool {
	switch policy {
	case "", "no-referrer", "no-referrer-when-downgrade",
		"same-origin", "origin", "strict-origin",
		"origin-when-cross-origin",
		"strict-origin-when-cross-origin", "unsafe-url":
		return true
	}
	return false
}

// validRuleTag: null, or an ASCII printable string.
func validRuleTag(raw json.RawMessage) bool {
	if strings.TrimSpace(string(raw)) == "null" {
		return true
	}
	var tag string
	if !jsonString(raw, &tag) {
		return false
	}
	for i := 0; i < len(tag); i++ {
		if tag[i] < 0x20 || tag[i] > 0x7e {
			return false
		}
	}
	return true
}

// validPredicate shallowly validates a document-rule
// predicate: exactly one predicate key, and/or clause
// lists, not a nested predicate, href/selector string
// lists. Selector syntax itself is not judged, and
// selectors are never recorded.
func validPredicate(raw json.RawMessage, depth int) bool {
	if depth > 32 {
		return false
	}
	var pred map[string]json.RawMessage
	if !strings.HasPrefix(strings.TrimSpace(string(raw)), "{") ||
		json.Unmarshal(raw, &pred) != nil {
		return false
	}
	found := ""
	for key := range pred {
		switch key {
		case "and", "or", "not", "href_matches", "selector_matches":
			if found != "" {
				return false
			}
			found = key
		case "relative_to":
			// Only meaningful with href_matches; checked below.
		default:
			return false
		}
	}
	if found == "" {
		return false
	}
	if rawRel, has := pred["relative_to"]; has {
		if found != "href_matches" {
			return false
		}
		var rel string
		if !jsonString(rawRel, &rel) || (rel != "ruleset" && rel != "document") {
			return false
		}
	}
	switch found {
	case "and", "or":
		if len(pred) != 1 {
			return false
		}
		var clauses []json.RawMessage
		if json.Unmarshal(pred[found], &clauses) != nil {
			return false
		}
		for _, clause := range clauses {
			if !validPredicate(clause, depth+1) {
				return false
			}
		}
		return true
	case "not":
		if len(pred) != 1 {
			return false
		}
		return validPredicate(pred["not"], depth+1)
	default: // href_matches, selector_matches
		var single string
		if jsonString(pred[found], &single) {
			return single != ""
		}
		var list []json.RawMessage
		if json.Unmarshal(pred[found], &list) != nil || len(list) == 0 {
			return false
		}
		for _, item := range list {
			var s string
			if !jsonString(item, &s) || s == "" {
				return false
			}
		}
		return true
	}
}

// jsonString decodes raw only if it is a quoted JSON
// string (null and numbers are not strings here).
func jsonString(raw json.RawMessage, out *string) bool {
	if !strings.HasPrefix(strings.TrimSpace(string(raw)), "\"") {
		return false
	}
	return json.Unmarshal(raw, out) == nil
}

// target is the category-only classification of one
// referenced URL. Host is kept for internal comparison
// only (for example matching a preconnect hint) and is
// never recorded in a shape or detail.
type target struct {
	Form     string // relative, protocol-relative, http, https, data, blob, other-scheme, malformed
	Scheme   string // resolved scheme for http/https forms, else the literal scheme
	Relation string // same-origin, cross-origin, opaque, malformed
	Host     string
}

var schemeRe = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9+.-]*):`)

// classifyTarget categorises raw against the page origin
// without retaining the URL itself in any output.
func classifyTarget(page *url.URL, raw string) target {
	raw = cleanURLRef(raw)
	if raw == "" {
		return target{Form: "malformed", Relation: "malformed"}
	}
	if m := schemeRe.FindStringSubmatch(raw); m != nil {
		scheme := strings.ToLower(m[1])
		if scheme != "http" && scheme != "https" {
			form := "other-scheme"
			if scheme == "data" || scheme == "blob" {
				form = scheme
			}
			return target{Form: form, Scheme: scheme, Relation: "opaque"}
		}
		ref, err := url.Parse(raw)
		if err != nil || ref.Host == "" {
			return target{Form: "malformed", Scheme: scheme, Relation: "malformed"}
		}
		return target{Form: scheme, Scheme: scheme,
			Relation: originRelation(page, ref), Host: ref.Host}
	}
	ref, err := url.Parse(raw)
	if err != nil {
		return target{Form: "malformed", Relation: "malformed"}
	}
	if ref.Host != "" {
		// Protocol-relative inherits the page scheme.
		resolved := *ref
		resolved.Scheme = strings.ToLower(page.Scheme)
		return target{Form: "protocol-relative",
			Scheme:   strings.ToLower(page.Scheme),
			Relation: originRelation(page, &resolved), Host: ref.Host}
	}
	return target{Form: "relative",
		Scheme:   strings.ToLower(page.Scheme),
		Relation: "same-origin", Host: page.Host}
}

// originRelation classifies ref against page. A scheme
// change is a different origin, and default ports are
// equivalent to no port (https://h == https://h:443).
func originRelation(page, ref *url.URL) string {
	if ref.Host == "" {
		return "same-origin"
	}
	if strings.EqualFold(page.Scheme, ref.Scheme) &&
		canonicalHostname(page.Hostname()) == canonicalHostname(ref.Hostname()) &&
		effectivePort(page) == effectivePort(ref) {
		return "same-origin"
	}
	return "cross-origin"
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			return strconv.Itoa(n)
		}
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// attrValue returns the value of attribute name in a tag,
// quoted or unquoted. The boolean reports presence, so an
// empty value is distinguishable from a missing attribute.
// Exact names, first duplicate wins, values entity-decoded:
// a lookalike inside a quoted title value is inert.
func attrValue(tag, name string) (string, bool) {
	attrs := tagAttrs(tag)
	v, ok := attrs[strings.ToLower(name)]
	return v, ok
}

// hasAttr reports whether a boolean-style attribute is
// present at all (for example crossorigin with no value).
func hasAttr(tag, name string) bool {
	_, ok := attrValue(tag, name)
	return ok
}

// tagAttrs parses a "<name attr=...>" string (or a bare
// attribute list) into the exact attribute map.
func tagAttrs(tag string) map[string]string {
	i := 0
	if strings.HasPrefix(tag, "<") {
		i = 1
		for i < len(tag) && (isASCIIAlnum(tag[i]) || tag[i] == '-') {
			i++
		}
	}
	attrs, _ := parseTagAttrs(tag+">", i)
	if attrs == nil {
		return map[string]string{}
	}
	return attrs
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
