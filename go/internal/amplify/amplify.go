// Package amplify is the request-amplification inventory
// over recorded traffic: how many operations one HTTP
// request was allowed to carry.
//
// Rate limiters, WAFs and lockout counters overwhelmingly
// count HTTP requests. GraphQL does not have to: one
// request can carry an array of operations (batching), or
// one operation can execute the same field many times
// under different aliases (a1: verifyOtp(...), a2:
// verifyOtp(...), ...). The canonical abuse is the OTP /
// login alias brute force — hundreds of code guesses in a
// single POST, each guess a separate resolver execution,
// while a per-request limiter sees one request and a
// per-IP counter increments once. The REST cousin is the
// JSON-array operation pack: one mutating call whose body
// is an array of sub-operations, again many writes behind
// one counted request. OWASP API4:2023 (Unrestricted
// Resource Consumption) names "operations per request" as
// a limit that must exist; this module inventories
// whether the recordings show one.
//
// This module measures, per served (2xx) exchange, the
// operations packed into that one HTTP request, and
// reports per (method, template, verdict):
//   - amplify_sensitive_alias: one sensitive field
//     (login / signin / otp / verify / token / password /
//     reset / auth / code / pin / mfa / 2fa, substring
//     match on the field name) was aliased 3+ times in a
//     single served request. Loud: that is the alias
//     brute-force shape, whatever the guesses were.
//   - amplify_large_batch: a GraphQL array batch of 10+
//     operations was served. Loud.
//   - amplify_many_aliases: 10+ aliases in one served
//     request (summed across a batch's operations).
//     Loud.
//   - amplify_rest_array_pack: a non-GraphQL JSON array
//     body with 10+ object elements was served on a
//     mutating method (POST/PUT/PATCH). Loud.
//   - amplify_batch_served: a GraphQL batch of 2–9 was
//     served — batching is enabled at all. Quiet.
//   - amplify_aliases_served: 1–9 aliases were served.
//     Quiet.
//
// Quiet verdicts are emitted only when no loud verdict
// exists for the same (method, template): once the loud
// shape is on record, the quiet one adds nothing.
//
// Only served successes (2xx) count: a refused batch or a
// rejected alias pack is evidence a cap works, and is
// not flagged. This module is purely about
// operations-per-request amplification; what the
// operations selected, and whether one identity received
// another's data, is the graphql package's inventory, not
// this one's — no verdict here duplicates theirs.
//
// A verdict is a signal, never a finding: batching and
// aliases are legitimate GraphQL features, a dashboard
// may honestly alias ten fields, and a bulk-import
// endpoint may honestly accept an array. Confirmation
// needs the operator to check the endpoint against the
// live limit policy (batch cap, alias cap, per-field
// execution counting in the limiter) and the Week 4
// oracle.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated. Query text,
// variables and body values are never recorded — only
// counts, the sensitive field NAME, templates,
// identities and statuses.
package amplify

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

// Verdicts emitted by Analyze, loud first.
const (
	VerdictSensitiveAlias = "amplify_sensitive_alias"
	VerdictLargeBatch     = "amplify_large_batch"
	VerdictManyAliases    = "amplify_many_aliases"
	VerdictRestArrayPack  = "amplify_rest_array_pack"
	VerdictBatchServed    = "amplify_batch_served"
	VerdictAliasesServed  = "amplify_aliases_served"
)

// Thresholds. Ten operations in one HTTP request is an
// order of magnitude past what a request-counting limiter
// priced in; three repeats of one sensitive field is
// past any honest UI shape (a form retries once, it does
// not alias the OTP check three ways in one call).
const (
	largeBatchSize    = 10
	manyAliases       = 10
	restPackSize      = 10
	sensitiveRepeats  = 3
	minBatchServed    = 2
	minAliasesServed  = 1
	amplificationUnit = "operations in one HTTP request"
)

// sensitiveFieldParts are the substrings that mark an
// aliased field name as sensitive. Substring matching is
// deliberate and overmatches (countryCode carries "code",
// shipping carries "pin") — this is an inventory signal,
// and a missed verifyOtp costs more than a listed
// countryCode.
var sensitiveFieldParts = []string{
	"login", "signin", "otp", "verify", "token",
	"password", "reset", "auth", "code", "pin",
	"mfa", "2fa",
}

// Entry is one amplification signal for one (method,
// template, verdict) triple. Maxima are the largest
// values seen in any single contributing exchange.
type Entry struct {
	Template            string
	Method              string
	Verdict             string
	Loud                bool
	MaxBatch            int    // largest GraphQL array batch served
	MaxAliases          int    // most aliases in one served request
	MaxSensitiveRepeats int    // most repeats of one sensitive field
	SensitiveField      string // that field's NAME only, never a value
	MaxRestPack         int    // largest REST array pack served
	Identities          []string
	Hits                int
	Statuses            []int
}

// Detail explains the entry in one sentence, value-free:
// counts and the sensitive field name only, never query
// text, variables or body values.
func (e Entry) Detail() string {
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictSensitiveAlias:
		field := e.SensitiveField
		if field == "" {
			field = "a sensitive field"
		} else {
			field = fmt.Sprintf("sensitive field %s", field)
		}
		return fmt.Sprintf("%s was aliased up to %d times in one served request (up to %d %s) — a limiter counting HTTP requests counts that once; cap aliases per operation and count sensitive-field executions in the limiter; %s",
			field, e.MaxSensitiveRepeats, e.MaxSensitiveRepeats, amplificationUnit, seen)
	case VerdictLargeBatch:
		return fmt.Sprintf("a GraphQL batch of up to %d operations was served in one HTTP request (up to %d %s) — cap the batch size and count operations, not requests, in the limiter; %s",
			e.MaxBatch, e.MaxBatch, amplificationUnit, seen)
	case VerdictManyAliases:
		return fmt.Sprintf("up to %d aliases were served in one HTTP request (up to %d %s) — cap aliases per operation and count field executions in the limiter; %s",
			e.MaxAliases, e.MaxAliases, amplificationUnit, seen)
	case VerdictRestArrayPack:
		return fmt.Sprintf("a JSON array pack of up to %d object operations was served on a mutating request (up to %d %s) — cap the array length and count sub-operations in the limiter; %s",
			e.MaxRestPack, e.MaxRestPack, amplificationUnit, seen)
	case VerdictBatchServed:
		return fmt.Sprintf("GraphQL batching is served: batches of up to %d operations in one HTTP request; %s",
			e.MaxBatch, seen)
	case VerdictAliasesServed:
		return fmt.Sprintf("GraphQL aliases are served: up to %d aliases in one HTTP request; %s",
			e.MaxAliases, seen)
	}
	return seen
}

func joinStatuses(statuses []int) string {
	parts := make([]string, len(statuses))
	for i, s := range statuses {
		parts[i] = strconv.Itoa(s)
	}
	return strings.Join(parts, ",")
}

// measure is the amplification measured in one exchange:
// what that single HTTP request packed.
type measure struct {
	batch            int
	batchDangerous   bool // batch carries a mutation or sensitive field
	aliases          int
	sensitiveRepeats int
	sensitiveField   string
	restPack         int
}

// Analyze inventories request amplification in exchanges.
func Analyze(exchanges []models.Exchange) []Entry {
	type key struct {
		method, template, verdict string
	}
	byKey := map[key]*Entry{}
	add := func(method, template, verdict string, loud bool, m measure, e models.Exchange) {
		k := key{method, template, verdict}
		en, ok := byKey[k]
		if !ok {
			en = &Entry{Template: template, Method: method, Verdict: verdict, Loud: loud}
			byKey[k] = en
		}
		en.Hits++
		if m.batch > en.MaxBatch {
			en.MaxBatch = m.batch
		}
		if m.aliases > en.MaxAliases {
			en.MaxAliases = m.aliases
		}
		if m.restPack > en.MaxRestPack {
			en.MaxRestPack = m.restPack
		}
		// The sensitive maximum names its field. Ties go
		// to the lexicographically smaller field name so
		// the result does not depend on exchange order.
		if m.sensitiveRepeats > en.MaxSensitiveRepeats ||
			(m.sensitiveRepeats == en.MaxSensitiveRepeats && m.sensitiveRepeats > 0 &&
				(en.SensitiveField == "" || m.sensitiveField < en.SensitiveField)) {
			en.MaxSensitiveRepeats = m.sensitiveRepeats
			en.SensitiveField = m.sensitiveField
		}
		if !contains(en.Identities, e.IdentityLabel) {
			en.Identities = append(en.Identities, e.IdentityLabel)
		}
		if !containsInt(en.Statuses, e.Status) {
			en.Statuses = append(en.Statuses, e.Status)
		}
	}

	for _, e := range exchanges {
		if e.Status < 200 || e.Status > 299 {
			continue
		}
		u, err := url.Parse(e.URL)
		if err != nil {
			continue
		}
		template := templateOf(e.URL)
		m := measureExchange(e, u)

		if m.sensitiveRepeats >= sensitiveRepeats {
			add(strings.ToUpper(e.Method), template, VerdictSensitiveAlias, true, m, e)
		}
		if m.batch >= largeBatchSize && m.batchDangerous {
			add(strings.ToUpper(e.Method), template, VerdictLargeBatch, true, m, e)
		} else if m.batch >= minBatchServed {
			// A large pure-query batch is quiet inventory
			// (panel review 2026-12-12): dashboard
			// data-loaders batch reads legitimately; the
			// count is recorded, loudness needs a
			// mutation or sensitive field in the pack.
			add(strings.ToUpper(e.Method), template, VerdictBatchServed, false, m, e)
		}
		if m.aliases >= manyAliases {
			add(strings.ToUpper(e.Method), template, VerdictManyAliases, true, m, e)
		} else if m.aliases >= minAliasesServed {
			add(strings.ToUpper(e.Method), template, VerdictAliasesServed, false, m, e)
		}
		if m.restPack >= restPackSize {
			add(strings.ToUpper(e.Method), template, VerdictRestArrayPack, true, m, e)
		}
	}

	// Quiet verdicts survive only where no loud verdict
	// exists for the same (method, template).
	loudAt := map[string]bool{}
	for _, en := range byKey {
		if en.Loud {
			loudAt[en.Method+"\x00"+en.Template] = true
		}
	}
	out := make([]Entry, 0, len(byKey))
	for _, en := range byKey {
		if !en.Loud && loudAt[en.Method+"\x00"+en.Template] {
			continue
		}
		sort.Strings(en.Identities)
		sort.Ints(en.Statuses)
		out = append(out, *en)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

// measureExchange packs one exchange into its measure:
// GraphQL batch size, alias total across every operation
// in the request, the most-repeated sensitive field, and
// the REST array-pack size. Malformed bodies and queries
// measure as zero, never as an error.
func measureExchange(e models.Exchange, u *url.URL) measure {
	var m measure
	type gqlOp struct{ query, opName string }
	var queries []gqlOp

	if body := strings.TrimSpace(e.RequestBody); body != "" {
		var parsed any
		if err := json.Unmarshal([]byte(body), &parsed); err == nil {
			switch v := parsed.(type) {
			case []any:
				if qs, ok := graphQLBatch(v); ok {
					m.batch = len(v)
					for _, q := range qs {
						queries = append(queries, gqlOp{q.query, q.opName})
					}
				} else if isMutating(e.Method) {
					m.restPack = countObjects(v)
				}
			case map[string]any:
				if q, ok := v["query"].(string); ok {
					opName, _ := v["operationName"].(string)
					queries = []gqlOp{{q, opName}}
				}
			}
		}
	}
	// GET ?query= is the bodyless GraphQL envelope. It is
	// read only when no body envelope supplied queries,
	// and only on GET: a query parameter riding on a POST
	// is not the operation the server executed.
	if len(queries) == 0 && strings.EqualFold(e.Method, "GET") {
		if q := u.Query().Get("query"); q != "" {
			queries = []gqlOp{{q, u.Query().Get("operationName")}}
		}
	}

	fieldCounts := map[string]int{}
	if m.batch > 0 {
		for _, q := range queries {
			if isMutationOperation(expandDocument(q.query, q.opName)) ||
				sensitiveFieldPresent(expandDocument(q.query, q.opName)) {
				m.batchDangerous = true
			}
		}
	}
	for _, q := range queries {
		total, counts := scanAliases(expandDocument(q.query, q.opName))
		m.aliases += total
		for field, n := range counts {
			fieldCounts[field] += n
		}
	}
	for field, n := range fieldCounts {
		if !isSensitiveField(field) {
			continue
		}
		if m.batch > 0 {
			m.batchDangerous = true
		}
		if n > m.sensitiveRepeats ||
			(n == m.sensitiveRepeats && (m.sensitiveField == "" || field < m.sensitiveField)) {
			m.sensitiveRepeats = n
			m.sensitiveField = field
		}
	}
	return m
}

// isMutationOperation reports whether a GraphQL document
// declares a mutation operation. Strings and comments are
// blanked first (same scanner hygiene as alias counting),
// so a field named "mutationCount" or a string containing
// the word does not count: the keyword must stand alone
// and be followed by a name, variable definitions or the
// selection set.
func isMutationOperation(query string) bool {
	clean := blankStringsAndComments(query)
	for i := 0; i+8 <= len(clean); i++ {
		if clean[i:i+8] != "mutation" {
			continue
		}
		if i > 0 && isIdentChar(clean[i-1]) {
			continue
		}
		if i+8 < len(clean) && isIdentChar(clean[i+8]) {
			continue // mutationCount, mutations: a field name
		}
		rest := strings.TrimSpace(clean[i+8:])
		if rest == "" {
			continue
		}
		c := rest[0]
		if c == '{' || c == '(' || c == '@' || isIdentStart(c) {
			return true
		}
	}
	return false
}

// graphQLBatch reports whether a JSON array is a GraphQL
// batch — every element an object carrying a "query"
// string — and returns the query strings. A mixed array
// is not a batch; it falls through to the REST-pack
// measure.
type gqlBatchOp struct{ query, opName string }

func graphQLBatch(arr []any) ([]gqlBatchOp, bool) {
	if len(arr) == 0 {
		return nil, false
	}
	queries := make([]gqlBatchOp, 0, len(arr))
	for _, el := range arr {
		obj, ok := el.(map[string]any)
		if !ok {
			return nil, false
		}
		q, ok := obj["query"].(string)
		if !ok {
			return nil, false
		}
		opName, _ := obj["operationName"].(string)
		queries = append(queries, gqlBatchOp{q, opName})
	}
	return queries, true
}

// countObjects counts the object elements of a JSON
// array: the sub-operations a REST pack carries. Scalar
// elements are data, not operations.
func countObjects(arr []any) int {
	n := 0
	for _, el := range arr {
		if _, ok := el.(map[string]any); ok {
			n++
		}
	}
	return n
}

func isMutating(method string) bool {
	switch strings.ToUpper(method) {
	case "POST", "PUT", "PATCH":
		return true
	}
	return false
}

func isSensitiveField(field string) bool {
	lower := strings.ToLower(field)
	for _, part := range sensitiveFieldParts {
		if strings.Contains(lower, part) {
			return true
		}
	}
	return false
}

// scanAliases counts alias definitions in one GraphQL
// document and tallies the aliased field names.
//
// It is a careful scanner, not a parser. String literals
// (regular and block) and comments are blanked first, so
// a colon inside "a: b" or # note: x is never read as
// syntax. The remaining text is walked tracking brace
// and parenthesis depth: an alias is an identifier
// followed by ':' and a field identifier while paren
// depth is 0 and brace depth is at least 1. Argument
// lists (field(arg: value), input objects, variable
// definitions, directive arguments) all sit inside
// parentheses, so their name: value pairs are never
// counted; selection sets sit inside braces, so real
// aliases are. Unbalanced or malformed input degrades
// to whatever aliases were well-formed before it.
func scanAliases(query string) (int, map[string]int) {
	clean := blankStringsAndComments(query)
	counts := map[string]int{}
	total := 0
	braceDepth, parenDepth := 0, 0
	i := 0
	for i < len(clean) {
		c := clean[i]
		switch {
		case c == '{':
			braceDepth++
			i++
		case c == '}':
			if braceDepth > 0 {
				braceDepth--
			}
			i++
		case c == '(':
			parenDepth++
			i++
		case c == ')':
			if parenDepth > 0 {
				parenDepth--
			}
			i++
		case isIdentStart(c):
			j := i + 1
			for j < len(clean) && isIdentChar(clean[j]) {
				j++
			}
			if parenDepth == 0 && braceDepth >= 1 {
				k := skipSpace(clean, j)
				if k < len(clean) && clean[k] == ':' {
					m := skipSpace(clean, k+1)
					if m < len(clean) && isIdentStart(clean[m]) {
						n := m + 1
						for n < len(clean) && isIdentChar(clean[n]) {
							n++
						}
						total++
						counts[clean[m:n]]++
						i = n
						continue
					}
				}
			}
			i = j
		default:
			i++
		}
	}
	return total, counts
}

// blankStringsAndComments replaces every string literal
// (regular "..." with backslash escapes, and block
// """...""" with \""" escapes) and every # comment with
// spaces, preserving newlines and length, so positions
// and depth structure survive but literal text cannot be
// read as syntax. An unterminated string or block string
// blanks to its line end / the end of input.
func blankStringsAndComments(s string) string {
	out := []byte(s)
	blank := func(from, to int) {
		for i := from; i < to && i < len(out); i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	i := 0
	for i < len(s) {
		switch {
		case s[i] == '#':
			j := i
			for j < len(s) && s[j] != '\n' {
				j++
			}
			blank(i, j)
			i = j
		case strings.HasPrefix(s[i:], `"""`):
			j := i + 3
			for j < len(s) {
				if strings.HasPrefix(s[j:], `\"""`) {
					j += 4
					continue
				}
				if strings.HasPrefix(s[j:], `"""`) {
					j += 3
					break
				}
				j++
			}
			// j cannot overshoot here: the closing and
			// escaped delimiters are matched whole, so
			// j lands at most on len(s). blank bounds
			// its range regardless.
			blank(i, j)
			i = j
		case s[i] == '"':
			j := i + 1
			for j < len(s) {
				if s[j] == '\\' {
					j += 2
					continue
				}
				if s[j] == '"' {
					j++
					break
				}
				if s[j] == '\n' {
					break
				}
				j++
			}
			if j > len(s) {
				j = len(s)
			}
			blank(i, j)
			i = j
		default:
			i++
		}
	}
	return string(out)
}

func skipSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentChar(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, so one entry
// covers every object of an endpoint. The query string
// (which may carry the whole GraphQL document) is never
// part of a template.
func templateOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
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

// isIDShaped reports whether a segment looks like an
// object identifier: a UUID, a 24-hex ObjectId, or a
// plain number. Token-shaped segments are not IDs.
func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg)
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func containsInt(list []int, want int) bool {
	for _, n := range list {
		if n == want {
			return true
		}
	}
	return false
}

// expandDocument returns the executed operation's text
// with fragment spreads expanded (each spread counts),
// unused fragments and non-selected operations dropped,
// and @skip(if:true)/@include(if:false) fields removed.
func expandDocument(query, opName string) string {
	clean := blankStringsAndComments(query)
	type def struct {
		kind, name, body string // body includes braces
	}
	defs := []def{}
	i := 0
	for i < len(clean) {
		// Find next definition header at top level.
		rest := clean[i:]
		trimmed := strings.TrimLeft(rest, " \t\r\n,")
		i += len(rest) - len(trimmed)
		if i >= len(clean) {
			break
		}
		if clean[i] == '{' {
			end := matchBrace(clean, i)
			defs = append(defs, def{"query", "", clean[i:end]})
			i = end
			continue
		}
		j := i
		for j < len(clean) && isIdentChar(clean[j]) {
			j++
		}
		keyword := clean[i:j]
		open := strings.Index(clean[j:], "{")
		if open < 0 {
			break
		}
		open += j
		end := matchBrace(clean, open)
		header := clean[j:open]
		name := ""
		for _, tok := range strings.FieldsFunc(header, func(r rune) bool {
			return !(r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
		}) {
			if tok != "on" {
				name = tok
				break
			}
		}
		defs = append(defs, def{keyword, name, clean[open:end]})
		i = end
	}
	fragments := map[string]string{}
	var ops []def
	for _, d := range defs {
		if d.kind == "fragment" {
			fragments[d.name] = d.body
		} else {
			ops = append(ops, d)
		}
	}
	if len(ops) == 0 {
		return ""
	}
	chosen := ops[0]
	for _, d := range ops {
		if opName != "" && d.name == opName {
			chosen = d
			break
		}
	}
	text := chosen.kind + " " + chosen.body
	for round := 0; round < 10; round++ {
		expanded := false
		for name, body := range fragments {
			spread := "..." + name
			for {
				idx := strings.Index(text, spread)
				if idx < 0 {
					break
				}
				// Word boundary after spread name.
				after := idx + len(spread)
				if after < len(text) && isIdentChar(text[after]) {
					break
				}
				inner := strings.TrimSpace(body[1 : len(body)-1])
				text = text[:idx] + " " + inner + " " + text[after:]
				expanded = true
			}
		}
		if !expanded {
			break
		}
	}
	return removeSkippedFields(text)
}

func matchBrace(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		if s[i] == '{' {
			depth++
		} else if s[i] == '}' {
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

var skippedFieldRe = regexp.MustCompile(
	`[A-Za-z_][A-Za-z0-9_]*\s*:\s*[A-Za-z_][A-Za-z0-9_]*\s*(\([^()]*\))?\s*@(?:skip\s*\(\s*if\s*:\s*true\s*\)|include\s*\(\s*if\s*:\s*false\s*\))(\s*\{[^{}]*\})?`)

func removeSkippedFields(text string) string {
	return skippedFieldRe.ReplaceAllString(text, " ")
}

// sensitiveFieldPresent reports whether any field name in
// the expanded document is sensitive, aliased or not.
func sensitiveFieldPresent(expanded string) bool {
	for i := 0; i < len(expanded); i++ {
		if !isIdentStart(expanded[i]) {
			continue
		}
		j := i + 1
		for j < len(expanded) && isIdentChar(expanded[j]) {
			j++
		}
		if isSensitiveField(expanded[i:j]) {
			return true
		}
		i = j - 1
	}
	return false
}
