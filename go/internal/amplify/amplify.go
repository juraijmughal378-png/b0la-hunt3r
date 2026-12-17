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
	"unicode"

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

// normalizeLabel folds an identity label to its first
// field, dropping zero-width/format characters and
// blanking controls, so padded spellings aggregate and
// no label can inject Detail lines.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if r >= 0x200b && r <= 0x200f || r == 0xfeff || r >= 0x202a && r <= 0x202e {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// normalizeMethod upper-cases a method and drops all
// whitespace/control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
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
		if identity := normalizeLabel(e.IdentityLabel); identity != "" &&
			!contains(en.Identities, identity) {
			en.Identities = append(en.Identities, identity)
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
		method := normalizeMethod(e.Method)

		if m.sensitiveRepeats >= sensitiveRepeats {
			add(method, template, VerdictSensitiveAlias, true, m, e)
		}
		if m.batch >= largeBatchSize && m.batchDangerous {
			add(method, template, VerdictLargeBatch, true, m, e)
		} else if m.batch >= minBatchServed {
			// A large pure-query batch is quiet inventory
			// (panel review 2026-12-12): dashboard
			// data-loaders batch reads legitimately; the
			// count is recorded, loudness needs a
			// mutation or sensitive field in the pack.
			add(method, template, VerdictBatchServed, false, m, e)
		}
		if m.aliases >= manyAliases {
			add(method, template, VerdictManyAliases, true, m, e)
		} else if m.aliases >= minAliasesServed {
			add(method, template, VerdictAliasesServed, false, m, e)
		}
		if m.restPack >= restPackSize {
			add(method, template, VerdictRestArrayPack, true, m, e)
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
	// groups holds one operation per entry; each entry
	// lists the duplicate-key variants of that operation's
	// envelope. Parsers disagree on first vs last
	// duplicate "query", so variants are judged
	// worst-first, never summed.
	var groups [][]gqlOp

	if body := strings.TrimSpace(e.RequestBody); body != "" {
		if dupGroups, batch, ok := dupEnvelopeOps(body); ok {
			groups = dupGroups
			m.batch = batch
		} else {
			var parsed any
			if err := json.Unmarshal([]byte(body), &parsed); err == nil {
				if arr, isArr := parsed.([]any); isArr && isMutating(e.Method) {
					m.restPack = countObjects(arr)
				}
			}
		}
	}
	// GET ?query= is the bodyless GraphQL envelope. It is
	// read only when no body envelope supplied queries,
	// and only on GET: a query parameter riding on a POST
	// is not the operation the server executed.
	if len(groups) == 0 && normalizeMethod(e.Method) == "GET" {
		// Some stacks also split pairs on ';', which
		// url.ParseQuery otherwise drops whole.
		values, _ := url.ParseQuery(strings.ReplaceAll(u.RawQuery, ";", "&"))
		if q := values.Get("query"); q != "" {
			groups = [][]gqlOp{{{q, values.Get("operationName")}}}
		}
	}

	fieldCounts := map[string]int{}
	for _, group := range groups {
		// Judge duplicate variants worst-first: the
		// variant with the most sensitive repeats (then
		// most aliases) is the operation measured.
		bestAliases := -1
		bestSensitive := -1
		var bestCounts map[string]int
		for _, q := range group {
			expanded := expandDocument(q.query, q.opName)
			if m.batch > 0 && (isMutationOperation(expanded) ||
				sensitiveFieldPresent(expanded)) {
				m.batchDangerous = true
			}
			total, counts := scanAliases(expanded)
			sensitive := 0
			for field, n := range counts {
				if isSensitiveField(field) && n > sensitive {
					sensitive = n
				}
			}
			if sensitive > bestSensitive ||
				(sensitive == bestSensitive && total > bestAliases) {
				bestSensitive, bestAliases, bestCounts = sensitive, total, counts
			}
		}
		if bestAliases > 0 {
			m.aliases += bestAliases
		}
		for field, n := range bestCounts {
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

// dupEnvelopeOps extracts GraphQL operations from a JSON
// envelope body, preserving duplicate "query" and
// "operationName" keys as variants of one operation.
// batch is the array length for a batch envelope, else
// 0. ok is false when the body is not a GraphQL
// envelope (a mixed array falls through to the REST-pack
// measure).
type gqlOp struct{ query, opName string }

func dupEnvelopeOps(body string) ([][]gqlOp, int, bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return nil, 0, false
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim || (delim != '{' && delim != '[') {
		return nil, 0, false
	}
	// parseObject reads one envelope object (its opening
	// brace already consumed when first is true).
	parseObject := func() ([]gqlOp, bool) {
		var queries, opNames []string
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, false
			}
			key, _ := keyTok.(string)
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return nil, false
			}
			var str string
			if json.Unmarshal(raw, &str) != nil {
				continue
			}
			switch key {
			case "query":
				queries = append(queries, str)
			case "operationName":
				opNames = append(opNames, str)
			}
		}
		if _, err := dec.Token(); err != nil { // closing brace
			return nil, false
		}
		if len(queries) == 0 {
			return nil, false
		}
		if len(opNames) == 0 {
			opNames = []string{""}
		}
		variants := []gqlOp{}
		for _, q := range queries {
			for _, op := range opNames {
				variants = append(variants, gqlOp{q, op})
			}
		}
		return variants, true
	}
	var groups [][]gqlOp
	batch := 0
	if delim == '{' {
		variants, ok := parseObject()
		if !ok {
			return nil, 0, false
		}
		groups = [][]gqlOp{variants}
	} else {
		for dec.More() {
			elTok, err := dec.Token()
			if err != nil {
				return nil, 0, false
			}
			if d, isD := elTok.(json.Delim); !isD || d != '{' {
				return nil, 0, false
			}
			variants, ok := parseObject()
			if !ok {
				return nil, 0, false
			}
			groups = append(groups, variants)
		}
		if _, err := dec.Token(); err != nil { // closing bracket
			return nil, 0, false
		}
		if len(groups) == 0 {
			return nil, 0, false
		}
		batch = len(groups)
	}
	if dec.More() {
		return nil, 0, false
	}
	if _, err := dec.Token(); err == nil {
		return nil, 0, false // trailing data
	}
	return groups, batch, true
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
	switch normalizeMethod(method) {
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
	rawURL = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(rawURL)
	lower := strings.ToLower(rawURL)
	if strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:") {
		rawURL = strings.ReplaceAll(rawURL, "\\", "/")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i] // matrix params are never recorded
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, seg)
		switch seg {
		case "", ".":
		case "..":
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
		default:
			if isIDShaped(seg) {
				segments = append(segments, "{id}")
			} else {
				segments = append(segments, models.FoldPathSegment(seg))
			}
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
		// Nested fragment spreads can multiply the text
		// each round; bound the expansion so a recorded
		// document cannot make measuring quadratic.
		if len(text) > 4<<20 {
			break
		}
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

// A skipped field may be aliased or not, carry nested
// argument parentheses and a nested selection set, and
// carry other directives before the skip/include.
var skippedFieldRe = regexp.MustCompile(
	`(?:[A-Za-z_][A-Za-z0-9_]*\s*:\s*)?[A-Za-z_][A-Za-z0-9_]*\s*(\((?:[^()]|\([^()]*\))*\))?\s*(?:@[A-Za-z_][A-Za-z0-9_]*(\((?:[^()]|\([^()]*\))*\))?\s*)*?@(?:skip\s*\(\s*if\s*:\s*true\s*\)|include\s*\(\s*if\s*:\s*false\s*\))(\s*\{(?:[^{}]|\{[^{}]*\})*\})?`)

func removeSkippedFields(text string) string {
	return skippedFieldRe.ReplaceAllString(text, " ")
}

// sensitiveFieldPresent reports whether any field name in
// the expanded document is sensitive, aliased or not.
// Only field-position identifiers count: an alias name,
// argument name, variable, directive name, type
// condition or enum value that happens to carry a
// sensitive substring (otp: user, user(code: ...),
// $otp, @auth, ... on Login) is not a sensitive field
// execution.
func sensitiveFieldPresent(expanded string) bool {
	parenDepth := 0
	prevWord := ""
	for i := 0; i < len(expanded); i++ {
		switch expanded[i] {
		case '(':
			parenDepth++
			prevWord = ""
			continue
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
			prevWord = ""
			continue
		}
		if !isIdentStart(expanded[i]) {
			if expanded[i] != ' ' && expanded[i] != '\t' &&
				expanded[i] != '\n' && expanded[i] != '\r' && expanded[i] != ',' {
				prevWord = ""
			}
			continue
		}
		j := i + 1
		for j < len(expanded) && isIdentChar(expanded[j]) {
			j++
		}
		word := expanded[i:j]
		// Previous significant character.
		p := i - 1
		for p >= 0 && (expanded[p] == ' ' || expanded[p] == '\t' ||
			expanded[p] == '\n' || expanded[p] == '\r' || expanded[p] == ',') {
			p--
		}
		prevChar := byte(0)
		if p >= 0 {
			prevChar = expanded[p]
		}
		// Next significant character: a following ':' at
		// paren depth 0 makes this an alias name.
		k := skipSpace(expanded, j)
		isAliasName := parenDepth == 0 && k < len(expanded) && expanded[k] == ':'
		if parenDepth == 0 && !isAliasName && prevChar != '@' && prevChar != '$' &&
			prevWord != "on" && isSensitiveField(word) {
			return true
		}
		prevWord = word
		i = j - 1
	}
	return false
}
