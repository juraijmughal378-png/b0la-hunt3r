package replayplan

import (
	"encoding/json"
	"io"
	"net/url"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Recorded GraphQL exchanges (2026-12-19). A GraphQL
// endpoint carries the object reference in the request
// envelope, not the URL path, so the REST drafting above
// never sees it. Drafting is deliberately strict — the
// drafted read leg is replayed as the other identity and
// as the owner snapshot, so anything ambiguous must
// draft nothing rather than risk executing a mutation
// as a read:
//
//   - exactly one operation definition, query or
//     mutation (anonymous shorthand counts as query),
//     plus optional fragments; subscriptions, batch
//     envelopes, mixed/multi-operation documents,
//     persisted-query envelopes without query text and
//     operationName mismatches are refused, even when
//     operationName selects a query — a server that
//     ignores operationName must not run the mutation;
//   - a query drafts a read check (read_method POST,
//     read_body the recorded query envelope); a mutation
//     drafts a write check (write_method POST, write_body
//     the recorded mutation envelope) whose snapshot leg
//     is a recorded query to the same endpoint, preferring
//     one whose variables name the same object. With no
//     recorded query the write check carries no read_body
//     for the operator to fill in — the mutation is never
//     drafted as its own read leg, and no restore is
//     invented (a confirmed GraphQL write is candidate
//     only until the operator supplies cleanup);
//   - login/auth root fields (including verb-phrase
//     spellings), introspection, sensitive variable
//     names or argument names (password, token, …),
//     credential/canary values in variables or inline
//     literals, a {{marker}} placeholder anywhere in the
//     envelope, duplicate or case-variant envelope keys,
//     and auth-path endpoints are refused, so a drafted
//     plan never replays the owner's credentials or
//     manufactures marker proof;
//   - the envelope is rebuilt from query, variables and
//     operationName only: extensions and unknown keys are
//     dropped, GraphQL and credential URL parameters are
//     stripped from the endpoint, and GraphQL-over-GET is
//     normalised to the POST read_body/write_body form.
//
// A refused GraphQL-carrying exchange drafts nothing and
// does not fall back to REST checks on its URL. Known
// limits: deduplication is by endpoint + operation
// document + operationName (the first concrete variables
// win, as the first concrete URL wins for REST), inline
// id arguments are not matched for snapshot pairing, and
// a recorded variable value that happens to be the canary
// marker itself cannot be recognised offline.

// gqlOperation is one classified recorded GraphQL
// operation, ready to draft.
type gqlOperation struct {
	kind          string // "query" or "mutation"
	endpoint      string // cleaned endpoint URL, recorded spelling
	endpointKey   string // canonical endpoint for dedupe/snapshot pairing
	envelope      string // rebuilt {query, variables?, operationName?}
	query         string
	operationName string
	rootField     string
	// varScalars maps each variable name (at any depth)
	// to its scalar values, for snapshot pairing.
	varScalars map[string]map[string]bool
}

func (op *gqlOperation) dedupeKey() string {
	return "gql\x00" + op.endpointKey + "\x00" + op.kind + "\x00" +
		op.operationName + "\x00" + op.query
}

// canonicalEndpointKey folds endpoint spellings a server
// treats as one authority — scheme/host case, a trailing
// host dot, a default port — and ordinary query-parameter
// order, so deduplication and mutation snapshot pairing
// do not split on spelling (wave 18B). The drafted URL
// itself keeps the recorded spelling.
func canonicalEndpointKey(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil {
		return endpoint
	}
	scheme := strings.ToLower(u.Scheme)
	var b strings.Builder
	if scheme != "" {
		b.WriteString(scheme)
		b.WriteString("://")
	}
	b.WriteString(canonicalHost(scheme, u.Host))
	b.WriteString(u.EscapedPath())
	if u.RawQuery != "" {
		pairs := strings.Split(u.RawQuery, "&")
		sort.Strings(pairs)
		b.WriteString("?")
		b.WriteString(strings.Join(pairs, "&"))
	}
	return b.String()
}

func (op *gqlOperation) draftCheck(usedNames map[string]bool, queries []*gqlOperation) DraftCheck {
	slug := strings.Join(segmentWords(op.rootField), "-")
	if slug == "" {
		slug = strings.Join(segmentWords(op.operationName), "-")
	}
	if slug == "" {
		slug = "graphql"
	}
	if op.kind == "query" {
		return DraftCheck{
			Name:       uniqueName("gql-read-"+slug, usedNames),
			Kind:       "read",
			ReadURL:    op.endpoint,
			ReadMethod: "POST",
			ReadBody:   op.envelope,
		}
	}
	check := DraftCheck{
		Name:        uniqueName("gql-write-"+slug, usedNames),
		Kind:        "write",
		ReadURL:     op.endpoint,
		WriteMethod: "POST",
		WriteURL:    op.endpoint,
		WriteBody:   op.envelope,
	}
	if snap := op.snapshot(queries); snap != nil {
		check.ReadMethod = "POST"
		check.ReadBody = snap.envelope
	}
	return check
}

// snapshot picks the recorded query that snapshots this
// mutation's object: same endpoint, preferring a query
// whose variables share a name+scalar value with the
// mutation's (the same object id), else the first query
// recorded for the endpoint, else nil.
func (op *gqlOperation) snapshot(queries []*gqlOperation) *gqlOperation {
	var first *gqlOperation
	for _, q := range queries {
		if q.endpointKey != op.endpointKey {
			continue
		}
		if first == nil {
			first = q
		}
		for name, values := range op.varScalars {
			for v := range values {
				if q.varScalars[name][v] {
					return q
				}
			}
		}
	}
	return first
}

// classifyGraphQL reports whether ex carries GraphQL
// (intent) and, when it is exactly one draftable query
// or mutation, the operation. intent with a nil
// operation means "GraphQL, but refused": the caller
// must not fall back to REST drafting for it.
func classifyGraphQL(ex models.Exchange) (op *gqlOperation, intent bool) {
	u, urlErr := url.Parse(ex.URL)
	gqlPath := urlErr == nil && isGraphQLPath(u.Path)

	bodyOp, bodyIntent := classifyGraphQLBody(ex.RequestBody, gqlPath)
	urlOp, urlIntent := classifyGraphQLURL(u, urlErr, gqlPath)
	if bodyIntent && urlIntent {
		// Two carriers are ambiguous: a server may run
		// either, so neither may be drafted.
		return nil, true
	}
	if !bodyIntent && !urlIntent {
		return nil, false
	}
	op = bodyOp
	if urlIntent {
		op = urlOp
	}
	if op == nil {
		return nil, true
	}
	switch strings.ToUpper(strings.TrimSpace(ex.Method)) {
	case "", "GET", "POST":
	default:
		return nil, true
	}
	if urlErr != nil || u.Path == "" {
		return nil, true
	}
	switch strings.ToLower(u.Scheme) {
	case "", "http", "https":
	default:
		return nil, true
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg != "" && isAuthSegment(seg) {
			return nil, true
		}
	}
	op.endpoint = stripGraphQLParams(cleanDraftURL(ex.URL))
	if op.endpoint == "" {
		return nil, true
	}
	op.endpointKey = canonicalEndpointKey(op.endpoint)
	return op, true
}

// classifyGraphQLBody classifies a request-body carrier:
// a single JSON envelope object. Batch arrays, persisted
// queries and case-variant keys are intent-but-refused.
func classifyGraphQLBody(body string, gqlPath bool) (*gqlOperation, bool) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var decoded any
	if dec.Decode(&decoded) != nil {
		// Unparseable JSON on a GraphQL path is a refused
		// GraphQL carrier; elsewhere it is ordinary REST.
		return nil, gqlPath
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, gqlPath || looksGraphQL(decoded)
	}
	switch v := decoded.(type) {
	case []any:
		for _, item := range v {
			if looksGraphQL(item) {
				return nil, true // batch: never drafted
			}
		}
		return nil, gqlPath && len(v) > 0
	case map[string]any:
		rawQuery, hasQuery := v["query"]
		if !hasQuery {
			if ext, ok := v["extensions"].(map[string]any); ok {
				if _, persisted := ext["persistedQuery"]; persisted {
					return nil, true // unknown operation type
				}
			}
			for key, val := range v {
				if strings.EqualFold(key, "query") {
					if s, ok := val.(string); ok && (documentLike(s) || gqlPath) {
						return nil, true
					}
				}
			}
			return nil, false
		}
		query, isString := rawQuery.(string)
		if !isString {
			return nil, gqlPath
		}
		if !documentLike(query) && !gqlPath {
			return nil, false // e.g. a REST search {"query": "…"}
		}
		if !envelopeKeysStrict(trimmed) || !jsonNoDuplicateKeys(trimmed) {
			return nil, true
		}
		return finishEnvelope(trimmed, v), true
	}
	return nil, false
}

// classifyGraphQLURL classifies a GraphQL-over-GET
// carrier (?query=…&variables=…&operationName=…).
func classifyGraphQLURL(u *url.URL, urlErr error, gqlPath bool) (*gqlOperation, bool) {
	if urlErr != nil {
		return nil, false
	}
	q := u.Query()
	queries, hasQuery := q["query"]
	if !hasQuery {
		if _, hasExt := q["extensions"]; hasExt && gqlPath {
			return nil, true // persisted/unknown operation
		}
		return nil, false
	}
	if len(queries) != 1 {
		return nil, true
	}
	if !documentLike(queries[0]) && !gqlPath {
		return nil, false
	}
	if len(q["operationName"]) > 1 || len(q["variables"]) > 1 {
		return nil, true
	}
	env := map[string]any{"query": queries[0]}
	if name := q.Get("operationName"); name != "" {
		env["operationName"] = name
	}
	if raw := q.Get("variables"); raw != "" {
		if !jsonNoDuplicateKeys(raw) {
			return nil, true
		}
		var vars any
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.UseNumber()
		if dec.Decode(&vars) != nil {
			return nil, true
		}
		env["variables"] = vars
	}
	return finishEnvelope("", env), true
}

// finishEnvelope validates a decoded envelope and
// rebuilds it from query/variables/operationName only.
// rawBody, when non-empty, is the recorded body whose
// variables bytes are preserved verbatim.
func finishEnvelope(rawBody string, env map[string]any) *gqlOperation {
	query, _ := env["query"].(string)
	operationName := ""
	if raw, present := env["operationName"]; present && raw != nil {
		name, ok := raw.(string)
		if !ok {
			return nil
		}
		operationName = name
	}
	var variables map[string]any
	var variablesRaw json.RawMessage
	if raw, present := env["variables"]; present && raw != nil {
		switch v := raw.(type) {
		case map[string]any:
			variables = v
		case string: // string-encoded variables object
			if !jsonNoDuplicateKeys(v) {
				return nil
			}
			dec := json.NewDecoder(strings.NewReader(v))
			dec.UseNumber()
			var decoded any
			if dec.Decode(&decoded) != nil {
				return nil
			}
			obj, ok := decoded.(map[string]any)
			if !ok {
				return nil
			}
			variables = obj
		default:
			return nil
		}
		if sensitiveVariables(variables) || !scanSafeValues(variables) {
			// scanSafeValues: a credential/canary VALUE in
			// an innocuously named variable would otherwise
			// be saved verbatim into the draft plan
			// (wave 18B).
			return nil
		}
		if rawBody != "" {
			var rawEnv map[string]json.RawMessage
			if json.Unmarshal([]byte(rawBody), &rawEnv) == nil {
				if rawVars, ok := rawEnv["variables"]; ok &&
					len(rawVars) > 0 && rawVars[0] == '{' {
					variablesRaw = rawVars
				}
			}
		}
		if variablesRaw == nil {
			encoded, err := json.Marshal(variables)
			if err != nil {
				return nil
			}
			variablesRaw = encoded
		}
	}
	if credentialShaped(query) || markerShaped(query) {
		// An inline string literal carrying a credential
		// or the canary rides the rebuilt envelope
		// verbatim (wave 18B). Inert lookalikes
		// ("basic-auth", a bare scheme name) pass.
		return nil
	}
	kind, docName, root, ok := classifyDocument(query)
	if !ok {
		return nil
	}
	if operationName != "" && operationName != docName {
		return nil
	}
	rebuilt, err := json.Marshal(struct {
		Query         string          `json:"query"`
		Variables     json.RawMessage `json:"variables,omitempty"`
		OperationName string          `json:"operationName,omitempty"`
	}{Query: query, Variables: variablesRaw, OperationName: operationName})
	if err != nil || containsMarkerPlaceholder(string(rebuilt)) {
		return nil
	}
	return &gqlOperation{
		kind:          kind,
		envelope:      string(rebuilt),
		query:         query,
		operationName: operationName,
		rootField:     root,
		varScalars:    collectVarScalars(variables),
	}
}

// looksGraphQL reports whether a decoded JSON value is
// an envelope-shaped object carrying a query key.
func looksGraphQL(v any) bool {
	obj, ok := v.(map[string]any)
	if !ok {
		return false
	}
	for key := range obj {
		if strings.EqualFold(key, "query") {
			return true
		}
	}
	return false
}

// envelopeKeysStrict refuses duplicate top-level keys and
// case-variant spellings of the envelope keys: Go's
// decoder is case-insensitive and last-wins, a GraphQL
// server looks up the exact key, and other parsers are
// first-wins — either differential lets a mutation hide
// behind a query the classifier approved.
func envelopeKeysStrict(body string) bool {
	dec := json.NewDecoder(strings.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return false
	}
	seen := map[string]bool{}
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return false
		}
		key, ok := ktok.(string)
		if !ok || seen[key] {
			return false
		}
		seen[key] = true
		for _, canonical := range []string{"query", "variables", "operationName", "extensions"} {
			if strings.EqualFold(key, canonical) && key != canonical {
				return false
			}
		}
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return false
		}
	}
	return true
}

// jsonNoDuplicateKeys refuses duplicate object keys at
// any depth: the recorded variables bytes are preserved
// in the rebuilt envelope, and a first-wins server would
// read a different object (or credential) than the
// last-wins map this classifier inspected.
func jsonNoDuplicateKeys(s string) bool {
	dec := json.NewDecoder(strings.NewReader(s))
	var walk func() bool
	walk = func() bool {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		delim, isDelim := tok.(json.Delim)
		if !isDelim {
			return true
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				ktok, err := dec.Token()
				if err != nil {
					return false
				}
				key, ok := ktok.(string)
				if !ok || seen[key] {
					return false
				}
				seen[key] = true
				if !walk() {
					return false
				}
			}
			_, err := dec.Token()
			return err == nil
		case '[':
			for dec.More() {
				if !walk() {
					return false
				}
			}
			_, err := dec.Token()
			return err == nil
		}
		return false
	}
	return walk()
}

// documentLike reports whether text starts like a
// GraphQL executable document, distinguishing an
// envelope from a REST body that merely has a "query"
// search field.
func documentLike(text string) bool {
	doc := strings.TrimSpace(stripGraphQLLiterals(text))
	if strings.HasPrefix(doc, "{") {
		return true
	}
	for _, kw := range []string{"query", "mutation", "subscription", "fragment"} {
		if strings.HasPrefix(doc, kw) {
			rest := doc[len(kw):]
			if rest == "" || !isGraphQLNameChar(rest[0]) {
				return true
			}
		}
	}
	return false
}

func isGraphQLPath(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		for _, word := range segmentWords(seg) {
			if word == "graphql" || word == "gql" {
				return true
			}
		}
	}
	return false
}

// stripGraphQLParams removes the GraphQL carrier
// parameters from a cleaned endpoint URL: the envelope
// moves into read_body/write_body, and a query parameter
// left beside a POST body is an ambiguous second carrier
// (a mutation in the URL could execute as the snapshot).
func stripGraphQLParams(cleaned string) string {
	u, err := url.Parse(cleaned)
	if err != nil {
		return ""
	}
	if u.RawQuery != "" {
		var kept []string
		for _, pair := range strings.FieldsFunc(u.RawQuery,
			func(r rune) bool { return r == '&' || r == ';' }) {
			name, _, _ := strings.Cut(pair, "=")
			decoded, err := url.QueryUnescape(name)
			if err != nil {
				continue
			}
			drop := false
			for _, gqlParam := range []string{"query", "variables", "operationName", "extensions"} {
				if strings.EqualFold(decoded, gqlParam) {
					drop = true
				}
			}
			if !drop {
				kept = append(kept, pair)
			}
		}
		u.RawQuery = strings.Join(kept, "&")
	}
	return u.String()
}

// sensitiveVariableName is sensitiveParam narrowed for
// GraphQL variables/arguments: a bare "key" variable is
// a common global-id carrier, not a credential, while
// "apiKey" and friends still count via the joined form.
func sensitiveVariableName(name string) bool {
	words := segmentWords(name)
	if joined := strings.Join(words, ""); joined != "key" && sensitiveQueryWords[joined] {
		return true
	}
	for _, w := range words {
		if w != "key" && sensitiveQueryWords[w] {
			return true
		}
	}
	return false
}

func sensitiveVariables(variables map[string]any) bool {
	for name, value := range variables {
		if sensitiveVariableName(name) || sensitiveValue(value) {
			return true
		}
	}
	return false
}

func sensitiveValue(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		return sensitiveVariables(v)
	case []any:
		for _, item := range v {
			if sensitiveValue(item) {
				return true
			}
		}
	}
	return false
}

func collectVarScalars(variables map[string]any) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	var walk func(name string, value any)
	walk = func(name string, value any) {
		switch v := value.(type) {
		case map[string]any:
			for k, item := range v {
				walk(k, item)
			}
		case []any:
			for _, item := range v {
				walk(name, item)
			}
		case string:
			if out[name] == nil {
				out[name] = map[string]bool{}
			}
			out[name]["s:"+v] = true
		case json.Number:
			if out[name] == nil {
				out[name] = map[string]bool{}
			}
			out[name]["n:"+v.String()] = true
		}
	}
	for name, value := range variables {
		walk(name, value)
	}
	return out
}

func containsMarkerPlaceholder(s string) bool {
	compact := strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "").Replace(strings.ToLower(s))
	return strings.Contains(compact, "{{marker}}")
}

// classifyDocument parses an executable document
// strictly: exactly one operation definition (query,
// mutation, or anonymous shorthand) plus optional
// fragments. It returns the operation kind, its name and
// its root field. Subscriptions, SDL definitions,
// sensitive argument/variable names, auth root fields
// and introspection are refused.
func classifyDocument(query string) (kind, name, root string, ok bool) {
	toks := tokeniseGraphQL(stripGraphQLLiterals(query))
	// A sensitive name in argument, variable-definition
	// or object-literal position (name followed by ':')
	// means credentials ride in the document itself.
	for i := 0; i+1 < len(toks); i++ {
		if toks[i].name != "" && toks[i+1].symbol == ':' &&
			sensitiveVariableName(toks[i].name) {
			return "", "", "", false
		}
	}
	ops := 0
	i := 0
	// Every top-level field of every definition, not just
	// the first root field (wave 20BD): a second root
	// field (updateNote {…} deleteAccount {…}), a fragment
	// spread at the root, or an inline fragment must not
	// smuggle an auth/introspection field past the check
	// below. Fragment top-level fields are checked too —
	// a fragment on the root type executes at the root,
	// and offline the root type name is unknowable, so
	// the conservative reading wins.
	var rootFields []string
	scan := func(brace int) (int, bool) {
		return scanSelection(toks, brace, true, &rootFields, 0)
	}
	for i < len(toks) {
		tok := toks[i]
		switch {
		case tok.symbol == '{':
			// Anonymous shorthand query.
			ops++
			kind, name = "query", ""
			root = rootField(toks, i)
			next, balanced := scan(i)
			if !balanced {
				return "", "", "", false
			}
			i = next
		case tok.name == "query" || tok.name == "mutation" || tok.name == "subscription":
			ops++
			kind, name = tok.name, ""
			i++
			if i < len(toks) && toks[i].name != "" {
				name = toks[i].name
				i++
			}
			brace, found := selectionBrace(toks, i)
			if !found {
				return "", "", "", false
			}
			root = rootField(toks, brace)
			next, balanced := scan(brace)
			if !balanced {
				return "", "", "", false
			}
			i = next
		case tok.name == "fragment":
			i++
			if i < len(toks) && toks[i].name != "" {
				i++ // fragment name
			}
			if i >= len(toks) || toks[i].name != "on" {
				return "", "", "", false
			}
			i++
			if i >= len(toks) || toks[i].name == "" {
				return "", "", "", false
			}
			i++ // type condition
			brace, found := selectionBrace(toks, i)
			if !found {
				return "", "", "", false
			}
			next, balanced := scan(brace)
			if !balanced {
				return "", "", "", false
			}
			i = next
		default:
			// SDL or stray tokens: not an executable
			// document this drafter may replay.
			return "", "", "", false
		}
	}
	if ops != 1 || (kind != "query" && kind != "mutation") {
		return "", "", "", false
	}
	for _, field := range rootFields {
		if field == "__schema" || field == "__type" || isAuthRootField(field) {
			return "", "", "", false
		}
		words := segmentWords(field)
		for _, w := range words {
			if authSegments[w] {
				return "", "", "", false
			}
		}
		if authSegments[strings.Join(words, "")] {
			return "", "", "", false
		}
		// Account destruction (deleteAccount, removeUser,
		// deactivateAccount, …) is never a draftable
		// object write, wherever it sits in the root set.
		destroys, account := false, false
		for _, w := range words {
			switch w {
			case "delete", "remove", "deactivate", "close",
				"disable", "erase", "purge":
				destroys = true
			case "account", "user":
				account = true
			}
		}
		if destroys && account {
			return "", "", "", false
		}
	}
	return kind, name, root, true
}

// isAuthRootField reports whether a root field names a
// login/auth operation spelled as a verb phrase —
// authenticateUser, authentication, logInUser,
// signInUser, signUpUser, logOutUser (wave 18B) — which
// the single-word authSegments check cannot see because
// camel splitting yields log+in / sign+in. Ordinary
// fields containing the letters (author, signage,
// logistics) are not auth surface.
func isAuthRootField(field string) bool {
	words := segmentWords(field)
	if len(words) == 0 {
		return false
	}
	switch words[0] {
	case "authenticate", "authentication":
		return true
	}
	if len(words) >= 2 {
		switch words[0] + " " + words[1] {
		case "log in", "sign in", "sign up", "log out":
			return true
		}
	}
	return false
}

// scanSelection walks the selection set opening at
// toks[i] == '{', appending the field names at root
// level (inline fragments inherit the level; a field's
// own sub-selection does not) to fields, and returns
// the index just past the closing '}'. Arguments and
// directives are skipped as balanced parenthesised
// groups. Malformed or absurdly deep documents report
// ok=false rather than being guessed at.
func scanSelection(toks []gqlToken, i int, rootLevel bool,
	fields *[]string, depth int) (int, bool) {
	if depth > 200 || i >= len(toks) || toks[i].symbol != '{' {
		return 0, false
	}
	i++
	for i < len(toks) {
		tok := toks[i]
		switch {
		case tok.symbol == '}':
			return i + 1, true
		case tok.symbol == '.': // fragment spread / inline fragment
			i++
			if i < len(toks) && toks[i].name == "on" {
				i++
				if i >= len(toks) || toks[i].name == "" {
					return 0, false
				}
				i++ // type condition
			} else if i < len(toks) && toks[i].name != "" {
				i++ // spread name
			}
			var ok bool
			if i, ok = skipDirectives(toks, i); !ok {
				return 0, false
			}
			if i < len(toks) && toks[i].symbol == '{' {
				next, ok := scanSelection(toks, i, rootLevel, fields, depth+1)
				if !ok {
					return 0, false
				}
				i = next
			}
		case tok.name != "":
			field := tok.name
			i++
			if i < len(toks) && toks[i].symbol == ':' {
				i++
				if i >= len(toks) || toks[i].name == "" {
					return 0, false
				}
				field = toks[i].name // alias: real field name
				i++
			}
			if rootLevel {
				*fields = append(*fields, field)
			}
			var ok bool
			if i, ok = skipParens(toks, i); !ok {
				return 0, false
			}
			if i, ok = skipDirectives(toks, i); !ok {
				return 0, false
			}
			if i < len(toks) && toks[i].symbol == '{' {
				next, ok := scanSelection(toks, i, false, fields, depth+1)
				if !ok {
					return 0, false
				}
				i = next
			}
		default:
			return 0, false
		}
	}
	return 0, false
}

// skipParens skips one balanced parenthesised group at
// toks[i] when present (arguments may nest input
// objects and lists).
func skipParens(toks []gqlToken, i int) (int, bool) {
	if i >= len(toks) || toks[i].symbol != '(' {
		return i, true
	}
	depth := 0
	for ; i < len(toks); i++ {
		switch toks[i].symbol {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i + 1, true
			}
		}
	}
	return 0, false
}

// skipDirectives skips any @name(args) directives at
// toks[i].
func skipDirectives(toks []gqlToken, i int) (int, bool) {
	for i < len(toks) && toks[i].symbol == '@' {
		i++
		if i >= len(toks) || toks[i].name == "" {
			return 0, false
		}
		i++
		var ok bool
		if i, ok = skipParens(toks, i); !ok {
			return 0, false
		}
	}
	return i, true
}

// selectionBrace finds the '{' opening a definition's
// selection set, skipping variable definitions and
// directives (parenthesised groups may contain braces
// in default input objects).
func selectionBrace(toks []gqlToken, i int) (int, bool) {
	parens := 0
	for ; i < len(toks); i++ {
		switch toks[i].symbol {
		case '(':
			parens++
		case ')':
			parens--
			if parens < 0 {
				return 0, false
			}
		case '{':
			if parens == 0 {
				return i, true
			}
		case '}':
			return 0, false
		}
		if parens == 0 {
			switch toks[i].name {
			case "query", "mutation", "subscription", "fragment":
				return 0, false // next definition, no selection set
			}
		}
	}
	return 0, false
}

// rootField names the first field of the selection set
// opening at toks[brace], resolving an alias to the
// real field. A leading fragment spread yields "".
func rootField(toks []gqlToken, brace int) string {
	if brace+1 >= len(toks) {
		return ""
	}
	first := toks[brace+1]
	if first.name == "" {
		return ""
	}
	if brace+3 < len(toks) && toks[brace+2].symbol == ':' && toks[brace+3].name != "" {
		return toks[brace+3].name
	}
	return first.name
}

type gqlToken struct {
	name   string // GraphQL name, or ""
	symbol byte   // punctuation, or 0 for a name
}

// tokeniseGraphQL splits a literal-stripped document
// into names and punctuation. Commas and whitespace are
// insignificant in GraphQL and dropped; "..." is one
// symbol token ('.').
func tokeniseGraphQL(doc string) []gqlToken {
	var toks []gqlToken
	for i := 0; i < len(doc); {
		c := doc[i]
		switch {
		case isGraphQLNameStart(c):
			j := i
			for j < len(doc) && isGraphQLNameChar(doc[j]) {
				j++
			}
			toks = append(toks, gqlToken{name: doc[i:j]})
			i = j
		case c == '.' && i+2 < len(doc) && doc[i+1] == '.' && doc[i+2] == '.':
			toks = append(toks, gqlToken{symbol: '.'})
			i += 3
		case strings.ContainsRune("{}()[]:$@!|=.", rune(c)):
			toks = append(toks, gqlToken{symbol: c})
			i++
		default:
			i++
		}
	}
	return toks
}

func isGraphQLNameStart(c byte) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isGraphQLNameChar(c byte) bool {
	return isGraphQLNameStart(c) || (c >= '0' && c <= '9')
}

// stripGraphQLLiterals blanks string literals, block
// strings and comments, preserving length and newlines,
// so a field argument like "mutation" cannot confuse
// the classifier and a comment cannot hide a keyword.
func stripGraphQLLiterals(s string) string {
	b := []byte(s)
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] == '#':
			for i < len(b) && b[i] != '\n' && b[i] != '\r' {
				b[i] = ' '
				i++
			}
			i--
		case b[i] == '"' && i+2 < len(b) && b[i+1] == '"' && b[i+2] == '"':
			j := i + 3
			for j+2 < len(b) && !(b[j] == '"' && b[j+1] == '"' && b[j+2] == '"') {
				j++
			}
			end := j + 3
			if end > len(b) {
				end = len(b)
			}
			for k := i; k < end; k++ {
				if b[k] != '\n' {
					b[k] = ' '
				}
			}
			i = end - 1
		case b[i] == '"':
			j := i + 1
			for j < len(b) && b[j] != '"' && b[j] != '\n' {
				if b[j] == '\\' {
					j++
				}
				j++
			}
			end := j + 1
			if end > len(b) {
				end = len(b)
			}
			for k := i; k < end; k++ {
				if b[k] != '\n' {
					b[k] = ' '
				}
			}
			i = end - 1
		}
	}
	return string(b)
}
