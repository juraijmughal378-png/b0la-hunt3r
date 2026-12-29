// Package readbody is the shared safe-read-body gate
// (2026-12-21): what may ride a read leg (GET/POST
// GraphQL query, QUERY mutation-free JSON filter)
// without turning it into a write. It lives in a leaf
// package so the replay engine itself can enforce it —
// a gate only in callers leaves generic recorded replay
// sending arbitrary QUERY mutation bodies without the
// write opt-in (reviewer finding).
package readbody

import (
	"encoding/json"
	"html"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// isGraphQLQueryBody reports whether body is a single
// GraphQL-over-HTTP envelope whose selected operation is
// a query. It is deliberately strict — this gate decides
// whether a POST may act as a snapshot *read* leg, so
// anything ambiguous is refused:
//
//   - batch envelopes (JSON arrays) are refused: one leg,
//     one operation, no smuggled second operation;
//   - the document must contain exactly one operation
//     definition, of type query (or the anonymous
//     shorthand), plus optional fragment definitions;
//   - mutation/subscription keywords anywhere at
//     definition level refuse, even if operationName
//     selects the query (a server that ignores
//     operationName must not be able to run the mutation
//     as the owner during the snapshot);
//   - operationName, when present, must name that query;
//   - strings, block strings and comments are stripped
//     before keyword scanning so a field argument like
//     "mutation" cannot false-refuse, and a comment
//     cannot hide a real keyword (comments end at the
//     newline, which stripping preserves).
func IsGraphQLQueryBody(body string) bool {
	body = strings.TrimSpace(body)
	if body == "" || body[0] != '{' {
		return false
	}
	if !envelopeKeysStrict(body) {
		return false
	}
	var env struct {
		Query         string `json:"query"`
		OperationName string `json:"operationName"`
	}
	dec := json.NewDecoder(strings.NewReader(body))
	if dec.Decode(&env) != nil || dec.More() {
		return false
	}
	// Template injection (wave 7B, 2026-12-22): string
	// arguments are values a server may render through a
	// template engine; a read leg must not carry the
	// payload. Comments render nothing and stay allowed.
	literals, ok := graphQLStringLiterals(env.Query)
	if !ok {
		return false // unterminated string literal
	}
	for _, lit := range literals {
		if containsTemplateInjection(lit) {
			return false
		}
	}
	doc := StripGraphQLLiterals(env.Query)
	if strings.TrimSpace(doc) == "" {
		return false
	}
	// An inline fragment on the Mutation/Subscription root
	// is the fragment-definition write shape in the other
	// syntax (review 2026-12-28).
	if inlineFragmentOnWriteRoot(doc) {
		return false
	}
	// Tokenise definition-level keywords: scan at brace
	// depth 0 (and paren depth 0, so variable-definition
	// default objects do not count) for
	// query/mutation/subscription/fragment. Operation and
	// fragment names are consumed as names, never scanned
	// as definitions ("query mutation { ... }" is a query
	// named mutation). A "{" that does not open a pending
	// definition's selection set is an anonymous shorthand
	// operation — including a second one after a named
	// query, which is still a second operation. SDL
	// definitions (schema/type/...) are not executable
	// queries and refuse.
	type def struct{ kind, name string }
	var defs []def
	// Delimiter stack (wave 18C): braces, parens and
	// brackets must nest properly. Counting braces and
	// parens separately let a mismatched closer hide a
	// mutation definition inside what the gate counted
	// as a selection set ("query { me(arg: {x: 1) }
	// mutation { ... } }" approved) — malformed for a
	// strict server, but exactly the lax-reinterpretation
	// differential this gate refuses.
	var stack []byte
	pending := false // a definition keyword awaits its selection set
	nextName := func(from int) (string, int) {
		k := from
		for k < len(doc) && (doc[k] == ' ' || doc[k] == '\t' || doc[k] == '\n' || doc[k] == '\r' || doc[k] == ',') {
			k++
		}
		if k >= len(doc) || !isGraphQLNameStart(doc[k]) {
			return "", from
		}
		m := k
		for m < len(doc) && IsGraphQLNameChar(doc[m]) {
			m++
		}
		return doc[k:m], m
	}
	i := 0
	// A leading BOM is insignificant in GraphQL.
	doc = strings.TrimPrefix(doc, "\ufeff")
	for i < len(doc) {
		c := doc[i]
		switch {
		case c == '(':
			// Variable definitions / directive arguments
			// only ride a pending definition at top level;
			// a stray paren group after the operation is
			// trailing text a lax server may reinterpret.
			if len(stack) == 0 && !pending {
				return false
			}
			stack = append(stack, c)
			i++
		case c == '[':
			// A list value only rides inside a selection
			// set or an argument/variable-definition group.
			if len(stack) == 0 {
				return false
			}
			stack = append(stack, c)
			i++
		case c == ')' || c == ']' || c == '}':
			want := byte('{')
			if c == ')' {
				want = '('
			} else if c == ']' {
				want = '['
			}
			if len(stack) == 0 || stack[len(stack)-1] != want {
				return false // mismatched closer
			}
			stack = stack[:len(stack)-1]
			i++
		case c == '{':
			if len(stack) == 0 {
				// An empty selection set is not an
				// executable query.
				k := i + 1
				for k < len(doc) && (doc[k] == ' ' || doc[k] == '\t' ||
					doc[k] == '\n' || doc[k] == '\r' || doc[k] == ',') {
					k++
				}
				if k < len(doc) && doc[k] == '}' {
					return false
				}
				if pending {
					pending = false
				} else {
					defs = append(defs, def{kind: "query"})
				}
			}
			stack = append(stack, c)
			i++
		case c == '@' && len(stack) == 0:
			// A directive only rides a pending definition;
			// consume its name so it is not scanned as a
			// definition keyword.
			if !pending {
				return false
			}
			name, end := nextName(i + 1)
			if name == "" {
				return false
			}
			i = end
		case isGraphQLNameStart(c):
			j := i
			for j < len(doc) && IsGraphQLNameChar(doc[j]) {
				j++
			}
			word := doc[i:j]
			i = j
			if len(stack) != 0 {
				continue
			}
			switch word {
			case "query", "mutation", "subscription":
				if pending {
					return false // prior definition never opened
				}
				name, end := nextName(j)
				defs = append(defs, def{kind: word, name: name})
				pending = true
				i = end
			case "fragment":
				if pending {
					return false
				}
				defs = append(defs, def{kind: "fragment"})
				pending = true
				// Consume "Name on Type" so none of it is
				// scanned as a definition keyword. A
				// fragment on the Mutation/Subscription
				// root type is a write shape, not a read.
				_, end := nextName(j)
				if on, end2 := nextName(end); on == "on" {
					typeName, end3 := nextName(end2)
					if typeName == "Mutation" || typeName == "Subscription" {
						return false
					}
					end = end3
				}
				i = end
			case "schema", "type", "interface", "union", "enum",
				"input", "scalar", "directive", "extend":
				return false
			default:
				// A stray word at definition level (trailing
				// text after the operation) is not a query.
				return false
			}
		default:
			// Only insignificant characters may sit at
			// definition level outside a selection set:
			// spreads, variables, numbers and punctuation
			// there are trailing text, not a query.
			if len(stack) == 0 &&
				c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != ',' {
				return false
			}
			i++
		}
	}
	if len(stack) != 0 || pending {
		return false
	}
	queries := 0
	for _, d := range defs {
		switch d.kind {
		case "mutation", "subscription":
			return false
		case "query":
			queries++
			if env.OperationName != "" && d.name != env.OperationName {
				return false
			}
		}
	}
	return queries == 1
}

// inlineFragmentOnWriteRoot reports whether the stripped
// document carries "... on Mutation" or
// "... on Subscription". A spread named onMutationFields
// is one name, not a type condition.
func inlineFragmentOnWriteRoot(doc string) bool {
	for i := 0; i+2 < len(doc); i++ {
		if doc[i:i+3] != "..." {
			continue
		}
		j := i + 3
		for j < len(doc) && (doc[j] == ' ' || doc[j] == '\t' ||
			doc[j] == '\n' || doc[j] == '\r' || doc[j] == ',') {
			j++
		}
		if j+2 > len(doc) || doc[j:j+2] != "on" ||
			j+2 < len(doc) && IsGraphQLNameChar(doc[j+2]) {
			continue
		}
		j += 2
		for j < len(doc) && (doc[j] == ' ' || doc[j] == '\t' ||
			doc[j] == '\n' || doc[j] == '\r' || doc[j] == ',') {
			j++
		}
		k := j
		for k < len(doc) && IsGraphQLNameChar(doc[k]) {
			k++
		}
		if doc[j:k] == "Mutation" || doc[j:k] == "Subscription" {
			return true
		}
	}
	return false
}

func isGraphQLNameStart(c byte) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func IsGraphQLNameChar(c byte) bool {
	return isGraphQLNameStart(c) || (c >= '0' && c <= '9')
}

// stripGraphQLLiterals blanks string literals, block
// strings and comments, preserving length and newlines.
func StripGraphQLLiterals(s string) string {
	b := []byte(s)
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] == '#':
			// U+2028/U+2029 also end the comment: some
			// JS-based servers treat them as line
			// terminators, so a mutation after one must
			// stay visible to the gate.
			for i < len(b) && b[i] != '\n' && b[i] != '\r' &&
				!(b[i] == 0xe2 && i+2 < len(b) && b[i+1] == 0x80 &&
					(b[i+2] == 0xa8 || b[i+2] == 0xa9)) {
				b[i] = ' '
				i++
			}
			i--
		case b[i] == '"' && i+2 < len(b) && b[i+1] == '"' && b[i+2] == '"':
			// Block string: ends at the next unescaped """.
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

// envelopeKeysStrict refuses duplicate top-level keys and
// case-variant spellings of query/operationName. Go's
// decoder is case-insensitive and last-wins; a GraphQL
// server looks up the exact key, and other JSON parsers
// are first-wins — either differential lets a mutation
// hide behind a query the gate approved.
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
		if (strings.EqualFold(key, "query") && key != "query") ||
			(strings.EqualFold(key, "operationName") && key != "operationName") {
			return false
		}
		// Envelope key allowlist (2026-12-21 reviewer):
		// only query/variables/operationName may ride a
		// snapshot leg. Persisted-query carriers
		// (extensions, persistedQuery, docId, id),
		// tunnel carriers (method, _method, action) and
		// anything else can make a server execute a
		// stored mutation instead of the approved query.
		switch key {
		case "query", "variables", "operationName":
		default:
			return false
		}
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return false
		}
		if key == "variables" && !safeVariables(skip) {
			return false
		}
	}
	return true
}

// QUERY read legs (2026-12-21, WSTG APIT-02): the HTTP
// QUERY method carries a request body that asks for
// objects, like a GraphQL query over POST. It is safe
// and idempotent by specification, but a server may
// still treat it as a write, so the body gate is strict
// and the runner re-reads as owner afterwards:
//
//   - empty body: safe;
//   - GraphQL envelope: must be a single query operation
//     (same gate as POST snapshot legs);
//   - otherwise the body must be JSON (object or array)
//     with no mutation-shaped key at any depth:
//     _method/method override carriers, mutation, and
//     destructive action keys (delete/update/create/
//     grant/revoke/transfer/destroy/remove/purge/wipe),
//     nor an "action"/"operation" key whose value —
//     string, array or object — names a destructive
//     action anywhere inside it. Duplicate keys at any
//     depth refuse (parser differentials hide payloads).
//
// Honest limit: this cannot prove a given server treats
// QUERY as safe. The owner re-read hash check in the
// matrix runner is the empirical half of the gate.
var destructiveBodyKeys = map[string]bool{
	"_method": true, "method": true, "mutation": true,
	"delete": true, "update": true, "create": true,
	"grant": true, "revoke": true, "transfer": true,
	"destroy": true, "remove": true, "purge": true,
	"wipe": true, "persistedquery": true,
	"share": true, "archive": true, "publish": true,
	"duplicate": true, "clone": true, "star": true,
	"pin": true, "approve": true, "docid": true,
	"extensions": true, "doc_id": true,
	"documentid": true, "document_id": true,
	// Wave 18C: write-verb synonyms and the JSON Patch
	// (RFC 6902) operations mutate just as delete does;
	// a filter key naming one is a write shape. Whole
	// words only (keyWords), so address/editor/copyright
	// stay ordinary filter fields.
	"erase": true, "drop": true, "insert": true,
	"edit": true, "upsert": true, "rename": true,
	"restore": true, "undelete": true, "reject": true,
	"reset": true, "cancel": true, "submit": true,
	"execute": true, "trigger": true, "invoke": true,
	"overwrite": true, "truncate": true, "modify": true,
	"replace": true, "move": true, "copy": true,
	"add": true, "unshare": true, "unpublish": true,
	"deactivate": true, "refund": true,
	// Wave-7 review: planlint destructive set parity.
	"promote": true, "impersonate": true, "ban": true,
	"suspend": true,
	// Money/membership verbs (2026-12-29b).
	"withdraw": true, "redeem": true, "checkout": true,
	"subscribe": true, "unsubscribe": true,
	// Dispatch verbs as keys (2026-12-29c).
	"send": true, "invite": true, "notify": true,
}

var destructiveActionValues = map[string]bool{
	"delete": true, "update": true, "create": true,
	"grant": true, "revoke": true, "transfer": true,
	"destroy": true, "remove": true, "purge": true,
	"wipe": true, "put": true, "patch": true,
	"post": true, "mutation": true, "share": true,
	"archive": true, "publish": true, "duplicate": true,
	"clone": true, "approve": true,
	// Wave 18C: JSON Patch add/replace/move/copy (only
	// remove was caught), the planlint destructive set
	// (reject/restore/undelete/reset), and plain write
	// verbs an action carrier may name.
	"add": true, "replace": true, "move": true,
	"copy": true, "erase": true, "drop": true,
	"insert": true, "edit": true, "upsert": true,
	"rename": true, "restore": true, "undelete": true,
	"reject": true, "reset": true, "cancel": true,
	"submit": true, "execute": true, "run": true,
	"trigger": true, "invoke": true, "send": true,
	"invite": true, "set": true, "unset": true,
	"increment": true, "decrement": true, "push": true,
	"pull": true, "overwrite": true, "truncate": true,
	"modify": true, "unshare": true, "unpublish": true,
	"activate": true, "deactivate": true, "enable": true,
	"disable": true, "suspend": true, "ban": true,
	"refund": true, "charge": true, "lock": true,
	"unlock": true, "follow": true, "unfollow": true,
	"like": true, "unlike": true, "vote": true,
	"pay": true, "promote": true, "impersonate": true,
	// Money/membership action verbs (2026-12-29b);
	// claim/reserve are values only, so claimStatus
	// stays an ordinary filter key.
	"withdraw": true, "redeem": true, "checkout": true,
	"notify": true, "message": true,
	"claim": true, "reserve": true,
	"subscribe": true, "unsubscribe": true,
}

// IsSafeReadBody reports whether body may ride a read
// leg of the given method. GET/POST keep the historical
// rule (empty, or a single GraphQL query); QUERY also
// accepts a mutation-free JSON filter body.
//
// Wave 18C: the method itself is allowlisted. A GraphQL
// query body (or an empty body) used to approve for ANY
// method, so a caller trusting this gate alone would
// bless a DELETE/PUT/PATCH read leg; callers restrict
// the method today, but the shared gate must not depend
// on every caller remembering. Empty method is the
// recorded-exchange default (GET). POST is admitted
// only because GraphQL-over-POST is the snapshot shape;
// its body still has to pass the query gate below.
func IsSafeReadBody(method, body string) bool {
	m := strings.ToUpper(strings.TrimSpace(method))
	switch m {
	case "", "GET", "HEAD", "POST", "QUERY":
	default:
		return false
	}
	body = strings.TrimSpace(body)
	if body == "" {
		return true
	}
	if IsGraphQLQueryBody(body) {
		return true
	}
	if m != "QUERY" {
		return false
	}
	// A GraphQL-shaped envelope that failed the query
	// gate must not fall through to the JSON filter
	// path. Judge DECODED keys, never raw substrings:
	// {"\u0071uery":"mutation {...}"} decodes to a
	// query key every JSON parser honours (reviewer
	// probe 2026-12-21).
	var top map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &top) == nil {
		for key := range top {
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "query", "mutation", "operationname", "variables":
				return false
			}
		}
	}
	return safeJSONFilterBody(body)
}

func safeJSONFilterBody(body string) bool {
	return safeJSONFilterBodyDepth(body, 0)
}

func safeJSONFilterBodyDepth(body string, depth int) bool {
	// Top level must be an object or array filter; a
	// bare scalar ("DELETE", 42, true) is not a filter
	// shape any QUERY endpoint should receive from a
	// read leg (fuzz-found 2026-12-21).
	if body == "" || (body[0] != '{' && body[0] != '[') {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	if !walkSafeJSON(dec, depth) {
		return false
	}
	// Exactly one JSON value, nothing trailing.
	if dec.More() {
		return false
	}
	_, err := dec.Token()
	return err != nil // EOF expected
}

func walkSafeJSON(dec *json.Decoder, depth int) bool {
	if depth > 32 {
		return false
	}
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				ktok, err := dec.Token()
				if err != nil {
					return false
				}
				key, ok := ktok.(string)
				if !ok {
					return false
				}
				// Case-variant duplicates (wave 18C):
				// {"Id":1,"id":2} is one key to a
				// case-insensitive binder (Go struct
				// decoding) and two to a map — the same
				// first-wins/last-wins differential exact
				// duplicates already refuse for.
				seenKey := strings.ToLower(strings.TrimSpace(key))
				if seen[seenKey] {
					return false
				}
				seen[seenKey] = true
				if containsTemplateInjection(key) {
					return false
				}
				lower := seenKey
				if strings.HasPrefix(lower, "$") {
					return false // update operators ($set, ...)
				}
				for _, r := range key {
					if r < 0x20 || r == 0x7f {
						return false
					}
				}
				if destructiveBodyKeys[lower] {
					return false
				}
				// Nested GraphQL envelope carriers (wave
				// 18C): operationName/variables at any
				// depth are envelope parts, not filter
				// fields — a batch/nested envelope must
				// not smuggle a mutation past the
				// top-level GraphQL-shaped refusal. The
				// query key is judged by its value below
				// (a search-text query stays a filter).
				if lower == "operationname" || lower == "variables" {
					return false
				}
				// Tokenised key words: deleteNote,
				// delete-note, note.delete all carry the
				// destructive verb. Prototype-pollution
				// keys (__proto__, constructor.prototype)
				// refuse in the same pass: a JS server
				// merging the filter would pollute
				// Object.prototype during the read.
				words := keyWords(key)
				for _, word := range words {
					if destructiveBodyKeys[word] || pollutionKeyWords[word] {
						return false
					}
				}
				// Action carriers (wave 18C): tokenised,
				// not just exact — actionType, action_type
				// and operationName-style spellings name
				// the action just as action does. type/
				// kind stay exact-only so documentType:
				// "post" remains an ordinary filter.
				carrier := lower == "action" || lower == "operation" ||
					lower == "op" || lower == "cmd" ||
					lower == "command" || lower == "verb" ||
					lower == "type" || lower == "kind" ||
					lower == "intent" || lower == "fn" ||
					lower == "function" || lower == "handler" ||
					lower == "do" || lower == "act"
				if !carrier {
					for _, word := range words {
						switch word {
						case "action", "actions", "operation",
							"operations", "op", "cmd", "command",
							"commands", "verb", "intent",
							"fn", "function", "handler", "act", "do":
							carrier = true
						}
					}
				}
				if carrier || lower == "query" {
					// Peek the value: a destructive
					// action name (or, for a nested query
					// key, a GraphQL document) refuses;
					// anything else must still walk safely.
					// Wave 20A (wave 7A residual): the
					// carrier context must survive into
					// array/object values — planlint and
					// replayplan each closed
					// {"action":["delete"]} locally, but
					// this central gate only judged a
					// string value, so every other caller
					// (replay engine, matrix runner)
					// approved the batch shape.
					var raw json.RawMessage
					if dec.Decode(&raw) != nil {
						return false
					}
					if carrierValueUnsafe(raw, carrier, lower == "query") {
						return false
					}
					if !safeJSONFilterBodyDepth(string(raw), depth+1) && strings.TrimSpace(string(raw)) != "" {
						// Non-JSON raw cannot occur; a
						// scalar is fine, containers
						// were checked by the recursion.
						var v any
						if json.Unmarshal(raw, &v) != nil {
							return false
						}
						switch v.(type) {
						case map[string]any, []any:
							return false
						}
					}
					continue
				}
				if !walkSafeJSON(dec, depth+1) {
					return false
				}
			}
			_, err := dec.Token() // '}'
			return err == nil
		case '[':
			for dec.More() {
				if !walkSafeJSON(dec, depth+1) {
					return false
				}
			}
			_, err := dec.Token() // ']'
			return err == nil
		}
		return false
	default:
		if str, ok := tok.(string); ok && containsTemplateInjection(str) {
			return false
		}
		return true // scalar
	}
}

// carrierValueUnsafe judges an action-carrier (or
// nested query) value in carrier context at any shape
// (wave 20A): a bare string, an array of action names
// ({"action":["search","delete"]}), or an object naming
// the action in a value or a key
// ({"action":{"name":"delete"}}, {"action":{"run":1}}).
// Every string inside is judged, with the same decoded
// word-splitting as a bare string, so separator/encoded
// spellings refuse in an array exactly as they do bare.
// For a nested query key, any string inside that is a
// GraphQL document refuses; search text stays a filter.
// Structural hygiene (duplicate keys, destructive keys,
// pollution keys) is still the caller's recursion —
// this only carries the context that recursion drops.
func carrierValueUnsafe(raw json.RawMessage, carrier, query bool) bool {
	if maxJSONNesting(raw) > 64 {
		return true
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return true
	}
	var walk func(v any, depth int) bool
	walk = func(v any, depth int) bool {
		if depth > 64 {
			return true
		}
		switch t := v.(type) {
		case string:
			if containsTemplateInjection(t) {
				return true
			}
			if carrier {
				for _, word := range keyWords(t) {
					if destructiveActionValues[word] {
						return true
					}
				}
			}
			return query && graphQLDocumentShaped(t)
		case []any:
			for _, val := range t {
				if walk(val, depth+1) {
					return true
				}
			}
		case map[string]any:
			for k, val := range t {
				if walk(k, depth+1) || walk(val, depth+1) {
					return true
				}
			}
		}
		return false
	}
	return walk(v, 0)
}

// pollutionKeyWords are the prototype-pollution key
// words (wave 18C): __proto__ tokenises to proto, and
// constructor/prototype name the same merge target.
// Whole words only — protocol stays a filter field.
var pollutionKeyWords = map[string]bool{
	"proto": true, "constructor": true, "prototype": true,
}

// graphQLDocumentShaped reports whether a nested query
// value is a GraphQL document rather than search text
// (wave 18C): a selection set, or a mutation/subscription
// definition anywhere in it. Literals/comments are
// stripped first, so searching for the word mutation in
// prose (no braces) stays an ordinary filter.
func graphQLDocumentShaped(s string) bool {
	doc := strings.TrimSpace(StripGraphQLLiterals(s))
	if !strings.Contains(doc, "{") {
		return false
	}
	if strings.HasPrefix(doc, "{") {
		return true
	}
	for i := 0; i < len(doc); {
		if !isGraphQLNameStart(doc[i]) {
			i++
			continue
		}
		j := i
		for j < len(doc) && IsGraphQLNameChar(doc[j]) {
			j++
		}
		switch doc[i:j] {
		case "query", "mutation", "subscription", "fragment":
			// A leading operation keyword is a document;
			// a mutation/subscription keyword anywhere
			// is a write document. A query/fragment word
			// mid-prose ("notes query {draft}") is text.
			if doc[i:j] == "mutation" || doc[i:j] == "subscription" || i == 0 {
				return true
			}
		}
		i = j
	}
	return false
}

// keyWords splits an identifier into lower-cased words
// on camelCase humps and every non-alphanumeric
// separator (wave 18C — planlint's actionWords already
// split this way; delete/note, delete:note and a tab
// spelling slipped past the old -/_/. set). Encoded
// spellings are judged decoded, as with template
// delimiters: HTML entities and percent-escapes a
// decoding server would route, fullwidth ASCII folded
// to ASCII, and zero-width/format characters dropped
// (delete\u200bNote is one word to the eye and to a
// normalising server).
func keyWords(s string) []string {
	s = html.UnescapeString(s)
	for pass := 0; pass < 3; pass++ {
		decoded, err := url.PathUnescape(s)
		if err != nil || decoded == s {
			break
		}
		s = decoded
	}
	// Fold/drop first, keeping separators as 0, so the
	// boundary pass below sees the judged spelling.
	var folded []rune
	for _, r := range s {
		if f, ok := foldExtraLetter(r); ok {
			r = f
		} else if f, ok := homoglyphLetters[r]; ok {
			r = f
		}
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			r = r - 0xff01 + '!' // fullwidth ASCII fold
		case unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r):
			continue // combining mark: joins the word
		case r == 0x200b || r == 0x200c || r == 0x200d ||
			r == 0x200e || r == 0x200f || r == 0xfeff ||
			r == 0x00ad || r == 0x2060:
			continue // zero-width / format: joins the word
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			folded = append(folded, 0)
			continue
		}
		folded = append(folded, r)
	}
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	for i, r := range folded {
		if r == 0 {
			flush()
			continue
		}
		if len(cur) > 0 {
			prev := cur[len(cur)-1]
			// lower->upper hump (deleteUser), and the
			// acronym boundary (lane S 2026-12-29): an
			// all-caps run followed by a Pascal tail
			// splits before its last capital, so
			// DELETEUser / HTTPDelete tokenise to
			// delete+user / http+delete instead of one
			// unrecognised word.
			acronym := unicode.IsUpper(prev) && unicode.IsUpper(r) &&
				i+1 < len(folded) && unicode.IsLower(folded[i+1])
			if (unicode.IsLower(prev) && unicode.IsUpper(r)) || acronym {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return words
}

// IsGraphQLShaped reports whether body is a JSON object
// whose decoded top-level keys name a GraphQL operation
// carrier (query/mutation/operationName/variables).
func IsGraphQLShaped(body string) bool {
	var top map[string]json.RawMessage
	if json.Unmarshal([]byte(strings.TrimSpace(body)), &top) != nil {
		return false
	}
	for key := range top {
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "query", "mutation", "operationname", "variables":
			return true
		}
	}
	return false
}

// Template injection (wave 7B, 2026-12-22): a read leg
// is an inert snapshot, so template-engine payloads must
// not ride it in filter values/keys, GraphQL variables
// or GraphQL string arguments — a server rendering a
// search term through Jinja/Twig/ERB/EL/Thymeleaf would
// execute it during the read. Percent and HTML-entity
// spellings decode to the same delimiters before
// rendering, so they are judged decoded. Single braces,
// a bare $/# and bracketed words stay ordinary text.
var templateDelimiters = []string{
	"{{", "}}", "{%", "%}", "${", "#{", "*{",
	"<%", "%>", "[[", "]]",
	// Wave-7 review: Freemarker directives and Blade
	// raw echo execute like the delimiters above.
	"<#", "{!!",
}

func containsTemplateInjection(s string) bool {
	for pass := 0; pass < 4; pass++ {
		for _, delim := range templateDelimiters {
			if strings.Contains(s, delim) {
				return true
			}
		}
		next := html.UnescapeString(s)
		if decoded, err := url.PathUnescape(next); err == nil {
			next = decoded
		}
		if next == s {
			return false
		}
		s = next
	}
	return false
}

// safeVariables judges the GraphQL variables carrier:
// null or an object, duplicate keys at any depth refused
// (first-wins/last-wins parser differential), and no
// template payload in any key or string value. A
// stringified/array variables value some servers re-parse
// must not smuggle a second document.
func safeVariables(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "null" {
		return true
	}
	if trimmed == "" || trimmed[0] != '{' {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if !walkVariables(dec, 0) {
		return false
	}
	_, err := dec.Token()
	return err != nil // EOF expected
}

func walkVariables(dec *json.Decoder, depth int) bool {
	if depth > 32 {
		return false
	}
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				ktok, err := dec.Token()
				if err != nil {
					return false
				}
				key, ok := ktok.(string)
				if !ok || containsTemplateInjection(key) {
					return false
				}
				// Case-variant duplicates and prototype-
				// pollution keys refuse here too (wave
				// 18C): variables are merged by JS
				// GraphQL servers exactly like a filter.
				seenKey := strings.ToLower(strings.TrimSpace(key))
				if seen[seenKey] {
					return false
				}
				seen[seenKey] = true
				for _, word := range keyWords(key) {
					if pollutionKeyWords[word] {
						return false
					}
				}
				if !walkVariables(dec, depth+1) {
					return false
				}
			}
			_, err := dec.Token()
			return err == nil
		case '[':
			for dec.More() {
				if !walkVariables(dec, depth+1) {
					return false
				}
			}
			_, err := dec.Token()
			return err == nil
		}
		return false
	case string:
		return !containsTemplateInjection(t)
	default:
		return true
	}
}

// graphQLStringLiterals returns the decoded contents of
// every string/block-string literal in a GraphQL
// document, skipping comments. ok is false on an
// unterminated literal. Escapes are decoded so a
// \u007b\u007b spelling is judged as the {{ it renders.
func graphQLStringLiterals(doc string) (lits []string, ok bool) {
	for i := 0; i < len(doc); i++ {
		switch {
		case doc[i] == '#':
			// Same comment terminators as the stripper,
			// U+2028/U+2029 included.
			for i < len(doc) && doc[i] != '\n' && doc[i] != '\r' &&
				!(doc[i] == 0xe2 && i+2 < len(doc) && doc[i+1] == 0x80 &&
					(doc[i+2] == 0xa8 || doc[i+2] == 0xa9)) {
				i++
			}
			i--
		case doc[i] == '"' && i+2 < len(doc) && doc[i+1] == '"' && doc[i+2] == '"':
			j := i + 3
			var b strings.Builder
			closed := false
			for j < len(doc) {
				if j+2 < len(doc) && doc[j] == '"' && doc[j+1] == '"' && doc[j+2] == '"' {
					closed = true
					break
				}
				if doc[j] == '\\' && j+3 < len(doc) &&
					doc[j+1] == '"' && doc[j+2] == '"' && doc[j+3] == '"' {
					b.WriteString(`"""`)
					j += 4
					continue
				}
				b.WriteByte(doc[j])
				j++
			}
			if !closed {
				return nil, false
			}
			lits = append(lits, b.String())
			i = j + 2
		case doc[i] == '"':
			j := i + 1
			var b strings.Builder
			closed := false
			for j < len(doc) {
				c := doc[j]
				if c == '"' {
					closed = true
					break
				}
				if c == '\n' || c == '\r' {
					break
				}
				if c == '\\' && j+1 < len(doc) {
					esc := doc[j+1]
					switch esc {
					case '"', '\\', '/':
						b.WriteByte(esc)
						j += 2
					case 'b':
						b.WriteByte('\b')
						j += 2
					case 'f':
						b.WriteByte('\f')
						j += 2
					case 'n':
						b.WriteByte('\n')
						j += 2
					case 'r':
						b.WriteByte('\r')
						j += 2
					case 't':
						b.WriteByte('\t')
						j += 2
					case 'u':
						if j+5 < len(doc) {
							if n, err := strconv.ParseUint(doc[j+2:j+6], 16, 32); err == nil {
								b.WriteRune(rune(n))
								j += 6
								continue
							}
						}
						b.WriteByte(esc)
						j += 2
					default:
						b.WriteByte(esc)
						j += 2
					}
					continue
				}
				b.WriteByte(c)
				j++
			}
			if !closed {
				return nil, false
			}
			lits = append(lits, b.String())
			i = j
		}
	}
	return lits, true
}

// maxJSONNesting counts container nesting outside
// strings (wave-7 review): the carrier gate unmarshals
// the value, so unbounded nesting must refuse before
// that recursion, not after it.
func maxJSONNesting(raw []byte) int {
	depth, max := 0, 0
	inString, escaped := false, false
	for _, c := range raw {
		switch {
		case inString:
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
		case c == '"':
			inString = true
		case c == '{' || c == '[':
			depth++
			if depth > max {
				max = depth
			}
		case c == '}' || c == ']':
			depth--
		}
	}
	return max
}

// foldExtraLetter folds math/circled/squared/small-cap
// letter spellings to the ASCII letter they imitate
// (wave-7 review): a destructive verb spelled with them
// is the same verb to a normalising server.
func foldExtraLetter(r rune) (rune, bool) {
	for _, block := range []struct{ start, base rune }{
		{0x1d400, 'A'}, {0x1d41a, 'a'}, {0x1d434, 'A'}, {0x1d44e, 'a'},
		{0x1d468, 'A'}, {0x1d482, 'a'}, {0x1d504, 'A'}, {0x1d51e, 'a'},
		{0x1d538, 'A'}, {0x1d552, 'a'}, {0x1d56c, 'A'}, {0x1d586, 'a'},
		{0x1d5a0, 'A'}, {0x1d5ba, 'a'}, {0x1d5d4, 'A'}, {0x1d5ee, 'a'},
		{0x1d608, 'A'}, {0x1d622, 'a'}, {0x1d63c, 'A'}, {0x1d656, 'a'},
		{0x1d670, 'A'}, {0x1d68a, 'a'},
		{0x24b6, 'A'}, {0x24d0, 'a'}, {0x249c, 'a'},
		{0x1f130, 'A'}, {0x1f170, 'A'}, {0x1f1e6, 'A'},
	} {
		if r >= block.start && r < block.start+26 {
			return block.base + (r - block.start), true
		}
	}
	if r == 0x210e {
		return 'h', true
	}
	if small, ok := smallCaps[r]; ok {
		return small, true
	}
	return r, false
}

var smallCaps = map[rune]rune{
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e', 'ꜰ': 'f',
	'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l',
	'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o', 'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r',
	'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y',
	'ᴢ': 'z',
}

var homoglyphLetters = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x',
	'у': 'y', 'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j', 'һ': 'h',
	'ԁ': 'd', 'ӏ': 'l', 'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K',
	'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'І': 'I', 'Ѕ': 'S', 'Ј': 'J', 'α': 'a', 'ο': 'o',
	'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'κ': 'k', 'ι': 'i',
	'ν': 'v', 'ω': 'w', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H',
	'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P',
	'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
}
