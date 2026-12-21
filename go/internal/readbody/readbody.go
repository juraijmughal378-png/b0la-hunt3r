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
	"strings"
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
	doc := StripGraphQLLiterals(env.Query)
	if strings.TrimSpace(doc) == "" {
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
	depth, parens := 0, 0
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
	for i < len(doc) {
		c := doc[i]
		switch {
		case c == '(':
			parens++
			i++
		case c == ')':
			parens--
			if parens < 0 {
				return false
			}
			i++
		case c == '{':
			if depth == 0 && parens == 0 {
				if pending {
					pending = false
				} else {
					defs = append(defs, def{kind: "query"})
				}
			}
			depth++
			i++
		case c == '}':
			depth--
			if depth < 0 {
				return false
			}
			i++
		case isGraphQLNameStart(c):
			j := i
			for j < len(doc) && IsGraphQLNameChar(doc[j]) {
				j++
			}
			word := doc[i:j]
			i = j
			if depth != 0 || parens != 0 {
				continue
			}
			switch word {
			case "query", "mutation", "subscription":
				name, end := nextName(j)
				defs = append(defs, def{kind: word, name: name})
				pending = true
				i = end
			case "fragment":
				defs = append(defs, def{kind: "fragment"})
				pending = true
				// Consume "Name on Type" so none of it is
				// scanned as a definition keyword.
				_, end := nextName(j)
				if on, end2 := nextName(end); on == "on" {
					_, end = nextName(end2)
				}
				i = end
			case "schema", "type", "interface", "union", "enum",
				"input", "scalar", "directive", "extend":
				return false
			}
		default:
			i++
		}
	}
	if depth != 0 || parens != 0 {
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
//     nor an "action"/"operation" key whose string value
//     names a destructive action. Duplicate keys at any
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
}

var destructiveActionValues = map[string]bool{
	"delete": true, "update": true, "create": true,
	"grant": true, "revoke": true, "transfer": true,
	"destroy": true, "remove": true, "purge": true,
	"wipe": true, "put": true, "patch": true,
	"post": true, "mutation": true, "share": true,
	"archive": true, "publish": true, "duplicate": true,
	"clone": true, "approve": true,
}

// IsSafeReadBody reports whether body may ride a read
// leg of the given method. GET/POST keep the historical
// rule (empty, or a single GraphQL query); QUERY also
// accepts a mutation-free JSON filter body.
func IsSafeReadBody(method, body string) bool {
	body = strings.TrimSpace(body)
	if body == "" {
		return true
	}
	if IsGraphQLQueryBody(body) {
		return true
	}
	if !strings.EqualFold(strings.TrimSpace(method), "QUERY") {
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
	// Top level must be an object or array filter; a
	// bare scalar ("DELETE", 42, true) is not a filter
	// shape any QUERY endpoint should receive from a
	// read leg (fuzz-found 2026-12-21).
	if body == "" || (body[0] != '{' && body[0] != '[') {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	if !walkSafeJSON(dec, 0) {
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
				if !ok || seen[key] {
					return false
				}
				seen[key] = true
				lower := strings.ToLower(strings.TrimSpace(key))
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
				// Tokenised key words: deleteNote,
				// delete-note, note.delete all carry the
				// destructive verb.
				for _, word := range keyWords(key) {
					if destructiveBodyKeys[word] {
						return false
					}
				}
				if lower == "action" || lower == "operation" ||
					lower == "op" || lower == "cmd" ||
					lower == "command" || lower == "verb" ||
					lower == "type" || lower == "kind" ||
					lower == "intent" {
					// Peek the value: a destructive
					// action name refuses; anything
					// else must still walk safely.
					var raw json.RawMessage
					if dec.Decode(&raw) != nil {
						return false
					}
					var s string
					if json.Unmarshal(raw, &s) == nil {
						for _, word := range keyWords(s) {
							if destructiveActionValues[word] {
								return false
							}
						}
					}
					if !safeJSONFilterBody(string(raw)) && strings.TrimSpace(string(raw)) != "" {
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
		return true // scalar
	}
}

// keyWords splits an identifier on camelCase humps and
// -/_/. separators, lower-cased: deleteNote ->
// [delete note], delete-note -> [delete note].
func keyWords(s string) []string {
	var words []string
	var cur []rune
	prevLower := false
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	for _, r := range s {
		if r == '-' || r == '_' || r == '.' || r == ' ' {
			flush()
			prevLower = false
			continue
		}
		if prevLower && r >= 'A' && r <= 'Z' {
			flush()
		}
		cur = append(cur, r)
		prevLower = r >= 'a' && r <= 'z'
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
