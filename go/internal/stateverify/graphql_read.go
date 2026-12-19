package stateverify

import (
	"encoding/json"
	"net/url"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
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
func isGraphQLQueryBody(body string) bool {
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
	doc := stripGraphQLLiterals(env.Query)
	if strings.TrimSpace(doc) == "" {
		return false
	}
	// Tokenise definition-level keywords: scan at brace
	// depth 0 for query/mutation/subscription/fragment.
	type def struct{ kind, name string }
	var defs []def
	depth := 0
	i := 0
	for i < len(doc) {
		c := doc[i]
		switch {
		case c == '{':
			if depth == 0 {
				// Anonymous shorthand or a definition's
				// selection set. A shorthand is only
				// valid as the sole definition; record
				// it if no keyword preceded it.
				if len(defs) == 0 {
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
			for j < len(doc) && isGraphQLNameChar(doc[j]) {
				j++
			}
			word := doc[i:j]
			if depth == 0 {
				switch word {
				case "query", "mutation", "subscription":
					// Optional operation name follows.
					name := ""
					k := j
					for k < len(doc) && (doc[k] == ' ' || doc[k] == '\t' || doc[k] == '\n' || doc[k] == '\r' || doc[k] == ',') {
						k++
					}
					if k < len(doc) && isGraphQLNameStart(doc[k]) {
						m := k
						for m < len(doc) && isGraphQLNameChar(doc[m]) {
							m++
						}
						name = doc[k:m]
					}
					defs = append(defs, def{kind: word, name: name})
				case "fragment":
					defs = append(defs, def{kind: "fragment"})
				}
			}
			i = j
		default:
			i++
		}
	}
	if depth != 0 {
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

func isGraphQLNameChar(c byte) bool {
	return isGraphQLNameStart(c) || (c >= '0' && c <= '9')
}

// stripGraphQLLiterals blanks string literals, block
// strings and comments, preserving length and newlines.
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
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return false
		}
	}
	return true
}

// snapshotReadSafe gates a snapshot leg of ANY method:
// a GraphQL mutation can ride a GET URL query parameter
// (GraphQL-over-GET), a GET/empty-method body (replay
// sends it), or a URL parameter beside a POST query
// body. Every carrier present must independently be a
// single query operation, and body+URL carriers together
// are ambiguous — refused.
func snapshotReadSafe(read models.Exchange) bool {
	body := strings.TrimSpace(read.RequestBody)
	urlQuery, urlOp := "", ""
	if u, err := url.Parse(read.URL); err == nil {
		q := u.Query()
		urlQuery = q.Get("query")
		urlOp = q.Get("operationName")
		if len(q["query"]) > 1 || len(q["operationName"]) > 1 {
			return false
		}
	}
	if body != "" && urlQuery != "" {
		return false
	}
	if body != "" && !isGraphQLQueryBody(body) {
		return false
	}
	if urlQuery != "" {
		env, _ := json.Marshal(map[string]string{"query": urlQuery, "operationName": urlOp})
		if !isGraphQLQueryBody(string(env)) {
			return false
		}
	}
	if urlQuery == "" && urlOp != "" && body == "" {
		return false
	}
	return true
}

// IsGraphQLQueryBody is the exported form of the
// snapshot gate for callers that replay a recorded read
// themselves (authz-matrix read checks): a POST read leg
// may carry only a single GraphQL query operation.
func IsGraphQLQueryBody(body string) bool { return isGraphQLQueryBody(body) }
