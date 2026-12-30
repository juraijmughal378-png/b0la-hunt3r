package stateverify

import (
	"encoding/json"
	"net/url"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/readbody"
)

// snapshotReadSafe gates a snapshot leg of ANY method:
// a GraphQL mutation can ride a GET URL query parameter
// (GraphQL-over-GET), a GET/empty-method body (replay
// sends it), or a URL parameter beside a POST query
// body; a _method tunnel, an override header, or a
// persisted-query carrier can likewise turn the owner
// snapshot into a write. Every carrier present must
// independently be a single query operation, and
// body+URL carriers together are ambiguous — refused.
func snapshotReadSafe(read models.Exchange) bool {
	// Recorded method-override headers the replay engine
	// carries over would turn the owner snapshot into a
	// tunnelled write on frameworks honouring them.
	for _, h := range read.RequestHeaders {
		if h.Present && methodOverrideHeader(h.Name) {
			return false
		}
	}
	body := strings.TrimSpace(read.RequestBody)
	u, err := url.Parse(read.URL)
	if err != nil {
		return false
	}
	// Matrix carriers ride in the path, outside RawQuery:
	// /notes/note-1;_method=DELETE or ;query=mutation{...}
	// turns the owner snapshot into a delete/mutation on
	// frameworks that parse matrix parameters, destroying
	// the canary before the write under test (2026-12-26).
	// Any GraphQL/tunnel/persisted carrier there refuses;
	// ordinary matrix parameters (;jsessionid=...) stay.
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		for _, param := range strings.Split(seg, ";")[1:] {
			rawName, _, _ := strings.Cut(param, "=")
			name, err := url.PathUnescape(rawName)
			if err != nil {
				return false
			}
			// Judge the spelling a second decoding
			// reveals too (%255fmethod), as the tunnel
			// gate does (lane CJ wave12).
			name = queryUnescapeRepeated(name)
			name = strings.TrimSpace(strings.SplitN(name, "[", 2)[0])
			switch {
			case strings.EqualFold(name, "query"),
				strings.EqualFold(name, "operationName"),
				strings.EqualFold(name, "mutation"),
				tunnelName(name),
				strings.EqualFold(name, "extensions"),
				strings.EqualFold(name, "doc_id"),
				strings.EqualFold(name, "documentId"),
				strings.EqualFold(name, "document_id"),
				strings.EqualFold(name, "persistedQuery"):
				return false
			}
		}
	}
	// Parse the raw query by hand: Go's Query() silently
	// drops semicolon-separated pairs and is case-
	// sensitive, while some servers split on ';' and
	// match parameter names case-insensitively — either
	// differential smuggles a mutation (or a _method /
	// persisted-query carrier) past the gate.
	urlQuery, urlOp := "", ""
	seenQuery, seenOp := false, false
	for _, pair := range strings.FieldsFunc(u.RawQuery, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		rawName, rawValue, _ := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(rawName)
		if err != nil {
			return false
		}
		// Judge the spelling a second decoding reveals
		// too (%255fmethod, %2571uery), as the tunnel
		// gate does (lane CJ wave12).
		name = strings.TrimSpace(queryUnescapeRepeated(name))
		switch {
		case name == "query" || name == "operationName":
			value, err := url.QueryUnescape(rawValue)
			if err != nil {
				return false
			}
			if name == "query" {
				if seenQuery {
					return false
				}
				seenQuery, urlQuery = true, value
			} else {
				if seenOp {
					return false
				}
				seenOp, urlOp = true, value
			}
		case strings.EqualFold(name, "query") || strings.EqualFold(name, "operationName") ||
			strings.EqualFold(name, "query[]") || strings.EqualFold(name, "operationName[]"):
			return false
		case tunnelName(strings.SplitN(name, "[", 2)[0]) ||
			strings.EqualFold(name, "extensions") ||
			strings.EqualFold(name, "doc_id") ||
			strings.EqualFold(name, "documentId") ||
			strings.EqualFold(name, "document_id") ||
			strings.EqualFold(name, "persistedQuery"):
			return false
		}
	}
	if body != "" && urlQuery != "" {
		return false
	}
	if body != "" && !readbody.IsSafeReadBody(read.Method, body) {
		return false
	}
	if urlQuery != "" {
		env, _ := json.Marshal(map[string]string{"query": urlQuery, "operationName": urlOp})
		if !readbody.IsGraphQLQueryBody(string(env)) {
			return false
		}
	}
	if urlOp != "" && body != "" {
		// operationName in URL beside a body envelope
		// is an ambiguous carrier combination.
		return false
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
func IsGraphQLQueryBody(body string) bool { return readbody.IsGraphQLQueryBody(body) }

// IsSafeReadBody delegates to the shared readbody gate.
func IsSafeReadBody(method, body string) bool {
	return readbody.IsSafeReadBody(method, body)
}
