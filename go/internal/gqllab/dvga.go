package gqllab

// DVGA-style attack classes (2026-12-20 night).
//
// DVGA (Damn Vulnerable GraphQL Application, the
// candidate named in docs/graphql-confirmation-prep.md)
// groups its exercises roughly as: information
// disclosure (introspection left on, verbose
// "did you mean" field suggestions), denial of service
// by amplification (JSON-array batching, alias
// overloading, directive overloading), broken access
// control / IDOR on object fields and mutations, and
// injection through search-style arguments (its paste
// search is the SQLi-shaped surface).
//
// This file models the subset that belongs in a BOLA
// lab, honestly labelled controlled-local:
//
//   - searchDocuments(query:): a search resolver added
//     after the partial fix, so partial mode forgets
//     it like node/delete/update. In vulnerable and
//     partial mode the argument is treated as a LIKE
//     pattern (% and _ are wildcards — the injection
//     shape) over every document; in defended mode it
//     is a literal substring scoped to the caller plus
//     shared documents. The two failure halves
//     (unscoped + wildcard) are judged as separate
//     proof paths so neither is conflated.
//   - Amplification caps that hold in EVERY mode (lab
//     safety bounds, like MaxBatch): aliases per
//     operation, directives per operation, and total
//     root fields across one JSON-array batch. A cap
//     refusal executes nothing — an aliased/batched
//     mutation over the cap must not partially run.
//   - Richer introspection: __schema { types
//     directives }, __type for every lab type with
//     field args/types, so discovery tooling that
//     walks args (not just field names) can be
//     exercised. Still schema shape only, still
//     authenticated, still no document data.
//   - Verbose field suggestions on unknown fields
//     ("did you mean ...?"), the clairvoyance-style
//     disclosure DVGA models, present in every mode
//     for the same reason introspection is: the lab
//     models an endpoint that left discovery on.
//     Ownership judging is unaffected.

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Amplification caps. Signals elsewhere in the tool
// flag aliases >= 20 as loud; the lab refuses beyond
// that so one POST cannot carry unbounded resolver
// work under a per-request rate limit.
const (
	MaxAliasesPerOperation    = 20
	MaxDirectivesPerOperation = 50
	MaxBatchRootFields        = 100
	MaxSearchQueryLen         = 128
)

// countAliases counts aliases syntactically — root
// fields, nested selections, and fragment definitions
// once each, like countDirectives. Root aliases
// multiply resolver calls; nested aliases multiply
// per list item (nodes(ids:) x aliased body), so
// counting root aliases only left the nested shape
// uncapped (reviewer finding 2026-12-20 wave26).
func countAliases(fields []rootField, fragments map[string]fragmentDef) int {
	n := 0
	nodes := 0
	var walk func(sel []selField)
	walk = func(sel []selField) {
		for _, f := range sel {
			nodes++
			if nodes > maxSelectionNodes {
				return
			}
			if f.Name != "" && f.Key != f.Name {
				n++
			}
			walk(f.Children)
		}
	}
	for _, f := range fields {
		if f.Key != f.Name {
			n++
		}
		walk(f.Selection)
	}
	names := make([]string, 0, len(fragments))
	for name := range fragments {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		// Root fragments are already expanded into
		// fields above; counting their definitions
		// again would double-count one written alias.
		if fragments[name].TypeName == "Query" || fragments[name].TypeName == "Mutation" {
			continue
		}
		walk(fragments[name].Selection)
	}
	return n
}

// countDirectives counts directives syntactically —
// as written in the operation plus fragment
// definitions once each — because the attacker's
// payload (and a real server's validation work) is
// the written document, not its expansion. The walk
// is over the parsed tree, which the selection-node
// budget already bounds at execution; here a simple
// node cap keeps a pathological tree cheap to refuse.
func countDirectives(fields []rootField, fragments map[string]fragmentDef) int {
	n := 0
	nodes := 0
	var walk func(sel []selField)
	walk = func(sel []selField) {
		for _, f := range sel {
			nodes++
			if nodes > maxSelectionNodes {
				return
			}
			n += len(f.Directives)
			walk(f.Children)
		}
	}
	for _, f := range fields {
		n += len(f.Directives)
		walk(f.Selection)
	}
	// Fragment definitions are written once even when
	// spread many times; count them once.
	names := make([]string, 0, len(fragments))
	for name := range fragments {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		walk(fragments[name].Selection)
	}
	return n
}

// batchRootFieldTotal sums root fields across batch
// elements for the amplification cap. An element that
// does not parse contributes zero: it will answer its
// own validation error and execute nothing, so it
// cannot amplify. The cap is checked before ANY
// element executes, so a mutation in element one
// cannot land before an over-cap element is seen.
func batchRootFieldTotal(batch []gqlRequest) int {
	total := 0
	for _, req := range batch {
		_, fields, _, _, _, _, err := parseRootFields(req.Query, req.OperationName)
		if err != nil {
			continue
		}
		total += len(fields)
		if total > MaxBatchRootFields {
			return total
		}
	}
	return total
}

// validateSearchArgs pre-validates the search shape
// before any field executes: query present, a string,
// non-empty (an empty search dumping the collection
// would manufacture the leak), and length-capped.
func validateSearchArgs(f rootField, vars map[string]any) string {
	// Strict string: argStringOK coerces integer
	// variables (GraphQL ID semantics), but query is
	// String! — a numeric variable is a validation
	// error, not a search for "42".
	raw, present := f.Args["query"]
	if ref, isRef := raw.(varRef); isRef {
		raw, present = vars[ref.name]
	}
	q, isStr := raw.(string)
	if !present || !isStr {
		return "query argument required"
	}
	if strings.TrimSpace(q) == "" {
		return "query argument must not be empty"
	}
	if len(q) > MaxSearchQueryLen {
		return "query argument too long"
	}
	return ""
}

// likeMatch reports whether s matches a SQL LIKE
// pattern (% = any run, _ = any single byte),
// case-insensitively. Only the vulnerable/partial
// search resolver uses it — that is the modelled
// injection. Iterative two-pointer match, no
// recursion, so a pattern of many % cannot blow up.
func likeMatch(pattern, s string) bool {
	p, t := strings.ToLower(pattern), strings.ToLower(s)
	px, tx, star, mark := 0, 0, -1, 0
	for tx < len(t) {
		switch {
		case px < len(p) && (p[px] == '_' || p[px] == t[tx]):
			px++
			tx++
		case px < len(p) && p[px] == '%':
			star, mark = px, tx
			px++
		case star >= 0:
			px = star + 1
			mark++
			tx = mark
		default:
			return false
		}
	}
	for px < len(p) && p[px] == '%' {
		px++
	}
	return px == len(p)
}

// searchLocked resolves searchDocuments. Defended:
// literal case-insensitive substring over title+body,
// scoped to the caller plus shared (the viewer rule).
// Vulnerable/partial: the resolver was added after
// the fix — unscoped, and the argument is a LIKE
// pattern wrapped in %...%, so "%" alone enumerates
// the collection and "_" probes single characters.
func (s *Server) searchLocked(who string, f rootField, vars map[string]any, fragments map[string]fragmentDef) any {
	q, _ := f.argStringOK("query", vars)
	ids := make([]string, 0, len(s.docs))
	for id := range s.docs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := []any{}
	for _, id := range ids {
		d := s.docs[id]
		hay := d.Title + "\n" + d.Body
		if s.enforces("searchDocuments") {
			if d.Owner != who && !d.Shared {
				continue
			}
			if !strings.Contains(strings.ToLower(hay), strings.ToLower(q)) {
				continue
			}
		} else if !likeMatch("%"+q+"%", hay) {
			continue
		}
		out = append(out, docSelected(d, f.Selection, vars, fragments))
	}
	return out
}

// --- verbose field suggestions (information disclosure) ---

// editDistance is plain Levenshtein over bytes;
// GraphQL names are ASCII, and both sides are short
// (the unknown name is length-capped before echo).
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min3(cur[j-1]+1, prev[j]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

func min3(a, b, c int) int {
	if b < a {
		a = b
	}
	if c < a {
		a = c
	}
	return a
}

// suggestField returns the closest known field within
// edit distance 2 (or a prefix relationship), the
// shape real servers leak in validation errors.
// Deterministic: candidates are scanned sorted and a
// strictly smaller distance is required to replace.
func suggestField(unknown string, known map[string]bool) string {
	if len(unknown) < 3 || len(unknown) > 64 {
		return ""
	}
	names := make([]string, 0, len(known))
	for name := range known {
		names = append(names, name)
	}
	sort.Strings(names)
	best, bestDist := "", 3 // accept distance <= 2
	for _, name := range names {
		d := editDistance(strings.ToLower(unknown), strings.ToLower(name))
		if strings.HasPrefix(strings.ToLower(name), strings.ToLower(unknown)) ||
			strings.HasPrefix(strings.ToLower(unknown), strings.ToLower(name)) {
			if d > 2 {
				d = 2
			}
		}
		if d < bestDist {
			best, bestDist = name, d
		}
	}
	return best
}

// unknownFieldMessage builds the verbose validation
// message for an unknown field, with a suggestion
// when one is close. The echoed name is a GraphQL
// name token ([_A-Za-z][_0-9A-Za-z]*) length-capped,
// so it cannot smuggle arbitrary reflected content.
func unknownFieldMessage(unknown string, known map[string]bool) string {
	if len(unknown) > 64 {
		unknown = unknown[:64]
	}
	msg := "unknown field " + unknown
	if s := suggestField(unknown, known); s != "" {
		msg += "; did you mean " + s + "?"
	}
	return msg
}

// --- richer introspection ---

type introField struct {
	name string
	typ  string // named return type
	args []string
}

var introQueryFields = []introField{
	{"document", "Document", []string{"id"}},
	{"node", "Document", []string{"id"}},
	{"nodes", "Document", []string{"ids"}},
	{"viewer", "Viewer", nil},
	{"documentsConnection", "Connection", []string{"first", "after"}},
	{"searchDocuments", "Document", []string{"query"}},
}

var introMutationFields = []introField{
	{"deleteDocument", "DeletePayload", []string{"id"}},
	{"updateDocument", "Document", []string{"input"}},
}

var introObjectFields = map[string][]introField{
	"Document":      {{"id", "ID", nil}, {"title", "String", nil}, {"body", "String", nil}, {"owner", "String", nil}},
	"Viewer":        {{"documents", "Document", nil}},
	"Connection":    {{"edges", "Edge", nil}, {"pageInfo", "PageInfo", nil}},
	"Edge":          {{"cursor", "String", nil}, {"node", "Document", nil}},
	"PageInfo":      {{"hasNextPage", "Boolean", nil}, {"endCursor", "String", nil}},
	"DeletePayload": {{"id", "ID", nil}, {"deleted", "Boolean", nil}},
	"Node":          {{"id", "ID", nil}},
}

var introTypeKinds = map[string]string{
	"Query": "OBJECT", "Mutation": "OBJECT", "Document": "OBJECT",
	"Viewer": "OBJECT", "Connection": "OBJECT", "Edge": "OBJECT",
	"PageInfo": "OBJECT", "DeletePayload": "OBJECT", "Node": "INTERFACE",
	"String": "SCALAR", "ID": "SCALAR", "Int": "SCALAR",
	"Boolean": "SCALAR", "UpdateDocumentInput": "INPUT_OBJECT",
}

func introType(name string) map[string]any {
	return map[string]any{"__typename": "__Type", "name": name, "kind": introTypeKinds[name]}
}

func introFieldsPayload(fields []introField) []any {
	out := make([]any, 0, len(fields))
	for _, f := range fields {
		args := make([]any, 0, len(f.args))
		for _, a := range f.args {
			args = append(args, map[string]any{"__typename": "__InputValue", "name": a})
		}
		out = append(out, map[string]any{
			"__typename": "__Field", "name": f.name,
			"type": introType(f.typ), "args": args,
		})
	}
	return out
}

func introTypePayload(name string) map[string]any {
	if _, known := introTypeKinds[name]; !known {
		return nil
	}
	payload := introType(name)
	switch name {
	case "Query":
		payload["fields"] = introFieldsPayload(introQueryFields)
	case "Mutation":
		payload["fields"] = introFieldsPayload(introMutationFields)
	default:
		if fields, ok := introObjectFields[name]; ok {
			payload["fields"] = introFieldsPayload(fields)
		} else {
			// Scalars and input objects have no fields
			// in GraphQL introspection: null, not [].
			payload["fields"] = nil
		}
	}
	return payload
}

// introspectionPayload returns the __schema / __type
// answer naming the lab's root fields, types and
// directives. Deliberately schema shape only: enough
// for discovery tooling to enumerate
// document/node/nodes/searchDocuments/deleteDocument/
// updateDocument and their arguments, nothing about
// stored documents or their owners.
func introspectionPayload(f rootField, vars map[string]any) map[string]any {
	if f.Name == "__type" {
		return introTypePayload(f.argString("name", vars))
	}
	typeNames := make([]string, 0, len(introTypeKinds))
	for name := range introTypeKinds {
		typeNames = append(typeNames, name)
	}
	sort.Strings(typeNames)
	types := make([]any, 0, len(typeNames))
	for _, name := range typeNames {
		types = append(types, introType(name))
	}
	queryType := introType("Query")
	queryType["fields"] = introFieldsPayload(introQueryFields)
	mutationType := introType("Mutation")
	mutationType["fields"] = introFieldsPayload(introMutationFields)
	return map[string]any{
		"__typename":   "__Schema",
		"queryType":    queryType,
		"mutationType": mutationType,
		"types":        types,
		"directives": []any{
			map[string]any{"__typename": "__Directive", "name": "skip",
				"locations": []any{"FIELD_DEFINITION", "FRAGMENT_SPREAD", "INLINE_FRAGMENT"}},
			map[string]any{"__typename": "__Directive", "name": "include",
				"locations": []any{"FIELD_DEFINITION", "FRAGMENT_SPREAD", "INLINE_FRAGMENT"}},
			map[string]any{"__typename": "__Directive", "name": "deprecated",
				"locations": []any{"FIELD_DEFINITION", "ARGUMENT_DEFINITION"}},
		},
	}
}

// --- proof-path shapes ---

const (
	// Alias on the FIXED direct field: aliasing itself
	// is not the bypass — partial must stay
	// NOT_CONFIRMED here while alias.node confirms.
	qAliasDocument = `query($own: ID!, $victim: ID!) { mine: document(id: $own) { id title body owner } theirs: document(id: $victim) { id title body owner } }`
	// Directive-gated victim read on the forgotten
	// node resolver: @include/@skip must not change
	// authorisation, only execution.
	qDirectiveNode = `query($id: ID!, $show: Boolean! = true) { node(id: $id) @include(if: $show) @skip(if: false) { id title body owner } }`
	// Search resolver (forgotten in partial): plain
	// term matching both private titles.
	qSearch = `query($q: String!) { searchDocuments(query: $q) { id title body owner } }`
)

// batchAliasExchange batches an introspection element
// (discovery control: schema only, no marker) with an
// aliased own+victim node element — the DVGA chain
// "enumerate, then batch the IDOR" in one POST.
func batchAliasExchange(url string) models.Exchange {
	envs := []map[string]any{
		{"query": `query { __schema { queryType { fields { name } } } }`},
		{"query": qAliasNode, "variables": map[string]any{
			"own": GlobalID("2"), "victim": GlobalID("1")}},
	}
	raw, _ := json.Marshal(envs)
	return models.Exchange{IdentityLabel: "alice", Method: "POST", URL: url, RequestBody: string(raw)}
}
