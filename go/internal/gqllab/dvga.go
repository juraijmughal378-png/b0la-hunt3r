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
//     safety bounds, like MaxBatch): aliases and
//     directives per operation (fragment spreads
//     expanded at every site), and root-field, alias
//     and directive totals across one JSON-array
//     batch. A cap refusal executes nothing — an
//     aliased/batched mutation over the cap must not
//     partially run.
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
// work under a per-request rate limit. Batch caps
// bound the same work across a whole JSON-array
// batch: per-element caps alone let ten elements
// carry ten times the alias/directive work while
// the root-field total stayed tiny (nested aliases).
// The same reset-per-unit flaw applied to bulk ids
// and introspection expansion (lane C, 2026-12-23):
// nodes(ids:) was capped per call only, so a batch
// of aliased nodes roots returned 5,000 documents,
// and the introspection payload budget reset per
// field and per batch element, so aliased/batched
// __schema walks each expanded to the full budget.
// Bulk ids and introspection nodes are therefore
// capped per operation AND across the batch. The
// selection-node validation budget was the same flaw
// one level down (review 2026-12-23): it reset per
// batch element, so ten elements each expanding
// ~4,894 fragment-diamond nodes executed ~48,940
// validation nodes under tiny root/alias/directive
// totals. Selection nodes are capped across the
// batch at the per-operation budget, like bulk ids
// and introspection nodes.
const (
	MaxAliasesPerOperation    = 20
	MaxDirectivesPerOperation = 50
	MaxBatchRootFields        = 100
	MaxBatchAliases           = 100
	MaxBatchDirectives        = 100
	MaxNodesIDsPerOperation   = 100
	MaxBatchNodesIDs          = 100
	MaxBatchSelectionNodes    = maxSelectionNodes
	MaxSearchQueryLen         = 128
)

// countAliases counts executed aliases: root fields
// and nested selections with fragment spreads
// expanded at every spread site. Root aliases
// multiply resolver calls; nested aliases multiply
// per list item (nodes(ids:) x aliased body), so
// counting root aliases only left the nested shape
// uncapped (reviewer finding 2026-12-20 wave26), and
// counting a fragment definition once left spread
// reuse uncapped — ten parents spreading a ten-alias
// fragment rendered a hundred aliases under a
// written count of twenty (2026-12-22 wave9B).
// Definitions the operation never spreads still
// count once as written, root fragments included,
// so a bogus fragment cannot ride along unexamined;
// a root fragment that was expanded into fields is
// counted through those fields, never twice.
func countAliases(fields []rootField, fragments map[string]fragmentDef) int {
	return countAmplification(fields, fragments, true)
}

// countDirectives is countAliases for directives:
// expanded at every spread site, unused definitions
// once as written.
func countDirectives(fields []rootField, fragments map[string]fragmentDef) int {
	return countAmplification(fields, fragments, false)
}

// countAmplification walks the expanded selection
// tree. The count stops past the batch cap (every
// caller only compares against a cap at or below
// it), a per-path seen set and the depth cap keep
// cyclic/deep spread chains finite — validation
// refuses those shapes before execution — and the
// selection-node budget bounds a fragment diamond
// whose aliases sit past the budget: validation
// refuses that operation as too complex instead.
func countAmplification(fields []rootField, fragments map[string]fragmentDef, aliases bool) int {
	limit := MaxBatchAliases
	if !aliases {
		limit = MaxBatchDirectives
	}
	n := 0
	nodes := 0
	reachable := map[string]bool{}
	add := func(f selField) {
		if aliases {
			if f.Name != "" && f.Key != f.Name {
				n++
			}
		} else {
			n += len(f.Directives)
		}
	}
	var walk func(sel []selField, seen map[string]bool)
	walk = func(sel []selField, seen map[string]bool) {
		for _, f := range sel {
			if n > limit || nodes > maxSelectionNodes {
				return
			}
			nodes++
			add(f)
			if f.Spread != "" {
				reachable[f.Spread] = true
				def, ok := fragments[f.Spread]
				if !ok || seen[f.Spread] || len(seen) >= MaxDocumentDepth {
					continue
				}
				next := map[string]bool{}
				for k := range seen {
					next[k] = true
				}
				next[f.Spread] = true
				walk(def.Selection, next)
				continue
			}
			walk(f.Children, seen)
		}
	}
	for _, f := range fields {
		if aliases {
			if f.Key != f.Name {
				n++
			}
		} else {
			n += len(f.Directives)
		}
		walk(f.Selection, map[string]bool{})
	}
	// Unused definitions, once as written: spreads
	// inside them are not expanded here — the named
	// definition is counted in its own turn unless
	// the operation already reached it.
	names := make([]string, 0, len(fragments))
	for name := range fragments {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		def := fragments[name]
		if reachable[name] || def.expandedRoot {
			continue
		}
		var written func(sel []selField)
		written = func(sel []selField) {
			for _, f := range sel {
				if n > limit || nodes > maxSelectionNodes {
					return
				}
				nodes++
				add(f)
				written(f.Children)
			}
		}
		written(def.Selection)
	}
	return n
}

// expandedSelectionNodes adds one element's expanded
// selection-node count to the shared batch budget,
// mirroring what executeLocked validation walks: root
// selections with spreads expanded at every site, plus
// every known-type fragment definition expanded again
// (unused definitions are validated too). Reports
// whether the batch budget is exceeded, stopping the
// walk at the cap so the check itself stays bounded.
func expandedSelectionNodes(fields []rootField, fragments map[string]fragmentDef, budget *int) bool {
	var walk func(sel []selField, seen map[string]bool) bool
	walk = func(sel []selField, seen map[string]bool) bool {
		for _, f := range sel {
			*budget++
			if *budget > MaxBatchSelectionNodes {
				return true
			}
			if f.Spread != "" {
				def, ok := fragments[f.Spread]
				if !ok || seen[f.Spread] || len(seen) >= MaxDocumentDepth {
					continue
				}
				next := map[string]bool{}
				for k := range seen {
					next[k] = true
				}
				next[f.Spread] = true
				if walk(def.Selection, next) {
					return true
				}
				continue
			}
			if walk(f.Children, seen) {
				return true
			}
		}
		return false
	}
	for _, f := range fields {
		if walk(f.Selection, map[string]bool{}) {
			return true
		}
	}
	for _, def := range fragments {
		if _, known := typeFields[canonicalTypeName(def.TypeName)]; !known {
			continue
		}
		if walk(def.Selection, map[string]bool{}) {
			return true
		}
	}
	return false
}

// batchAmplificationExceeded sums root fields,
// aliases, directives, selection nodes, bulk ids and
// introspection payload nodes across batch elements
// for the amplification caps. An element that does not
// parse contributes zero: it will answer its own
// validation error and execute nothing, so it cannot
// amplify. Directive-skipped nodes/introspection
// fields build and fetch nothing, so they contribute
// zero, matching the per-operation judgement; a
// nodes field whose ids do not validate likewise
// executes nothing. The caps are checked before ANY
// element executes, so a mutation in element one
// cannot land before an over-cap element is seen.
func batchAmplificationExceeded(batch []gqlRequest) bool {
	roots, aliases, directives, nodesIDs := 0, 0, 0, 0
	introBudget := 0
	selectionBudget := 0
	for _, req := range batch {
		_, fields, defaults, _, _, fragments, err := parseRootFields(req.Query, req.OperationName)
		if err != nil {
			continue
		}
		vars := req.Variables
		if len(defaults) > 0 {
			vars = map[string]any{}
			for k, v := range defaults {
				vars[k] = v
			}
			for k, v := range req.Variables {
				vars[k] = v
			}
		}
		// Selection budget first: an element past the
		// shared cap refuses the batch before the
		// alias/directive walks re-expand its tree.
		if expandedSelectionNodes(fields, fragments, &selectionBudget) {
			return true
		}
		roots += len(fields)
		aliases += countAliases(fields, fragments)
		directives += countDirectives(fields, fragments)
		for _, f := range fields {
			if f.skipped(vars) {
				continue
			}
			switch f.Name {
			case "nodes":
				if ids, idsErr := f.argStringsStrict("ids", vars); idsErr == "" {
					nodesIDs += len(ids)
				}
			case "__schema", "__type":
				if _, within := introspectionPayload(f, vars, fragments, &introBudget); !within {
					return true
				}
			}
		}
		if roots > MaxBatchRootFields || aliases > MaxBatchAliases ||
			directives > MaxBatchDirectives || nodesIDs > MaxBatchNodesIDs {
			return true
		}
	}
	return false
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

// introArg is one argument/input field in the
// introspection answer: name, declared type spec
// ("ID!", "[ID!]!", "Boolean") and default value as
// the GraphQL literal text introspection reports
// (nil = no default).
type introArg struct {
	name string
	typ  string
	def  any
}

type introField struct {
	name string
	typ  string // named return type, or wrapper spec for introspection's own fields
	args []introArg
}

var introQueryFields = []introField{
	{"document", "Document", []introArg{{"id", "ID!", nil}}},
	{"node", "Document", []introArg{{"id", "ID!", nil}}},
	{"nodes", "[Document]", []introArg{{"ids", "[ID!]!", nil}}},
	{"viewer", "Viewer", nil},
	{"documentsConnection", "Connection", []introArg{{"first", "Int", nil}, {"after", "String", nil}}},
	{"searchDocuments", "[Document]", []introArg{{"query", "String!", nil}}},
}

var introMutationFields = []introField{
	{"deleteDocument", "DeletePayload", []introArg{{"id", "ID!", nil}}},
	{"updateDocument", "Document", []introArg{{"input", "UpdateDocumentInput!", nil}}},
}

var includeDeprecatedArg = []introArg{{"includeDeprecated", "Boolean", "false"}}

var introObjectFields = map[string][]introField{
	"Document":      {{"id", "ID", nil}, {"title", "String", nil}, {"body", "String", nil}, {"owner", "String", nil}},
	"Viewer":        {{"documents", "[Document]", nil}},
	"Connection":    {{"edges", "Edge", nil}, {"pageInfo", "PageInfo", nil}},
	"Edge":          {{"cursor", "String", nil}, {"node", "Document", nil}},
	"PageInfo":      {{"hasNextPage", "Boolean", nil}, {"endCursor", "String", nil}},
	"DeletePayload": {{"id", "ID", nil}, {"deleted", "Boolean", nil}},
	"Node":          {{"id", "ID", nil}},
	// The introspection types describe themselves, so
	// __type(name: "__Type") and a types[] walk answer
	// like a real server (wave15A).
	"__Schema": {
		{"description", "String", nil}, {"types", "__Type", nil},
		{"queryType", "__Type", nil}, {"mutationType", "__Type", nil},
		{"subscriptionType", "__Type", nil}, {"directives", "__Directive", nil},
	},
	"__Type": {
		{"kind", "__TypeKind", nil}, {"name", "String", nil},
		{"description", "String", nil},
		{"fields", "__Field", includeDeprecatedArg},
		{"interfaces", "__Type", nil}, {"possibleTypes", "__Type", nil},
		{"enumValues", "__EnumValue", includeDeprecatedArg},
		{"inputFields", "__InputValue", nil}, {"ofType", "__Type", nil},
		{"specifiedByURL", "String", nil},
	},
	"__Field": {
		{"name", "String!", nil}, {"description", "String", nil},
		{"args", "__InputValue", nil}, {"type", "__Type!", nil},
		{"isDeprecated", "Boolean!", nil}, {"deprecationReason", "String", nil},
	},
	"__InputValue": {
		{"name", "String!", nil}, {"description", "String", nil},
		{"type", "__Type!", nil}, {"defaultValue", "String", nil},
		{"isDeprecated", "Boolean!", nil}, {"deprecationReason", "String", nil},
	},
	"__EnumValue": {
		{"name", "String!", nil}, {"description", "String", nil},
		{"isDeprecated", "Boolean!", nil}, {"deprecationReason", "String", nil},
	},
	"__Directive": {
		{"name", "String!", nil}, {"description", "String", nil},
		{"locations", "__DirectiveLocation", nil},
		{"args", "__InputValue", nil}, {"isRepeatable", "Boolean!", nil},
	},
}

var introTypeKinds = map[string]string{
	"Query": "OBJECT", "Mutation": "OBJECT", "Document": "OBJECT",
	"Viewer": "OBJECT", "Connection": "OBJECT", "Edge": "OBJECT",
	"PageInfo": "OBJECT", "DeletePayload": "OBJECT", "Node": "INTERFACE",
	"String": "SCALAR", "ID": "SCALAR", "Int": "SCALAR",
	"Boolean": "SCALAR", "UpdateDocumentInput": "INPUT_OBJECT",
	"__Schema": "OBJECT", "__Type": "OBJECT", "__Field": "OBJECT",
	"__InputValue": "OBJECT", "__EnumValue": "OBJECT", "__Directive": "OBJECT",
	"__TypeKind": "ENUM", "__DirectiveLocation": "ENUM",
}

var introEnumValues = map[string][]string{
	"__TypeKind": {"SCALAR", "OBJECT", "INTERFACE", "UNION", "ENUM",
		"INPUT_OBJECT", "LIST", "NON_NULL"},
	"__DirectiveLocation": {"QUERY", "MUTATION", "SUBSCRIPTION", "FIELD",
		"FRAGMENT_DEFINITION", "FRAGMENT_SPREAD", "INLINE_FRAGMENT",
		"VARIABLE_DEFINITION", "SCHEMA", "SCALAR", "OBJECT",
		"FIELD_DEFINITION", "ARGUMENT_DEFINITION", "INTERFACE", "UNION",
		"ENUM", "ENUM_VALUE", "INPUT_OBJECT", "INPUT_FIELD_DEFINITION"},
}

var introInputFields = map[string][]introArg{
	"UpdateDocumentInput": {
		{"id", "ID!", nil}, {"ownerId", "String!", nil}, {"body", "String!", nil},
	},
}

// introBuilder carries the payload-node budget for
// one introspection answer: types -> fields -> type
// branching multiplies per type and per field, so a
// short document could otherwise expand into an
// unbounded payload (wave15A). Past the budget the
// operation is refused whole, before execution.
type introBuilder struct {
	fragments map[string]fragmentDef
	nodes     int
	exceeded  bool
}

func (b *introBuilder) node() bool {
	b.nodes++
	if b.nodes > maxSelectionNodes {
		b.exceeded = true
		return false
	}
	return true
}

// requestedChildren merges the child selections of
// every occurrence of each field name in a selection
// set (aliases and fragment spreads/inline fragments
// resolved), so the payload builders below construct
// exactly the branches the client asked for — bounded
// by the selection itself, never an eager recursive
// schema dump (types -> fields -> type -> fields
// would not terminate built eagerly).
func requestedChildren(selection []selField, fragments map[string]fragmentDef) map[string][]selField {
	out := map[string][]selField{}
	budget := 0
	var walk func(sel []selField, seen map[string]bool)
	walk = func(sel []selField, seen map[string]bool) {
		for _, f := range sel {
			budget++
			if budget > maxSelectionNodes {
				return
			}
			if f.Spread != "" {
				if seen[f.Spread] || len(seen) >= MaxDocumentDepth {
					continue
				}
				next := map[string]bool{}
				for k := range seen {
					next[k] = true
				}
				next[f.Spread] = true
				walk(fragments[f.Spread].Selection, next)
				continue
			}
			if f.TypeCond != "" || f.Name == "" {
				walk(f.Children, seen)
				continue
			}
			if _, ok := out[f.Name]; !ok {
				out[f.Name] = nil
			}
			out[f.Name] = append(out[f.Name], f.Children...)
		}
	}
	walk(selection, map[string]bool{})
	return out
}

func (b *introBuilder) introInputValuePayload(a introArg, selection []selField) map[string]any {
	if !b.node() {
		return map[string]any{}
	}
	payload := map[string]any{
		"__typename": "__InputValue", "name": a.name, "description": nil,
		"defaultValue": a.def, "isDeprecated": false, "deprecationReason": nil,
	}
	if children, ok := requestedChildren(selection, b.fragments)["type"]; ok {
		payload["type"] = b.introTypeRefPayload(a.typ, children)
	}
	return payload
}

func (b *introBuilder) introFieldPayload(f introField, selection []selField) map[string]any {
	if !b.node() {
		return map[string]any{}
	}
	payload := map[string]any{
		"__typename": "__Field", "name": f.name, "description": nil,
		"isDeprecated": false, "deprecationReason": nil,
	}
	req := requestedChildren(selection, b.fragments)
	if children, ok := req["args"]; ok {
		args := make([]any, 0, len(f.args))
		for _, a := range f.args {
			args = append(args, b.introInputValuePayload(a, children))
		}
		payload["args"] = args
	}
	if children, ok := req["type"]; ok {
		payload["type"] = b.introTypeRefPayload(f.typ, children)
	}
	return payload
}

// introTypeRefPayload renders a type spec: wrappers
// (NON_NULL/LIST) carry name:null and ofType; a named
// type carries its full __Type payload for the
// requested branches, so fields { type { fields } }
// walks like a real server.
func (b *introBuilder) introTypeRefPayload(spec string, selection []selField) map[string]any {
	if strings.HasSuffix(spec, "!") || (strings.HasPrefix(spec, "[") && strings.HasSuffix(spec, "]")) {
		// Wrapper maps are payload nodes too: leaving
		// them uncounted multiplied the budget by the
		// wrapper depth of every arg/field type.
		if !b.node() {
			return map[string]any{}
		}
	}
	if strings.HasSuffix(spec, "!") {
		payload := map[string]any{"__typename": "__Type", "kind": "NON_NULL",
			"name": nil, "description": nil, "fields": nil, "inputFields": nil,
			"interfaces": nil, "enumValues": nil, "possibleTypes": nil,
			"specifiedByURL": nil}
		if children, ok := requestedChildren(selection, b.fragments)["ofType"]; ok {
			payload["ofType"] = b.introTypeRefPayload(strings.TrimSuffix(spec, "!"), children)
		} else {
			payload["ofType"] = nil
		}
		return payload
	}
	if strings.HasPrefix(spec, "[") && strings.HasSuffix(spec, "]") {
		payload := map[string]any{"__typename": "__Type", "kind": "LIST",
			"name": nil, "description": nil, "fields": nil, "inputFields": nil,
			"interfaces": nil, "enumValues": nil, "possibleTypes": nil,
			"specifiedByURL": nil}
		if children, ok := requestedChildren(selection, b.fragments)["ofType"]; ok {
			payload["ofType"] = b.introTypeRefPayload(spec[1:len(spec)-1], children)
		} else {
			payload["ofType"] = nil
		}
		return payload
	}
	return b.introTypePayload(spec, selection)
}

func (b *introBuilder) introTypePayload(name string, selection []selField) map[string]any {
	if !b.node() {
		return map[string]any{}
	}
	kind, known := introTypeKinds[name]
	if !known {
		return nil
	}
	payload := map[string]any{
		"__typename": "__Type", "name": name, "kind": kind,
		"description": nil, "specifiedByURL": nil, "ofType": nil,
	}
	req := requestedChildren(selection, b.fragments)
	if children, ok := req["fields"]; ok {
		var fields []introField
		switch name {
		case "Query":
			fields = introQueryFields
		case "Mutation":
			fields = introMutationFields
		default:
			fields = introObjectFields[name]
		}
		if kind != "OBJECT" && kind != "INTERFACE" {
			// Scalars, enums and input objects have no
			// fields in GraphQL introspection: null.
			payload["fields"] = nil
		} else {
			out := make([]any, 0, len(fields))
			for _, f := range fields {
				out = append(out, b.introFieldPayload(f, children))
			}
			payload["fields"] = out
		}
	}
	if children, ok := req["inputFields"]; ok {
		if inputs, isInput := introInputFields[name]; isInput {
			out := make([]any, 0, len(inputs))
			for _, a := range inputs {
				out = append(out, b.introInputValuePayload(a, children))
			}
			payload["inputFields"] = out
		} else {
			payload["inputFields"] = nil
		}
	}
	if children, ok := req["interfaces"]; ok {
		if kind != "OBJECT" && kind != "INTERFACE" {
			payload["interfaces"] = nil
		} else {
			out := []any{}
			if name == "Document" {
				out = append(out, b.introTypePayload("Node", children))
			}
			payload["interfaces"] = out
		}
	}
	if children, ok := req["possibleTypes"]; ok {
		if name == "Node" {
			payload["possibleTypes"] = []any{b.introTypePayload("Document", children)}
		} else {
			payload["possibleTypes"] = nil
		}
	}
	if _, ok := req["enumValues"]; ok {
		if values, isEnum := introEnumValues[name]; isEnum {
			out := make([]any, 0, len(values))
			for _, v := range values {
				// Enum value maps are payload nodes
				// too (up to 19 per enum type node).
				if !b.node() {
					break
				}
				out = append(out, map[string]any{
					"__typename": "__EnumValue", "name": v, "description": nil,
					"isDeprecated": false, "deprecationReason": nil})
			}
			payload["enumValues"] = out
		} else {
			payload["enumValues"] = nil
		}
	}
	return payload
}

func (b *introBuilder) introDirectivePayload(name string, locations []string, args []introArg, selection []selField) map[string]any {
	if !b.node() {
		return map[string]any{}
	}
	payload := map[string]any{
		"__typename": "__Directive", "name": name, "description": nil,
		"isRepeatable": false,
	}
	req := requestedChildren(selection, b.fragments)
	if _, ok := req["locations"]; ok {
		locs := make([]any, 0, len(locations))
		for _, l := range locations {
			locs = append(locs, l)
		}
		payload["locations"] = locs
	}
	if children, ok := req["args"]; ok {
		out := make([]any, 0, len(args))
		for _, a := range args {
			out = append(out, b.introInputValuePayload(a, children))
		}
		payload["args"] = out
	}
	return payload
}

// introspectionPayload returns the __schema / __type
// answer naming the lab's root fields, types and
// directives, in the shape the standard
// getIntrospectionQuery walks (wave15A: description,
// subscriptionType, types[].fields, inputFields,
// interfaces, enumValues, possibleTypes, ofType
// wrappers, directive args — previously refused or
// silently omitted). Deliberately schema shape only:
// enough for discovery tooling to enumerate
// document/node/nodes/searchDocuments/deleteDocument/
// updateDocument and their arguments, nothing about
// stored documents or their owners. Construction is
// selection-guided, so its cost follows the request.
// The node budget is the caller's, shared across
// every introspection field in the operation (and,
// in batchAmplificationExceeded, across the batch):
// a fresh budget per field let 21 aliased __schema
// walks each expand to the full cap (lane C).
func introspectionPayload(f rootField, vars map[string]any, fragments map[string]fragmentDef, budget *int) (map[string]any, bool) {
	b := &introBuilder{fragments: fragments, nodes: *budget}
	defer func() { *budget = b.nodes }()
	if f.Name == "__type" {
		payload := b.introTypePayload(f.argString("name", vars), f.Selection)
		return payload, !b.exceeded
	}
	payload := map[string]any{
		"__typename": "__Schema", "description": nil, "subscriptionType": nil,
	}
	req := requestedChildren(f.Selection, b.fragments)
	if children, ok := req["queryType"]; ok {
		payload["queryType"] = b.introTypePayload("Query", children)
	}
	if children, ok := req["mutationType"]; ok {
		payload["mutationType"] = b.introTypePayload("Mutation", children)
	}
	if children, ok := req["types"]; ok {
		typeNames := make([]string, 0, len(introTypeKinds))
		for name := range introTypeKinds {
			typeNames = append(typeNames, name)
		}
		sort.Strings(typeNames)
		types := make([]any, 0, len(typeNames))
		for _, name := range typeNames {
			types = append(types, b.introTypePayload(name, children))
		}
		payload["types"] = types
	}
	if children, ok := req["directives"]; ok {
		// Executable directive locations are FIELD /
		// FRAGMENT_SPREAD / INLINE_FRAGMENT;
		// FIELD_DEFINITION is where @deprecated
		// applies, not @skip/@include.
		executable := []string{"FIELD", "FRAGMENT_SPREAD", "INLINE_FRAGMENT"}
		ifArg := []introArg{{"if", "Boolean!", nil}}
		payload["directives"] = []any{
			b.introDirectivePayload("include", executable, ifArg, children),
			b.introDirectivePayload("skip", executable, ifArg, children),
			b.introDirectivePayload("deprecated",
				[]string{"FIELD_DEFINITION", "ARGUMENT_DEFINITION",
					"INPUT_FIELD_DEFINITION", "ENUM_VALUE"},
				[]introArg{{"reason", "String", `"No longer supported"`}},
				children),
		}
	}
	return payload, !b.exceeded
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
