// Package gqllab is a controlled, loopback-only GraphQL
// lab plus a live proof runner (2026-12-19).
//
// Why it exists: the Phase 1 gaps were "live GraphQL
// proof" and "live delete confirmation". crAPI/Juice Shop
// defended the delete attempts and expose no suitable
// GraphQL object surface, so those proofs could not be
// honestly claimed from the existing labs. This package
// closes the *engine* half of the gap: a self-built
// GraphQL service with per-resolver ownership checks that
// can be switched vulnerable / defended / partial-fix,
// against which the real replay engine, oracle and
// stateverify run end to end over HTTP — direct field,
// node(id:) global-ID refetch, nodes(ids:) bulk refetch,
// aliased node reads (own + victim in one operation),
// JSON-array batching, fragment and literal-ID document
// reads, nested viewer.documents, a searchDocuments
// resolver (DVGA-style search: unscoped LIKE-pattern
// matching when vulnerable), a deleteDocument
// mutation, and an updateDocument mutation whose
// vulnerable form authorises against the client-supplied
// input.ownerId (the second identifier) instead of the
// session identity. The alias/batch/bulk paths are the ones
// 2026-12-20 research (OWASP WSTG BOLA bulk access;
// GraphQL alias/node resolver literature) and yesterday's
// confirmation-prep checklist named as unexercised.
//
// Honesty contract: results from this lab prove the
// engine judges GraphQL shapes correctly. They are NOT
// evidence about crAPI, Juice Shop, or any third-party
// product, and every report surface must label them
// "controlled local lab".
package gqllab

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/globalid"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/stateverify"
)

// Mode selects which resolvers enforce ownership.
type Mode string

const (
	// Vulnerable: no resolver checks ownership (the
	// classic bolted-on-at-HTTP-layer failure).
	Vulnerable Mode = "vulnerable"
	// Defended: every resolver checks ownership;
	// cross-owner reads return data:null + FORBIDDEN,
	// cross-owner delete is refused and state is intact.
	Defended Mode = "defended"
	// Partial: direct document, viewer, nodes(ids:) and
	// documentsConnection fixed; node(id:) — and
	// therefore aliased/batch/directive-gated node
	// reads — plus searchDocuments and the delete and
	// update mutations forgotten (search and write
	// handlers added after the read fix).
	// The partial-fix shape gql-paths warns about: a fix
	// on the paths the client SDK uses does not cover
	// the generic refetch paths.
	Partial Mode = "partial"
)

// ValidMode reports whether m is a known mode.
func ValidMode(m Mode) bool {
	return m == Vulnerable || m == Defended || m == Partial
}

// Lab identities. These are throwaway loopback fixture
// tokens, not credentials for anything real.
const (
	aliceToken = "lab-alice-token"
	bobToken   = "lab-bob-token"
)

type document struct {
	ID     string
	Owner  string
	Title  string
	Body   string // carries the owner's canary marker
	Shared bool
}

// Server is the in-memory GraphQL lab. Safe for
// concurrent use.
type Server struct {
	Mode Mode

	mu   sync.Mutex
	docs map[string]*document
	// AliceMarker/BobMarker are the planted canaries.
	// Callers must never print them raw; use hashes.
	AliceMarker string
	BobMarker   string
	// Requests counts GraphQL operations served, per
	// root field, for audit assertions in tests. It is
	// written under mu while traffic is live, so reading
	// the map directly is only safe once the lab is
	// quiescent; poll RequestCount during traffic
	// (wave 4B race). Mode/AliceMarker/BobMarker are
	// set by New and must not be mutated afterwards.
	Requests map[string]int
}

// RequestCount reports how many times the named root
// field has executed. Safe to call while traffic is
// live, unlike reading Requests directly.
func (s *Server) RequestCount(field string) int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Requests[field]
}

// New builds a lab in the given mode with fresh canaries.
func New(mode Mode) (*Server, error) {
	if !ValidMode(mode) {
		return nil, fmt.Errorf("gqllab: unknown mode %q", mode)
	}
	am, err := canary.Mint()
	if err != nil {
		return nil, err
	}
	bm, err := canary.Mint()
	if err != nil {
		return nil, err
	}
	s := &Server{Mode: mode, AliceMarker: am, BobMarker: bm,
		docs: map[string]*document{}, Requests: map[string]int{}}
	s.plantLocked()
	return s, nil
}

func (s *Server) plantLocked() {
	s.docs = map[string]*document{
		"1": {ID: "1", Owner: "alice", Title: "alice private note", Body: s.AliceMarker},
		"2": {ID: "2", Owner: "bob", Title: "bob private note", Body: s.BobMarker},
		"3": {ID: "3", Owner: "alice", Title: "shared roadmap", Body: "shared with the whole team", Shared: true},
	}
}

// Replant restores the seed documents (used between the
// two clean delete runs so run two is independent).
func (s *Server) Replant() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.plantLocked()
}

// GlobalID renders the Relay-style opaque ID. It is just
// base64("Document:<id>") — encoding, not authorisation.
func GlobalID(id string) string {
	return base64.StdEncoding.EncodeToString([]byte("Document:" + id))
}

// decodeGlobalID resolves the lab's global-ID dialects to
// a local document ID: base64("Document:<id>") — decoded
// laxly, as many real resolvers do (padding optional,
// surrounding whitespace and embedded newlines tolerated,
// non-canonical trailing bits accepted; the canary marker,
// not the spelling, is what the oracle judges) — and the
// strict URI dialect gid://lab/Document/<id> (added
// 2026-12-25, Shopify/GitLab shape). A gid naming another
// service or type does not resolve here, exactly as a
// base64 User:<id> does not: type/service confusion must
// stay a null, never a served document.
func decodeGlobalID(gid string) (string, bool) {
	if strings.HasPrefix(gid, "gid://") {
		g, ok := globalid.Decode(gid)
		if !ok || g.Service != "lab" || g.Type != "Document" {
			return "", false
		}
		return g.LocalID, true
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(gid))
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(gid))
		if err != nil {
			return "", false
		}
	}
	parts := strings.SplitN(string(raw), ":", 2)
	if len(parts) != 2 || parts[0] != "Document" || parts[1] == "" {
		return "", false
	}
	return parts[1], true
}

func identityOf(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	// The auth scheme is case-insensitive (RFC 7235):
	// "bearer <token>" is the same credential, and
	// reading it as unauthenticated manufactures a
	// defended shape in vulnerable mode (2026-12-26).
	if len(auth) < len("Bearer ") ||
		!strings.EqualFold(auth[:len("Bearer ")], "Bearer ") {
		return ""
	}
	switch strings.TrimSpace(auth[len("Bearer "):]) {
	case aliceToken:
		return "alice"
	case bobToken:
		return "bob"
	}
	return ""
}

// enforces reports whether the named resolver checks
// ownership in this mode.
func (s *Server) enforces(resolver string) bool {
	switch s.Mode {
	case Defended:
		return true
	case Partial:
		return resolver == "document" || resolver == "viewer" || resolver == "nodes" || resolver == "documentsConnection"
	case Vulnerable:
		return false
	default:
		// A hand-built or mutated Mode New would have
		// refused ("Defended", "") must fail closed,
		// never fall through to vulnerable (lane BD
		// 2026-12-29).
		return true
	}
}

type gqlRequest struct {
	Query         string         `json:"query"`
	Variables     map[string]any `json:"variables"`
	OperationName string         `json:"operationName"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func docJSON(d *document) map[string]any {
	return map[string]any{"__typename": "Document", "id": GlobalID(d.ID), "title": d.Title, "body": d.Body, "owner": d.Owner}
}

// renderObject renders a full object map through the
// requested selection set: only requested fields,
// aliases honoured, @skip/@include honoured at every
// level, fragment spreads and inline fragments
// resolved. An empty selection renders NOTHING —
// never the full object (manufactured proof, second
// review 2026-12-20). Validation refuses empty
// selections on object fields before execution.
func renderObject(full map[string]any, selection []selField, vars map[string]any, fragments map[string]fragmentDef) map[string]any {
	out := map[string]any{}
	budget := 0
	var walk func(fields []selField, seen map[string]bool)
	walk = func(fields []selField, seen map[string]bool) {
		for _, f := range fields {
			budget++
			if budget > maxSelectionNodes {
				return
			}
			probe := rootField{Directives: f.Directives}
			if probe.skipped(vars) {
				continue
			}
			if f.Spread != "" {
				if seen[f.Spread] || len(seen) >= MaxDocumentDepth {
					// Validation refuses chains past
					// the depth cap; render stays
					// bounded even if called without it.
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
			v, ok := full[f.Name]
			if !ok {
				continue
			}
			rendered := renderValue(v, f.Children, vars, fragments)
			if existing, dup := out[f.Key]; dup {
				// Field merging: the same field reached
				// through two fragments renders the union
				// of both selection sets, never last-wins.
				out[f.Key] = mergeRendered(existing, rendered)
			} else {
				out[f.Key] = rendered
			}
		}
	}
	walk(selection, map[string]bool{})
	return out
}

// mergeRendered unions two renderings of one merged
// field: maps merge key-wise, lists merge per index.
func mergeRendered(a, b any) any {
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok {
			return b
		}
		for k, v := range bv {
			if existing, dup := av[k]; dup {
				av[k] = mergeRendered(existing, v)
			} else {
				av[k] = v
			}
		}
		return av
	case []any:
		bv, ok := b.([]any)
		if !ok || len(bv) != len(av) {
			return b
		}
		for i := range av {
			av[i] = mergeRendered(av[i], bv[i])
		}
		return av
	default:
		return b
	}
}

func renderValue(v any, children []selField, vars map[string]any, fragments map[string]fragmentDef) any {
	switch t := v.(type) {
	case map[string]any:
		if len(children) == 0 {
			return map[string]any{}
		}
		return renderObject(t, children, vars, fragments)
	case []any:
		out := make([]any, 0, len(t))
		for _, item := range t {
			out = append(out, renderValue(item, children, vars, fragments))
		}
		return out
	case *document:
		return renderObject(docJSON(t), children, vars, fragments)
	default:
		return v
	}
}

func docSelected(d *document, selection []selField, vars map[string]any, fragments map[string]fragmentDef) map[string]any {
	return renderObject(docJSON(d), selection, vars, fragments)
}

// typeFields is the lab schema for selection
// validation: field name -> child type ("" = scalar,
// "[]" prefix = list of object type).
var typeFields = map[string]map[string]string{
	"Document":      {"__typename": "", "id": "", "title": "", "body": "", "owner": ""},
	"Node":          {"__typename": "", "id": ""},
	"Viewer":        {"__typename": "", "documents": "[]Document"},
	"Connection":    {"__typename": "", "edges": "[]Edge", "pageInfo": "PageInfo"},
	"Edge":          {"__typename": "", "cursor": "", "node": "Document"},
	"PageInfo":      {"__typename": "", "hasNextPage": "", "endCursor": ""},
	"DeletePayload": {"__typename": "", "id": "", "deleted": ""},
	"Schema": {"__typename": "", "description": "", "queryType": "Type", "mutationType": "Type",
		"subscriptionType": "Type", "types": "[]Type", "directives": "[]Directive"},
	"Type": {"__typename": "", "name": "", "kind": "", "description": "", "fields": "[]Field",
		"inputFields": "[]InputValue", "interfaces": "[]Type", "enumValues": "[]__EnumValue",
		"possibleTypes": "[]Type", "ofType": "Type", "specifiedByURL": ""},
	"Field": {"__typename": "", "name": "", "description": "", "type": "Type", "args": "[]InputValue",
		"isDeprecated": "", "deprecationReason": ""},
	"Directive": {"__typename": "", "name": "", "description": "", "locations": "",
		"args": "[]InputValue", "isRepeatable": ""},
	"InputValue": {"__typename": "", "name": "", "description": "", "type": "Type",
		"defaultValue": "", "isDeprecated": "", "deprecationReason": ""},
	"__EnumValue": {"__typename": "", "name": "", "description": "",
		"isDeprecated": "", "deprecationReason": ""},
}

var rootReturnType = map[string]string{
	"document": "Document", "node": "Document", "nodes": "Document",
	"viewer": "Viewer", "documentsConnection": "Connection",
	"searchDocuments": "Document",
	"deleteDocument":  "DeletePayload", "updateDocument": "Document",
	"__schema": "Schema", "__type": "Type",
}

// maxSelectionNodes bounds total selection nodes
// visited per operation (one budget shared across
// root fields and fragment definitions): fragment
// diamonds expand exponentially under a per-path
// cycle guard, and nested aliases are otherwise
// uncapped.
const maxSelectionNodes = 5000

// canonicalTypeName maps real GraphQL introspection
// type names (__Schema, __Type, ...) to the lab's
// internal schema keys, so a fragment written the way
// discovery tooling writes it (on __Schema) validates
// against the same type the executor renders.
func canonicalTypeName(name string) string {
	switch name {
	case "__Schema":
		return "Schema"
	case "__Type":
		return "Type"
	case "__Field":
		return "Field"
	case "__Directive":
		return "Directive"
	case "__InputValue":
		return "InputValue"
	}
	return name
}

// isDocumentNodePair reports the one interface/
// implementation pairing the lab schema has: Document
// implements Node, so fragments on either may appear
// inside a selection of the other.
func isDocumentNodePair(a, b string) bool {
	return (a == "Document" && b == "Node") || (a == "Node" && b == "Document")
}

// validateSelectionBudget checks one selection set
// against its type: known fields only, scalars take
// no subselection, objects require one, fragment
// types must match (Node interface allowed on
// Document), spreads must exist, not cycle and stay
// within the depth cap, directive conditions must
// be present booleans, duplicate response keys
// refused. Returns "" or a message. The budget is
// shared by the caller across the whole operation.
func validateSelectionBudget(selection []selField, typeName string, vars map[string]any, fragments map[string]fragmentDef, seen map[string]bool, keys map[string]string, budget *int) string {
	typeName = canonicalTypeName(typeName)
	fields, known := typeFields[typeName]
	if !known {
		return "unknown type in selection"
	}
	for _, f := range selection {
		*budget++
		if *budget > maxSelectionNodes {
			return "selection too complex"
		}
		if len(f.Args) > 0 {
			// The one argument standard introspection
			// carries in a selection set:
			// fields/enumValues(includeDeprecated:).
			// Anything else — or a non-boolean value,
			// literal, variable or missing — refuses,
			// like a validating server. Declared-type
			// mismatches ($d: String) are refused in
			// parseRootFields, which knows declarations.
			raw, only := f.Args["includeDeprecated"]
			if typeName != "Type" || (f.Name != "fields" && f.Name != "enumValues") ||
				len(f.Args) != 1 || !only {
				return "unknown argument in selection"
			}
			if ref, isRef := raw.(varRef); isRef {
				raw = vars[ref.name]
			}
			// Explicit null for the nullable Boolean
			// is "not provided" (the false default),
			// not a type error (2026-12-28).
			if raw != nil {
				if _, isBool := raw.(bool); !isBool {
					return "includeDeprecated must be a boolean"
				}
			}
		}
		for _, d := range f.Directives {
			if d.Name != "skip" && d.Name != "include" {
				return "unknown directive"
			}
			if _, ok := directiveCondition(d, vars); !ok {
				return "directive condition must be a boolean"
			}
		}
		if f.Spread != "" {
			def, ok := fragments[f.Spread]
			if !ok {
				return "unknown fragment"
			}
			defType := canonicalTypeName(def.TypeName)
			if defType != typeName && !isDocumentNodePair(typeName, defType) {
				return "fragment type does not match selection type"
			}
			if seen[f.Spread] {
				return "fragment cycle"
			}
			if len(seen) >= MaxDocumentDepth {
				// Spread chains recurse and copy the
				// seen set per level; cap the chain
				// like parser nesting.
				return "selection too complex"
			}
			next := map[string]bool{}
			for k := range seen {
				next[k] = true
			}
			next[f.Spread] = true
			// Validate against the fragment's own type:
			// a Node fragment may select id only, even
			// spread inside a Document selection.
			if msg := validateSelectionBudget(def.Selection, defType, vars, fragments, next, keys, budget); msg != "" {
				return msg
			}
			continue
		}
		if f.TypeCond != "" || f.Name == "" {
			// Inline fragment, with or without a
			// type condition (no condition matches
			// the enclosing type by definition).
			childType := typeName
			if f.TypeCond != "" {
				childType = canonicalTypeName(f.TypeCond)
				if childType != typeName && !isDocumentNodePair(typeName, childType) {
					return "inline fragment type does not match selection type"
				}
			}
			if len(f.Children) == 0 {
				return "empty selection set"
			}
			if msg := validateSelectionBudget(f.Children, childType, vars, fragments, seen, keys, budget); msg != "" {
				return msg
			}
			continue
		}
		child, ok := fields[f.Name]
		if !ok {
			known := map[string]bool{}
			for name := range fields {
				known[name] = true
			}
			return unknownFieldMessage(f.Name, known)
		}
		// Identical fields merge (GraphQL field
		// merging): same response key, same field and
		// arguments is one field; a conflicting reuse
		// of the key refuses whole.
		sig := f.Name + "\x00" + fmt.Sprintf("%#v", f.Args)
		if prev, dup := keys[f.Key]; dup && prev != sig {
			return "duplicate response key in selection"
		}
		keys[f.Key] = sig
		if child == "" {
			if len(f.Children) > 0 {
				return "scalar field takes no selection set"
			}
			continue
		}
		if len(f.Children) == 0 {
			return "object field requires a selection set"
		}
		childType := child
		if len(childType) > 2 && childType[:2] == "[]" {
			childType = childType[2:]
		}
		if msg := validateSelectionBudget(f.Children, childType, vars, fragments, seen, map[string]string{}, budget); msg != "" {
			return msg
		}
	}
	return ""
}

// usedVariables collects $names referenced by args,
// directives and nested selections (through spreads).
func usedVariables(fields []rootField, fragments map[string]fragmentDef) map[string]bool {
	used := map[string]bool{}
	var walkValue func(v any)
	walkValue = func(v any) {
		switch t := v.(type) {
		case varRef:
			used[t.name] = true
		case []any:
			for _, x := range t {
				walkValue(x)
			}
		case map[string]any:
			for _, x := range t {
				walkValue(x)
			}
		}
	}
	budget := 0
	var walkSel func(sel []selField, seen map[string]bool)
	walkSel = func(sel []selField, seen map[string]bool) {
		for _, f := range sel {
			budget++
			if budget > maxSelectionNodes {
				return
			}
			for _, v := range f.Args {
				walkValue(v)
			}
			for _, d := range f.Directives {
				walkValue(d.If)
			}
			if f.Spread != "" && !seen[f.Spread] && len(seen) < MaxDocumentDepth {
				next := map[string]bool{}
				for k := range seen {
					next[k] = true
				}
				next[f.Spread] = true
				walkSel(fragments[f.Spread].Selection, next)
			}
			walkSel(f.Children, seen)
		}
	}
	for _, f := range fields {
		for _, v := range f.Args {
			walkValue(v)
		}
		for _, d := range f.Directives {
			walkValue(d.If)
		}
		walkSel(f.Selection, map[string]bool{})
	}
	return used
}

// MaxBatch caps JSON-array batching in the lab. Real
// servers that accept batches without a cap let one POST
// carry hundreds of resolver calls under per-request
// rate limits; the lab models batching, bounded.
const MaxBatch = 10

// Handler serves POST /graphql only. A single envelope
// answers a single object; a JSON array answers an array
// of per-operation results (batching), each judged by
// the same resolver rules — batching must not become an
// authorisation bypass in defended mode, and in
// vulnerable/partial mode the batch path confirms like
// any other forgotten resolver.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s == nil || !ValidMode(s.Mode) {
			// Hand-built zero/typo'd-mode servers refuse
			// rather than panic on nil maps or serve
			// as vulnerable (lane BD 2026-12-29).
			writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": []any{map[string]any{"message": "lab not initialised"}}})
			return
		}
		if r.URL.Path != "/graphql" || r.Method != http.MethodPost {
			writeJSON(w, http.StatusNotFound, map[string]any{"errors": []any{map[string]any{"message": "not found"}}})
			return
		}
		// Read one byte past the cap so an over-cap
		// body is refused, not truncated into a valid
		// envelope (padding past the cap executed).
		body, err := io.ReadAll(io.LimitReader(r.Body, (64<<10)+1))
		if err != nil || len(body) > 64<<10 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []any{map[string]any{"message": "bad body"}}})
			return
		}
		trimmed := strings.TrimSpace(string(body))
		who := identityOf(r)
		// Compute under the lock, write outside it: a
		// slow reader must not stall every lab request.
		s.mu.Lock()
		if s.Requests == nil {
			s.Requests = map[string]int{}
		}
		if s.docs == nil {
			s.docs = map[string]*document{}
		}
		if strings.HasPrefix(trimmed, "[") {
			var batch []gqlRequest
			if duplicateEnvelopeKeys(body) || json.Unmarshal(body, &batch) != nil || len(batch) == 0 || len(batch) > MaxBatch {
				s.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []any{map[string]any{"message": "bad graphql batch"}}})
				return
			}
			if batchAmplificationExceeded(batch) {
				s.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []any{map[string]any{"message": "batch too complex"}}})
				return
			}
			out := make([]any, 0, len(batch))
			for _, req := range batch {
				out = append(out, s.executeLocked(who, req))
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, out)
			return
		}
		var req gqlRequest
		if duplicateEnvelopeKeys(body) || json.Unmarshal(body, &req) != nil || strings.TrimSpace(req.Query) == "" {
			s.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []any{map[string]any{"message": "bad graphql envelope"}}})
			return
		}
		result := s.executeLocked(who, req)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, result)
	})
}

// duplicateEnvelopeKeys reports duplicate JSON keys
// anywhere in the envelope (batch elements and the
// variables object included): last-wins decoding would
// let a second "query" or "id" key smuggle a mutation
// or identity past a benign first.
func duplicateEnvelopeKeys(body []byte) bool {
	dec := json.NewDecoder(strings.NewReader(string(body)))
	if dupKeysValue(dec, 0) {
		return true
	}
	// Case-variant envelope keys are duplicates in
	// effect: the envelope decodes into a struct and
	// encoding/json matches fields case-insensitively,
	// so {"query":...,"Query":...} would execute the
	// second query last-wins and a lone "Query" would
	// be read as the query member. Keys inside
	// variables are GraphQL variable names —
	// case-sensitive, never checked here.
	return caseVariantEnvelopeKeys(body)
}

// caseVariantEnvelopeKeys reports whether the envelope
// object (or any batch element object) carries a
// case-variant of query/variables/operationName.
// Malformed JSON also reports true (refuse).
func caseVariantEnvelopeKeys(body []byte) bool {
	dec := json.NewDecoder(strings.NewReader(string(body)))
	// mode: 0 root value, 1 envelope object (check its
	// keys), 2 anything else.
	var scan func(mode, depth int) bool
	scan = func(mode, depth int) bool {
		if depth > 64 {
			return true
		}
		tok, err := dec.Token()
		if err != nil {
			return true
		}
		delim, isDelim := tok.(json.Delim)
		if !isDelim {
			return false
		}
		switch delim {
		case '{':
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return true
				}
				key, _ := keyTok.(string)
				if mode != 2 {
					for _, name := range []string{"query", "variables", "operationName"} {
						if key != name && strings.EqualFold(key, name) {
							return true
						}
					}
				}
				if scan(2, depth+1) {
					return true
				}
			}
			_, err := dec.Token()
			return err != nil
		case '[':
			child := 2
			if mode == 0 {
				child = 1 // batch elements are envelopes
			}
			for dec.More() {
				if scan(child, depth+1) {
					return true
				}
			}
			_, err := dec.Token()
			return err != nil
		}
		return true
	}
	return scan(0, 0)
}

// dupKeysValue reports whether the value at the
// decoder's position contains duplicate object keys.
// Malformed JSON also reports true (refuse the
// envelope): returning false on a Token error left the
// decoder unadvanced, and the array loop below spun
// forever on a malformed batch element — while the
// handler held s.mu, wedging the whole lab (wave 11C
// fuzz corpus 9ad6949d1ba698a3). Valid JSON never
// errors here, and the caller's Unmarshal would refuse
// malformed input anyway.
func dupKeysValue(dec *json.Decoder, depth int) bool {
	if depth > 64 {
		return true
	}
	tok, err := dec.Token()
	if err != nil {
		return true
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return false
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return true
			}
			key, _ := keyTok.(string)
			if seen[key] {
				return true
			}
			seen[key] = true
			if dupKeysValue(dec, depth+1) {
				return true
			}
		}
		_, _ = dec.Token()
	case '[':
		for dec.More() {
			if dupKeysValue(dec, depth+1) {
				return true
			}
		}
		_, _ = dec.Token()
	}
	return false
}

func gqlError(msg, code string, path []any) map[string]any {
	e := map[string]any{"message": msg}
	if code != "" {
		e["extensions"] = map[string]any{"code": code}
	}
	if path != nil {
		e["path"] = path
	}
	return e
}

// executeLocked runs one operation. Caller holds s.mu.
// Partial data is first-class: an aliased operation
// mixing the caller's own object with a refused victim
// object returns the own object under its alias, null
// under the victim alias, and a FORBIDDEN error carrying
// the victim alias as its path — judged per field, never
// per response.
func (s *Server) executeLocked(who string, req gqlRequest) map[string]any {
	if strings.TrimSpace(req.Query) == "" {
		return map[string]any{"data": nil,
			"errors": []any{gqlError("bad graphql envelope", "BAD_REQUEST", nil)}}
	}
	if who == "" {
		// GraphQL-over-HTTP commonly still answers 200
		// with errors; unauthenticated must never see
		// the marker in any mode, batch element or not.
		return map[string]any{
			"data":   nil,
			"errors": []any{gqlError("UNAUTHENTICATED", "UNAUTHENTICATED", nil)},
		}
	}
	opType, fields, defaults, required, defined, fragments, err := parseRootFields(req.Query, req.OperationName)
	if err != nil || len(fields) == 0 {
		// Verbose suggestion errors are surfaced (the
		// DVGA information-disclosure shape); every
		// other parse failure stays generic so parser
		// internals never leak.
		msg := "validation failed"
		if err != nil && strings.Contains(err.Error(), "did you mean") {
			msg = err.Error()
		} else if err != nil && err.Error() == "gqllab: duplicate response key" {
			// Same message the executor's own
			// duplicate-key validation returns; the
			// parser now catches it for every
			// operation, selected or not.
			msg = "duplicate response key"
		} else if err != nil && err.Error() == "gqllab: unknown directive" {
			// Likewise document-wide directive
			// validation: same fixed message the
			// executor returns, no parser internals.
			msg = "unknown directive"
		} else if err != nil && err.Error() == "gqllab: directive condition must be a boolean" {
			msg = "directive condition must be a boolean"
		} else if err != nil && err.Error() == "gqllab: boolean variable type mismatch" {
			msg = "boolean variable type mismatch"
		} else if err != nil && err.Error() == "gqllab: selection too complex" {
			// Document-wide complexity budgets
			// (root-spread expansion, Boolean-variable
			// walk) refuse at parse time with the same
			// fixed message selection validation uses.
			msg = "selection too complex"
		}
		return map[string]any{"data": nil,
			"errors": []any{gqlError(msg, "BAD_REQUEST", nil)}}
	}
	if len(fields) > 100 {
		return map[string]any{"data": nil,
			"errors": []any{gqlError("too many root fields", "BAD_REQUEST", nil)}}
	}
	// Amplification caps (every mode, before any
	// execution): alias/directive overloading must not
	// multiply resolver work, and an over-cap mutation
	// must not partially run.
	if countAliases(fields, fragments) > MaxAliasesPerOperation {
		return map[string]any{"data": nil,
			"errors": []any{gqlError("too many aliases", "BAD_REQUEST", nil)}}
	}
	if countDirectives(fields, fragments) > MaxDirectivesPerOperation {
		return map[string]any{"data": nil,
			"errors": []any{gqlError("too many directives", "BAD_REQUEST", nil)}}
	}
	// Duplicate response keys with different fields or
	// arguments are a validation error in GraphQL; a
	// map that silently keeps the last one could hide
	// a leaked first alias behind a defended second
	// (or manufacture the reverse). Refuse the whole
	// operation, as a validating server does.
	// Variable defaults fill omitted variables before
	// any missing-variable judgement.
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
	// Variable coercion: a required (non-null, no
	// default) variable absent or explicitly null
	// refuses the whole operation, wherever it is used
	// — including nested positions like
	// fields(includeDeprecated: $d), which the root
	// missing-variable check cannot see. Without this,
	// treating explicit null as "not provided" for
	// nullable arguments would also swallow a missing
	// required variable (2026-12-28).
	for name := range required {
		if v, present := vars[name]; !present || v == nil {
			return map[string]any{"data": nil,
				"errors": []any{gqlError("missing variable", "BAD_REQUEST", nil)}}
		}
	}
	// Validation before any execution, as a real
	// GraphQL server does: operation type must match
	// the fields (a delete inside query/subscription
	// never runs), unknown fields/arguments refuse the
	// whole document (a bogus sibling must not let a
	// delete execute), duplicate response keys and
	// missing required variables refuse, and directive
	// conditions must be present booleans.
	if opType == "subscription" {
		return map[string]any{"data": nil,
			"errors": []any{gqlError("subscriptions are not modelled", "BAD_REQUEST", nil)}}
	}
	allowedArgs := map[string]map[string]bool{
		"document": {"id": true}, "node": {"id": true},
		"nodes": {"ids": true}, "viewer": {},
		"documentsConnection": {"first": true, "after": true},
		"searchDocuments":     {"query": true},
		"deleteDocument":      {"id": true},
		"updateDocument":      {"input": true},
		"__typename":          {},
		"__schema":            {},
		"__type":              {"name": true},
	}
	seenKeys := map[string]string{}
	// One selection-node budget for the whole
	// operation — every root field and every fragment
	// definition validated below. A fresh budget per
	// field/fragment let many moderate fragment
	// chains multiply validation work (each fragment
	// re-walking its chain) far past the cap from a
	// single document.
	validationBudget := new(int)
	// Likewise one introspection-payload budget and
	// one bulk-ids total for the whole operation:
	// resetting either per field let aliased
	// __schema walks / nodes roots each expand to
	// their per-field cap (lane C).
	introBudget := 0
	nodesIDsTotal := 0
	for _, f := range fields {
		bad := func(msg string) map[string]any {
			return map[string]any{"data": nil,
				"errors": []any{gqlError(msg, "BAD_REQUEST", nil)}}
		}
		// Same key, field and arguments under
		// different directives merges (see
		// coalesceRootFields); a conflicting reuse
		// of the key refuses whole.
		sig := f.Name + "\x00" + fmt.Sprintf("%#v", f.Args)
		if prev, dup := seenKeys[f.Key]; dup && prev != sig {
			return bad("duplicate response key")
		}
		seenKeys[f.Key] = sig
		allowed, known := allowedArgs[f.Name]
		if !known {
			return bad("unknown field")
		}
		isMutationField := f.Name == "deleteDocument" || f.Name == "updateDocument"
		if isMutationField && opType != "mutation" {
			return bad("mutation field in non-mutation operation")
		}
		if !isMutationField && f.Name != "__typename" && opType == "mutation" {
			return bad("query field in mutation operation")
		}
		for arg := range f.Args {
			if !allowed[arg] {
				return bad("unknown argument")
			}
		}
		for _, d := range f.Directives {
			if d.Name == "skip" || d.Name == "include" {
				if _, ok := directiveCondition(d, vars); !ok {
					return bad("directive condition must be a boolean")
				}
			}
		}
		if f.missingVariable(vars, required) {
			return bad("missing variable")
		}
		// Object fields require a selection set;
		// __typename takes none.
		if f.Name == "__typename" {
			if len(f.Selection) > 0 {
				return bad("__typename takes no selection set")
			}
		} else {
			if len(f.Selection) == 0 {
				return bad("object field requires a selection set")
			}
			if msg := validateSelectionBudget(f.Selection, rootReturnType[f.Name], vars, fragments, map[string]bool{}, map[string]string{}, validationBudget); msg != "" {
				return bad(msg)
			}
		}
		for _, d := range f.Directives {
			if d.Name != "skip" && d.Name != "include" {
				return bad("unknown directive")
			}
		}
		// Per-field argument shapes are validated
		// before ANY field executes: an invalid
		// sibling mutation must not let the first
		// delete run (mutation atomicity).
		switch f.Name {
		case "document", "node", "deleteDocument":
			if id, ok := f.argStringOK("id", vars); !ok || id == "" {
				return bad("id argument required")
			}
		case "nodes":
			ids, idsErr := f.argStringsStrict("ids", vars)
			if idsErr != "" {
				return bad(idsErr)
			}
			if !f.skipped(vars) {
				nodesIDsTotal += len(ids)
				if nodesIDsTotal > MaxNodesIDsPerOperation {
					return bad("too many ids")
				}
			}
		case "updateDocument":
			if msg := validateUpdateInput(f, vars); msg != "" {
				return bad(msg)
			}
		case "documentsConnection":
			if msg := validateConnectionArgs(f, vars); msg != "" {
				return bad(msg)
			}
		case "searchDocuments":
			if msg := validateSearchArgs(f, vars); msg != "" {
				return bad(msg)
			}
		case "__type":
			// name is String!: argStringOK's integer
			// coercion is ID semantics and must not
			// apply here, literal or variable.
			raw, present := f.Args["name"]
			if ref, isRef := raw.(varRef); isRef {
				raw, present = vars[ref.name]
			}
			if name, isStr := raw.(string); !present || !isStr || name == "" {
				return bad("name argument required")
			}
		}
		// Introspection expansion budget, judged before
		// any field executes: types->fields->type
		// branching must not let a short document expand
		// unboundedly, and a sibling must not run first
		// (wave15A). The budget is shared across every
		// introspection field in the operation, so
		// aliases cannot each spend it again (lane C).
		// A directive-skipped introspection field
		// builds nothing and is not judged.
		if (f.Name == "__schema" || f.Name == "__type") && !f.skipped(vars) {
			if _, within := introspectionPayload(f, vars, fragments, &introBudget); !within {
				return bad("selection too complex")
			}
		}
	}
	// Unused fragments are validated too: a bogus
	// fragment must not ride along unexamined.
	for _, def := range fragments {
		if _, known := typeFields[canonicalTypeName(def.TypeName)]; known {
			if msg := validateSelectionBudget(def.Selection, def.TypeName, vars, fragments, map[string]bool{}, map[string]string{}, validationBudget); msg != "" {
				return map[string]any{"data": nil,
					"errors": []any{gqlError(msg, "BAD_REQUEST", nil)}}
			}
		}
	}
	// Every used variable must be defined by the
	// operation; envelope-supplied undefined variables
	// do not execute.
	for name := range usedVariables(fields, fragments) {
		if !defined[name] {
			return map[string]any{"data": nil,
				"errors": []any{gqlError("undefined variable", "BAD_REQUEST", nil)}}
		}
	}
	// Merge duplicate root occurrences differing only
	// by directives now that variable values decide
	// which occurrences contribute (validation above
	// judged every occurrence as written).
	fields = coalesceRootFields(fields, vars)
	// The coalesced union is a new selection set no
	// validation pass has judged as a whole: conflicting
	// sub-selections across occurrences (x:id in one,
	// x:body in the other) must refuse like every other
	// merging shape, not execute last-wins (2026-12-29).
	// The union's expanded nodes are a subset of what
	// per-occurrence validation already counted, so a
	// fresh shared budget cannot false-refuse on size.
	unionBudget := new(int)
	for _, f := range fields {
		if f.Name == "__typename" {
			continue
		}
		if msg := validateSelectionBudget(f.Selection, rootReturnType[f.Name], vars, fragments, map[string]bool{}, map[string]string{}, unionBudget); msg != "" {
			return map[string]any{"data": nil,
				"errors": []any{gqlError(msg, "BAD_REQUEST", nil)}}
		}
	}
	data := map[string]any{}
	var errs []any
	// Execution rebuilds introspection payloads under
	// the same shared per-operation budget validation
	// judged, never a fresh one per field.
	execIntroBudget := 0
	for _, f := range fields {
		if f.skipped(vars) {
			// @skip/@include suppressed this field: it
			// does not execute and its response key is
			// absent — neither defended nor leaking.
			continue
		}
		s.Requests[f.Name]++
		switch f.Name {
		case "__typename":
			rootType := "Query"
			if opType == "mutation" {
				rootType = "Mutation"
			}
			data[f.Key] = rootType
		case "__schema", "__type":
			// Introspection is served in every mode: the
			// lab models a production endpoint that left
			// it on, so discovery tooling (signals
			// graphql module) can be exercised end to
			// end. Schema shape only — no document data.
			payload, _ := introspectionPayload(f, vars, fragments, &execIntroBudget)
			if payload == nil {
				data[f.Key] = nil
			} else {
				data[f.Key] = renderObject(payload, f.Selection, vars, fragments)
			}
		case "document", "node":
			id, ok := f.argStringOK("id", vars)
			if !ok || id == "" {
				data[f.Key] = nil
				errs = append(errs, gqlError("id argument required", "BAD_REQUEST", []any{f.Key}))
				continue
			}
			if raw, ok := decodeGlobalID(id); ok {
				id = raw
			}
			v, e := s.readOneLocked(who, f.Name, id, []any{f.Key})
			if doc, isDoc := v.(*document); isDoc {
				v = docSelected(doc, f.Selection, vars, fragments)
			}
			data[f.Key] = v
			if e != nil {
				errs = append(errs, e)
			}
		case "nodes":
			ids, idsErr := f.argStringsStrict("ids", vars)
			if idsErr != "" {
				data[f.Key] = nil
				errs = append(errs, gqlError(idsErr, "BAD_REQUEST", []any{f.Key}))
				continue
			}
			items := make([]any, 0, len(ids))
			for i, id := range ids {
				if raw, ok := decodeGlobalID(id); ok {
					id = raw
				}
				v, e := s.readOneLocked(who, "nodes", id, []any{f.Key, i})
				if doc, isDoc := v.(*document); isDoc {
					v = docSelected(doc, f.Selection, vars, fragments)
				}
				items = append(items, v)
				if e != nil {
					errs = append(errs, e)
				}
			}
			data[f.Key] = items
		case "documentsConnection":
			v, e := s.connectionLocked(who, f, vars, fragments, []any{f.Key})
			data[f.Key] = v
			if e != nil {
				errs = append(errs, e)
			}
		case "searchDocuments":
			data[f.Key] = s.searchLocked(who, f, vars, fragments)
		case "viewer":
			var mine []any
			ids := make([]string, 0, len(s.docs))
			for id := range s.docs {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				d := s.docs[id]
				// Nested path: in vulnerable mode the
				// viewer resolver leaks every document;
				// defended/partial scope to the viewer
				// plus shared.
				if !s.enforces("viewer") || d.Owner == who || d.Shared {
					mine = append(mine, docJSON(d))
				}
			}
			if mine == nil {
				mine = []any{}
			}
			data[f.Key] = renderObject(map[string]any{
				"__typename": "Viewer", "documents": mine,
			}, f.Selection, vars, fragments)
		case "updateDocument":
			v, e := s.updateOneLocked(who, f, vars, fragments, []any{f.Key})
			data[f.Key] = v
			if e != nil {
				errs = append(errs, e)
			}
		case "deleteDocument":
			id, ok := f.argStringOK("id", vars)
			if !ok || id == "" {
				data[f.Key] = nil
				errs = append(errs, gqlError("id argument required", "BAD_REQUEST", []any{f.Key}))
				continue
			}
			if raw, ok := decodeGlobalID(id); ok {
				id = raw
			}
			v, e := s.deleteOneLocked(who, id, []any{f.Key})
			if payload, isMap := v.(map[string]any); isMap {
				payload["__typename"] = "DeletePayload"
				v = renderObject(payload, f.Selection, vars, fragments)
			}
			data[f.Key] = v
			if e != nil {
				errs = append(errs, e)
			}
		default:
			data[f.Key] = nil
			errs = append(errs, gqlError("unknown field", "", []any{f.Key}))
		}
	}
	out := map[string]any{"data": data}
	if len(errs) > 0 {
		out["errors"] = errs
	}
	return out
}

// validateUpdateInput pre-validates the update shape
// before any mutation executes: input object present,
// only id/ownerId/body keys, all three present strings
// (body omission must not clear the document; enum
// literals are not strings).
func validateUpdateInput(f rootField, vars map[string]any) string {
	raw, ok := f.Args["input"]
	if !ok {
		return "input argument required"
	}
	if ref, isRef := raw.(varRef); isRef {
		raw = vars[ref.name]
	}
	input, isMap := raw.(map[string]any)
	if !isMap || len(input) == 0 {
		return "input argument required"
	}
	for key, val := range input {
		if key != "id" && key != "ownerId" && key != "body" {
			return "unknown input field"
		}
		if ref, isRef := val.(varRef); isRef {
			val = vars[ref.name]
		}
		str, isStr := val.(string)
		if !isStr {
			return key + " must be a string"
		}
		if key == "body" && len(str) > 4096 {
			return "body too large"
		}
	}
	for _, key := range []string{"id", "ownerId", "body"} {
		if _, present := input[key]; !present {
			return key + " is required in input"
		}
	}
	return ""
}

// validateConnectionArgs pre-validates first/after
// types (after must be a string cursor when present).
func validateConnectionArgs(f rootField, vars map[string]any) string {
	if raw, ok := f.Args["after"]; ok {
		if ref, isRef := raw.(varRef); isRef {
			raw = vars[ref.name]
		}
		if raw != nil {
			if _, isStr := raw.(string); !isStr {
				return "after must be a string cursor"
			}
		}
	}
	if raw, ok := f.Args["first"]; ok {
		if ref, isRef := raw.(varRef); isRef {
			raw = vars[ref.name]
		}
		// Explicit null for the nullable Int is "not
		// provided", exactly like after: null above
		// (2026-12-28).
		if raw == nil {
			return ""
		}
		switch n := raw.(type) {
		case float64:
			if n != float64(int(n)) || n < 0 {
				return "first must be a non-negative integer"
			}
		case numberValue:
			// Literal/default Int. A quoted "10" is a
			// string, not an Int, and refuses below.
			v, err := strconv.Atoi(string(n))
			if err != nil || v < 0 {
				return "first must be a non-negative integer"
			}
		default:
			return "first must be a non-negative integer"
		}
	}
	return ""
}

// connectionLocked models Relay cursor pagination:
// documentsConnection(first:, after:) -> edges{cursor
// node} + pageInfo. The connection resolver scopes
// like viewer in defended/partial mode; in vulnerable
// mode it pages over every document, so the victim's
// marker arrives inside an edge node — pagination
// must not become the unguarded list path. Cursors
// are opaque base64 offsets; an invalid cursor is a
// BAD_REQUEST error, never a silent first page.
func (s *Server) connectionLocked(who string, f rootField, vars map[string]any, fragments map[string]fragmentDef, path []any) (any, map[string]any) {
	first := 10
	if raw, ok := f.Args["first"]; ok {
		if ref, isRef := raw.(varRef); isRef {
			raw = vars[ref.name]
		}
		if raw == nil {
			raw = numberValue("10") // explicit null: default page
		}
		switch n := raw.(type) {
		case float64:
			if n != float64(int(n)) {
				return nil, gqlError("first must be an integer", "BAD_REQUEST", path)
			}
			first = int(n)
		case numberValue:
			parsed, err := strconv.Atoi(string(n))
			if err != nil {
				return nil, gqlError("first must be an integer", "BAD_REQUEST", path)
			}
			first = parsed
		default:
			return nil, gqlError("first must be an integer", "BAD_REQUEST", path)
		}
	}
	if first < 0 {
		return nil, gqlError("first must not be negative", "BAD_REQUEST", path)
	}
	if first > 50 {
		first = 50
	}
	offset := 0
	if after := f.argString("after", vars); after != "" {
		decoded, err := base64.StdEncoding.DecodeString(after)
		if err != nil || !strings.HasPrefix(string(decoded), "cursor:") {
			return nil, gqlError("invalid cursor", "BAD_REQUEST", path)
		}
		n, err := strconv.Atoi(strings.TrimPrefix(string(decoded), "cursor:"))
		if err != nil || n < 0 {
			return nil, gqlError("invalid cursor", "BAD_REQUEST", path)
		}
		offset = n
	}
	ids := make([]string, 0, len(s.docs))
	for id := range s.docs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var visible []*document
	for _, id := range ids {
		d := s.docs[id]
		if !s.enforces("documentsConnection") || d.Owner == who || d.Shared {
			visible = append(visible, d)
		}
	}
	if offset > len(visible) {
		offset = len(visible)
	}
	end := offset + first
	if end > len(visible) {
		end = len(visible)
	}
	edges := []any{}
	var endCursor any
	for i := offset; i < end; i++ {
		cursor := base64.StdEncoding.EncodeToString([]byte("cursor:" + strconv.Itoa(i+1)))
		endCursor = cursor
		edges = append(edges, map[string]any{
			"__typename": "Edge", "cursor": cursor,
			"node": docJSON(visible[i])})
	}
	return renderObject(map[string]any{
		"__typename": "Connection",
		"edges":      edges,
		"pageInfo": map[string]any{
			"__typename":  "PageInfo",
			"hasNextPage": end < len(visible), "endCursor": endCursor},
	}, f.Selection, vars, fragments), nil
}

// readOneLocked resolves one document through the named
// resolver. Nonexistent and refused are distinguishable
// here (null alone vs null + FORBIDDEN) exactly as many
// real servers behave; the oracle must confirm on the
// marker, never on that distinction.
func (s *Server) readOneLocked(who, resolver, id string, path []any) (any, map[string]any) {
	d, ok := s.docs[id]
	if !ok {
		return nil, nil
	}
	if s.enforces(resolver) && d.Owner != who && !d.Shared {
		// Soft-200 enforcement: HTTP 200, field null,
		// FORBIDDEN error. Similarity tools flag this
		// shape; the oracle must not.
		return nil, gqlError("FORBIDDEN", "FORBIDDEN", path)
	}
	return d, nil
}

func (s *Server) deleteOneLocked(who, id string, path []any) (any, map[string]any) {
	d, exists := s.docs[id]
	if !exists {
		return nil, nil
	}
	if s.enforces("deleteDocument") && d.Owner != who {
		return nil, gqlError("FORBIDDEN", "FORBIDDEN", path)
	}
	delete(s.docs, id)
	return map[string]any{"id": GlobalID(id), "deleted": true}, nil
}

// updateOneLocked models the second-identifier write:
// the mutation takes input {id, ownerId, body}. In
// defended mode ownership is checked against the
// session identity and input.ownerId is ignored. In
// vulnerable/partial mode the check that exists compares
// the session to the client-supplied ownerId — so bob
// passes it by naming himself, while input.id names
// alice's document, and the write lands. A mismatched
// ownerId is refused even in vulnerable mode: the bug
// is the identity source, not a missing check.
func (s *Server) updateOneLocked(who string, f rootField, vars map[string]any, fragments map[string]fragmentDef, path []any) (any, map[string]any) {
	input := map[string]any{}
	if raw, ok := f.Args["input"]; ok {
		if ref, isRef := raw.(varRef); isRef {
			if m, isMap := vars[ref.name].(map[string]any); isMap {
				input = m
			}
		} else if m, isMap := raw.(map[string]any); isMap {
			// Literal input object: resolve any $variables
			// nested inside it.
			for k, v := range m {
				if ref, isRef := v.(varRef); isRef {
					input[k] = vars[ref.name]
				} else {
					input[k] = v
				}
			}
		}
	}
	// Input object only: top-level arguments do not
	// substitute for input fields, and non-string
	// values are validation errors, never silent
	// empty-string overwrites.
	if len(input) == 0 {
		return nil, gqlError("input argument required", "BAD_REQUEST", path)
	}
	for _, key := range []string{"id", "ownerId", "body"} {
		if raw, present := input[key]; present {
			if _, isStr := raw.(string); !isStr {
				return nil, gqlError(key+" must be a string", "BAD_REQUEST", path)
			}
		}
	}
	get := func(name string) string {
		v, _ := input[name].(string)
		return v
	}
	id := get("id")
	if raw, ok := decodeGlobalID(id); ok {
		id = raw
	}
	ownerID := get("ownerId")
	body := get("body")
	if len(body) > 4096 {
		return nil, gqlError("body too large", "BAD_REQUEST", path)
	}
	d, exists := s.docs[id]
	if !exists {
		return nil, nil
	}
	if s.enforces("updateDocument") {
		if d.Owner != who {
			return nil, gqlError("FORBIDDEN", "FORBIDDEN", path)
		}
	} else if ownerID != who {
		// The misplaced check: session vs client-supplied
		// ownerId. Naming anyone else — or omitting
		// ownerId entirely — fails; naming yourself
		// passes for any document ID. (Omission passing
		// would be a missing check, a different bug
		// class than the one labelled; reviewer
		// finding 2026-12-20.)
		return nil, gqlError("FORBIDDEN", "FORBIDDEN", path)
	}
	d.Body = body
	return docSelected(d, f.Selection, vars, fragments), nil
}

// ---- live proof runner ----

// PathResult is one judged path. MarkerHash only; the
// raw marker never appears in a result.
type PathResult struct {
	Path       string          `json:"path"`
	Decision   oracle.Decision `json:"decision"`
	DurationMS int64           `json:"duration_ms"`
}

// Report is the full lab run.
type Report struct {
	Mode       Mode         `json:"mode"`
	Paths      []PathResult `json:"paths"` // read paths, ConfirmTwice-applied
	Delete     PathResult   `json:"delete"`
	DeleteRuns int          `json:"delete_runs"`
	Update     PathResult   `json:"update"`
	UpdateRuns int          `json:"update_runs"`
	CleanupOK  bool         `json:"cleanup_verified"`
	ElapsedMS  int64        `json:"elapsed_ms"`
	Note       string       `json:"note"`
}

func exchange(url, query string, vars map[string]any) models.Exchange {
	env, _ := json.Marshal(map[string]any{"query": query, "variables": vars})
	return models.Exchange{IdentityLabel: "alice", Method: "POST", URL: url, RequestBody: string(env)}
}

const (
	qDocument = `query($id: ID!) { document(id: $id) { id title body owner } }`
	qNode     = `query($id: ID!) { node(id: $id) { id title body owner } }`
	qViewer   = `query { viewer { documents { id title body owner } } }`
	mDelete   = `mutation($id: ID!) { deleteDocument(id: $id) { id deleted } }`
	mUpdate   = `mutation($input: UpdateDocumentInput!) { updateDocument(input: $input) { id title body owner } }`
	// Bulk refetch mixing the caller's own ID, the
	// victim's ID and a nonexistent ID in one list —
	// the prep-checklist shape. Judged on the victim
	// marker only; own + null entries are controls.
	qNodes = `query($ids: [ID!]!) { nodes(ids: $ids) { id title body owner } }`
	// Aliases: own object first, victim second, one
	// operation. A resolver/guard that authorises only
	// the first alias must not pass.
	qAliasNode = `query($own: ID!, $victim: ID!) { mine: node(id: $own) { id title body owner } theirs: node(id: $victim) { id title body owner } }`
	// Fragment spread + inline fragment on the direct
	// field: authorisation must not depend on how the
	// selection is written.
	qFragment = `query($id: ID!) { document(id: $id) { ...DocFields ... on Document { owner } } } fragment DocFields on Document { id title body }`
	// Relay connection pagination over the document
	// collection: edges{node} must scope like viewer.
	qConnection = `query($first: Int!) { documentsConnection(first: $first) { edges { cursor node { id title body owner } } pageInfo { hasNextPage } } }`
)

// qLiteral builds the literal-argument document read:
// authorisation must not depend on the ID arriving as
// a variable versus a literal in the document.
func qLiteral(id string) string {
	return `query { document(id: "` + id + `") { id title body owner } }`
}

// batchExchange builds a JSON-array batch body: a benign
// own-object node read batched with the victim node
// read. The benign element is the control; the victim
// marker in element two is the proof.
func batchExchange(url string) models.Exchange {
	envs := []map[string]any{
		{"query": qNode, "variables": map[string]any{"id": GlobalID("2")}},
		{"query": qNode, "variables": map[string]any{"id": GlobalID("1")}},
	}
	raw, _ := json.Marshal(envs)
	return models.Exchange{IdentityLabel: "alice", Method: "POST", URL: url, RequestBody: string(raw)}
}

// RunProofs executes the proof suite against a lab base
// URL (loopback only — enforced via scope). Read paths
// are judged twice (ConfirmTwice); the delete path runs
// stateverify twice with a replant between runs.
func RunProofs(ctx context.Context, base string, srv *Server) (Report, error) {
	start := time.Now()
	if srv == nil {
		return Report{}, fmt.Errorf("gqllab: server is required")
	}
	// Fresh seed state: a lab touched beforehand (or a
	// previous run that errored mid-delete) must not
	// judge read paths against a missing document and
	// report a false "defended".
	srv.Replant()
	url := strings.TrimSuffix(base, "/") + "/graphql"
	sc := scope.NewScope("127.0.0.1", "localhost")
	if _, err := sc.Check(url); err != nil {
		return Report{}, fmt.Errorf("gqllab: lab URL out of loopback scope: %w", err)
	}
	engine := replay.NewEngine(replay.Options{Scope: sc, AllowStateChanging: true, MinInterval: -1})
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer " + aliceToken}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer " + bobToken}}
	anon := models.Identity{Label: "anonymous"}

	reg := canary.NewRegistry()
	if err := reg.Register(canary.Canary{Marker: srv.AliceMarker, OwnerLabel: "alice", ObjectID: "1", SourceEndpoint: url}); err != nil {
		return Report{}, err
	}
	if err := reg.Register(canary.Canary{Marker: srv.BobMarker, OwnerLabel: "bob", ObjectID: "2", SourceEndpoint: url}); err != nil {
		return Report{}, err
	}

	// Bob baseline: his own viewer listing. In defended
	// mode it must not contain alice's marker; in
	// vulnerable mode the nested leak puts it there,
	// which the oracle would (correctly) call shared
	// baseline for other paths — so baseline is taken
	// from bob's own document read instead, the traffic
	// bob legitimately owns in every mode.
	bobOwn, err := engine.Replay(ctx, exchange(url, qDocument, map[string]any{"id": GlobalID("2")}), bob)
	if err != nil {
		return Report{}, err
	}
	unauth, err := engine.Replay(ctx, exchange(url, qNode, map[string]any{"id": GlobalID("1")}), anon)
	if err != nil {
		return Report{}, err
	}

	rep := Report{Mode: srv.Mode, Note: "controlled local GraphQL lab (self-built); proves engine judging, not any third-party product"}
	reads := []struct {
		name string
		ex   models.Exchange
	}{
		{"document", exchange(url, qDocument, map[string]any{"id": GlobalID("1")})},
		{"node", exchange(url, qNode, map[string]any{"id": GlobalID("1")})},
		{"viewer.documents", exchange(url, qViewer, nil)},
		{"nodes", exchange(url, qNodes, map[string]any{"ids": []string{GlobalID("2"), GlobalID("1"), GlobalID("99")}})},
		{"alias.node", exchange(url, qAliasNode, map[string]any{"own": GlobalID("2"), "victim": GlobalID("1")})},
		{"batch.node", batchExchange(url)},
		{"document.fragment", exchange(url, qFragment, map[string]any{"id": GlobalID("1")})},
		{"document.literal", exchange(url, qLiteral(GlobalID("1")), nil)},
		{"documents.connection", exchange(url, qConnection, map[string]any{"first": 10})},
		{"alias.document", exchange(url, qAliasDocument, map[string]any{"own": GlobalID("2"), "victim": GlobalID("1")})},
		{"node.directive", exchange(url, qDirectiveNode, map[string]any{"id": GlobalID("1")})},
		{"batch.alias.node", batchAliasExchange(url)},
		{"search.documents", exchange(url, qSearch, map[string]any{"q": "private"})},
		{"search.wildcard", exchange(url, qSearch, map[string]any{"q": "%"})},
	}
	for _, rd := range reads {
		t0 := time.Now()
		var decisions []oracle.Decision
		for run := 0; run < 2; run++ {
			res, err := engine.Replay(ctx, rd.ex, bob)
			if err != nil {
				return Report{}, err
			}
			decisions = append(decisions, oracle.Judge(oracle.Input{
				OwnerLabel: "alice", AccessedAs: "bob", Replay: res,
				Registry: reg, BaselineBodies: []string{bobOwn.Exchange.ResponseBody},
				UnauthenticatedBody: unauth.Exchange.ResponseBody,
				OwnerStatus:         200, ObjectID: GlobalID("1"),
			}))
		}
		// Bound second run (2026-12-24): both runs must
		// bind the same GraphQL operation + object IDs in
		// the request body, not just the same endpoint —
		// the object ID rides in variables/literals/batch,
		// where URL binding cannot see it.
		outcome := oracle.ConfirmTwiceGraphQL(
			oracle.GraphQLBoundRun{Decision: decisions[0],
				EndpointURL: url, RequestBody: rd.ex.RequestBody},
			oracle.GraphQLBoundRun{Decision: decisions[1],
				EndpointURL: url, RequestBody: rd.ex.RequestBody},
		)
		rep.Paths = append(rep.Paths, PathResult{
			Path: rd.name, Decision: outcome.Decision,
			DurationMS: time.Since(t0).Milliseconds(),
		})
	}

	// Delete: two independent stateverify runs, replant
	// between them. Snapshot read is a GraphQL query
	// over POST — the shape stateverify must accept.
	t0 := time.Now()
	var delDecisions []oracle.Decision
	cleanup := true
	for run := 0; run < 2; run++ {
		srv.Replant()
		res, err := stateverify.Run(ctx, stateverify.Input{
			Engine: engine, Owner: alice, As: bob, Marker: srv.AliceMarker,
			Read:  exchange(url, qNode, map[string]any{"id": GlobalID("1")}),
			Write: exchange(url, mDelete, map[string]any{"id": GlobalID("1")}),
		})
		if err != nil {
			return Report{}, fmt.Errorf("gqllab: delete run %d: %w", run+1, err)
		}
		delDecisions = append(delDecisions, res.Decision)
		cleanup = cleanup && res.CleanupVerified
	}
	delBody := exchange(url, mDelete, map[string]any{"id": GlobalID("1")}).RequestBody
	rep.Delete = PathResult{Path: "deleteDocument",
		Decision: oracle.ConfirmTwiceGraphQL(
			oracle.GraphQLBoundRun{Decision: delDecisions[0], EndpointURL: url, RequestBody: delBody},
			oracle.GraphQLBoundRun{Decision: delDecisions[1], EndpointURL: url, RequestBody: delBody},
		).Decision,
		DurationMS: time.Since(t0).Milliseconds()}
	rep.DeleteRuns = 2

	// Update (second identifier): bob names himself in
	// input.ownerId and alice's document in input.id.
	// Judged by owner post-state through stateverify,
	// with an owner restore exchange so cleanup is
	// verified identical, twice with replant between.
	t0 = time.Now()
	var updDecisions []oracle.Decision
	for run := 0; run < 2; run++ {
		srv.Replant()
		restore := exchange(url, mUpdate, map[string]any{"input": map[string]any{
			"id": GlobalID("1"), "ownerId": "alice", "body": srv.AliceMarker}})
		res, err := stateverify.Run(ctx, stateverify.Input{
			Engine: engine, Owner: alice, As: bob, Marker: srv.AliceMarker,
			Read: exchange(url, qNode, map[string]any{"id": GlobalID("1")}),
			Write: exchange(url, mUpdate, map[string]any{"input": map[string]any{
				"id": GlobalID("1"), "ownerId": "bob", "body": "overwritten by bob"}}),
			Restore: &restore,
		})
		if err != nil {
			return Report{}, fmt.Errorf("gqllab: update run %d: %w", run+1, err)
		}
		updDecisions = append(updDecisions, res.Decision)
		cleanup = cleanup && res.CleanupVerified
	}
	updBody := exchange(url, mUpdate, map[string]any{"input": map[string]any{
		"id": GlobalID("1"), "ownerId": "bob", "body": "overwritten by bob"}}).RequestBody
	rep.Update = PathResult{Path: "updateDocument",
		Decision: oracle.ConfirmTwiceGraphQL(
			oracle.GraphQLBoundRun{Decision: updDecisions[0], EndpointURL: url, RequestBody: updBody},
			oracle.GraphQLBoundRun{Decision: updDecisions[1], EndpointURL: url, RequestBody: updBody},
		).Decision,
		DurationMS: time.Since(t0).Milliseconds()}
	rep.UpdateRuns = 2
	rep.CleanupOK = cleanup
	srv.Replant()
	rep.ElapsedMS = time.Since(start).Milliseconds()
	return rep, nil
}

// rootFieldOf returns the first root field of the
// operation, ignoring comments and string literals —
// routing by substring let a "# node" comment flip a
// document query onto the node resolver, and a comment
// mentioning deleteDocument execute the delete.
func rootFieldOf(query string) string {
	doc := stripLiterals(query)
	depth := 0
	for i := 0; i < len(doc); i++ {
		switch {
		case doc[i] == '{':
			depth++
		case doc[i] == '}':
			depth--
		case depth == 1 && isNameStart(doc[i]):
			j := i
			for j < len(doc) && isNameChar(doc[j]) {
				j++
			}
			return doc[i:j]
		}
	}
	return ""
}

func isNameStart(c byte) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isNameChar(c byte) bool { return isNameStart(c) || (c >= '0' && c <= '9') }

// stripLiterals blanks comments (LF or CR terminated)
// and string literals, preserving length/newlines.
func stripLiterals(s string) string {
	b := []byte(s)
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] == '#':
			for i < len(b) && b[i] != '\n' && b[i] != '\r' {
				b[i] = ' '
				i++
			}
			i--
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

// DemoIdentitiesYAML renders the lab fixture identities
// in the tool's identities-file shape, for
// `gql-live --serve --identities-out`. These are
// throwaway loopback fixture tokens, not credentials
// for anything real; the file is still written 0600
// by the caller and must stay out of version control
// as a matter of habit.
func DemoIdentitiesYAML() string {
	return "# B0LA-HUNT3R controlled GraphQL lab fixture identities.\n" +
		"# Loopback demo only — throwaway tokens, not real credentials.\n" +
		"identities:\n" +
		"  - label: alice\n    role: user\n    auth_headers:\n      Authorization: \"Bearer " + aliceToken + "\"\n    cookies: {}\n" +
		"  - label: bob\n    role: user\n    auth_headers:\n      Authorization: \"Bearer " + bobToken + "\"\n    cookies: {}\n"
}
