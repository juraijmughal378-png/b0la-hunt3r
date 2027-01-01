package oracle

// GraphQL object binding for the second clean run
// (week 4 oracle audit gap, GraphQL form).
//
// ConfirmTwiceBound binds the object URL, but a GraphQL
// request usually names its object in the request BODY
// (variables or a literal argument), not the URL: two
// runs against the same /graphql endpoint could touch
// different objects and still "reproduce".
// ConfirmTwiceGraphQL closes that on top of ConfirmTwice:
// only a reportable pair is checked, and a binding
// failure downgrades it to INCONCLUSIVE (Reportable
// false, Reproductions 1) with a named rule — never
// CONFIRMED.
//
// The binding is hash-only. Raw endpoint, query text,
// object IDs, variable values and proof values never
// enter a Decision reason, an error, or a BoundOutcome;
// only SHA-256 hashes (and 12-char prefixes in reasons)
// do.
//
// What binds (canonical identity):
//   - the endpoint, via BindObjectURL (its template and
//     object hashes are folded in separately, so an
//     endpoint object-ID query parameter still binds);
//   - the selected operation's type (query != mutation
//     != subscription) and name, its directives, and the
//     full expanded selection set: root fields (alias and
//     field name), nested fields, aliases, directives and
//     every argument value. Fragment spreads are expanded
//     (a spread and the equivalent inline fragment bind
//     the same); unused fragment definitions bind as
//     written. Selection order is canonicalised for query
//     and subscription root fields and for every nested
//     selection set, but mutation root-field order binds
//     (mutation root fields execute serially, so order
//     can change the effect). Argument and input-object
//     key order never bind; list order always binds
//     (ids [1,2] != ids [2,1]);
//   - object-ID values in argument position, whether
//     written as a literal, supplied through a variable
//     (including a variable default), or nested inside an
//     input object/list: the same root field with the
//     same ID binds identically in literal and variable
//     form. An ID argument is one whose name is ID-shaped
//     (see isGraphQLIDKey: id/ids/node/nodes/uuid/guid/pk,
//     *_id/*_ids, *Id/*Ids/*ID/*IDs, *_uuid/*Uuid, ...),
//     and ID-shaped keys inside input objects bind the
//     same way, each in its field/argument/key/list-index
//     context — so swapping which alias or variable holds
//     the victim ID is a different binding, not the same
//     set of IDs. Non-ID argument values bind in the
//     template instead, so no argument value is ever
//     ignored. ID values are typed: numeric 12, string
//     "12", float 12.0, enum VICTIM and boolean true are
//     five different identities, string IDs keep their
//     case and leading zeros (GraphQL IDs are opaque;
//     unlike URL path segments, no UUID/hex case folding),
//     and a null, empty-string, empty-list or absent
//     optional ID value is unbound — it names no object.
//     One spelling fold is made (2026-12-25): a string ID
//     that strictly decodes as a Relay global ID binds by
//     its canonical key, so the padded, unpadded, std- and
//     URL-alphabet spellings of base64("Document:1") — one
//     decoded Type:local pair, encoding is not a control —
//     reproduce instead of downgrading a true confirmation
//     to INCONCLUSIVE. The fold stops there: the raw local
//     "1", the plain pair "Document:1", a gid://svc/
//     Document/1 and another service's gid are all
//     different identities from it and from each other
//     (ambiguity stays a mismatch), a different type or
//     local ID never folds, whitespace/non-canonical
//     base64 spellings do not decode and bind verbatim,
//     and a global-ID-shaped value outside ID position
//     still binds verbatim in the template;
//   - supplied variables the selected operation never
//     references (extra variables), by name and value,
//     with ID-shaped ones in the identity — except
//     credential-shaped values (password, secret,
//     api_key, access_token, authorization, session_id
//     and friends, wherever they appear: argument, input
//     object or extra variable), which are replaced by a
//     placeholder and never hashed into evidence. A bare
//     "token" or "key" DOES bind: a share token can name
//     the object. Unknown envelope keys and extensions
//     bind the same way, so a custom extension cannot
//     quietly retarget the request;
//   - batch request bodies (a JSON array of envelopes):
//     every element binds, in order (batch order binds;
//     a batch of one is not a single envelope).
//
// Canonicalisation folds only spellings that cannot name
// a different object or operation: JSON object key order,
// variable order, GraphQL whitespace/commas/comments, and
// string escape spellings that decode to the same value
// (the decoded string content itself binds exactly,
// including its internal whitespace). Everything else is
// a mismatch or unbound, by design: a different object
// ID, root field, alias, operation type/name or selection
// set is a mismatch; a missing/unparseable/oversized
// body, duplicate JSON keys (compared after decoding, so
// "id" and "\u0069d" collide), a non-object envelope, a
// missing or non-string query (persisted-query-only
// requests cannot be bound — the object is invisible), a
// non-object variables value, an operationName selecting
// no operation, multiple operations with no operationName,
// an unknown or cyclic fragment, an undefined variable, a
// missing required variable, or a type-system definition
// in the document is unbound. A variables value sent as a
// JSON-encoded string (some clients do this) is decoded
// and bound as the object it encodes; operationName ""
// counts as absent; absent/null/empty variables are the
// same. Variable definition types do not bind — the
// resolved value is what names the object — but
// variable-definition directives do (wave 9): a custom
// directive can transform or coerce the variable value
// server-side, so discarding it could let two different
// requests bind as one, exactly as operation, field and
// fragment directives already bind.
// operations other than the selected one do not bind
// (only the selected operation executes), and an absent
// optional variable in a non-ID position binds as
// "absent", distinct from an explicit null.
//
// Limits: the body is capped (maxGraphQLBodyLen), as are
// JSON/GraphQL nesting depth, node/token counts, batch
// size and fragment expansion; anything past a cap is
// unbound, never truncated into a possible collision.
// This is a binder, not a GraphQL validator: it does not
// check the document against a schema, so a well-formed
// document a server would reject can still bind — the
// oracle Decision it accompanies is what proves access.

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/globalid"
)

// Rules for a GraphQL bound-confirmation failure. A
// disagreement on GraphQL object binding is
// INCONCLUSIVE with one of these named rules.
const (
	RuleGraphQLBindingMismatch = "graphql_binding_mismatch"
	RuleGraphQLBindingUnbound  = "graphql_binding_unbound"
)

const (
	// maxGraphQLBodyLen caps the request body the binder
	// will canonicalise; longer input is unbound, not
	// truncated (truncation could make two requests
	// collide).
	maxGraphQLBodyLen = 1 << 20
	maxGraphQLDepth   = 64
	maxGraphQLNodes   = 20000
	maxGraphQLBatch   = 100
)

// GraphQLBoundRun is one GraphQL run offered for bound
// confirmation: the oracle Decision, the endpoint URL
// that run actually requested, and the exact request
// body it sent (single envelope or batch array).
// ProofValue / ProofValueHash mirror BoundRun: the raw
// private value that decided a RulePrivateValue
// confirmation (hashed immediately, never stored in any
// output), or the same binding pre-hashed. Supplying
// both is allowed only when they agree.
type GraphQLBoundRun struct {
	Decision       Decision
	EndpointURL    string
	RequestBody    string
	ProofValue     string
	ProofValueHash string
}

// ConfirmTwiceGraphQL is ConfirmTwice plus GraphQL
// object and proof binding, mirroring ConfirmTwiceBound.
// The pair must first reproduce under ConfirmTwice
// exactly as before; only a reportable pair is then
// checked for binding, and a binding failure downgrades
// it to INCONCLUSIVE (Reportable false, Reproductions 1)
// with a named rule:
//
//   - either run's endpoint or request body missing or
//     unbindable: RuleGraphQLBindingUnbound;
//   - the two GraphQL bindings differ:
//     RuleGraphQLBindingMismatch;
//   - a private-value proof (or a proof value supplied
//     on either run) missing on a run, malformed, or
//     disagreeing with the Decision's own marker hash:
//     RuleProofValueUnbound / RuleProofValueMismatch.
//
// For RulePrivateValue the proof-value hash is mandatory
// on both runs even when MarkerHash is set, exactly as
// in ConfirmTwiceBound.
func ConfirmTwiceGraphQL(first, second GraphQLBoundRun) BoundOutcome {
	combined := ConfirmTwice(first.Decision, second.Decision)
	if !combined.Reportable {
		return BoundOutcome{Decision: combined}
	}
	downgrade := func(rule, reason string) BoundOutcome {
		out := combined
		out.Verdict = Inconclusive
		out.Rule = rule
		out.Reportable = false
		out.Reproductions = 1
		out.Reason = reason
		return BoundOutcome{Decision: out}
	}

	firstBinding, err := BindGraphQLRequest(first.EndpointURL, first.RequestBody)
	if err != nil {
		return downgrade(RuleGraphQLBindingUnbound,
			"confirmed twice but the first run's GraphQL request cannot be bound ("+err.Error()+"); not reportable")
	}
	secondBinding, err := BindGraphQLRequest(second.EndpointURL, second.RequestBody)
	if err != nil {
		return downgrade(RuleGraphQLBindingUnbound,
			"confirmed twice but the second run's GraphQL request cannot be bound ("+err.Error()+"); not reportable")
	}
	if firstBinding.Hash != secondBinding.Hash {
		what := "object identity"
		switch {
		case firstBinding.TemplateHash != secondBinding.TemplateHash &&
			firstBinding.ObjectHash != secondBinding.ObjectHash:
			what = "operation/route template and object identity"
		case firstBinding.TemplateHash != secondBinding.TemplateHash:
			what = "operation/route template"
		}
		return downgrade(RuleGraphQLBindingMismatch, fmt.Sprintf(
			"confirmed twice but not on the same GraphQL object (%s differs: binding sha256 %s vs %s); not reportable",
			what, boundShortHash(firstBinding.Hash), boundShortHash(secondBinding.Hash)))
	}

	// The operation must be able to have done what the
	// class claims (lane H 2027-01-01, mirroring the
	// bound-method class fit): a delete/write/transition
	// bound to a GraphQL query operation is a relabelled
	// record — queries do not delete.
	switch combined.Class {
	case ClassObjectWrite, ClassObjectDelete, ClassStateTransition:
		for _, run := range []struct {
			name string
			body string
		}{{"first", first.RequestBody}, {"second", second.RequestBody}} {
			if !graphQLHasMutation(run.body) {
				return downgrade(RuleGraphQLBindingMismatch, fmt.Sprintf(
					"confirmed twice but the %s run's GraphQL operation is not a mutation and cannot prove a %s finding; not reportable",
					run.name, combined.Class))
			}
		}
	}

	firstProof, proofErr := resolveProofHash(BoundRun{
		ProofValue: first.ProofValue, ProofValueHash: first.ProofValueHash})
	if proofErr != "" {
		return downgrade(RuleProofValueUnbound,
			"confirmed twice but the first run's proof value cannot be bound ("+proofErr+"); not reportable")
	}
	secondProof, proofErr := resolveProofHash(BoundRun{
		ProofValue: second.ProofValue, ProofValueHash: second.ProofValueHash})
	if proofErr != "" {
		return downgrade(RuleProofValueUnbound,
			"confirmed twice but the second run's proof value cannot be bound ("+proofErr+"); not reportable")
	}
	// Markerless confirmations of ANY rule were bound
	// by ConfirmTwice on field name alone; mirror
	// ConfirmTwiceFunction (2026-12-25 lane A).
	proofRequired := combined.Rule == RulePrivateValue ||
		combined.MarkerHash == "" ||
		firstProof != "" || secondProof != ""
	if proofRequired && (firstProof == "" || secondProof == "") {
		return downgrade(RuleProofValueUnbound,
			"confirmed twice but a private-value proof is not bound by proof-value hash on both runs (field name alone does not bind); not reportable")
	}
	if proofRequired && firstProof != secondProof {
		return downgrade(RuleProofValueMismatch, fmt.Sprintf(
			"confirmed twice but the proof values differ (proof sha256 %s vs %s); not reportable",
			boundShortHash(firstProof), boundShortHash(secondProof)))
	}
	if proofRequired {
		// As in ConfirmTwiceBound (wave 12): the
		// supplied proof must be the value that
		// actually decided each run (Judge records
		// sha256(value) in MarkerHash), for any rule —
		// a volunteered proof beside a canary
		// confirmation must be the canary. MarkerHash
		// empty is the legacy field-only shape; the
		// mandatory proof hash above is what now
		// binds it.
		for _, run := range []struct {
			name  string
			proof string
			d     Decision
		}{{"first", firstProof, first.Decision}, {"second", secondProof, second.Decision}} {
			if run.d.MarkerHash != "" &&
				!strings.EqualFold(run.d.MarkerHash, run.proof) {
				return downgrade(RuleProofValueMismatch,
					"confirmed twice but the "+run.name+" run's supplied proof value is not the value that decided it (marker-hash cross-check failed); not reportable")
			}
		}
	}

	combined.Reason += fmt.Sprintf(
		"; GraphQL object binding matched (binding sha256 %s)", boundShortHash(firstBinding.Hash))
	if proofRequired {
		combined.Reason += fmt.Sprintf(
			", proof-value binding matched (proof sha256 %s)", boundShortHash(firstProof))
	}
	return BoundOutcome{
		Decision:       combined,
		Binding:        firstBinding,
		ProofValueHash: firstProof,
	}
}

// BindGraphQLRequest canonicalises one GraphQL request
// (endpoint URL plus JSON request body: a single
// envelope object or a batch array of envelopes) and
// returns its hash-only binding, in the same
// ObjectBinding shape as BindObjectURL: TemplateHash
// over the endpoint template and operation structure,
// ObjectHash over the endpoint object identity and the
// body object-ID values. The error never echoes the
// endpoint, query, IDs or variable values: they may
// carry object IDs or credentials, and errors end up in
// reports.
func BindGraphQLRequest(endpointURL, requestBody string) (ObjectBinding, error) {
	endpoint, err := BindObjectURL(endpointURL)
	if err != nil {
		return ObjectBinding{}, errors.New("endpoint URL cannot be bound (" + err.Error() + ")")
	}
	envelopes, batch, err := parseGraphQLBody(requestBody)
	if err != nil {
		return ObjectBinding{}, err
	}
	templates := []string{"b0la-graphql-template-v1", endpoint.TemplateHash}
	identities := []string{"b0la-graphql-identity-v1", endpoint.ObjectHash}
	// Paired identity (2026-12-25 lane A): each ID value
	// prefixed by the full template shape of the
	// selection/directive it sits in. Template+identity
	// alone lose the pairing when two selections share a
	// response key: a:node(id:1){x} a:node(id:2){y} and
	// the ID-swapped form have the same template set and
	// the same ID multiset, but touch different
	// object/selection pairs. The paired component folds
	// into Hash only, so TemplateHash/ObjectHash keep
	// their diagnostic separation.
	paired := []string{"b0la-graphql-paired-v1", endpoint.ObjectHash}
	if batch {
		templates = append(templates, "batch")
		identities = append(identities, "batch")
	} else {
		templates = append(templates, "single")
		identities = append(identities, "single")
	}
	for _, env := range envelopes {
		template, identity, pairedIdentity, err := canonicalGraphQLEnvelope(env)
		if err != nil {
			return ObjectBinding{}, err
		}
		templates = append(templates, template)
		identities = append(identities, identity)
		paired = append(paired, pairedIdentity)
	}
	templateHash := hashParts(templates...)
	objectHash := hashParts(identities...)
	return ObjectBinding{
		Hash: hashParts("b0la-graphql-binding-v2", templateHash, objectHash,
			hashParts(paired...)),
		TemplateHash: templateHash,
		ObjectHash:   objectHash,
	}, nil
}

// gqlPart length-prefixes canonical parts so boundaries
// can never be ambiguous ("ab"+"c" != "a"+"bc"), however
// separator-like the values inside them are.
func gqlPart(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		fmt.Fprintf(&b, "%d:%s;", len(p), p)
	}
	return b.String()
}

// isGraphQLIDKey reports whether an argument, variable
// or input-object key name is ID-shaped. It only decides
// whether the value binds as object identity (with a
// template placeholder) or as template: every value
// binds either way, so a miss costs diagnostics, never
// safety — except that a missed ID-shaped key also
// misses the empty/null ID refusal.
func isGraphQLIDKey(key string) bool {
	lower := strings.ToLower(key)
	switch lower {
	case "id", "ids", "uuid", "guid", "pk", "node", "nodes",
		"objectid", "object_id", "object-id", "object.id":
		return true
	}
	for _, suffix := range []string{"_id", "_ids", "_uuid", "_guid",
		"-id", "-ids", ".id", "_key"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	if strings.HasPrefix(lower, "id_") || strings.HasPrefix(lower, "ids_") {
		return true
	}
	// CamelCase suffixes, case-sensitive so ordinary
	// words ending in "id"/"key" (valid, grid, monkey)
	// do not count.
	for _, suffix := range []string{"Id", "Ids", "ID", "IDs",
		"Uuid", "UUID", "Guid", "GUID", "Key"} {
		if strings.HasSuffix(key, suffix) && len(key) > len(suffix) {
			return true
		}
	}
	return false
}

// isGraphQLCredentialKey reports whether a key names a
// credential whose value must neither bind nor be hashed
// into evidence (mirroring BindObjectURL's credential
// parameters). Deliberately narrow: a bare "token" or
// "key" can name the object (share token) and binds.
func isGraphQLCredentialKey(key string) bool {
	lower := strings.ToLower(key)
	switch lower {
	case "password", "passwd", "pwd", "secret",
		"client_secret", "clientsecret",
		"api_key", "apikey", "x-api-key",
		"access_token", "accesstoken",
		"auth_token", "authtoken",
		"refresh_token", "refreshtoken",
		"id_token", "idtoken",
		"authorization", "private_key", "privatekey",
		"session_id", "sessionid", "cookie":
		return true
	}
	// An id-prefixed secret/password (idSecret) names an
	// identity by its secret, like secretId: it binds.
	// clientSecret / userPassword stay credentials.
	if len(key) > 2 && key[:2] == "id" && key[2] >= 'A' && key[2] <= 'Z' {
		return false
	}
	return strings.HasSuffix(lower, "password") ||
		strings.HasSuffix(lower, "secret")
}

// --- Strict JSON parsing for the request body ---
//
// A hand parser, not encoding/json, because the binder
// needs three things the standard decoder hides:
// duplicate object keys (rejected, compared after
// string decoding), exact number lexemes (12, 12.0 and
// "12" are different ID identities), and hard depth /
// node caps. Errors are generic: no input is echoed.

type gqlJSONKind int

const (
	gqlJSONNull gqlJSONKind = iota
	gqlJSONBool
	gqlJSONNumber
	gqlJSONString
	gqlJSONArray
	gqlJSONObject
)

type gqlJSONPair struct {
	key string
	val *gqlJSON
}

type gqlJSON struct {
	kind    gqlJSONKind
	str     string // decoded string, or exact number lexeme
	boolean bool
	elems   []*gqlJSON
	pairs   []gqlJSONPair
}

func (v *gqlJSON) lookup(key string) *gqlJSON {
	if v == nil || v.kind != gqlJSONObject {
		return nil
	}
	for _, p := range v.pairs {
		if p.key == key {
			return p.val
		}
	}
	return nil
}

type gqlJSONParser struct {
	s     string
	pos   int
	nodes int
}

var errGraphQLBodyJSON = errors.New("request body is not valid JSON")

func parseGraphQLJSON(s string) (*gqlJSON, error) {
	p := &gqlJSONParser{s: s}
	p.skipWS()
	v, err := p.parseValue(0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.s) {
		return nil, errGraphQLBodyJSON
	}
	return v, nil
}

func (p *gqlJSONParser) skipWS() {
	for p.pos < len(p.s) {
		switch p.s[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *gqlJSONParser) parseValue(depth int) (*gqlJSON, error) {
	if depth > maxGraphQLDepth {
		return nil, errors.New("request body JSON nesting exceeds the binding depth cap")
	}
	p.nodes++
	if p.nodes > maxGraphQLNodes {
		return nil, errors.New("request body JSON exceeds the binding node cap")
	}
	if p.pos >= len(p.s) {
		return nil, errGraphQLBodyJSON
	}
	switch c := p.s[p.pos]; {
	case c == '{':
		p.pos++
		out := &gqlJSON{kind: gqlJSONObject}
		seen := map[string]bool{}
		p.skipWS()
		if p.pos < len(p.s) && p.s[p.pos] == '}' {
			p.pos++
			return out, nil
		}
		for {
			p.skipWS()
			if p.pos >= len(p.s) || p.s[p.pos] != '"' {
				return nil, errGraphQLBodyJSON
			}
			key, err := p.parseString()
			if err != nil {
				return nil, err
			}
			if seen[key] {
				return nil, errors.New("request body JSON has a duplicate object key")
			}
			seen[key] = true
			p.skipWS()
			if p.pos >= len(p.s) || p.s[p.pos] != ':' {
				return nil, errGraphQLBodyJSON
			}
			p.pos++
			p.skipWS()
			val, err := p.parseValue(depth + 1)
			if err != nil {
				return nil, err
			}
			out.pairs = append(out.pairs, gqlJSONPair{key, val})
			p.skipWS()
			if p.pos >= len(p.s) {
				return nil, errGraphQLBodyJSON
			}
			if p.s[p.pos] == ',' {
				p.pos++
				continue
			}
			if p.s[p.pos] == '}' {
				p.pos++
				return out, nil
			}
			return nil, errGraphQLBodyJSON
		}
	case c == '[':
		p.pos++
		out := &gqlJSON{kind: gqlJSONArray}
		p.skipWS()
		if p.pos < len(p.s) && p.s[p.pos] == ']' {
			p.pos++
			return out, nil
		}
		for {
			p.skipWS()
			val, err := p.parseValue(depth + 1)
			if err != nil {
				return nil, err
			}
			out.elems = append(out.elems, val)
			p.skipWS()
			if p.pos >= len(p.s) {
				return nil, errGraphQLBodyJSON
			}
			if p.s[p.pos] == ',' {
				p.pos++
				continue
			}
			if p.s[p.pos] == ']' {
				p.pos++
				return out, nil
			}
			return nil, errGraphQLBodyJSON
		}
	case c == '"':
		s, err := p.parseString()
		if err != nil {
			return nil, err
		}
		return &gqlJSON{kind: gqlJSONString, str: s}, nil
	case c == 't':
		if strings.HasPrefix(p.s[p.pos:], "true") {
			p.pos += 4
			return &gqlJSON{kind: gqlJSONBool, boolean: true}, nil
		}
		return nil, errGraphQLBodyJSON
	case c == 'f':
		if strings.HasPrefix(p.s[p.pos:], "false") {
			p.pos += 5
			return &gqlJSON{kind: gqlJSONBool}, nil
		}
		return nil, errGraphQLBodyJSON
	case c == 'n':
		if strings.HasPrefix(p.s[p.pos:], "null") {
			p.pos += 4
			return &gqlJSON{kind: gqlJSONNull}, nil
		}
		return nil, errGraphQLBodyJSON
	case c == '-' || ('0' <= c && c <= '9'):
		return p.parseNumber()
	default:
		return nil, errGraphQLBodyJSON
	}
}

// parseNumber validates the JSON number grammar and
// keeps the exact lexeme: 12, 12.0, 1.2e1 and -0 are
// distinct identities, never silently equated.
func (p *gqlJSONParser) parseNumber() (*gqlJSON, error) {
	start := p.pos
	if p.pos < len(p.s) && p.s[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.s) {
		return nil, errGraphQLBodyJSON
	}
	if p.s[p.pos] == '0' {
		p.pos++
	} else if '1' <= p.s[p.pos] && p.s[p.pos] <= '9' {
		for p.pos < len(p.s) && '0' <= p.s[p.pos] && p.s[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return nil, errGraphQLBodyJSON
	}
	if p.pos < len(p.s) && p.s[p.pos] == '.' {
		p.pos++
		if p.pos >= len(p.s) || !('0' <= p.s[p.pos] && p.s[p.pos] <= '9') {
			return nil, errGraphQLBodyJSON
		}
		for p.pos < len(p.s) && '0' <= p.s[p.pos] && p.s[p.pos] <= '9' {
			p.pos++
		}
	}
	if p.pos < len(p.s) && (p.s[p.pos] == 'e' || p.s[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.s) && (p.s[p.pos] == '+' || p.s[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= len(p.s) || !('0' <= p.s[p.pos] && p.s[p.pos] <= '9') {
			return nil, errGraphQLBodyJSON
		}
		for p.pos < len(p.s) && '0' <= p.s[p.pos] && p.s[p.pos] <= '9' {
			p.pos++
		}
	}
	return &gqlJSON{kind: gqlJSONNumber, str: p.s[start:p.pos]}, nil
}

// parseString decodes a JSON string exactly. Unpaired
// surrogates and raw control bytes are rejected rather
// than replacement-folded: two spellings the binder
// cannot tell apart must not bind as one value.
func (p *gqlJSONParser) parseString() (string, error) {
	// p.s[p.pos] == '"'
	p.pos++
	var b strings.Builder
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		switch {
		case c == '"':
			p.pos++
			return b.String(), nil
		case c < 0x20:
			return "", errGraphQLBodyJSON
		case c == '\\':
			p.pos++
			if p.pos >= len(p.s) {
				return "", errGraphQLBodyJSON
			}
			esc := p.s[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				b.WriteByte(esc)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				r, err := p.parseUnicodeEscape()
				if err != nil {
					return "", err
				}
				b.WriteRune(r)
			default:
				return "", errGraphQLBodyJSON
			}
		case c < 0x80:
			b.WriteByte(c)
			p.pos++
		default:
			r, size := utf8.DecodeRuneInString(p.s[p.pos:])
			if r == utf8.RuneError && size <= 1 {
				return "", errGraphQLBodyJSON
			}
			b.WriteString(p.s[p.pos : p.pos+size])
			p.pos += size
		}
	}
	return "", errGraphQLBodyJSON
}

// parseUnicodeEscape reads the 4 hex digits after \u,
// joining a surrogate pair. p.pos is past the 'u'.
func (p *gqlJSONParser) parseUnicodeEscape() (rune, error) {
	hi, err := p.parseHex4()
	if err != nil {
		return 0, err
	}
	if 0xD800 <= hi && hi <= 0xDBFF {
		if p.pos+1 < len(p.s) && p.s[p.pos] == '\\' && p.s[p.pos+1] == 'u' {
			p.pos += 2
			lo, err := p.parseHex4()
			if err != nil {
				return 0, err
			}
			if 0xDC00 <= lo && lo <= 0xDFFF {
				return rune(0x10000 + (hi-0xD800)<<10 + (lo - 0xDC00)), nil
			}
		}
		return 0, errGraphQLBodyJSON
	}
	if 0xDC00 <= hi && hi <= 0xDFFF {
		return 0, errGraphQLBodyJSON
	}
	return rune(hi), nil
}

func (p *gqlJSONParser) parseHex4() (int, error) {
	if p.pos+4 > len(p.s) {
		return 0, errGraphQLBodyJSON
	}
	n, err := strconv.ParseUint(p.s[p.pos:p.pos+4], 16, 32)
	if err != nil {
		return 0, errGraphQLBodyJSON
	}
	p.pos += 4
	return int(n), nil
}

// --- Envelope extraction ---

type gqlEnvelope struct {
	query         string
	operationName string
	variables     map[string]*gqlJSON
	// extra holds every envelope pair other than query /
	// variables / operationName (extensions included):
	// they bind, so a custom extension cannot quietly
	// retarget the request.
	extra []gqlJSONPair
}

func parseGraphQLBody(body string) ([]*gqlEnvelope, bool, error) {
	if strings.TrimSpace(body) == "" {
		return nil, false, errors.New("request body is empty")
	}
	if len(body) > maxGraphQLBodyLen {
		return nil, false, errors.New("request body exceeds the binding length cap")
	}
	body = strings.TrimPrefix(body, "\ufeff")
	root, err := parseGraphQLJSON(body)
	if err != nil {
		return nil, false, err
	}
	switch root.kind {
	case gqlJSONObject:
		env, err := extractGraphQLEnvelope(root)
		if err != nil {
			return nil, false, err
		}
		return []*gqlEnvelope{env}, false, nil
	case gqlJSONArray:
		if len(root.elems) == 0 {
			return nil, false, errors.New("request body batch array is empty")
		}
		if len(root.elems) > maxGraphQLBatch {
			return nil, false, errors.New("request body batch exceeds the binding element cap")
		}
		envs := make([]*gqlEnvelope, 0, len(root.elems))
		for _, elem := range root.elems {
			if elem.kind != gqlJSONObject {
				return nil, false, errors.New("request body batch element is not an envelope object")
			}
			env, err := extractGraphQLEnvelope(elem)
			if err != nil {
				return nil, false, err
			}
			envs = append(envs, env)
		}
		return envs, true, nil
	default:
		return nil, false, errors.New("request body is not an envelope object or batch array")
	}
}

func extractGraphQLEnvelope(obj *gqlJSON) (*gqlEnvelope, error) {
	env := &gqlEnvelope{variables: map[string]*gqlJSON{}}
	queryVal := obj.lookup("query")
	if queryVal == nil || queryVal.kind != gqlJSONString ||
		strings.TrimSpace(queryVal.str) == "" {
		return nil, errors.New("request body has no usable query string")
	}
	env.query = queryVal.str

	if opVal := obj.lookup("operationName"); opVal != nil {
		switch opVal.kind {
		case gqlJSONNull:
		case gqlJSONString:
			env.operationName = opVal.str // "" counts as absent
		default:
			return nil, errors.New("request body operationName is not a string")
		}
	}

	if varsVal := obj.lookup("variables"); varsVal != nil {
		varsObj := varsVal
		if varsVal.kind == gqlJSONString {
			// Some clients send variables as a
			// JSON-encoded string; bind the object it
			// encodes, duplicate keys included.
			decoded, err := parseGraphQLJSON(varsVal.str)
			if err != nil {
				return nil, errors.New("request body variables string is not valid JSON")
			}
			varsObj = decoded
		}
		switch varsObj.kind {
		case gqlJSONNull:
		case gqlJSONObject:
			for _, p := range varsObj.pairs {
				env.variables[p.key] = p.val
			}
		default:
			return nil, errors.New("request body variables is not an object")
		}
	}

	for _, p := range obj.pairs {
		switch p.key {
		case "query", "variables", "operationName":
		default:
			env.extra = append(env.extra, p)
		}
	}
	return env, nil
}

// --- GraphQL document parsing (executable documents) ---
//
// A conservative recursive-descent parser for operations
// and fragments. Type-system definitions, malformed
// values and duplicate argument / input-object /
// variable-definition names are refused: the binder
// would rather say unbound than guess what a server made
// of them. Errors are generic; no query text is echoed.

var errGraphQLDocument = errors.New("GraphQL document does not parse")

type gqlTokenKind int

const (
	gqlTokName gqlTokenKind = iota
	gqlTokInt
	gqlTokFloat
	gqlTokString
	gqlTokPunct
	gqlTokSpread
	gqlTokEOF
)

type gqlToken struct {
	kind gqlTokenKind
	text string // name, number lexeme, decoded string, or punctuator
}

func lexGraphQL(query string) ([]gqlToken, error) {
	var toks []gqlToken
	push := func(kind gqlTokenKind, text string) error {
		toks = append(toks, gqlToken{kind, text})
		if len(toks) > maxGraphQLNodes {
			return errors.New("GraphQL document exceeds the binding token cap")
		}
		return nil
	}
	i := 0
	for i < len(query) {
		c := query[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			i++
		case c == 0xEF && i+2 < len(query) && query[i+1] == 0xBB && query[i+2] == 0xBF:
			i += 3 // BOM is ignored whitespace in GraphQL
		case c == '#':
			for i < len(query) && query[i] != '\n' && query[i] != '\r' {
				i++
			}
		case c == '_' || ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z'):
			j := i + 1
			for j < len(query) && (query[j] == '_' ||
				('A' <= query[j] && query[j] <= 'Z') ||
				('a' <= query[j] && query[j] <= 'z') ||
				('0' <= query[j] && query[j] <= '9')) {
				j++
			}
			if err := push(gqlTokName, query[i:j]); err != nil {
				return nil, err
			}
			i = j
		case c == '-' || ('0' <= c && c <= '9'):
			tok, n, err := lexGraphQLNumber(query[i:])
			if err != nil {
				return nil, err
			}
			if err := push(tok.kind, tok.text); err != nil {
				return nil, err
			}
			i += n
		case c == '"':
			value, n, err := lexGraphQLString(query[i:])
			if err != nil {
				return nil, err
			}
			if err := push(gqlTokString, value); err != nil {
				return nil, err
			}
			i += n
		case c == '.':
			if !strings.HasPrefix(query[i:], "...") {
				return nil, errGraphQLDocument
			}
			if err := push(gqlTokSpread, "..."); err != nil {
				return nil, err
			}
			i += 3
		case strings.IndexByte("!$&():=@[]{}|", c) >= 0:
			if err := push(gqlTokPunct, string(c)); err != nil {
				return nil, err
			}
			i++
		default:
			return nil, errGraphQLDocument
		}
	}
	if err := push(gqlTokEOF, ""); err != nil {
		return nil, err
	}
	return toks, nil
}

// lexGraphQLNumber validates the GraphQL Int/Float
// grammar (no leading zeros; a fraction or exponent
// makes it a Float) and keeps the exact lexeme.
func lexGraphQLNumber(s string) (gqlToken, int, error) {
	i := 0
	if i < len(s) && s[i] == '-' {
		i++
	}
	if i >= len(s) {
		return gqlToken{}, 0, errGraphQLDocument
	}
	if s[i] == '0' {
		i++
	} else if '1' <= s[i] && s[i] <= '9' {
		for i < len(s) && '0' <= s[i] && s[i] <= '9' {
			i++
		}
	} else {
		return gqlToken{}, 0, errGraphQLDocument
	}
	isFloat := false
	if i < len(s) && s[i] == '.' {
		isFloat = true
		i++
		if i >= len(s) || !('0' <= s[i] && s[i] <= '9') {
			return gqlToken{}, 0, errGraphQLDocument
		}
		for i < len(s) && '0' <= s[i] && s[i] <= '9' {
			i++
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		isFloat = true
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if i >= len(s) || !('0' <= s[i] && s[i] <= '9') {
			return gqlToken{}, 0, errGraphQLDocument
		}
		for i < len(s) && '0' <= s[i] && s[i] <= '9' {
			i++
		}
	}
	// A name character glued to a number (12abc) is not
	// two tokens; it is malformed.
	if i < len(s) && (s[i] == '_' || s[i] == '.' ||
		('A' <= s[i] && s[i] <= 'Z') || ('a' <= s[i] && s[i] <= 'z')) {
		return gqlToken{}, 0, errGraphQLDocument
	}
	kind := gqlTokInt
	if isFloat {
		kind = gqlTokFloat
	}
	return gqlToken{kind, s[:i]}, i, nil
}

// lexGraphQLString decodes a string or block-string
// literal to its value. Escape spellings that decode to
// the same value are the same value; the decoded content
// binds exactly.
func lexGraphQLString(s string) (string, int, error) {
	if strings.HasPrefix(s, `"""`) {
		rest := s[3:]
		var raw strings.Builder
		for i := 0; i < len(rest); {
			if strings.HasPrefix(rest[i:], `\"""`) {
				raw.WriteString(`"""`)
				i += 4
				continue
			}
			if strings.HasPrefix(rest[i:], `"""`) {
				return graphQLBlockStringValue(raw.String()), 3 + i + 3, nil
			}
			raw.WriteByte(rest[i])
			i++
		}
		return "", 0, errGraphQLDocument
	}
	// Reuse the strict JSON string decoder: GraphQL
	// string escapes are JSON's plus \/ is shared and
	// neither allows raw control bytes. The one
	// difference, GraphQL's \u{...} form (newer spec),
	// is refused as unbound rather than guessed.
	p := &gqlJSONParser{s: s}
	value, err := p.parseString()
	if err != nil {
		return "", 0, errGraphQLDocument
	}
	return value, p.pos, nil
}

// graphQLBlockStringValue applies the spec's block
// string dedent: strip the common indentation of every
// line after the first, then leading/trailing blank
// lines.
func graphQLBlockStringValue(raw string) string {
	lines := strings.Split(strings.ReplaceAll(
		strings.ReplaceAll(raw, "\r\n", "\n"), "\r", "\n"), "\n")
	common := -1
	for _, line := range lines[1:] {
		indent := 0
		for indent < len(line) && (line[indent] == ' ' || line[indent] == '\t') {
			indent++
		}
		if indent == len(line) {
			continue // blank line
		}
		if common < 0 || indent < common {
			common = indent
		}
	}
	if common > 0 {
		for i := 1; i < len(lines); i++ {
			if len(lines[i]) >= common {
				lines[i] = lines[i][common:]
			} else {
				lines[i] = ""
			}
		}
	}
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	return strings.Join(lines, "\n")
}

type gqlValueKind int

const (
	gqlValVariable gqlValueKind = iota
	gqlValInt
	gqlValFloat
	gqlValString
	gqlValBool
	gqlValNull
	gqlValEnum
	gqlValList
	gqlValObject
)

type gqlValuePair struct {
	key string
	val *gqlValue
}

type gqlValue struct {
	kind    gqlValueKind
	str     string // variable/enum name, number lexeme, decoded string
	boolean bool
	elems   []*gqlValue
	pairs   []gqlValuePair
}

type gqlArgument struct {
	name  string
	value *gqlValue
}

type gqlDirective struct {
	name string
	args []gqlArgument
}

type gqlSelectionKind int

const (
	gqlSelField gqlSelectionKind = iota
	gqlSelSpread
	gqlSelInline
)

type gqlSelection struct {
	kind       gqlSelectionKind
	alias      string
	name       string // field name, or fragment name for a spread
	typeCond   string // inline fragment type condition ("" = none)
	args       []gqlArgument
	directives []gqlDirective
	selections []*gqlSelection
}

type gqlVarDef struct {
	name       string
	nonNull    bool
	hasDefault bool
	defaultVal *gqlValue
	directives []gqlDirective
}

type gqlOperation struct {
	opType     string
	name       string
	varDefs    []gqlVarDef
	directives []gqlDirective
	selections []*gqlSelection
}

type gqlFragment struct {
	name       string
	typeCond   string
	directives []gqlDirective
	selections []*gqlSelection
}

type gqlDocument struct {
	ops       []*gqlOperation
	fragments map[string]*gqlFragment
}

type gqlParser struct {
	toks []gqlToken
	pos  int
}

func (p *gqlParser) peek() gqlToken { return p.toks[p.pos] }
func (p *gqlParser) next() gqlToken { t := p.toks[p.pos]; p.pos++; return t }
func (p *gqlParser) atPunct(s string) bool {
	t := p.peek()
	return t.kind == gqlTokPunct && t.text == s
}
func (p *gqlParser) expectPunct(s string) error {
	if !p.atPunct(s) {
		return errGraphQLDocument
	}
	p.pos++
	return nil
}
func (p *gqlParser) expectName() (string, error) {
	t := p.peek()
	if t.kind != gqlTokName {
		return "", errGraphQLDocument
	}
	p.pos++
	return t.text, nil
}

func parseGraphQLDocument(query string) (*gqlDocument, error) {
	toks, err := lexGraphQL(query)
	if err != nil {
		return nil, err
	}
	p := &gqlParser{toks: toks}
	doc := &gqlDocument{fragments: map[string]*gqlFragment{}}
	opNames := map[string]bool{}
	anonymous := 0
	for p.peek().kind != gqlTokEOF {
		switch {
		case p.atPunct("{"):
			sels, err := p.parseSelectionSet(0)
			if err != nil {
				return nil, err
			}
			doc.ops = append(doc.ops, &gqlOperation{opType: "query", selections: sels})
			anonymous++
		case p.peek().kind == gqlTokName &&
			(p.peek().text == "query" || p.peek().text == "mutation" ||
				p.peek().text == "subscription"):
			op, err := p.parseOperation()
			if err != nil {
				return nil, err
			}
			if op.name == "" {
				anonymous++
			} else if opNames[op.name] {
				return nil, errors.New("GraphQL document has a duplicate operation name")
			} else {
				opNames[op.name] = true
			}
			doc.ops = append(doc.ops, op)
		case p.peek().kind == gqlTokName && p.peek().text == "fragment":
			frag, err := p.parseFragment()
			if err != nil {
				return nil, err
			}
			if _, dup := doc.fragments[frag.name]; dup {
				return nil, errors.New("GraphQL document has a duplicate fragment name")
			}
			doc.fragments[frag.name] = frag
		default:
			// Type-system definitions and anything else
			// have no place in an executable request the
			// binder can vouch for.
			return nil, errGraphQLDocument
		}
	}
	if len(doc.ops) == 0 {
		return nil, errors.New("GraphQL document has no operation")
	}
	if anonymous > 0 && len(doc.ops) > 1 {
		return nil, errors.New("GraphQL document mixes an anonymous operation with others")
	}
	return doc, nil
}

func (p *gqlParser) parseOperation() (*gqlOperation, error) {
	op := &gqlOperation{opType: p.next().text}
	if p.peek().kind == gqlTokName {
		op.name = p.next().text
	}
	if p.atPunct("(") {
		defs, err := p.parseVariableDefinitions()
		if err != nil {
			return nil, err
		}
		op.varDefs = defs
	}
	directives, err := p.parseDirectives(0)
	if err != nil {
		return nil, err
	}
	op.directives = directives
	sels, err := p.parseSelectionSet(0)
	if err != nil {
		return nil, err
	}
	op.selections = sels
	return op, nil
}

func (p *gqlParser) parseVariableDefinitions() ([]gqlVarDef, error) {
	if err := p.expectPunct("("); err != nil {
		return nil, err
	}
	var defs []gqlVarDef
	seen := map[string]bool{}
	for !p.atPunct(")") {
		if p.peek().kind == gqlTokEOF {
			return nil, errGraphQLDocument
		}
		if err := p.expectPunct("$"); err != nil {
			return nil, err
		}
		name, err := p.expectName()
		if err != nil {
			return nil, err
		}
		if seen[name] {
			return nil, errors.New("GraphQL document has a duplicate variable definition")
		}
		seen[name] = true
		if err := p.expectPunct(":"); err != nil {
			return nil, err
		}
		nonNull, err := p.parseType()
		if err != nil {
			return nil, err
		}
		def := gqlVarDef{name: name, nonNull: nonNull}
		if p.atPunct("=") {
			p.pos++
			value, err := p.parseValue(0)
			if err != nil {
				return nil, err
			}
			if gqlValueHasVariable(value) {
				return nil, errors.New("GraphQL variable default is not a constant value")
			}
			def.hasDefault = true
			def.defaultVal = value
		}
		// Variable-definition directives bind (wave 9):
		// they can transform/coerce the value.
		directives, err := p.parseDirectives(0)
		if err != nil {
			return nil, err
		}
		def.directives = directives
		defs = append(defs, def)
	}
	p.pos++
	if len(defs) == 0 {
		return nil, errGraphQLDocument
	}
	return defs, nil
}

// parseType consumes a type reference and reports
// whether the outermost type is Non-Null.
func (p *gqlParser) parseType() (bool, error) {
	if p.atPunct("[") {
		p.pos++
		if _, err := p.parseType(); err != nil {
			return false, err
		}
		if err := p.expectPunct("]"); err != nil {
			return false, err
		}
	} else if _, err := p.expectName(); err != nil {
		return false, err
	}
	if p.atPunct("!") {
		p.pos++
		return true, nil
	}
	return false, nil
}

func (p *gqlParser) parseFragment() (*gqlFragment, error) {
	p.pos++ // "fragment"
	name, err := p.expectName()
	if err != nil || name == "on" {
		return nil, errGraphQLDocument
	}
	on, err := p.expectName()
	if err != nil || on != "on" {
		return nil, errGraphQLDocument
	}
	typeCond, err := p.expectName()
	if err != nil {
		return nil, err
	}
	directives, err := p.parseDirectives(0)
	if err != nil {
		return nil, err
	}
	sels, err := p.parseSelectionSet(0)
	if err != nil {
		return nil, err
	}
	return &gqlFragment{name: name, typeCond: typeCond,
		directives: directives, selections: sels}, nil
}

func (p *gqlParser) parseSelectionSet(depth int) ([]*gqlSelection, error) {
	if depth > maxGraphQLDepth {
		return nil, errors.New("GraphQL document nesting exceeds the binding depth cap")
	}
	if err := p.expectPunct("{"); err != nil {
		return nil, err
	}
	var sels []*gqlSelection
	for !p.atPunct("}") {
		if p.peek().kind == gqlTokEOF {
			return nil, errGraphQLDocument
		}
		sel, err := p.parseSelection(depth)
		if err != nil {
			return nil, err
		}
		sels = append(sels, sel)
	}
	p.pos++
	if len(sels) == 0 {
		return nil, errGraphQLDocument
	}
	return sels, nil
}

func (p *gqlParser) parseSelection(depth int) (*gqlSelection, error) {
	if p.peek().kind == gqlTokSpread {
		p.pos++
		if p.peek().kind == gqlTokName && p.peek().text != "on" {
			name := p.next().text
			directives, err := p.parseDirectives(depth)
			if err != nil {
				return nil, err
			}
			return &gqlSelection{kind: gqlSelSpread, name: name,
				directives: directives}, nil
		}
		sel := &gqlSelection{kind: gqlSelInline}
		if p.peek().kind == gqlTokName && p.peek().text == "on" {
			p.pos++
			typeCond, err := p.expectName()
			if err != nil {
				return nil, err
			}
			sel.typeCond = typeCond
		}
		directives, err := p.parseDirectives(depth)
		if err != nil {
			return nil, err
		}
		sel.directives = directives
		sels, err := p.parseSelectionSet(depth + 1)
		if err != nil {
			return nil, err
		}
		sel.selections = sels
		return sel, nil
	}
	name, err := p.expectName()
	if err != nil {
		return nil, err
	}
	sel := &gqlSelection{kind: gqlSelField, name: name}
	if p.atPunct(":") {
		p.pos++
		fieldName, err := p.expectName()
		if err != nil {
			return nil, err
		}
		sel.alias, sel.name = name, fieldName
	}
	if p.atPunct("(") {
		args, err := p.parseArguments(depth)
		if err != nil {
			return nil, err
		}
		sel.args = args
	}
	directives, err := p.parseDirectives(depth)
	if err != nil {
		return nil, err
	}
	sel.directives = directives
	if p.atPunct("{") {
		sels, err := p.parseSelectionSet(depth + 1)
		if err != nil {
			return nil, err
		}
		sel.selections = sels
	}
	return sel, nil
}

func (p *gqlParser) parseArguments(depth int) ([]gqlArgument, error) {
	if err := p.expectPunct("("); err != nil {
		return nil, err
	}
	var args []gqlArgument
	seen := map[string]bool{}
	for !p.atPunct(")") {
		if p.peek().kind == gqlTokEOF {
			return nil, errGraphQLDocument
		}
		name, err := p.expectName()
		if err != nil {
			return nil, err
		}
		if seen[name] {
			return nil, errors.New("GraphQL document has a duplicate argument name")
		}
		seen[name] = true
		if err := p.expectPunct(":"); err != nil {
			return nil, err
		}
		value, err := p.parseValue(depth)
		if err != nil {
			return nil, err
		}
		args = append(args, gqlArgument{name, value})
	}
	p.pos++
	if len(args) == 0 {
		return nil, errGraphQLDocument
	}
	return args, nil
}

func (p *gqlParser) parseDirectives(depth int) ([]gqlDirective, error) {
	var directives []gqlDirective
	for p.atPunct("@") {
		p.pos++
		name, err := p.expectName()
		if err != nil {
			return nil, err
		}
		directive := gqlDirective{name: name}
		if p.atPunct("(") {
			args, err := p.parseArguments(depth)
			if err != nil {
				return nil, err
			}
			directive.args = args
		}
		directives = append(directives, directive)
	}
	return directives, nil
}

func (p *gqlParser) parseValue(depth int) (*gqlValue, error) {
	if depth > maxGraphQLDepth {
		return nil, errors.New("GraphQL document nesting exceeds the binding depth cap")
	}
	tok := p.peek()
	switch {
	case p.atPunct("$"):
		p.pos++
		name, err := p.expectName()
		if err != nil {
			return nil, err
		}
		return &gqlValue{kind: gqlValVariable, str: name}, nil
	case tok.kind == gqlTokInt:
		p.pos++
		return &gqlValue{kind: gqlValInt, str: tok.text}, nil
	case tok.kind == gqlTokFloat:
		p.pos++
		return &gqlValue{kind: gqlValFloat, str: tok.text}, nil
	case tok.kind == gqlTokString:
		p.pos++
		return &gqlValue{kind: gqlValString, str: tok.text}, nil
	case tok.kind == gqlTokName:
		p.pos++
		switch tok.text {
		case "true":
			return &gqlValue{kind: gqlValBool, boolean: true}, nil
		case "false":
			return &gqlValue{kind: gqlValBool}, nil
		case "null":
			return &gqlValue{kind: gqlValNull}, nil
		default:
			return &gqlValue{kind: gqlValEnum, str: tok.text}, nil
		}
	case p.atPunct("["):
		p.pos++
		out := &gqlValue{kind: gqlValList}
		for !p.atPunct("]") {
			if p.peek().kind == gqlTokEOF {
				return nil, errGraphQLDocument
			}
			elem, err := p.parseValue(depth + 1)
			if err != nil {
				return nil, err
			}
			out.elems = append(out.elems, elem)
		}
		p.pos++
		return out, nil
	case p.atPunct("{"):
		p.pos++
		out := &gqlValue{kind: gqlValObject}
		seen := map[string]bool{}
		for !p.atPunct("}") {
			if p.peek().kind == gqlTokEOF {
				return nil, errGraphQLDocument
			}
			key, err := p.expectName()
			if err != nil {
				return nil, err
			}
			if seen[key] {
				return nil, errors.New("GraphQL document has a duplicate input object key")
			}
			seen[key] = true
			if err := p.expectPunct(":"); err != nil {
				return nil, err
			}
			val, err := p.parseValue(depth + 1)
			if err != nil {
				return nil, err
			}
			out.pairs = append(out.pairs, gqlValuePair{key, val})
		}
		p.pos++
		return out, nil
	default:
		return nil, errGraphQLDocument
	}
}

func gqlValueHasVariable(v *gqlValue) bool {
	switch v.kind {
	case gqlValVariable:
		return true
	case gqlValList:
		for _, elem := range v.elems {
			if gqlValueHasVariable(elem) {
				return true
			}
		}
	case gqlValObject:
		for _, pair := range v.pairs {
			if gqlValueHasVariable(pair.val) {
				return true
			}
		}
	}
	return false
}

// --- Canonicalisation ---
//
// The canonicaliser renders one envelope as a template
// string (operation structure with ID values replaced by
// placeholders) and an identity string (the ID values in
// context). Variables are resolved into argument
// position, which is what makes literal and variable
// forms of the same ID bind identically, and what makes
// swapping which variable/alias holds the victim ID a
// different binding.

type gqlCanonicaliser struct {
	env        *gqlEnvelope
	doc        *gqlDocument
	op         *gqlOperation
	varDefs    map[string]gqlVarDef
	referenced map[string]bool
	reached    map[string]bool
	identity   []string
	// paired mirrors identity entry-for-entry, each
	// entry additionally prefixed (bottom-up, as each
	// enclosing selection/directive renders) by that
	// selection's full template shape, so an ID stays
	// paired with the selection that named it even when
	// response keys collide. See BindGraphQLRequest.
	paired   []string
	expanded int
	// unresolved renders variable references by name
	// instead of resolving them; used only for fragment
	// definitions the selected operation never reaches.
	unresolved bool
}

// addIdentity records one ID value in both the plain
// identity and the paired identity.
func (c *gqlCanonicaliser) addIdentity(entry string) {
	c.identity = append(c.identity, entry)
	c.paired = append(c.paired, entry)
}

// prefixPaired prefixes every paired entry recorded
// since mark with shape, pairing those IDs with the
// selection/directive that just rendered.
func (c *gqlCanonicaliser) prefixPaired(mark int, shape string) {
	for i := mark; i < len(c.paired); i++ {
		c.paired[i] = gqlPart("in", shape, c.paired[i])
	}
}

func canonicalGraphQLEnvelope(env *gqlEnvelope) (string, string, string, error) {
	doc, err := parseGraphQLDocument(env.query)
	if err != nil {
		return "", "", "", err
	}
	var op *gqlOperation
	if env.operationName != "" {
		for _, candidate := range doc.ops {
			if candidate.name == env.operationName {
				op = candidate
			}
		}
		if op == nil {
			return "", "", "", errors.New("request body operationName selects no operation in the document")
		}
	} else if len(doc.ops) != 1 {
		return "", "", "", errors.New("request body has multiple operations and no operationName to select one")
	} else {
		op = doc.ops[0]
	}

	c := &gqlCanonicaliser{
		env:        env,
		doc:        doc,
		op:         op,
		varDefs:    map[string]gqlVarDef{},
		referenced: map[string]bool{},
		reached:    map[string]bool{},
	}
	for _, def := range op.varDefs {
		c.varDefs[def.name] = def
	}

	opDirectives, err := c.canonicalDirectives(op.directives, "operation")
	if err != nil {
		return "", "", "", err
	}
	rootSelections, err := c.canonicalSelectionSet(op.selections, true, "", nil)
	if err != nil {
		return "", "", "", err
	}

	// Variable-definition directives bind, attached to
	// their variable (wave 9). Only definitions carrying
	// directives render, so a plain variable form still
	// binds like the equivalent literal; definition
	// order is spelling, so render sorted by name.
	var varDefDirectives []string
	defs := append([]gqlVarDef(nil), op.varDefs...)
	sort.Slice(defs, func(i, j int) bool { return defs[i].name < defs[j].name })
	for _, def := range defs {
		if len(def.directives) == 0 {
			continue
		}
		rendered, err := c.canonicalDirectives(def.directives,
			"vardef:$"+def.name)
		if err != nil {
			return "", "", "", err
		}
		varDefDirectives = append(varDefDirectives,
			gqlPart("vardef-directives", def.name, rendered))
	}

	// Fragment definitions the selected operation never
	// reaches still bind as written (conservative: an
	// unused definition cannot retarget the request, but
	// the binder does not prove a server ignored it).
	var unused []string
	c.unresolved = true
	for name, frag := range doc.fragments {
		if c.reached[name] {
			continue
		}
		directives, err := c.canonicalDirectives(frag.directives, "fragment:"+name)
		if err != nil {
			return "", "", "", err
		}
		sels, err := c.canonicalSelectionSet(frag.selections, false,
			"fragment:"+name, []string{name})
		if err != nil {
			return "", "", "", err
		}
		unused = append(unused, gqlPart("unused-fragment", name,
			frag.typeCond, directives, sels))
	}
	c.unresolved = false
	sort.Strings(unused)

	// Supplied variables the operation never referenced:
	// they bind by name and value (ID-shaped ones in the
	// identity), credential-shaped ones not at all.
	var extraVars []string
	var extraNames []string
	for name := range env.variables {
		if !c.referenced[name] {
			extraNames = append(extraNames, name)
		}
	}
	sort.Strings(extraNames)
	for _, name := range extraNames {
		if isGraphQLCredentialKey(name) {
			continue
		}
		rendered, err := c.canonicalJSONValue(env.variables[name],
			"variables."+name, name, isGraphQLIDKey(name))
		if err != nil {
			return "", "", "", err
		}
		extraVars = append(extraVars, gqlPart("extra-variable", name, rendered))
	}

	// Unknown envelope keys and extensions bind too.
	var extraEnvelope []string
	extraPairs := append([]gqlJSONPair(nil), env.extra...)
	sort.Slice(extraPairs, func(i, j int) bool {
		return extraPairs[i].key < extraPairs[j].key
	})
	for _, pair := range extraPairs {
		if isGraphQLCredentialKey(pair.key) {
			continue
		}
		rendered, err := c.canonicalJSONValue(pair.val,
			"envelope."+pair.key, pair.key, isGraphQLIDKey(pair.key))
		if err != nil {
			return "", "", "", err
		}
		extraEnvelope = append(extraEnvelope,
			gqlPart("extra-envelope", pair.key, rendered))
	}

	template := gqlPart("operation", op.opType, op.name,
		opDirectives, gqlPart(varDefDirectives...), rootSelections,
		gqlPart(unused...), gqlPart(extraVars...),
		gqlPart(extraEnvelope...))
	identity := append([]string(nil), c.identity...)
	sort.Strings(identity)
	paired := append([]string(nil), c.paired...)
	sort.Strings(paired)
	return template, gqlPart(identity...), gqlPart(paired...), nil
}

// canonicalSelectionSet renders a selection set. Query
// and subscription root fields and every nested set are
// order-canonicalised; mutation root fields keep their
// order (they execute serially). The root flag flows
// through fragment spreads and inline fragments at the
// root, whose fields are still root fields.
func (c *gqlCanonicaliser) canonicalSelectionSet(
	sels []*gqlSelection, root bool, ctx string, fragStack []string,
) (string, error) {
	rendered := make([]string, 0, len(sels))
	for i, sel := range sels {
		mark := len(c.paired)
		one, err := c.canonicalSelection(sel, root, ctx, fragStack)
		if err != nil {
			return "", err
		}
		if root && c.op.opType == "mutation" {
			// Mutation root fields execute serially:
			// pair each root selection's IDs with its
			// ordinal, so swapping IDs between two
			// same-shape root fields (a:del(id:1)
			// a:del(id:2) reversed) is a different
			// binding, not the same ID multiset.
			c.prefixPaired(mark, gqlPart("mutation-root",
				strconv.Itoa(i)))
		}
		rendered = append(rendered, one)
	}
	if !(root && c.op.opType == "mutation") {
		sort.Strings(rendered)
	}
	return gqlPart(rendered...), nil
}

func (c *gqlCanonicaliser) canonicalSelection(
	sel *gqlSelection, root bool, ctx string, fragStack []string,
) (string, error) {
	c.expanded++
	if c.expanded > maxGraphQLNodes {
		return "", errors.New("GraphQL document fragment expansion exceeds the binding node cap")
	}
	switch sel.kind {
	case gqlSelSpread:
		frag, ok := c.doc.fragments[sel.name]
		if !ok {
			return "", errors.New("GraphQL document spreads an undefined fragment")
		}
		for _, inStack := range fragStack {
			if inStack == sel.name {
				return "", errors.New("GraphQL document has a fragment cycle")
			}
		}
		if !c.unresolved {
			c.reached[sel.name] = true
		}
		mark := len(c.paired)
		spreadDirectives, err := c.canonicalDirectives(sel.directives, ctx)
		if err != nil {
			return "", err
		}
		fragDirectives, err := c.canonicalDirectives(frag.directives, ctx)
		if err != nil {
			return "", err
		}
		inner, err := c.canonicalSelectionSet(frag.selections, root,
			ctx, append(append([]string(nil), fragStack...), sel.name))
		if err != nil {
			return "", err
		}
		// The fragment name itself does not bind: a
		// spread and the equivalent inline fragment are
		// the same operation.
		shape := gqlPart("fragment", frag.typeCond,
			gqlPart(spreadDirectives, fragDirectives), inner)
		c.prefixPaired(mark, shape)
		return shape, nil
	case gqlSelInline:
		mark := len(c.paired)
		directives, err := c.canonicalDirectives(sel.directives, ctx)
		if err != nil {
			return "", err
		}
		// Identity context is the field path only, as
		// for an expanded spread; the type condition
		// binds in the template.
		inner, err := c.canonicalSelectionSet(sel.selections, root,
			ctx, fragStack)
		if err != nil {
			return "", err
		}
		// Same shape as an expanded spread, so a spread
		// and the equivalent inline fragment bind alike.
		shape := gqlPart("fragment", sel.typeCond,
			gqlPart(directives, gqlPart()), inner)
		c.prefixPaired(mark, shape)
		return shape, nil
	default: // field
		mark := len(c.paired)
		responseKey := sel.name
		if sel.alias != "" {
			responseKey = sel.alias
		}
		fieldCtx := ctx + "/" + responseKey
		args, err := c.canonicalArguments(sel.args, fieldCtx)
		if err != nil {
			return "", err
		}
		directives, err := c.canonicalDirectives(sel.directives, fieldCtx)
		if err != nil {
			return "", err
		}
		inner := ""
		if len(sel.selections) > 0 {
			inner, err = c.canonicalSelectionSet(sel.selections,
				false, fieldCtx, fragStack)
			if err != nil {
				return "", err
			}
		}
		shape := gqlPart("field", sel.alias, sel.name,
			args, directives, inner)
		c.prefixPaired(mark, shape)
		return shape, nil
	}
}

func (c *gqlCanonicaliser) canonicalArguments(
	args []gqlArgument, ctx string,
) (string, error) {
	sorted := append([]gqlArgument(nil), args...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].name < sorted[j].name
	})
	rendered := make([]string, 0, len(sorted))
	for _, arg := range sorted {
		value, err := c.canonicalValue(arg.value,
			ctx+"("+arg.name, arg.name, isGraphQLIDKey(arg.name))
		if err != nil {
			return "", err
		}
		rendered = append(rendered, gqlPart("arg", arg.name, value))
	}
	return gqlPart(rendered...), nil
}

// canonicalDirectives keeps directive order: stacked
// directives can interact, so their order binds.
func (c *gqlCanonicaliser) canonicalDirectives(
	directives []gqlDirective, ctx string,
) (string, error) {
	rendered := make([]string, 0, len(directives))
	for i, directive := range directives {
		mark := len(c.paired)
		args, err := c.canonicalArguments(directive.args,
			ctx+"@"+directive.name)
		if err != nil {
			return "", err
		}
		shape := gqlPart("directive", directive.name, args)
		// Pair directive IDs with the directive's
		// position and shape: swapping IDs between two
		// same-name directives is a different request.
		c.prefixPaired(mark, gqlPart("directive-at",
			strconv.Itoa(i), shape))
		rendered = append(rendered, shape)
	}
	return gqlPart(rendered...), nil
}

var errGraphQLEmptyID = errors.New(
	"GraphQL object ID value is null, empty or absent; it names no object")

// canonicalGraphQLIDString renders one string ID value
// for the identity. A value that strictly decodes as a
// global ID binds by its canonical key (dialect, service,
// type, local ID; UUID locals case-folded by the key), so
// respellings of one encoded pair reproduce. Every other
// string binds verbatim and case-sensitively — in
// particular the raw local ID and the plain "Type:local"
// pair never fold into the encoded form.
func canonicalGraphQLIDString(s string) string {
	if g, ok := globalid.Decode(s); ok {
		return "global:" + g.Key()
	}
	return "string:" + s
}

// canonicalValue renders one GraphQL value. In ID
// position (idContext) a scalar/list value goes to the
// identity and renders as a placeholder; everywhere else
// the typed value renders into the template, with
// ID-shaped input-object keys still routed to the
// identity. Credential-shaped keys render as a
// placeholder and their values are never hashed.
func (c *gqlCanonicaliser) canonicalValue(
	v *gqlValue, ctx, key string, idContext bool,
) (string, error) {
	if isGraphQLCredentialKey(key) {
		if err := c.markReferenced(v); err != nil {
			return "", err
		}
		return "credential:{}", nil
	}
	if v.kind == gqlValVariable {
		return c.canonicalVariable(v.str, ctx, key, idContext)
	}
	if idContext {
		switch v.kind {
		case gqlValNull:
			return "", errGraphQLEmptyID
		case gqlValString:
			if v.str == "" {
				return "", errGraphQLEmptyID
			}
			c.addIdentity(gqlPart("id", ctx, canonicalGraphQLIDString(v.str)))
			return "{id}", nil
		case gqlValInt:
			c.addIdentity(gqlPart("id", ctx, "number:"+v.str))
			return "{id}", nil
		case gqlValFloat:
			c.addIdentity(gqlPart("id", ctx, "number:"+v.str))
			return "{id}", nil
		case gqlValBool:
			c.addIdentity(gqlPart("id", ctx, "bool:"+strconv.FormatBool(v.boolean)))
			return "{id}", nil
		case gqlValEnum:
			c.addIdentity(gqlPart("id", ctx, "enum:"+v.str))
			return "{id}", nil
		case gqlValList:
			if len(v.elems) == 0 {
				return "", errGraphQLEmptyID
			}
			rendered := make([]string, 0, len(v.elems))
			for i, elem := range v.elems {
				one, err := c.canonicalValue(elem,
					fmt.Sprintf("%s[%d]", ctx, i), key, true)
				if err != nil {
					return "", err
				}
				rendered = append(rendered, one)
			}
			return gqlPart(append([]string{"id-list"}, rendered...)...), nil
		case gqlValObject:
			// An object in ID position (node:{id:...}):
			// its ID-shaped keys bind as identity, the
			// rest as template, as usual.
			return c.canonicalValueObject(v, ctx)
		}
	}
	switch v.kind {
	case gqlValNull:
		return "null", nil
	case gqlValString:
		return gqlPart("string", v.str), nil
	case gqlValInt:
		return "number:" + v.str, nil
	case gqlValFloat:
		return "number:" + v.str, nil
	case gqlValBool:
		return "bool:" + strconv.FormatBool(v.boolean), nil
	case gqlValEnum:
		return "enum:" + v.str, nil
	case gqlValList:
		rendered := make([]string, 0, len(v.elems))
		for i, elem := range v.elems {
			one, err := c.canonicalValue(elem,
				fmt.Sprintf("%s[%d]", ctx, i), key, false)
			if err != nil {
				return "", err
			}
			rendered = append(rendered, one)
		}
		return gqlPart(append([]string{"list"}, rendered...)...), nil
	case gqlValObject:
		return c.canonicalValueObject(v, ctx)
	default:
		return "", errGraphQLDocument
	}
}

func (c *gqlCanonicaliser) canonicalValueObject(
	v *gqlValue, ctx string,
) (string, error) {
	pairs := append([]gqlValuePair(nil), v.pairs...)
	sort.Slice(pairs, func(i, j int) bool {
		return pairs[i].key < pairs[j].key
	})
	rendered := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		value, err := c.canonicalValue(pair.val,
			ctx+"."+pair.key, pair.key, isGraphQLIDKey(pair.key))
		if err != nil {
			return "", err
		}
		rendered = append(rendered, gqlPart("entry", pair.key, value))
	}
	return gqlPart(append([]string{"object"}, rendered...)...), nil
}

// canonicalVariable resolves a variable reference into
// argument position: supplied value first, then the
// definition default, then (optional variables only)
// "absent", distinct from an explicit null. A required
// variable with no value, and any undefined variable,
// is unbound.
func (c *gqlCanonicaliser) canonicalVariable(
	name, ctx, key string, idContext bool,
) (string, error) {
	if c.unresolved {
		if idContext {
			c.addIdentity(gqlPart("id", ctx, "variable:"+name))
			return "{id}", nil
		}
		return "variable:" + name, nil
	}
	def, defined := c.varDefs[name]
	if !defined {
		return "", errors.New("GraphQL document uses an undefined variable")
	}
	c.referenced[name] = true
	if supplied, ok := c.env.variables[name]; ok {
		return c.canonicalJSONValue(supplied, ctx, key, idContext)
	}
	if def.hasDefault {
		return c.canonicalValue(def.defaultVal, ctx, key, idContext)
	}
	if def.nonNull {
		return "", errors.New("GraphQL required variable has no supplied value")
	}
	if idContext {
		return "", errGraphQLEmptyID
	}
	return "absent", nil
}

// markReferenced records every variable inside a value
// the binder deliberately does not resolve (a credential
// value), so it is not later treated as an extra
// variable and hashed.
func (c *gqlCanonicaliser) markReferenced(v *gqlValue) error {
	if c.unresolved {
		return nil
	}
	switch v.kind {
	case gqlValVariable:
		if _, defined := c.varDefs[v.str]; !defined {
			return errors.New("GraphQL document uses an undefined variable")
		}
		c.referenced[v.str] = true
	case gqlValList:
		for _, elem := range v.elems {
			if err := c.markReferenced(elem); err != nil {
				return err
			}
		}
	case gqlValObject:
		for _, pair := range v.pairs {
			if err := c.markReferenced(pair.val); err != nil {
				return err
			}
		}
	}
	return nil
}

// canonicalJSONValue is canonicalValue for a supplied
// JSON value (variable, extra variable, envelope extra).
// Numbers keep their exact lexeme and stay distinct from
// strings: numeric 12 never silently equals string "12".
func (c *gqlCanonicaliser) canonicalJSONValue(
	v *gqlJSON, ctx, key string, idContext bool,
) (string, error) {
	if isGraphQLCredentialKey(key) {
		return "credential:{}", nil
	}
	if idContext {
		switch v.kind {
		case gqlJSONNull:
			return "", errGraphQLEmptyID
		case gqlJSONString:
			if v.str == "" {
				return "", errGraphQLEmptyID
			}
			c.addIdentity(gqlPart("id", ctx, canonicalGraphQLIDString(v.str)))
			return "{id}", nil
		case gqlJSONNumber:
			c.addIdentity(gqlPart("id", ctx, "number:"+v.str))
			return "{id}", nil
		case gqlJSONBool:
			c.addIdentity(gqlPart("id", ctx, "bool:"+strconv.FormatBool(v.boolean)))
			return "{id}", nil
		case gqlJSONArray:
			if len(v.elems) == 0 {
				return "", errGraphQLEmptyID
			}
			rendered := make([]string, 0, len(v.elems))
			for i, elem := range v.elems {
				one, err := c.canonicalJSONValue(elem,
					fmt.Sprintf("%s[%d]", ctx, i), key, true)
				if err != nil {
					return "", err
				}
				rendered = append(rendered, one)
			}
			return gqlPart(append([]string{"id-list"}, rendered...)...), nil
		case gqlJSONObject:
			return c.canonicalJSONObject(v, ctx)
		}
	}
	switch v.kind {
	case gqlJSONNull:
		return "null", nil
	case gqlJSONString:
		return gqlPart("string", v.str), nil
	case gqlJSONNumber:
		return "number:" + v.str, nil
	case gqlJSONBool:
		return "bool:" + strconv.FormatBool(v.boolean), nil
	case gqlJSONArray:
		rendered := make([]string, 0, len(v.elems))
		for i, elem := range v.elems {
			one, err := c.canonicalJSONValue(elem,
				fmt.Sprintf("%s[%d]", ctx, i), key, false)
			if err != nil {
				return "", err
			}
			rendered = append(rendered, one)
		}
		return gqlPart(append([]string{"list"}, rendered...)...), nil
	case gqlJSONObject:
		return c.canonicalJSONObject(v, ctx)
	default:
		return "", errGraphQLBodyJSON
	}
}

func (c *gqlCanonicaliser) canonicalJSONObject(
	v *gqlJSON, ctx string,
) (string, error) {
	pairs := append([]gqlJSONPair(nil), v.pairs...)
	sort.Slice(pairs, func(i, j int) bool {
		return pairs[i].key < pairs[j].key
	})
	rendered := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		value, err := c.canonicalJSONValue(pair.val,
			ctx+"."+pair.key, pair.key, isGraphQLIDKey(pair.key))
		if err != nil {
			return "", err
		}
		rendered = append(rendered, gqlPart("entry", pair.key, value))
	}
	return gqlPart(append([]string{"object"}, rendered...)...), nil
}

// graphQLHasMutation reports whether any envelope in
// body selects a mutation operation. operationName
// selects among named operations; an unselected
// mutation in the document does not execute and does
// not count.
func graphQLHasMutation(body string) bool {
	envelopes, _, err := parseGraphQLBody(body)
	if err != nil {
		return false
	}
	for _, env := range envelopes {
		doc, err := parseGraphQLDocument(env.query)
		if err != nil {
			continue
		}
		for _, op := range doc.ops {
			if env.operationName != "" && op.name != env.operationName {
				continue
			}
			if op.opType == "mutation" {
				return true
			}
		}
	}
	return false
}
