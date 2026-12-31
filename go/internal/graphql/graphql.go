// Package graphql is the GraphQL access-control inventory:
// the alternate-route gap the 2026-12-10 research named.
//
// Every other inventory in B0LA-HUNT3R reads REST-shaped
// traffic: object IDs in paths, query strings and JSON
// bodies. A GraphQL resolver is a second path to the same
// record that none of them can see — the obvious REST
// endpoint checks ownership, the resolver reaching the same
// object does not, and field-level authorisation can differ
// between two queries selecting the same field. Pentest
// data (120 API tests, 2025-26) puts inconsistent checks
// across exactly these alternate routes — export, bulk,
// webhook replay, GraphQL — at the centre of real BOLA.
//
// This package reads recorded exchanges only. It detects
// GraphQL operations (JSON body, batched arrays, GET
// ?query=, persisted-query envelopes), parses the operation
// type, root fields and selection set, harvests object-ID
// variables and inline ID arguments, and judges each root
// field by what the recordings prove:
//
//   - cross_id_served: the same object-ID value was served
//     (2xx, data present, no GraphQL error for the field)
//     to two or more identities. Loudest signal here — and
//     still only a signal: shared/public objects produce
//     the same shape, ownership binding is the oracle's
//     job (Week 4), never this inventory's.
//   - introspection_served: __schema/__type answered with
//     data. Schema disclosure, not an access-control proof.
//   - sensitive_field_served: a sensitive field name was
//     selected and present in the served data.
//   - global_id_cross_served: the same Relay global ID
//     (base64 Type:local, decoded by internal/globalid
//     whatever the variable is named) served to two or
//     more identities — cross_id_served with the type
//     prefix known, so the probe target is exact.
//   - global_id_type_confusion_observed: one local ID
//     served under two or more type prefixes — the
//     resolver resolves across types; whether it should
//     is a probe question, never auto-confirmed here.
//   - node_global_id_served / global_id_served: a
//     node(id:)/nodes(ids:) root field, or any field,
//     served a decoded global ID. Quiet inventory of the
//     global-ID surface an operator must probe.
//   - mutation_multi_identity: a mutation root field served
//     to several identities (normal for own-object writes;
//     listed so cross-ID mutations are not the only ones
//     an operator sees).
//   - served / refused_only / inconclusive: quiet shapes.
//
// A GraphQL 200 carrying errors[] with no data for the root
// field is a refusal, not a serve — treating HTTP status
// alone as success is the classic GraphQL false positive.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated, auth material is not
// in the Exchange model and never reconstructed. Signals
// only, never findings.
package graphql

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/globalid"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts, loudest first.
const (
	VerdictGlobalIDCrossServed = "global_id_cross_served"
	VerdictCrossIDServed       = "cross_id_served"
	VerdictTypeConfusion       = "global_id_type_confusion_observed"
	VerdictNodeGlobalIDServed  = "node_global_id_served"
	VerdictGlobalIDServed      = "global_id_served"
	VerdictIntrospectionServed = "introspection_served"
	VerdictSensitiveServed     = "sensitive_field_served"
	VerdictMutationMulti       = "mutation_multi_identity"
	VerdictServed              = "served"
	VerdictInconclusive        = "inconclusive"
	VerdictRefusedOnly         = "refused_only"
)

// Entry is one (operation type, root field) inventory row.
type Entry struct {
	Operation       string // query | mutation | subscription | persisted
	RootField       string
	Endpoint        string
	Verdict         string
	Identities      []string // identities that sent it, sorted
	ServedTo        []string // identities it was served to, sorted
	Hits            int
	Served          int
	Refused         int
	Inconclusive    int
	IDVariables     []string // object-ID variable/argument names seen
	CrossIDValues   int      // distinct ID values served to 2+ identities
	SensitiveFields []string
	Introspection   bool
	// Global-ID surface (values never copied into an
	// entry: type names and counts only).
	GlobalIDTypes       []string // decoded type prefixes seen
	GlobalIDValues      int      // distinct global IDs observed
	CrossGlobalIDValues int      // distinct global IDs served to 2+ identities
	TypeConfusionLocals int      // local IDs served under 2+ type prefixes
	NodeField           bool     // node/nodes root field
	origin              string   // canonical origin, grouping/sort only
}

// detailSafe renders a caller-supplied Entry field for
// Detail: controls/format characters flattened, secret
// shapes redacted, length bounded — a hand-built Entry
// must not inject lines or leak a credential through
// Detail any more than a recorded one can (review
// 2026-12-29; enumeration/actionlevel parity).
func detailSafe(s string) string {
	if containsSecretShape(s) {
		return "{redacted}"
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || isFormatRune(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if runes := []rune(s); len(runes) > 128 {
		s = string(runes[:128])
	}
	return s
}

func detailSafeList(in []string) []string {
	// Bounded narration (wave3 lane B): a hand-built
	// Entry with a million ServedTo names must not make
	// Detail join a million names into one log line.
	if len(in) > 64 {
		in = in[:64]
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = detailSafe(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Served-claiming verdicts beside refusals need served
// evidence (lane H 2026-12-31): a count or field name
// beside only refusals must not narrate a serve, and
// refused_only yields to ServedTo evidence.
//
// Detail explains the verdict and carries the fix an
// operator would apply if the oracle later confirms it.
// A hand-built Entry whose counts refute its verdict is
// downgraded to what the counts support, never claimed
// as-is (review 2026-12-29).
func (e Entry) Detail() string {
	e.Operation = detailSafe(e.Operation)
	if e.Operation == "" {
		e.Operation = "unknown"
	}
	e.RootField = detailSafe(e.RootField)
	if e.RootField == "" {
		e.RootField = "unknown"
	}
	e.GlobalIDTypes = detailSafeList(e.GlobalIDTypes)
	e.ServedTo = detailSafeList(e.ServedTo)
	e.SensitiveFields = detailSafeList(e.SensitiveFields)
	clamp := func(n int) int {
		if n < 0 {
			return 0
		}
		return n
	}
	e.Served, e.Refused, e.Inconclusive = clamp(e.Served),
		clamp(e.Refused), clamp(e.Inconclusive)
	e.CrossIDValues = clamp(e.CrossIDValues)
	e.CrossGlobalIDValues = clamp(e.CrossGlobalIDValues)
	e.TypeConfusionLocals = clamp(e.TypeConfusionLocals)
	servedEvidence := e.Served > 0 || len(e.ServedTo) > 0
	fallback := VerdictInconclusive
	if servedEvidence {
		fallback = VerdictServed
	} else if e.Refused > 0 {
		fallback = VerdictRefusedOnly
	}
	switch e.Verdict {
	case VerdictGlobalIDCrossServed:
		if e.CrossGlobalIDValues == 0 || (e.Refused > 0 && !servedEvidence) {
			e.Verdict = fallback
		}
	case VerdictCrossIDServed:
		if e.CrossIDValues == 0 || (e.Refused > 0 && !servedEvidence) {
			e.Verdict = fallback
		}
	case VerdictTypeConfusion:
		if e.TypeConfusionLocals == 0 || (e.Refused > 0 && !servedEvidence) {
			e.Verdict = fallback
		}
	case VerdictIntrospectionServed, VerdictNodeGlobalIDServed,
		VerdictGlobalIDServed:
		if !servedEvidence {
			e.Verdict = fallback
		}
	case VerdictSensitiveServed:
		if len(e.SensitiveFields) == 0 || (e.Refused > 0 && !servedEvidence) {
			e.Verdict = fallback
		}
	case VerdictMutationMulti:
		unique := map[string]bool{}
		for _, id := range e.ServedTo {
			unique[id] = true
		}
		if len(unique) < 2 {
			e.Verdict = fallback
		}
	case VerdictRefusedOnly:
		if e.Refused == 0 || servedEvidence {
			e.Verdict = fallback
		}
	case VerdictInconclusive:
		if e.Inconclusive == 0 {
			e.Verdict = fallback
		}
	default:
		if !servedEvidence {
			e.Verdict = fallback
		}
	}
	subject := e.Operation + " " + e.RootField
	switch e.Verdict {
	case VerdictGlobalIDCrossServed:
		return fmt.Sprintf("%s: %d Relay global ID value(s) (type(s) %s) served to multiple identities (%s) — shared/public objects look identical, so this is a probe target, not a finding; fix if confirmed: decode the global ID server-side, then enforce ownership for the resolved type+object inside the node resolver/data layer",
			subject, e.CrossGlobalIDValues, strings.Join(e.GlobalIDTypes, ", "), strings.Join(e.ServedTo, ", "))
	case VerdictTypeConfusion:
		return fmt.Sprintf("%s: %d local ID(s) served under multiple global-ID type prefixes (%s) — the resolver resolves across types; probe whether a type the caller should not reach is accepted, never auto-confirm from this signal; fix if confirmed: allowlist resolvable types per caller and authorise the resolved object, not the encoded string",
			subject, e.TypeConfusionLocals, strings.Join(e.GlobalIDTypes, ", "))
	case VerdictNodeGlobalIDServed:
		return fmt.Sprintf("%s: node/nodes root field served Relay global ID(s) of type(s) %s to %s — generic node resolution must authorise every resolvable type; probe with another identity's global ID before trusting it",
			subject, strings.Join(e.GlobalIDTypes, ", "), strings.Join(e.ServedTo, ", "))
	case VerdictGlobalIDServed:
		return fmt.Sprintf("%s: Relay global ID(s) of type(s) %s served to %s — inventory of the global-ID surface; probe cross-identity before trusting the resolver's ownership check",
			subject, strings.Join(e.GlobalIDTypes, ", "), strings.Join(e.ServedTo, ", "))
	case VerdictCrossIDServed:
		return fmt.Sprintf("%s: %d object-ID value(s) served to multiple identities (%s) — shared/public objects look identical, so this is a Week 3/4 probe target, not a finding; fix if confirmed: enforce ownership inside the resolver/data layer for every root field (tenant+subject in the lookup predicate, soft-deleted/draft rows filtered), not only the REST handler",
			subject, e.CrossIDValues, strings.Join(e.ServedTo, ", "))
	case VerdictIntrospectionServed:
		return fmt.Sprintf("%s: schema introspection answered with data for %s — disable introspection outside development or gate it behind an admin role",
			subject, strings.Join(e.ServedTo, ", "))
	case VerdictSensitiveServed:
		return fmt.Sprintf("%s: sensitive field(s) %s selected and present in served data — apply field-level authorisation and return per-role shapes, not the full record",
			subject, strings.Join(e.SensitiveFields, ", "))
	case VerdictMutationMulti:
		return fmt.Sprintf("%s: mutation served to multiple identities (%s) with no shared object ID observed — normal for own-object writes; listed for coverage",
			subject, strings.Join(e.ServedTo, ", "))
	case VerdictRefusedOnly:
		return fmt.Sprintf("%s: every recorded attempt was refused (%d) — consistent with a check being present", subject, e.Refused)
	case VerdictInconclusive:
		return fmt.Sprintf("%s: %d response(s) could not be judged served or refused from the recording alone", subject, e.Inconclusive)
	default:
		return fmt.Sprintf("%s: served to %s, no cross-identity object ID observed", subject, strings.Join(e.ServedTo, ", "))
	}
}

type operation struct {
	typ       string
	rootField string
	endpoint  string
	origin    string
	identity  string              // display form (redacted when secret-shaped)
	identityK string              // aggregation key; "" = unlabelled/unknown
	ids       map[string][]string // variable name -> values
	globals   []globalid.GlobalID // decoded global IDs in ids/inline args
	node      bool                // node/nodes root field
	sensitive []string
	introspec bool
	outcome   string // served | refused | inconclusive
}

// Analyze inventories every GraphQL operation in the
// recordings, loudest verdict first.
func Analyze(exchanges []models.Exchange) []Entry {
	groups := map[string][]operation{}
	order := []string{}
	for _, ex := range exchanges {
		for _, op := range parseExchange(ex) {
			key := op.typ + "\x00" + op.rootField + "\x00" + op.endpoint + "\x00" + op.origin
			if _, ok := groups[key]; !ok {
				order = append(order, key)
			}
			groups[key] = append(groups[key], op)
		}
	}
	entries := []Entry{}
	for _, key := range order {
		entries = append(entries, summarise(groups[key]))
	}
	sort.Slice(entries, func(i, j int) bool {
		if rank(entries[i].Verdict) != rank(entries[j].Verdict) {
			return rank(entries[i].Verdict) < rank(entries[j].Verdict)
		}
		if entries[i].Operation != entries[j].Operation {
			return entries[i].Operation < entries[j].Operation
		}
		if entries[i].RootField != entries[j].RootField {
			return entries[i].RootField < entries[j].RootField
		}
		if entries[i].Endpoint != entries[j].Endpoint {
			return entries[i].Endpoint < entries[j].Endpoint
		}
		return entries[i].origin < entries[j].origin
	})
	return entries
}

func rank(verdict string) int {
	switch verdict {
	case VerdictGlobalIDCrossServed, VerdictCrossIDServed:
		return 0
	case VerdictIntrospectionServed:
		return 1
	case VerdictTypeConfusion, VerdictSensitiveServed:
		return 2
	case VerdictMutationMulti:
		return 3
	case VerdictNodeGlobalIDServed, VerdictGlobalIDServed, VerdictServed:
		return 4
	case VerdictInconclusive:
		return 5
	default:
		return 6
	}
}

func summarise(ops []operation) Entry {
	e := Entry{Operation: ops[0].typ, RootField: ops[0].rootField, Endpoint: ops[0].endpoint, origin: ops[0].origin}
	identities := map[string]bool{}
	servedTo := map[string]bool{}
	idNames := map[string]bool{}
	sensitive := map[string]bool{}
	// ID value -> identities it was served to.
	servedIDs := map[string]map[string]bool{}
	globalTypes := map[string]bool{}
	globalKeys := map[string]bool{}
	servedGlobalKeys := map[string]bool{}            // globals in a served op (wave 18B)
	servedGlobals := map[string]map[string]bool{}    // global key -> identities
	servedLocalTypes := map[string]map[string]bool{} // local ID -> types served
	for _, op := range ops {
		e.Hits++
		if op.identityK != "" {
			identities[op.identity] = true
		}
		if op.node {
			e.NodeField = true
		}
		for _, g := range op.globals {
			globalTypes[g.Type] = true
			globalKeys[canonicalGlobalKey(g)] = true
		}
		if op.introspec {
			e.Introspection = true
		}
		for name := range op.ids {
			idNames[displayVarName(name)] = true
		}
		switch op.outcome {
		case "served":
			e.Served++
			if op.identityK != "" {
				servedTo[op.identity] = true
			}
			for _, g := range op.globals {
				servedGlobalKeys[canonicalGlobalKey(g)] = true
				if op.identityK != "" {
					if servedGlobals[canonicalGlobalKey(g)] == nil {
						servedGlobals[canonicalGlobalKey(g)] = map[string]bool{}
					}
					servedGlobals[canonicalGlobalKey(g)][op.identityK] = true
				}
				local := canonicalLocalID(g.LocalID)
				if servedLocalTypes[local] == nil {
					servedLocalTypes[local] = map[string]bool{}
				}
				servedLocalTypes[local][g.Type] = true
			}
			for _, f := range op.sensitive {
				sensitive[f] = true
			}
			for _, values := range op.ids {
				for _, value := range values {
					// Cross is keyed by the object-ID
					// value itself: userId=42 and id=42
					// name the same object; UUID case
					// does not change identity. Spelling
					// variants a resolver accepts as the
					// same object — whitespace padding,
					// braced UUID, ObjectId case — key
					// together too (2026-12-26).
					k := strings.TrimSpace(value)
					if k == "" {
						continue // an empty ID binds no object
					}
					if len(k) == 38 && k[0] == '{' && k[37] == '}' &&
						uuidLike(k[1:37]) {
						k = strings.ToLower(k[1:37])
					} else if uuidLike(k) ||
						len(k) == 24 && isHex(k) {
						k = strings.ToLower(k)
					} else if canon, ok := canonicalNumericID(k); ok {
						// 42, "42" and 42.0 are one object;
						// exact integer arithmetic, so
						// distinct large IDs never collide.
						k = canon
					}
					if op.identityK != "" {
						if servedIDs[k] == nil {
							servedIDs[k] = map[string]bool{}
						}
						servedIDs[k][op.identityK] = true
					}
				}
			}
		case "refused":
			e.Refused++
		default:
			e.Inconclusive++
		}
	}
	for _, set := range servedIDs {
		if len(set) >= 2 {
			e.CrossIDValues++
		}
	}
	for _, set := range servedGlobals {
		if len(set) >= 2 {
			e.CrossGlobalIDValues++
		}
	}
	for _, types := range servedLocalTypes {
		if len(types) >= 2 {
			e.TypeConfusionLocals++
		}
	}
	e.GlobalIDTypes = sortedKeys(globalTypes)
	e.GlobalIDValues = len(globalKeys)
	e.Identities = sortedKeys(identities)
	e.ServedTo = sortedKeys(servedTo)
	e.IDVariables = sortedKeys(idNames)
	e.SensitiveFields = sortedKeys(sensitive)
	switch {
	case e.CrossGlobalIDValues > 0:
		e.Verdict = VerdictGlobalIDCrossServed
	case e.CrossIDValues > 0:
		e.Verdict = VerdictCrossIDServed
	case e.Introspection && e.Served > 0:
		e.Verdict = VerdictIntrospectionServed
	case e.TypeConfusionLocals > 0:
		e.Verdict = VerdictTypeConfusion
	case len(e.SensitiveFields) > 0:
		e.Verdict = VerdictSensitiveServed
	case e.Operation == "mutation" && len(e.ServedTo) >= 2:
		e.Verdict = VerdictMutationMulti
	case e.NodeField && len(servedGlobalKeys) > 0:
		// A global ID only ever refused must not become
		// "served" via a plain served sibling request
		// to the same root (wave 18B); GlobalIDValues
		// still inventories every observed value.
		e.Verdict = VerdictNodeGlobalIDServed
	case len(servedGlobalKeys) > 0:
		e.Verdict = VerdictGlobalIDServed
	case e.Served > 0:
		e.Verdict = VerdictServed
	case e.Inconclusive > 0:
		e.Verdict = VerdictInconclusive
	default:
		e.Verdict = VerdictRefusedOnly
	}
	return e
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// parseExchange extracts zero or more GraphQL operations
// from one recorded exchange. Non-GraphQL traffic yields
// none; a persisted-query envelope without query text
// yields one inconclusive persisted entry.
func parseExchange(ex models.Exchange) []operation {
	endpoint := endpointPath(ex.URL)
	origin := canonicalOrigin(ex.URL)
	displayID, keyID := identityForms(ex.IdentityLabel)
	var envelopes []envelope
	var responses []any
	body := strings.TrimSpace(strings.TrimPrefix(ex.RequestBody, "\ufeff"))
	if body != "" {
		if decoded, ok := decodeExact(body); ok {
			switch v := decoded.(type) {
			case []any:
				if len(v) > 1000 {
					// Bounded inventory (wave3 lane B): a
					// batching-attack recording must not
					// expand into unbounded operation rows;
					// judge none of it rather than a
					// truncated prefix.
					return nil
				}
				batch := []envelope{}
				for _, item := range v {
					if env, ok := envelopeOf(item); ok {
						batch = append(batch, env)
					} else {
						batch = append(batch, envelope{})
					}
				}
				if len(batch) > 0 && anyGraphQL(batch) {
					envelopes = batch
					if resp, ok := decodeExact(ex.ResponseBody); ok {
						if respBatch, ok := resp.([]any); ok {
							responses = respBatch
						}
					}
				}
			case map[string]any:
				if env, ok := envelopeOf(v); ok &&
					(env.Query != "" || env.Ext != nil) {
					envelopes = []envelope{env}
				}
			}
		}
	}
	if len(envelopes) == 0 && body != "" {
		// Form-encoded GraphQL: query=...&variables=...
		if strings.Contains(body, "query=") {
			if vals, err := url.ParseQuery(strings.ReplaceAll(body, ";", "&")); err == nil &&
				vals.Get("query") != "" {
				if duplicateParamValues(vals) {
					// First-wins vs last-wins servers run
					// different operations from this body;
					// judge neither (lane F 2026-12-30).
					return nil
				}
				env := envelope{Query: vals.Get("query"), OperationName: vals.Get("operationName")}
				if raw := vals.Get("variables"); raw != "" {
					if vars, ok := decodeExact(raw); ok {
						if m, ok := vars.(map[string]any); ok {
							env.Variables = m
						}
					}
				}
				envelopes = []envelope{env}
			}
		}
	}
	if len(envelopes) == 0 && body != "" {
		// Raw application/graphql body: the document
		// itself. Only when it parses as a document with
		// root fields — a REST JSON object never does
		// (its strings are stripped, leaving no fields).
		if typ, roots, _, _, _ := parseDocumentNamed(body, ""); typ != "" && len(roots) > 0 {
			envelopes = []envelope{{Query: body}}
		}
	}
	if len(envelopes) == 0 {
		if u, err := url.Parse(ex.URL); err == nil {
			// Semicolon-separated parameters execute on
			// PHP/Java-style parsers (and in the form-body
			// path above); Go's Query() drops the whole
			// semicolon pair, hiding the operation and
			// any duplicate-parameter differential
			// (lane BT 2026-12-30).
			q, _ := url.ParseQuery(
				strings.ReplaceAll(u.RawQuery, ";", "&"))
			query := q.Get("query")
			if duplicateParamValues(q) &&
				(query != "" || q.Get("extensions") != "") {
				return nil
			}
			if query != "" || q.Get("extensions") != "" {
				env := envelope{Query: query, OperationName: q.Get("operationName")}
				if raw := q.Get("variables"); raw != "" {
					if vars, ok := decodeExact(raw); ok {
						if m, ok := vars.(map[string]any); ok {
							env.Variables = m
						}
					}
				}
				if raw := q.Get("extensions"); raw != "" {
					if ext, ok := decodeExact(raw); ok {
						if m, ok := ext.(map[string]any); ok {
							env.Ext = m
						}
					}
				}
				envelopes = []envelope{env}
			}
		}
	}
	if len(envelopes) == 0 {
		return nil
	}
	singleResponse, _ := decodeExact(ex.ResponseBody)

	ops := []operation{}
	for i, env := range envelopes {
		response := singleResponse
		if i < len(responses) {
			response = responses[i]
		} else if len(envelopes) > 1 {
			// A batch answered by one non-array response
			// (or a short array) cannot serve the
			// remaining operations.
			response = nil
		}
		if len(env.Query) > 1<<20 {
			continue // oversized document: judge nothing
		}
		if strings.TrimSpace(env.Query) == "" {
			// Only a persistedQuery extension is a
			// persisted query; tracing/other extensions
			// are not an operation.
			if _, ok := env.Ext["persistedQuery"]; !ok {
				continue
			}
			// The persisted document is unknown, but its
			// ID variables are still the probe surface:
			// inventory them (outcome stays inconclusive,
			// so no cross verdict can ride on them)
			// instead of reporting an empty ID set
			// (wave3 lane B).
			persistedIDs := map[string][]string{}
			for _, ref := range collectIDVariables(env.Variables) {
				persistedIDs[ref.leaf] = append(persistedIDs[ref.leaf], ref.value)
			}
			ops = append(ops, operation{
				typ: "persisted", rootField: "(persisted-query)",
				endpoint: endpoint, origin: origin,
				identity: displayID, identityK: keyID,
				ids: persistedIDs, outcome: "inconclusive",
			})
			continue
		}
		// Directive conditions resolve against supplied
		// variables, then Boolean defaults: a root the
		// operation skips never executes and must not be
		// judged served or refused (2026-12-26).
		boolVars := boolVariableDefaults(env.Query, env.OperationName)
		// A supplied non-Boolean (explicit null included)
		// overrides any default and fails coercion for
		// @skip/@include(if: Boolean!): the gated field
		// does not execute (2026-12-28). The default
		// applies only when the variable is not provided.
		nonBoolVars := map[string]bool{}
		for name, v := range env.Variables {
			if b, ok := v.(bool); ok {
				boolVars[name] = b
			} else {
				nonBoolVars[name] = true
				delete(boolVars, name)
			}
		}
		skippedByDirective := func(dirs []directiveUse) bool {
			for _, d := range dirs {
				if d.condVar != "" && nonBoolVars[d.condVar] &&
					(d.name == "skip" || d.name == "include") {
					return true
				}
				cond, known := d.cond, d.condKnown
				if d.condVar != "" {
					cond, known = boolVars[d.condVar]
				}
				if !known {
					continue
				}
				if d.name == "skip" && cond ||
					d.name == "include" && !cond {
					return true
				}
			}
			return false
		}
		typ, roots, selected, aliases, rootVars, segments, skippedOnlyVars := parseDocumentSegments(env.Query, env.OperationName, skippedByDirective)
		if typ == "" || len(roots) == 0 {
			continue
		}
		keptRoots := roots[:0:0]
		for _, root := range roots {
			if !root.conflict && !skippedByDirective(root.directives) {
				keptRoots = append(keptRoots, root)
			}
		}
		roots = keptRoots
		// skippedOnlyVars (from parseDocumentSegments):
		// variables used only inside directive-skipped
		// fields bind nothing that executed; without it
		// the sole-kept-root shortcut below lent a skipped
		// sibling's $id to the remaining root and
		// fabricated a cross-serve (2026-12-28).
		if len(roots) == 0 {
			continue
		}
		// Variable IDs carry their top-level variable
		// name so each root is judged only on variables
		// its subtree actually uses (wave 18B): a sibling
		// root must not inherit another root's $id cross
		// serve. A sole root keeps every variable (its
		// subtree is the whole operation).
		varIDs := collectIDVariables(env.Variables)
		type defaultGlobal struct {
			top string
			g   globalid.GlobalID
		}
		var defaultGlobals []defaultGlobal
		for name, values := range variableDefaults(env.Query, env.OperationName) {
			if _, present := env.Variables[name]; present {
				continue // explicit variable wins over default
			}
			for _, dv := range values {
				// A default global ID counts whatever the
				// variable is named, exactly like an
				// explicit variable value (lane N). An
				// input-object default's ID leaves count
				// whatever the variable is named too
				// (2026-12-26).
				g, isGlobal := decodeGlobalLoose(dv.value)
				if dv.fromObject || idNameRe.MatchString(name) ||
					idListNameRe.MatchString(name) || isGlobal {
					leaf := dv.leaf
					if leaf == "" {
						leaf = name
					}
					varIDs = append(varIDs, idRef{leaf: leaf, top: name, value: dv.value})
				}
				if isGlobal {
					defaultGlobals = append(defaultGlobals, defaultGlobal{name, g})
				}
			}
		}
		attributed := func(top string, root rootField) bool {
			if skippedOnlyVars[top] {
				return false
			}
			return len(roots) == 1 || rootVars[root.key][top]
		}
		// Global IDs are harvested by VALUE, not variable
		// name: a global ID in variables.cursor/ref/key is
		// the audit gap this closes. The value joins the
		// ID set under its variable name so cross-identity
		// serving is judged exactly like a named ID.
		type varGlobal struct {
			top string
			g   globalid.GlobalID
		}
		var varGlobals []varGlobal
		for _, ref := range globalid.CollectFromVariables(env.Variables) {
			if !ref.IsGlobal {
				continue
			}
			top := topVariableName(ref.Path, ref.Variable)
			varGlobals = append(varGlobals, varGlobal{top, ref.Global})
			found := false
			for _, r := range varIDs {
				if r.leaf == ref.Variable && r.value == ref.Value {
					found = true
				}
			}
			if !found {
				varIDs = append(varIDs, idRef{leaf: ref.Variable, top: top, value: ref.Value})
			}
		}
		for _, dg := range defaultGlobals {
			varGlobals = append(varGlobals, varGlobal{dg.top, dg.g})
		}
		// A whitespace-padded global ID in an ID variable
		// resolves on lax resolvers exactly like the clean
		// spelling; decode the trimmed value too.
		for _, r := range varIDs {
			if g, ok := decodeGlobalLoose(r.value); ok {
				varGlobals = append(varGlobals, varGlobal{r.top, g})
			}
		}
		// A variable the operation defines but never
		// references cannot bind a served object: an
		// unused defined $id riding in the envelope
		// fabricated a cross-identity serve for two
		// own-object literal reads (2026-12-26).
		// Undeclared variables keep the inventory
		// convention (recordings whose query text does
		// not carry the definitions still surface their
		// ID variables). Segment text is masked, so a
		// $name in a string or comment does not count
		// as a use.
		usedVars := map[string]bool{}
		for _, seg := range segments {
			for _, m := range varUseRe.FindAllStringSubmatch(seg.masked, -1) {
				usedVars[m[1]] = true
			}
		}
		definedVars := map[string]bool{}
		if maskedHeader, _ := operationHeader(env.Query, env.OperationName); maskedHeader != "" {
			for _, m := range varDefNameRe.FindAllStringSubmatch(maskedHeader, -1) {
				definedVars[m[1]] = true
			}
		}
		// A variable defined only by an unselected
		// operation is defined, not undeclared: the
		// undeclared convention must not lend it to the
		// selected operation's sole root (lane H
		// 2026-12-31).
		for name := range definedVariableNames(env.Query) {
			definedVars[name] = true
		}
		binds := func(top string) bool {
			return !definedVars[top] || usedVars[top]
		}
		keptIDs := varIDs[:0:0]
		for _, r := range varIDs {
			if binds(r.top) {
				keptIDs = append(keptIDs, r)
			}
		}
		varIDs = keptIDs
		keptGlobals := varGlobals[:0:0]
		for _, vg := range varGlobals {
			if binds(vg.top) {
				keptGlobals = append(keptGlobals, vg)
			}
		}
		varGlobals = keptGlobals
		// Inline IDs are harvested only from the chosen
		// operation and the fragments it spreads, keyed by
		// root response key: an unselected operation, an
		// unspread fragment, or a same-field sibling alias
		// must not lend its ID to a served root (lane N:
		// each fabricated a cross-identity serve).
		inlineIDs, inlineGlobals := harvestInlineIDs(segments, skippedByDirective)
		sensitive := sensitiveSelected(selected)
		// Sensitive verdict requires presence under this
		// root's own data subtree (field name or response
		// alias, real leaf value): a password served
		// under a sibling root must not flag this root,
		// and an empty value is not an exposure
		// (2026-12-26).
		presentFor := func(root rootField) []string {
			subtree := rootSubtree(response, root.key, len(roots) == 1)
			present := []string{}
			for _, f := range sensitive {
				if dataHasFieldIn(subtree, f) {
					present = append(present, f)
					continue
				}
				for _, alias := range aliases[f] {
					if dataHasFieldIn(subtree, alias) {
						present = append(present, f)
						break
					}
				}
			}
			return present
		}
		for _, root := range roots {
			ids := map[string][]string{}
			for _, r := range varIDs {
				if attributed(r.top, root) {
					ids[r.leaf] = append(ids[r.leaf], r.value)
				}
			}
			for name, values := range inlineIDs[root.key] {
				ids[name] = append(ids[name], values...)
			}
			var rootGlobals []globalid.GlobalID
			for _, vg := range varGlobals {
				if attributed(vg.top, root) {
					rootGlobals = append(rootGlobals, vg.g)
				}
			}
			globals := dedupeGlobals(append(rootGlobals,
				inlineGlobals[root.key]...))
			ops = append(ops, operation{
				typ: typ, rootField: root.field, endpoint: endpoint,
				origin: origin, identity: displayID, identityK: keyID, ids: ids,
				globals:   globals,
				node:      root.field == "node" || root.field == "nodes",
				sensitive: presentFor(root),
				introspec: root.field == "__schema" || root.field == "__type",
				outcome:   judgeRoot(ex.Status, response, root.key, len(roots) == 1),
			})
		}
	}
	return ops
}

// decodeExact decodes one JSON document and rejects
// trailing data after it. Duplicate object keys at any
// depth are refused: last-wins here versus first-wins
// in another parser is a differential an inventory must
// not judge through.
func decodeExact(data string) (any, bool) {
	data = strings.TrimPrefix(data, "\ufeff")
	dec := json.NewDecoder(strings.NewReader(data))
	dec.UseNumber()
	v, ok := decodeValue(dec, 0)
	if !ok {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return v, true
}

func decodeValue(dec *json.Decoder, depth int) (any, bool) {
	if depth > 512 {
		return nil, false
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	switch tok {
	case json.Delim('{'):
		obj := map[string]any{}
		for dec.More() {
			ktok, err := dec.Token()
			if err != nil {
				return nil, false
			}
			key, ok := ktok.(string)
			if !ok {
				return nil, false
			}
			if _, dup := obj[key]; dup {
				return nil, false
			}
			val, ok := decodeValue(dec, depth+1)
			if !ok {
				return nil, false
			}
			obj[key] = val
		}
		if _, err := dec.Token(); err != nil {
			return nil, false
		}
		return obj, true
	case json.Delim('['):
		arr := []any{}
		for dec.More() {
			val, ok := decodeValue(dec, depth+1)
			if !ok {
				return nil, false
			}
			arr = append(arr, val)
		}
		if _, err := dec.Token(); err != nil {
			return nil, false
		}
		return arr, true
	default:
		return tok, true
	}
}

// duplicateParamValues reports a GraphQL envelope
// parameter repeated with different values in a GET or
// form encoding: Go reads the first, PHP/Django the
// last, Express an array — a differential the inventory
// must not judge through (lane F 2026-12-30). A
// same-value repeat is unambiguous.
func duplicateParamValues(vals url.Values) bool {
	for _, name := range []string{
		"query", "variables", "operationName", "extensions",
	} {
		seen := map[string]bool{}
		for _, v := range vals[name] {
			seen[v] = true
		}
		if len(seen) > 1 {
			return true
		}
	}
	return false
}

// envelopeOf reads a GraphQL envelope with exact
// (case-sensitive) keys: {"Query": ...} is not a
// GraphQL request a server would execute. Variables may
// be an object or a JSON-encoded string of one (some
// clients send the string form).
func envelopeOf(v any) (envelope, bool) {
	obj, ok := v.(map[string]any)
	if !ok {
		return envelope{}, false
	}
	var env envelope
	// A present-but-wrong-typed field is a request a
	// server refuses, not a field to silently drop:
	// operationName:123 dropped to "" chose the first
	// operation, and variables:"notjson" dropped to
	// defaults, each fabricating a serve (wave3 lane
	// B). Null stays absent, as GraphQL-over-HTTP
	// allows it for every envelope field.
	if raw, present := obj["query"]; present && raw != nil {
		q, ok := raw.(string)
		if !ok {
			return envelope{}, false
		}
		env.Query = q
	}
	if raw, present := obj["operationName"]; present && raw != nil {
		name, ok := raw.(string)
		if !ok {
			return envelope{}, false
		}
		env.OperationName = name
	}
	switch vars := obj["variables"].(type) {
	case nil:
	case map[string]any:
		env.Variables = vars
	case string:
		decoded, ok := decodeExact(vars)
		if !ok {
			return envelope{}, false
		}
		m, ok := decoded.(map[string]any)
		if !ok {
			return envelope{}, false
		}
		env.Variables = m
	default:
		return envelope{}, false
	}
	if ext, ok := obj["extensions"].(map[string]any); ok {
		env.Ext = ext
	}
	return env, true
}

// dedupeGlobals keeps one GlobalID per canonical key, in
// first-seen order: the same object in std and URL
// spellings is one global ID.
func dedupeGlobals(in []globalid.GlobalID) []globalid.GlobalID {
	seen := map[string]bool{}
	out := []globalid.GlobalID{}
	for _, g := range in {
		if !seen[canonicalGlobalKey(g)] {
			seen[canonicalGlobalKey(g)] = true
			out = append(out, g)
		}
	}
	return out
}

// canonicalLocalID renders a global ID's local part the
// way an integer/UUID-keyed resolver resolves it:
// "042", "+42", " 42" and "42.0" are object 42, UUID and
// ObjectId case does not change identity (lane F
// 2026-12-30; the plain-ID canonicalNumericID rule).
func canonicalLocalID(local string) string {
	k := strings.TrimSpace(local)
	if len(k) == 38 && k[0] == '{' && k[37] == '}' &&
		uuidLike(k[1:37]) {
		return strings.ToLower(k[1:37])
	}
	if uuidLike(k) || len(k) == 24 && isHex(k) {
		return strings.ToLower(k)
	}
	if canon, ok := canonicalNumericID(k); ok {
		return canon
	}
	return k
}

// canonicalGlobalKey keys a global ID by dialect, service,
// type and canonical local ID: spelling variants of one
// object share a key, gid vs base64 and service vs service
// never equate.
func canonicalGlobalKey(g globalid.GlobalID) string {
	return g.Format + "\x00" + g.Service + "\x00" + g.Type +
		"\x00" + canonicalLocalID(g.LocalID)
}

var globalTypeRe = regexp.MustCompile(
	`^[_A-Za-z][_0-9A-Za-z]*((::|[.-])[_A-Za-z][_0-9A-Za-z]*)*$`)

// decodeGlobalLoose decodes a global ID allowing the
// whitespace spellings lax base64 resolvers accept
// (padding, embedded newlines, BOM/NBSP/format characters
// Node/Ruby/Python base64 ignores): the clean and padded
// spellings are one object (2026-12-26, lane F
// 2026-12-30). A local spelling the strict decoder
// rejects ("User:+42", "User: 42") still resolves on an
// integer-keyed resolver, so it is canonicalised and
// re-decoded — narrowly, only when the local part is a
// numeric/UUID spelling variant of a canonical ID.
func decodeGlobalLoose(value string) (globalid.GlobalID, bool) {
	stripped := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || isFormatRune(r) {
			return -1
		}
		return r
	}, value)
	if g, ok := globalid.Decode(stripped); ok {
		return g, true
	}
	// gid://service/Type/local with a variant local.
	if rest, found := strings.CutPrefix(stripped, "gid://"); found {
		parts := strings.SplitN(rest, "/", 3)
		if len(parts) == 3 && globalTypeRe.MatchString(parts[1]) {
			if canon, ok := variantLocal(parts[2]); ok {
				return globalid.Decode("gid://" + parts[0] + "/" +
					parts[1] + "/" + canon)
			}
		}
		return globalid.GlobalID{}, false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		raw, err := enc.DecodeString(stripped)
		if err != nil {
			continue
		}
		text := string(raw)
		i := strings.LastIndex(text, ":")
		if i <= 0 {
			continue
		}
		typ, local := text[:i], text[i+1:]
		if !globalTypeRe.MatchString(typ) {
			continue
		}
		if canon, ok := variantLocal(local); ok {
			return globalid.Decode(base64.StdEncoding.EncodeToString(
				[]byte(typ + ":" + canon)))
		}
	}
	return globalid.GlobalID{}, false
}

// variantLocal canonicalises a local ID only when it is a
// spelling variant (padding, sign, leading zeros, case)
// of a numeric/UUID/ObjectId ID; anything else is not
// this decoder's business.
func variantLocal(local string) (string, bool) {
	canon := canonicalLocalID(local)
	if canon == local {
		return "", false
	}
	if _, ok := canonicalNumericID(canon); ok ||
		uuidLike(canon) || len(canon) == 24 && isHex(canon) {
		return canon, true
	}
	return "", false
}

// topVariableName recovers the top-level variable name
// from a globalid reference path ("variables.input.id"
// -> "input"), falling back to the leaf name.
func topVariableName(path, leaf string) string {
	rest := strings.TrimPrefix(path, "variables.")
	if rest == path || rest == "" {
		return leaf
	}
	if i := strings.IndexAny(rest, ".["); i >= 0 {
		rest = rest[:i]
	}
	if rest == "" {
		return leaf
	}
	return rest
}

// endpointPath renders the endpoint path template: ID
// and token segments fold, query/fragment/userinfo
// never appear, and an unparseable URL yields "/" —
// never the raw URL, which may carry credentials.
func endpointPath(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		if isAllDigits(seg) || uuidLike(seg) ||
			(len(seg) == 24 && isHex(seg)) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, models.FoldPathSegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func isHex(s string) bool {
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' ||
			r >= 'A' && r <= 'F') {
			return false
		}
	}
	return s != ""
}

var lookalikeFold = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w',
}

func isFormatRune(r rune) bool {
	return r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e ||
		r >= 0x2060 && r <= 0x2064 || r >= 0x2066 && r <= 0x2069 ||
		r == 0xfeff || r == 0x00ad || r == 0x061c || r == 0x180e
}

// foldLabelText folds fullwidth and homoglyph spellings,
// drops format/bidi characters, and lowercases: Alice,
// fullwidth alice and a bidi-suffixed alice are one
// identity, never a fabricated cross serve.
func foldLabelText(label string) string {
	orig := label
	label = strings.Map(func(r rune) rune {
		switch {
		case r < 0x20 || r == 0x7f:
			return ' '
		case isFormatRune(r):
			return -1
		case unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r):
			// NFD spelling: the combining mark is not a
			// second identity (wave3 lane B; replay's
			// normalizeLabel folds the same way).
			return -1
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		}
		if base, ok := accentBase[r]; ok {
			return base
		}
		if folded, ok := lookalikeFold[r]; ok {
			return folded
		}
		return r
	}, label)
	// Full folded label (review 2026-12-27): first
	// field only merged "alice smith"/"alice jones"
	// into one fabricated identity.
	if fields := strings.Fields(label); len(fields) > 0 {
		// Control/format padding ("alice\nFAKE") is
		// injection, one identity; a plain
		// space-separated name is a distinct account.
		for _, r := range orig {
			if r < 0x20 || r == 0x7f {
				return strings.ToLower(fields[0])
			}
		}
		return strings.ToLower(strings.Join(fields, " "))
	}
	return ""
}

// accentBase folds precomposed accented Latin letters
// to their base letter, so alicé (NFC), alice+combining
// acute (NFD, mark dropped above) and alice are one
// identity in the aggregation key (wave3 lane B).
var accentBase = func() map[rune]rune {
	m := map[rune]rune{}
	for _, group := range []string{
		"àáâãäåāăąǎȁȃạảấầẩẫậắằẳẵặa", "ÀÁÂÃÄÅĀĂĄǍȀȂẠẢẤẦẨẪẬẮẰẲẴẶA",
		"çćĉċčc", "ÇĆĈĊČC", "ďđd", "ĎĐD",
		"èéêëēĕėęěȅȇẹẻẽếềểễệe", "ÈÉÊËĒĔĖĘĚȄȆẸẺẼẾỀỂỄỆE",
		"ĝğġģg", "ĜĞĠĢG", "ĥħh", "ĤĦH",
		"ìíîïĩīĭįıǐȉȋịỉi", "ÌÍÎÏĨĪĬĮİǏȈȊỊỈI",
		"ĵj", "ĴJ", "ķk", "ĶK", "ĺļľŀłl", "ĹĻĽĿŁL",
		"ñńņňn", "ÑŃŅŇN",
		"òóôõöøōŏőǒȍȏọỏốồổỗộớờởỡợo", "ÒÓÔÕÖØŌŎŐǑȌȎỌỎỐỒỔỖỘỚỜỞỠỢO",
		"ŕŗřr", "ŔŖŘR", "śŝşšșs", "ŚŜŞŠȘS",
		"ţťŧțt", "ŢŤŦȚT",
		"ùúûüũūŭůűųǔȕȗụủứừửữựu", "ÙÚÛÜŨŪŬŮŰŲǓȔȖỤỦỨỪỬỮỰU",
		"ýÿŷy", "ÝŶŸY", "źżžz", "ŹŻŽZ",
	} {
		runes := []rune(group)
		base := runes[len(runes)-1]
		for _, r := range runes[:len(runes)-1] {
			m[r] = base
		}
	}
	return m
}()

var secretPrefixes = []string{
	"sk-live-", "sk-proj-", "sk-", "ghp_", "gho_", "ghu_", "ghs_",
	"ghr_", "github_pat_", "akia", "asia", "aiza", "xoxb-", "xoxp-",
	"glpat-", "bearer ", "basic ",
}

func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '/' || r == ':' || r == '|' || r == ',' || r == ';'
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
		if strings.Contains(field, "@") && strings.Contains(field, ".") {
			return true // email-shaped
		}
	}
	return false
}

// identityForms returns the display label and the
// aggregation key. Secret/email-shaped or oversized
// labels display as {redacted}~hash so distinct labels
// stay distinct records without printing the value.
// An unlabelled exchange keys to "" (unknown) and never
// aggregates into a cross-identity verdict.
func identityForms(label string) (string, string) {
	key := foldLabelText(label)
	if key == "" {
		return "", ""
	}
	if containsSecretShape(key) || len([]rune(key)) > 64 {
		sum := sha256.Sum256([]byte(key))
		return "{redacted}~" + hex.EncodeToString(sum[:4]), key
	}
	return key, key
}

// displayVarName renders an ID variable/argument name:
// only plain identifiers print; anything secret-shaped,
// control-bearing or oversized folds to {redacted}.
func displayVarName(name string) string {
	if len(name) > 64 || containsSecretShape(name) {
		return "{redacted}"
	}
	for i, r := range name {
		if !(r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			i > 0 && r >= '0' && r <= '9') {
			return "{redacted}"
		}
	}
	if name == "" {
		return "{redacted}"
	}
	return name
}

// canonicalOrigin is the grouping origin: scheme and
// host canonicalised (case, trailing dots, loopback
// spellings, numeric/default ports). The displayed
// Endpoint stays the path template; the origin only
// stops two hosts sharing a path from fabricating a
// cross-identity serve.
func canonicalOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	host = strings.TrimRight(host, ".")
	host = strings.Map(func(r rune) rune {
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if isFormatRune(r) {
			return -1
		}
		return r
	}, host)
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	} else if host == "localhost" {
		host = "localhost"
	}
	port := u.Port()
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			scheme := strings.ToLower(u.Scheme)
			if n == 80 && scheme == "http" || n == 443 && scheme == "https" {
				port = ""
			} else {
				port = strconv.Itoa(n)
			}
		}
	}
	origin := strings.ToLower(u.Scheme) + "://" + host
	if port != "" {
		origin += ":" + port
	}
	return origin
}

// operationHeader returns the chosen operation's
// definition header (masked and original, byte-aligned)
// so variable definitions are read from the operation
// that executes, never a sibling definition.
func operationHeader(query, opName string) (string, string) {
	masked := maskStringsAndComments(query)
	for _, m := range opDefRe.FindAllStringSubmatchIndex(masked, -1) {
		if braceDepth(masked[:m[0]]) != 0 {
			continue
		}
		name := ""
		if m[4] >= 0 {
			name = masked[m[4]:m[5]]
		}
		if opName != "" && name != opName {
			continue
		}
		open := selectionBrace(masked[m[1]:])
		if open < 0 {
			return "", ""
		}
		return masked[m[0] : m[1]+open], query[m[0] : m[1]+open]
	}
	return masked, query
}

// defaultValue is one ID leaf from a variable default:
// fromObject marks leaves harvested inside an input
// object default, which count whatever the variable is
// named (2026-12-26).
type defaultValue struct {
	leaf       string
	value      string
	fromObject bool
}

var varDefNameRe = regexp.MustCompile(`\$\s*([A-Za-z_][A-Za-z0-9_]*)\s*:`)

// definedVariableNames returns every variable name
// defined by any operation in the document, selected
// or not.
func definedVariableNames(query string) map[string]bool {
	masked := maskStringsAndComments(query)
	out := map[string]bool{}
	for _, m := range opDefRe.FindAllStringSubmatchIndex(masked, -1) {
		if braceDepth(masked[:m[0]]) != 0 {
			continue
		}
		open := selectionBrace(masked[m[1]:])
		if open < 0 {
			continue
		}
		header := masked[m[0] : m[1]+open]
		for _, dm := range varDefNameRe.FindAllStringSubmatch(header, -1) {
			out[dm[1]] = true
		}
	}
	return out
}

// variableDefaults harvests ID-shaped variable default
// values from the chosen operation's variable
// definitions: query($id: ID = "42") sends 42 when no
// variables override it. String, block-string, numeric,
// list and input-object defaults all execute on a real
// server, so all are read; empty values bind nothing
// and are dropped (an empty block-string default once
// fabricated a cross-serve on "").
func variableDefaults(query, opName string) map[string][]defaultValue {
	masked, header := operationHeader(query, opName)
	out := map[string][]defaultValue{}
	// A duplicated variable definition is a first-wins /
	// last-wins differential; its default binds nothing
	// the inventory may judge (lane F 2026-12-30).
	defCount := map[string]int{}
	for _, m := range varDefNameRe.FindAllStringSubmatch(masked, -1) {
		defCount[m[1]]++
	}
	for _, m := range varDefNameRe.FindAllStringSubmatchIndex(masked, -1) {
		name := masked[m[2]:m[3]]
		if defCount[name] > 1 {
			continue
		}
		rest := masked[m[1]:]
		// Skip the type: name / [type], optional ! each level.
		i := 0
		for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t' ||
			rest[i] == '\n' || rest[i] == '\r') {
			i++
		}
		for i < len(rest) && (rest[i] == '[' || rest[i] == ']' ||
			rest[i] == '!' || isIdentStart(rest[i]) ||
			rest[i] >= '0' && rest[i] <= '9' ||
			rest[i] == ' ' || rest[i] == '\t' ||
			rest[i] == '\n' || rest[i] == '\r') {
			i++
		}
		if i >= len(rest) || rest[i] != '=' {
			continue
		}
		// Value start is read from the original: the
		// mask blanks string literals (quotes included)
		// to spaces, so a string default is invisible
		// in masked text.
		start := m[1] + i + 1
		for start < len(header) && (header[start] == ' ' ||
			header[start] == '\t' || header[start] == '\n' ||
			header[start] == '\r' || header[start] == ',') {
			start++
		}
		if start >= len(header) {
			continue
		}
		span := valueSpan(masked, header, start)
		if span <= start {
			continue
		}
		raw := header[start:span]
		out[name] = append(out[name], defaultLeaves(raw)...)
	}
	return out
}

// valueSpan returns the end offset of the constant value
// starting at start in masked text (strings blanked, so
// brackets inside strings never unbalance it).
func valueSpan(masked, orig string, start int) int {
	if start >= len(masked) {
		return start
	}
	if orig[start] == '"' {
		if strings.HasPrefix(orig[start:], `"""`) {
			if end := strings.Index(orig[start+3:], `"""`); end >= 0 {
				return start + 3 + end + 3
			}
			return len(orig)
		}
		for i := start + 1; i < len(orig); i++ {
			if orig[i] == '\\' {
				i++
				continue
			}
			if orig[i] == '"' {
				return i + 1
			}
		}
		return len(orig)
	}
	switch masked[start] {
	case '[', '{':
		open, closeCh := masked[start], byte(']')
		if open == '{' {
			closeCh = '}'
		}
		depth := 0
		for i := start; i < len(masked); i++ {
			switch masked[i] {
			case open:
				depth++
			case closeCh:
				depth--
				if depth == 0 {
					return i + 1
				}
			}
		}
		return len(masked)
	default:
		// A scalar default is one token: it ends at the
		// first separator, and a comma separator is a
		// space in the mask (lane BJ 2026-12-29).
		i := start
		for i < len(masked) && masked[i] != ',' && masked[i] != ')' &&
			masked[i] != '@' && masked[i] != '\n' &&
			masked[i] != ' ' && masked[i] != '\t' && masked[i] != '\r' {
			i++
		}
		for i > start && (masked[i-1] == ' ' || masked[i-1] == '\t' ||
			masked[i-1] == '\r') {
			i--
		}
		return i
	}
}

// defaultLeaves extracts ID leaves from one default
// value's original text.
func defaultLeaves(raw string) []defaultValue {
	raw = strings.TrimSpace(raw)
	if duplicateArgName(raw) {
		return nil
	}
	switch {
	case strings.HasPrefix(raw, "{"):
		var out []defaultValue
		for _, a := range inlineIDRe.FindAllStringSubmatchIndex(raw, -1) {
			name := raw[a[2]:a[3]]
			value := ""
			switch {
			case a[4] >= 0:
				value = unquoteBlockString(raw[a[4]:a[5]])
			case a[6] >= 0:
				value = unquoteGraphQLString(raw[a[6]:a[7]])
			case a[8] >= 0:
				value = raw[a[8]:a[9]]
			case len(a) > 11 && a[10] >= 0:
				value = raw[a[10]:a[11]]
				switch value {
				case "true", "false", "null":
					value = ""
				}
			}
			if value == "" {
				continue
			}
			if idNameRe.MatchString(name) ||
				idListNameRe.MatchString(name) {
				out = append(out, defaultValue{name, value, true})
			} else if _, ok := decodeGlobalLoose(value); ok {
				out = append(out, defaultValue{name, value, true})
			}
		}
		return out
	case strings.HasPrefix(raw, "["):
		var out []defaultValue
		for _, v := range inlineStringRe.FindAllStringSubmatch(raw, -1) {
			if value := inlineStringValue(v); value != "" {
				out = append(out, defaultValue{value: value})
			}
		}
		// A list of input objects carries its ID leaves
		// under their field names, like a bare object.
		if strings.Contains(raw, "{") {
			for _, dv := range defaultLeaves(raw[strings.Index(raw, "{"):]) {
				out = append(out, dv)
			}
		}
		return out
	case strings.HasPrefix(raw, `"""`):
		if v := unquoteBlockString(strings.TrimSuffix(
			strings.TrimPrefix(raw, `"""`), `"""`)); v != "" {
			return []defaultValue{{value: v}}
		}
	case strings.HasPrefix(raw, `"`):
		if len(raw) >= 2 {
			if v := unquoteGraphQLString(raw[1 : len(raw)-1]); v != "" {
				return []defaultValue{{value: v}}
			}
		}
	default:
		if raw != "" && raw != "null" && raw != "true" && raw != "false" {
			return []defaultValue{{value: raw}}
		}
	}
	return nil
}

var boolDefaultRe = regexp.MustCompile(
	`\$\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*Boolean!?\s*=\s*(true|false)\b`)

// boolVariableDefaults reads Boolean variable defaults
// for directive-condition resolution.
func boolVariableDefaults(query, opName string) map[string]bool {
	masked, _ := operationHeader(query, opName)
	out := map[string]bool{}
	dup := map[string]bool{}
	for _, m := range boolDefaultRe.FindAllStringSubmatch(masked, -1) {
		if _, seen := out[m[1]]; seen {
			dup[m[1]] = true
		}
		out[m[1]] = m[2] == "true"
	}
	for name := range dup {
		delete(out, name)
	}
	return out
}

// unquoteBlockString applies GraphQL block-string
// semantics: common indentation removed, leading and
// trailing blank lines dropped, \"\"\" unescaped.
func unquoteBlockString(inner string) string {
	inner = strings.ReplaceAll(inner, `\"""`, `"""`)
	lines := strings.Split(strings.ReplaceAll(inner, "\r\n", "\n"), "\n")
	common := -1
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if common < 0 || indent < common {
			common = indent
		}
	}
	if common > 0 {
		for i := 1; i < len(lines); i++ {
			if len(lines[i]) >= common {
				lines[i] = lines[i][common:]
			} else {
				lines[i] = strings.TrimLeft(lines[i], " \t")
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

// unquoteGraphQLString decodes the escapes inside a
// GraphQL string literal body: id: "2" written with a
// unicode escape is the same object ID as id: "2", and
// judging them as different values misses the cross
// serve (lane N).
func unquoteGraphQLString(inner string) string {
	var s string
	if err := json.Unmarshal([]byte(`"`+inner+`"`), &s); err == nil {
		return s
	}
	return inner
}

// judge decides served / refused / inconclusive. GraphQL
// errors with no data for the root field are a refusal
// even on HTTP 200.
func judge(status int, response any, root string) string {
	return judgeRoot(status, response, root, true)
}

func judgeRoot(status int, response any, root string, aliasFallback bool) string {
	if status == 401 || status == 403 || status == 404 {
		return "refused"
	}
	// GraphQL validation/coercion refusals ride 400/422
	// with an errors payload on many servers; judging
	// them inconclusive hid a refusal the recording
	// proves (wave3 lane B). Other non-2xx stays
	// inconclusive.
	if (status < 200 || status >= 300) && status != 400 && status != 422 {
		return "inconclusive"
	}
	obj, ok := response.(map[string]any)
	if !ok {
		return "inconclusive"
	}
	// errors in a non-list shape (object/string) is
	// still a refusal payload, not an absent one.
	errs, _ := obj["errors"].([]any)
	hasErrors := false
	switch e := obj["errors"].(type) {
	case []any:
		hasErrors = len(e) > 0
	case map[string]any:
		hasErrors = len(e) > 0
	case string:
		hasErrors = strings.TrimSpace(e) != ""
	case nil:
	default:
		hasErrors = true
	}
	if status == 400 || status == 422 {
		// A 400/422 with an errors payload is a refusal;
		// without one it stays inconclusive even when a
		// data shape rides along (pinned status boundary).
		if hasErrors {
			return "refused"
		}
		return "inconclusive"
	}
	data, hasData := obj["data"].(map[string]any)
	if hasData {
		// root is the response key (alias when aliased).
		// Sibling data never serves an absent root.
		if value, present := data[root]; present && value != nil {
			// Error+data partial shape (lane N): a root
			// carrying no real leaf — nodes:[null],
			// {id:null}, [], {}, false — beside an error
			// targeting this root is a refusal wearing a
			// data wrapper, not a serve. A root with a
			// real leaf beside a subfield error is the
			// pinned partial serve and stays served; a
			// sibling root's error never refuses this one.
			if !(hasErrors && errorTargetsRoot(errs, root) && !hasRealLeaf(value)) {
				return "served"
			}
		}
		// Single-root document, single data key under a
		// different name: an alias the reader could not
		// attribute. Multi-root documents never fall
		// back — sibling data must not serve an absent
		// root. With errors present the absent root is
		// the refused field, whatever the lone key is
		// (data:{__typename:...} + error path [root]
		// fabricated a serve, lane N).
		if aliasFallback && !hasErrors && len(data) == 1 {
			for _, value := range data {
				if value != nil {
					return "served"
				}
			}
		}
	}
	if hasErrors {
		return "refused"
	}
	return "inconclusive"
}

// errorTargetsRoot reports whether any error is aimed at
// this root: its path starts with the root response key,
// or it carries no usable path (a request-level error
// cannot be attributed to a sibling).
func errorTargetsRoot(errs []any, root string) bool {
	for _, e := range errs {
		obj, ok := e.(map[string]any)
		if !ok {
			return true
		}
		path, ok := obj["path"].([]any)
		if !ok || len(path) == 0 {
			return true
		}
		if key, ok := path[0].(string); ok && key == root {
			return true
		}
	}
	return false
}

// hasRealLeaf reports whether a root value carries any
// actual content: a non-empty string, a non-zero number,
// true, or a container holding one. __typename alone is
// not content — it rides along on refused objects.
func hasRealLeaf(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case json.Number:
		if canon, ok := canonicalNumericID(t.String()); ok {
			return canon != "0"
		}
		return true
	case float64:
		return t != 0
	case []any:
		for _, item := range t {
			if hasRealLeaf(item) {
				return true
			}
		}
		return false
	case map[string]any:
		for k, val := range t {
			if k != "__typename" && hasRealLeaf(val) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

var identRe = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)

// parseDocument returns operation type, root fields and all
// selected field names. It is a deliberately small reader,
// not a GraphQL parser: strings and comments are stripped,
// then identifiers are walked with brace depth. Variable
// definitions ($name: Type) and directives (@name) are not
// fields; fragment spreads (...Name) are not fields either.
func parseDocument(query string) (string, []string, []string) {
	typ, roots, selected, _, _ := parseDocumentNamed(query, "")
	names := []string{}
	for _, r := range roots {
		names = append(names, r.field)
	}
	return typ, names, selected
}

var (
	opDefRe   = regexp.MustCompile(`\b(query|mutation|subscription)\b\s*([A-Za-z_][A-Za-z0-9_]*)?`)
	fragDefRe = regexp.MustCompile(`\bfragment\s+([A-Za-z_][A-Za-z0-9_]*)\s+on\s+[A-Za-z_][A-Za-z0-9_]*`)
)

// parseDocumentNamed selects the named operation (or the
// first), wherever it sits in the document — fragment
// definitions may precede it and several operations may
// share one document. Selected fields include fragment
// definition bodies. Aliases maps a field name to its
// response keys. An operationName matching no definition
// selects nothing (a server would error, not run the
// first operation). The last result maps each root
// response key to the top-level variables used in that
// root's subtree (wave 18B attribution).
func parseDocumentNamed(query, opName string) (string, []rootField, []string, map[string][]string, map[string]map[string]bool) {
	typ, roots, selected, aliases, rootVars, _, _ := parseDocumentSegments(query, opName, nil)
	return typ, roots, selected, aliases, rootVars
}

// docSegment is one selection set that actually executes:
// the chosen operation's, or a fragment's in the context
// it was spread. masked aligns byte-for-byte with orig
// (string/comment contents blanked), so structure is read
// from masked and argument values from orig at the same
// offsets. atRoot segments contribute root fields; a
// nested segment's fields belong to rootKey's subtree.
type docSegment struct {
	masked  string
	orig    string
	atRoot  bool
	rootKey string
}

// parseDocumentSegments is parseDocumentNamed plus the
// executing selection sets, so inline argument harvesting
// can be confined to what runs and attributed per root
// response key (lane N).
func parseDocumentSegments(query, opName string, skip func([]directiveUse) bool) (string, []rootField, []string, map[string][]string, map[string]map[string]bool, []docSegment, map[string]bool) {
	masked := maskStringsAndComments(query)
	type def struct {
		typ, name  string
		start, end int // selection-set span in masked/query
	}
	span := func(open int) (int, int) {
		depth := 0
		for i := open; i < len(masked); i++ {
			switch masked[i] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					return open, i + 1
				}
			}
		}
		return open, len(masked)
	}
	defs := []def{}
	for _, m := range opDefRe.FindAllStringSubmatchIndex(masked, -1) {
		// Only definitions at brace depth 0 count: a
		// field named query/mutation inside a selection
		// set is not an operation definition.
		if braceDepth(masked[:m[0]]) != 0 {
			continue
		}
		open := selectionBrace(masked[m[1]:])
		if open < 0 {
			continue
		}
		name := ""
		if m[4] >= 0 {
			name = masked[m[4]:m[5]]
		}
		start, end := span(m[1] + open)
		defs = append(defs, def{masked[m[2]:m[3]], name, start, end})
	}
	if len(defs) == 0 {
		if strings.HasPrefix(strings.TrimSpace(masked), "{") {
			start, end := span(strings.Index(masked, "{"))
			defs = append(defs, def{"query", "", start, end})
		} else {
			return "", nil, nil, nil, nil, nil, nil
		}
	}
	// Several operation definitions with no
	// operationName is a request a server must refuse
	// (operationName is required to choose), so picking
	// the first fabricated a serve/cross-serve from a
	// document that never executed (wave3 lane B).
	if opName == "" && len(defs) > 1 {
		return "", nil, nil, nil, nil, nil, nil
	}
	chosen := defs[0]
	if opName != "" {
		found := false
		for _, d := range defs {
			if d.name == opName {
				chosen = d
				found = true
				break
			}
		}
		if !found {
			return "", nil, nil, nil, nil, nil, nil
		}
		// A duplicated operation name with a different body
		// is a first-wins / last-wins differential; judge
		// neither definition (lane F 2026-12-30).
		for _, d := range defs {
			if d.name == opName &&
				(d.typ != chosen.typ ||
					query[d.start:d.end] != query[chosen.start:chosen.end]) {
				return "", nil, nil, nil, nil, nil, nil
			}
		}
	}
	segments := []docSegment{{
		masked: masked[chosen.start:chosen.end],
		orig:   query[chosen.start:chosen.end],
		atRoot: true,
	}}
	roots, selected, aliases, spreads, rootVars, skippedVars := walkSelection(segments[0].masked, segments[0].orig, skip)
	// Only fragments actually spread (transitively) from
	// the chosen operation count as selected; a root-level
	// spread contributes its root fields. An unspread
	// fragment definition selects nothing.
	type fragDef struct{ start, end int }
	fragDefs := map[string]fragDef{}
	ambiguousFrag := map[string]bool{}
	for _, m := range fragDefRe.FindAllStringSubmatchIndex(masked, -1) {
		if braceDepth(masked[:m[0]]) != 0 {
			continue
		}
		open := selectionBrace(masked[m[1]:])
		if open < 0 {
			continue
		}
		start, end := span(m[1] + open)
		name := masked[m[2]:m[3]]
		// A duplicated fragment name with a different body
		// is a first-wins / last-wins differential; the
		// spread expands to neither (lane F 2026-12-30).
		if prev, dup := fragDefs[name]; dup &&
			query[prev.start:prev.end] != query[start:end] {
			ambiguousFrag[name] = true
			continue
		}
		if !ambiguousFrag[name] {
			fragDefs[name] = fragDef{start, end}
		}
	}
	for name := range ambiguousFrag {
		delete(fragDefs, name)
	}
	seen := map[string]bool{}
	for _, f := range selected {
		seen[f] = true
	}
	seenRoot := map[string]int{}
	for i, r := range roots {
		seenRoot[r.key] = i
	}
	// A fragment spread under two different roots executes
	// in both subtrees, so expansion is keyed by context,
	// not name alone; the same name in the same context
	// (a cycle) expands once.
	type queueItem struct {
		sp      spreadRef
		atRoot  bool   // context the spread sits in
		rootKey string // enclosing root when not atRoot
	}
	expanded := map[string]bool{}
	queue := []queueItem{}
	for _, sp := range spreads {
		queue = append(queue, queueItem{sp: sp, atRoot: true})
	}
	for len(queue) > 0 {
		item := queue[0]
		queue = queue[1:]
		sp := item.sp
		if skip != nil && skip(sp.directives) {
			continue // a skipped spread never executes
		}
		fd, ok := fragDefs[sp.name]
		if !ok {
			continue
		}
		fragAtRoot := item.atRoot && sp.depth == 1
		enclosing := item.rootKey
		if item.atRoot && !fragAtRoot {
			enclosing = sp.rootKey
		}
		ctxKey := sp.name + "\x00" + enclosing
		if fragAtRoot {
			ctxKey = sp.name + "\x00@root"
		}
		if expanded[ctxKey] {
			continue
		}
		expanded[ctxKey] = true
		seg := docSegment{
			masked:  masked[fd.start:fd.end],
			orig:    query[fd.start:fd.end],
			atRoot:  fragAtRoot,
			rootKey: enclosing,
		}
		segments = append(segments, seg)
		fragRoots, fragSel, fragAliases, fragSpreads, fragRootVars, fragSkipped := walkSelection(seg.masked, seg.orig, skip)
		for v := range fragSkipped {
			skippedVars[v] = true
		}
		for _, f := range fragSel {
			if !seen[f] {
				seen[f] = true
				selected = append(selected, f)
			}
		}
		for f, keys := range fragAliases {
			for _, k := range keys {
				found := false
				for _, have := range aliases[f] {
					if have == k {
						found = true
					}
				}
				if !found {
					aliases[f] = append(aliases[f], k)
				}
			}
		}
		if fragAtRoot {
			for _, r := range fragRoots {
				if idx, dup := seenRoot[r.key]; dup {
					// Same response key, different field or
					// arguments: a merging conflict, judged
					// as neither root (lane F 2026-12-30).
					if roots[idx].field != r.field ||
						roots[idx].args != r.args || r.conflict {
						roots[idx].conflict = true
					}
					continue
				}
				seenRoot[r.key] = len(roots)
				roots = append(roots, r)
			}
			for key, vars := range fragRootVars {
				for v := range vars {
					if rootVars[key] == nil {
						rootVars[key] = map[string]bool{}
					}
					rootVars[key][v] = true
				}
			}
		} else if enclosing != "" {
			// A nested spread's variables belong to the
			// enclosing root's subtree.
			for _, vars := range fragRootVars {
				for v := range vars {
					if rootVars[enclosing] == nil {
						rootVars[enclosing] = map[string]bool{}
					}
					rootVars[enclosing][v] = true
				}
			}
		}
		for _, inner := range fragSpreads {
			queue = append(queue, queueItem{
				sp: inner, atRoot: fragAtRoot, rootKey: enclosing,
			})
		}
	}
	if len(roots) == 0 {
		return "", nil, nil, nil, nil, nil, nil
	}
	// A variable executed anywhere is not skipped-only;
	// a conflicted root executes nothing the inventory
	// may attribute, so its variables stay skipped-only
	// unless a kept root also uses them.
	conflicted := map[string]bool{}
	for _, r := range roots {
		if r.conflict {
			conflicted[r.key] = true
			for v := range rootVars[r.key] {
				skippedVars[v] = true
			}
		}
	}
	for key, vars := range rootVars {
		if conflicted[key] {
			continue
		}
		for v := range vars {
			delete(skippedVars, v)
		}
	}
	return chosen.typ, roots, selected, aliases, rootVars, segments, skippedVars
}

// maskStringsAndComments blanks string, block-string and
// comment contents to spaces, preserving length and
// newlines: the mask aligns byte-for-byte with the
// original document. Commas and a BOM outside strings are
// blanked too: both are ignored tokens in GraphQL, so
// they may separate any two tokens (profile , : user,
// ... , Bits, fragment , Bits , on , Query) and the
// structure reader must see the same token stream a
// server does (lane BJ 2026-12-29). Commas inside string
// literals are data and stay in the original for value
// harvesting.
func maskStringsAndComments(query string) string {
	b := []byte(query)
	blank := func(i int) {
		if b[i] != '\n' {
			b[i] = ' '
		}
	}
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] == ',':
			blank(i)
		case b[i] == 0xef && i+2 < len(b) && b[i+1] == 0xbb && b[i+2] == 0xbf:
			blank(i)
			blank(i + 1)
			blank(i + 2)
			i += 2
		case b[i] == '#':
			for i < len(b) && b[i] != '\n' {
				blank(i)
				i++
			}
			i--
		case b[i] == '"' && i+2 < len(b) && b[i+1] == '"' && b[i+2] == '"':
			j := i + 3
			for j+2 < len(b) {
				if b[j] == '\\' && j+3 < len(b) &&
					b[j+1] == '"' && b[j+2] == '"' && b[j+3] == '"' {
					j += 4 // escaped triple quote
					continue
				}
				if b[j] == '"' && b[j+1] == '"' && b[j+2] == '"' {
					break
				}
				j++
			}
			end := j + 3
			if end > len(b) {
				end = len(b)
			}
			for k := i; k < end; k++ {
				blank(k)
			}
			i = end - 1
		case b[i] == '"':
			j := i + 1
			for j < len(b) {
				if b[j] == '\\' {
					j += 2
					continue
				}
				if b[j] == '"' {
					break
				}
				j++
			}
			end := j + 1
			if end > len(b) {
				end = len(b)
			}
			for k := i; k < end; k++ {
				blank(k)
			}
			i = end - 1
		}
	}
	return string(b)
}

// braceDepth is the net { } depth of a document prefix
// (strings/comments already stripped).
func braceDepth(prefix string) int {
	depth := 0
	for i := 0; i < len(prefix); i++ {
		switch prefix[i] {
		case '{':
			depth++
		case '}':
			depth--
		}
	}
	return depth
}

// selectionBrace finds the selection-set opening brace,
// skipping variable definitions and directive arguments
// in parentheses (whose default values may contain
// object braces).
func selectionBrace(rest string) int {
	paren := 0
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '(':
			paren++
		case ')':
			paren--
		case '{':
			if paren == 0 {
				return i
			}
		}
	}
	return -1
}

type spreadRef struct {
	name       string
	depth      int    // selection depth at the spread (1 = root)
	rootKey    string // enclosing root response key when nested
	directives []directiveUse
}

var directiveIfRe = regexp.MustCompile(
	`\bif\s*:\s*(?:\$\s*([A-Za-z_][A-Za-z0-9_]*)|(true|false)\b)`)

var varUseRe = regexp.MustCompile(`\$\s*([A-Za-z_][A-Za-z0-9_]*)`)

// walkSelection walks one selection set returning root
// fields (with response keys), all selected names,
// aliases, fragment spreads, and the variables used in
// each root's subtree (root response key -> variable
// names, wave 18B). Inline fragments (... on Type,
// ... @directive, or bare ... — all valid GraphQL)
// contribute fields at the depth they appear, so a root
// field reached only through one is still a root field.
func walkSelection(body, orig string, skip func([]directiveUse) bool) ([]rootField, []string, map[string][]string, []spreadRef, map[string]map[string]bool, map[string]bool) {
	roots := []rootField{}
	seenRoot := map[string]int{}
	selected := []string{}
	seenSel := map[string]bool{}
	aliases := map[string][]string{}
	spreads := []spreadRef{}
	rootVars := map[string]map[string]bool{}
	currentRoot := ""
	// Variable uses are recorded per field frame so a
	// use inside a directive-skipped field (root or
	// nested) never attributes to the enclosing root:
	// me { invoice(id:$id) @skip(if:true) } fabricated
	// a cross-serve on me (2026-12-28). rootVars holds
	// executed uses only; skippedVars the rest.
	type varFrame struct {
		depth  int
		root   string
		parent int
		dirs   []directiveUse
		vars   map[string]bool
	}
	var varFrames []varFrame
	var activeFrames []int
	// Variables used only inside directive arguments
	// bind no object (inline directive IDs are skipped
	// in harvestInlineIDs for the same reason): me
	// @tag(id:$id) served to two identities fabricated
	// a cross-serve on me (2026-12-28 second pass).
	// They join skippedVars unless a field argument
	// also uses them (rootVars deletion in finish).
	directiveVars := map[string]bool{}
	noteVars := func(text string) {
		for _, m := range varUseRe.FindAllStringSubmatch(text, -1) {
			if len(activeFrames) > 0 {
				fr := &varFrames[activeFrames[len(activeFrames)-1]]
				if fr.vars == nil {
					fr.vars = map[string]bool{}
				}
				fr.vars[m[1]] = true
			} else if currentRoot != "" {
				if rootVars[currentRoot] == nil {
					rootVars[currentRoot] = map[string]bool{}
				}
				rootVars[currentRoot][m[1]] = true
			}
		}
	}
	finish := func() ([]rootField, []string, map[string][]string, []spreadRef, map[string]map[string]bool, map[string]bool) {
		skippedVars := map[string]bool{}
		executes := make([]bool, len(varFrames))
		for idx, fr := range varFrames {
			ok := skip == nil || !skip(fr.dirs)
			if ok && fr.parent >= 0 {
				ok = executes[fr.parent]
			}
			executes[idx] = ok
			for v := range fr.vars {
				if ok && fr.root != "" {
					if rootVars[fr.root] == nil {
						rootVars[fr.root] = map[string]bool{}
					}
					rootVars[fr.root][v] = true
				} else if !ok {
					skippedVars[v] = true
				}
			}
		}
		for v := range directiveVars {
			skippedVars[v] = true
		}
		for _, vars := range rootVars {
			for v := range vars {
				delete(skippedVars, v)
			}
		}
		return roots, selected, aliases, spreads, rootVars, skippedVars
	}
	// Brace stack: counted selection braces carry no
	// directives; inline-fragment braces (same depth)
	// carry the directives gating their fields.
	type frame struct {
		counted    bool
		directives []directiveUse
	}
	var stack []frame
	depth := 0
	pendingInline := false
	var pendingInlineDirs []directiveUse
	lastSpread := -1
	currentRootDup := false
	frameDirs := func() []directiveUse {
		var dirs []directiveUse
		for _, fr := range stack {
			dirs = append(dirs, fr.directives...)
		}
		return dirs
	}
	i := 0
	for i < len(body) {
		c := body[i]
		switch {
		case c == '{':
			lastSpread = -1
			if pendingInline {
				stack = append(stack, frame{directives: pendingInlineDirs})
				pendingInline = false
				pendingInlineDirs = nil
			} else {
				stack = append(stack, frame{counted: true})
				depth++
			}
			i++
		case c == '}':
			lastSpread = -1
			if len(stack) > 0 {
				if stack[len(stack)-1].counted {
					depth--
				}
				stack = stack[:len(stack)-1]
			}
			i++
			if depth == 0 && len(stack) == 0 {
				return finish()
			}
		case c == '(':
			start := i
			level := 0
			for i < len(body) {
				if body[i] == '(' {
					level++
				} else if body[i] == ')' {
					level--
					if level == 0 {
						i++
						break
					}
				}
				i++
			}
			// Variables in this argument list belong to
			// the enclosing root's subtree.
			noteVars(body[start:i])
		case c == '$':
			i++
			i = skipIgnored(body, i)
			if loc := identRe.FindStringIndex(body[i:]); loc != nil && loc[0] == 0 {
				i += loc[1]
			}
		case c == '@':
			i++
			i = skipIgnored(body, i)
			dir := directiveUse{}
			if loc := identRe.FindStringIndex(body[i:]); loc != nil && loc[0] == 0 {
				dir.name = body[i : i+loc[1]]
				i += loc[1]
			}
			j := i
			for j < len(body) && (body[j] == ' ' || body[j] == '\t' ||
				body[j] == '\n' || body[j] == '\r') {
				j++
			}
			if j < len(body) && body[j] == '(' {
				start := j
				level := 0
				for j < len(body) {
					if body[j] == '(' {
						level++
					} else if body[j] == ')' {
						level--
						if level == 0 {
							j++
							break
						}
					}
					j++
				}
				args := body[start:j]
				for _, m := range varUseRe.FindAllStringSubmatch(args, -1) {
					directiveVars[m[1]] = true
				}
				if m := directiveIfRe.FindStringSubmatch(args); m != nil {
					if m[1] != "" {
						dir.condVar = m[1]
					} else {
						dir.cond, dir.condKnown = m[2] == "true", true
					}
				}
				i = j
			}
			if !pendingInline && lastSpread < 0 && len(activeFrames) > 0 {
				fr := &varFrames[activeFrames[len(activeFrames)-1]]
				fr.dirs = append(fr.dirs, dir)
			}
			switch {
			case pendingInline:
				pendingInlineDirs = append(pendingInlineDirs, dir)
			case lastSpread >= 0:
				spreads[lastSpread].directives = append(
					spreads[lastSpread].directives, dir)
			case depth == 1 && currentRoot != "" && !currentRootDup:
				for k := range roots {
					if roots[k].key == currentRoot {
						roots[k].directives = append(
							roots[k].directives, dir)
					}
				}
			}
		case c == '.':
			for i < len(body) && body[i] == '.' {
				i++
			}
			rest := strings.TrimLeft(body[i:], " \t\r\n")
			i += len(body[i:]) - len(rest)
			loc := identRe.FindStringIndex(body[i:])
			if loc == nil || loc[0] != 0 {
				// Bare inline fragment (... { ... } or
				// ... @include(if: $f) { ... }): no type
				// condition, fields at this depth
				// (wave 18B).
				pendingInline = true
				continue
			}
			name := body[i : i+loc[1]]
			i += loc[1]
			if name == "on" {
				// Inline fragment: skip the type name;
				// its selection set sits at this depth.
				rest := strings.TrimLeft(body[i:], " \t\r\n")
				i += len(body[i:]) - len(rest)
				if loc2 := identRe.FindStringIndex(body[i:]); loc2 != nil && loc2[0] == 0 {
					i += loc2[1]
				}
				pendingInline = true
			} else {
				for len(activeFrames) > 0 &&
					varFrames[activeFrames[len(activeFrames)-1]].depth >= depth {
					activeFrames = activeFrames[:len(activeFrames)-1]
				}
				// The spread inherits its enclosing fields'
				// directives: a spread inside a
				// @skip/@include-gated field never executes,
				// and its IDs must not lend themselves to the
				// enclosing root (lane F 2026-12-30).
				dirs := frameDirs()
				for _, idx := range activeFrames {
					dirs = append(dirs, varFrames[idx].dirs...)
				}
				spreads = append(spreads, spreadRef{name: name,
					depth: depth, rootKey: currentRoot,
					directives: dirs})
				lastSpread = len(spreads) - 1
				if depth == 1 {
					currentRoot = ""
				}
			}
		case isIdentStart(c):
			lastSpread = -1
			loc := identRe.FindStringIndex(body[i:])
			name := body[i : i+loc[1]]
			key := name
			i += loc[1]
			j := i
			for j < len(body) && (body[j] == ' ' || body[j] == '\t' || body[j] == '\n' || body[j] == '\r') {
				j++
			}
			if j < len(body) && body[j] == ':' {
				j++
				for j < len(body) && (body[j] == ' ' || body[j] == '\t' || body[j] == '\n' || body[j] == '\r') {
					j++
				}
				if loc2 := identRe.FindStringIndex(body[j:]); loc2 != nil && loc2[0] == 0 {
					name = body[j : j+loc2[1]]
					i = j + loc2[1]
				}
			}
			if !seenSel[name] {
				seenSel[name] = true
				selected = append(selected, name)
			}
			if key != name {
				aliases[name] = append(aliases[name], key)
			}
			if depth == 1 {
				currentRoot = key
				// Argument text (from the original, strings
				// intact) is part of the root's merge
				// identity: the same response key naming a
				// different field or arguments is a merging
				// conflict a first-wins / last-wins server
				// resolves differently (lane F 2026-12-30).
				args := ""
				k := i
				for k < len(body) && (body[k] == ' ' || body[k] == '\t' ||
					body[k] == '\n' || body[k] == '\r') {
					k++
				}
				if k < len(body) && body[k] == '(' {
					level := 0
					for end := k; end < len(body); end++ {
						if body[end] == '(' {
							level++
						} else if body[end] == ')' {
							level--
							if level == 0 {
								args = normaliseArgs(orig[k : end+1])
								break
							}
						}
					}
				}
				idx, dup := seenRoot[key]
				currentRootDup = dup
				if dup {
					if roots[idx].field != name ||
						roots[idx].args != args {
						roots[idx].conflict = true
					}
				} else {
					seenRoot[key] = len(roots)
					roots = append(roots, rootField{field: name,
						key: key, directives: frameDirs(),
						args: args})
				}
			}
			if depth >= 1 {
				for len(activeFrames) > 0 &&
					varFrames[activeFrames[len(activeFrames)-1]].depth >= depth {
					activeFrames = activeFrames[:len(activeFrames)-1]
				}
				parent := -1
				if len(activeFrames) > 0 {
					parent = activeFrames[len(activeFrames)-1]
				}
				varFrames = append(varFrames, varFrame{
					depth: depth, root: currentRoot,
					parent: parent, dirs: frameDirs()})
				activeFrames = append(activeFrames, len(varFrames)-1)
			}
		default:
			i++
		}
	}
	return finish()
}

// skipIgnored advances past ignored-token whitespace in
// masked text (commas and BOMs are already blanked to
// spaces there), so '@ , skip' and '$ , id' read as the
// directive and variable a server sees (lane BJ
// 2026-12-29).
// normaliseArgs renders an argument list for merge
// identity: ignored tokens (whitespace, commas) outside
// string literals drop, string contents stay verbatim.
func normaliseArgs(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '"' && strings.HasPrefix(s[i:], `"""`):
			end := strings.Index(s[i+3:], `"""`)
			if end < 0 {
				b.WriteString(s[i:])
				return b.String()
			}
			b.WriteString(s[i : i+3+end+3])
			i += 3 + end + 2
		case s[i] == '"':
			j := i + 1
			for j < len(s) {
				if s[j] == '\\' {
					j += 2
					continue
				}
				if s[j] == '"' {
					break
				}
				j++
			}
			if j >= len(s) {
				b.WriteString(s[i:])
				return b.String()
			}
			b.WriteString(s[i : j+1])
			i = j
		case s[i] == ' ' || s[i] == '\t' || s[i] == '\n' ||
			s[i] == '\r' || s[i] == ',':
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// duplicateArgName reports an argument or input-object
// field name repeated within one container of an
// argument list: invoice(id:"1", id:"2") and
// filter:{id:"1", id:"2"} are first-wins / last-wins
// differentials. The same leaf name in two different
// input objects is ordinary (lane F 2026-12-30).
func duplicateArgName(args string) bool {
	masked := maskStringsAndComments(args)
	stack := []map[string]bool{{}}
	for i := 0; i < len(masked); {
		switch {
		case masked[i] == '(' || masked[i] == '[' ||
			masked[i] == '{':
			stack = append(stack, map[string]bool{})
			i++
		case masked[i] == ')' || masked[i] == ']' ||
			masked[i] == '}':
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			i++
		case isIdentStart(masked[i]):
			loc := identRe.FindStringIndex(masked[i:])
			name := masked[i : i+loc[1]]
			i += loc[1]
			j := skipIgnored(masked, i)
			if j < len(masked) && masked[j] == ':' {
				top := stack[len(stack)-1]
				if top[name] {
					return true
				}
				top[name] = true
			}
		default:
			i++
		}
	}
	return false
}

func skipIgnored(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' ||
		s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// idNameRe requires a real boundary before Id/ID/Uuid:
// "valid", "grid", "paid", "android" are not ID names.
var idNameRe = regexp.MustCompile(`(^id$|^Id$|^ID$|_id$|[a-z0-9]Id$|_ID$|[a-z]ID$|^uuid$|_uuid$|[a-z]Uuid$|UUID$|^guid$|_guid$|[a-z]Guid$|GUID$)`)

var idListNameRe = regexp.MustCompile(`(^ids$|^Ids$|^IDs$|^IDS$|_ids$|[a-z0-9]Ids$|_IDS$|[a-z]IDs$)`)

// idRef is one harvested object-ID value: leaf is the
// ID-shaped variable/argument name it was found under
// (display), top is the top-level variable name that
// carries it (root attribution, wave 18B).
type idRef struct {
	leaf, top, value string
}

// collectIDVariables harvests object-ID values from the
// variables object, recursing into nested inputs in
// sorted-key order (deterministic), including ID lists.
// Numbers keep literal form via json.Number.
func collectIDVariables(vars map[string]any) []idRef {
	var out []idRef
	names := make([]string, 0, len(vars))
	for name := range vars {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		out = collectIDValue(name, name, vars[name], out, 32)
	}
	return out
}

func collectIDValue(name, top string, value any, out []idRef, depth int) []idRef {
	if depth <= 0 || len(out) >= 10000 {
		return out
	}
	switch v := value.(type) {
	case map[string]any:
		names := make([]string, 0, len(v))
		for k := range v {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			out = collectIDValue(k, top, v[k], out, depth-1)
		}
	case []any:
		out = collectIDList(name, top, v, out, depth-1)
	default:
		if idNameRe.MatchString(name) {
			if sv, ok := scalarID(value); ok {
				out = append(out, idRef{leaf: name, top: top, value: sv})
			}
		}
	}
	return out
}

// collectIDList walks an ID list, recursing into nested
// lists ([["42"]]) and input objects.
func collectIDList(name, top string, list []any, out []idRef, depth int) []idRef {
	if depth <= 0 || len(out) >= 10000 {
		return out
	}
	for _, item := range list {
		switch v := item.(type) {
		case map[string]any:
			out = collectIDValue(name, top, v, out, depth-1)
		case []any:
			out = collectIDList(name, top, v, out, depth-1)
		default:
			// A list under a singular id name ($id:
			// [ID!]!) carries object IDs too (wave 18B).
			if idListNameRe.MatchString(name) || idNameRe.MatchString(name) {
				if sv, ok := scalarID(item); ok {
					out = append(out, idRef{leaf: name, top: top, value: sv})
				}
			}
		}
	}
	return out
}

func scalarID(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, t != ""
	case json.Number:
		return t.String(), true
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), true
	}
	return "", false
}

// Block-string IDs (id: """2""") execute on a real
// server exactly like quoted ones (2026-12-26).
var inlineIDRe = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:"""((?:\\.|[^\\])*?)"""|"((?:\\.|[^"\\])*)"|(-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)|([A-Za-z_][A-Za-z0-9_]*))`)
var inlineIDListRe = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*:\s*\[([^\]]*)\]`)
var inlineStringRe = regexp.MustCompile(`"""((?:\\.|[^\\])*?)"""|"((?:\\.|[^"\\])*)"|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|[A-Za-z_][A-Za-z0-9_]*`)

// inlineStringValue decodes one inlineStringRe match.
func inlineStringValue(m []string) string {
	switch {
	case strings.HasPrefix(m[0], `"""`):
		return unquoteBlockString(m[1])
	case strings.HasPrefix(m[0], `"`):
		return unquoteGraphQLString(m[2])
	default:
		// Enum spellings harvest like string IDs; the
		// Boolean/null keywords are not object refs.
		switch m[0] {
		case "true", "false", "null":
			return ""
		}
		return m[0]
	}
}

// stripComments removes # comments outside string
// literals, preserving string contents.
func stripComments(query string) string {
	var b strings.Builder
	inString := false
	for i := 0; i < len(query); i++ {
		c := query[i]
		if inString {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(query) {
				i++
				b.WriteByte(query[i])
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' && strings.HasPrefix(query[i:], `"""`) {
			end := strings.Index(query[i+3:], `"""`)
			if end < 0 {
				b.WriteString(query[i:])
				break
			}
			b.WriteString(query[i : i+3+end+3])
			i += 3 + end + 2
			continue
		}
		if c == '"' {
			inString = true
			b.WriteByte(c)
			continue
		}
		if c == '#' {
			for i < len(query) && query[i] != '\n' {
				i++
			}
			if i < len(query) {
				b.WriteByte('\n')
			}
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// harvestInlineIDs harvests inline ID arguments and
// inline global IDs from the executing segments only,
// attributed to the root response key whose subtree holds
// them: a: invoice(id:"1") b: invoice(id:"2") keeps each
// ID with its own alias, a nested me { invoice(id:"2") }
// attributes to me exactly as a $variable there would,
// and an unselected operation or unspread fragment
// contributes nothing (lane N). Directive arguments are
// not object references and are skipped. A string value
// that decodes as a global ID counts under any argument
// name, mirroring the variable harvest.
func harvestInlineIDs(segments []docSegment, skip func([]directiveUse) bool) (map[string]map[string][]string, map[string][]globalid.GlobalID) {
	ids := map[string]map[string][]string{}
	globals := map[string][]globalid.GlobalID{}
	addID := func(root, name, value string) {
		if root == "" || value == "" {
			return
		}
		if ids[root] == nil {
			ids[root] = map[string][]string{}
		}
		for _, have := range ids[root][name] {
			if have == value {
				return
			}
		}
		ids[root][name] = append(ids[root][name], value)
	}
	addValue := func(root, name, value string, named bool) {
		if named {
			addID(root, name, value)
		}
		if g, ok := decodeGlobalLoose(value); ok {
			addID(root, name, value)
			globals[root] = append(globals[root], g)
		}
	}
	// Inline IDs are buffered per field frame and only
	// flushed when the field (and its ancestors)
	// execute: a skipped nested field's literal ID
	// lent itself to the enclosing root exactly like a
	// skipped $variable did (2026-12-28).
	type pendingID struct {
		name, value string
		named       bool
	}
	type idFrame struct {
		depth, parent int
		root          string
		dirs          []directiveUse
		pending       []pendingID
	}
	harvestArgs := func(args string, sink func(name, value string, named bool)) {
		if duplicateArgName(args) {
			// Ambiguous which value executed; harvest
			// neither spelling (lane F 2026-12-30).
			return
		}
		args = stripComments(args)
		spans := stringSpans(args)
		insideString := func(pos int) bool {
			for _, span := range spans {
				if pos > span[0] && pos < span[1] {
					return true
				}
			}
			return false
		}
		for _, a := range inlineIDListRe.FindAllStringSubmatchIndex(args, -1) {
			name := args[a[2]:a[3]]
			if insideString(a[0]) {
				continue
			}
			named := idListNameRe.MatchString(name) || idNameRe.MatchString(name)
			for _, v := range inlineStringRe.FindAllStringSubmatch(args[a[4]:a[5]], -1) {
				sink(name, inlineStringValue(v), named)
			}
		}
		for _, a := range inlineIDRe.FindAllStringSubmatchIndex(args, -1) {
			name := args[a[2]:a[3]]
			if insideString(a[0]) {
				continue
			}
			value := ""
			if a[4] >= 0 {
				value = unquoteBlockString(args[a[4]:a[5]])
			} else if a[6] >= 0 {
				value = unquoteGraphQLString(args[a[6]:a[7]])
			} else if a[8] >= 0 {
				value = args[a[8]:a[9]]
			} else if len(a) > 11 && a[10] >= 0 {
				// Enum ID argument id: INV_42 executes
				// exactly like id: "INV_42" (wave3 lane B).
				value = args[a[10]:a[11]]
				switch value {
				case "true", "false", "null":
					value = ""
				}
			}
			sink(name, value, idNameRe.MatchString(name))
		}
	}
	for _, seg := range segments {
		body, orig := seg.masked, seg.orig
		currentRoot := seg.rootKey
		type braceFrame struct {
			counted bool
			dirs    []directiveUse
		}
		var stack []braceFrame
		var frames []idFrame
		var active []int
		depth := 0
		pendingInline := false
		var pendingInlineDirs []directiveUse
		lastSpread := false
		frameDirs := func() []directiveUse {
			var dirs []directiveUse
			for _, fr := range stack {
				dirs = append(dirs, fr.dirs...)
			}
			return dirs
		}
		i := 0
		for i < len(body) {
			c := body[i]
			switch {
			case c == '{':
				lastSpread = false
				if pendingInline {
					stack = append(stack, braceFrame{dirs: pendingInlineDirs})
					pendingInline = false
					pendingInlineDirs = nil
				} else {
					stack = append(stack, braceFrame{counted: true})
					depth++
				}
				i++
			case c == '}':
				lastSpread = false
				if len(stack) > 0 {
					if stack[len(stack)-1].counted {
						depth--
					}
					stack = stack[:len(stack)-1]
				}
				i++
			case c == '(':
				start := i
				level := 0
				for i < len(body) {
					if body[i] == '(' {
						level++
					} else if body[i] == ')' {
						level--
						if level == 0 {
							i++
							break
						}
					}
					i++
				}
				if i-start >= 2 {
					root := currentRoot
					if len(active) > 0 {
						idx := active[len(active)-1]
						harvestArgs(orig[start+1:i-1],
							func(name, value string, named bool) {
								frames[idx].pending = append(
									frames[idx].pending,
									pendingID{name, value, named})
							})
					} else {
						harvestArgs(orig[start+1:i-1],
							func(name, value string, named bool) {
								addValue(root, name, value, named)
							})
					}
				}
			case c == '@':
				i++
				i = skipIgnored(body, i)
				dir := directiveUse{}
				if loc := identRe.FindStringIndex(body[i:]); loc != nil && loc[0] == 0 {
					dir.name = body[i : i+loc[1]]
					i += loc[1]
				}
				j := i
				for j < len(body) && (body[j] == ' ' || body[j] == '\t' ||
					body[j] == '\n' || body[j] == '\r') {
					j++
				}
				if j < len(body) && body[j] == '(' {
					start := j
					level := 0
					for j < len(body) {
						if body[j] == '(' {
							level++
						} else if body[j] == ')' {
							level--
							if level == 0 {
								j++
								break
							}
						}
						j++
					}
					if m := directiveIfRe.FindStringSubmatch(body[start:j]); m != nil {
						if m[1] != "" {
							dir.condVar = m[1]
						} else {
							dir.cond, dir.condKnown = m[2] == "true", true
						}
					}
					i = j
				}
				switch {
				case pendingInline:
					pendingInlineDirs = append(pendingInlineDirs, dir)
				case lastSpread:
					// Spread gating already decided
					// whether its segment exists.
				case len(active) > 0:
					fr := &frames[active[len(active)-1]]
					fr.dirs = append(fr.dirs, dir)
				}
			case c == '$':
				i++
				i = skipIgnored(body, i)
				if loc := identRe.FindStringIndex(body[i:]); loc != nil && loc[0] == 0 {
					i += loc[1]
				}
			case c == '.':
				lastSpread = false
				for i < len(body) && body[i] == '.' {
					i++
				}
				rest := strings.TrimLeft(body[i:], " \t\r\n")
				i += len(body[i:]) - len(rest)
				loc := identRe.FindStringIndex(body[i:])
				if loc == nil || loc[0] != 0 {
					pendingInline = true
					continue
				}
				name := body[i : i+loc[1]]
				i += loc[1]
				if name == "on" {
					rest := strings.TrimLeft(body[i:], " \t\r\n")
					i += len(body[i:]) - len(rest)
					if loc2 := identRe.FindStringIndex(body[i:]); loc2 != nil && loc2[0] == 0 {
						i += loc2[1]
					}
					pendingInline = true
				} else {
					lastSpread = true
					for len(active) > 0 &&
						frames[active[len(active)-1]].depth >= depth {
						active = active[:len(active)-1]
					}
					if seg.atRoot && depth == 1 {
						// The spread's own segment carries its
						// roots; nothing here owns later args
						// until the next root field.
						currentRoot = ""
					}
				}
			case isIdentStart(c):
				lastSpread = false
				loc := identRe.FindStringIndex(body[i:])
				name := body[i : i+loc[1]]
				key := name
				i += loc[1]
				j := i
				for j < len(body) && (body[j] == ' ' || body[j] == '\t' || body[j] == '\n' || body[j] == '\r') {
					j++
				}
				if j < len(body) && body[j] == ':' {
					j++
					for j < len(body) && (body[j] == ' ' || body[j] == '\t' || body[j] == '\n' || body[j] == '\r') {
						j++
					}
					if loc2 := identRe.FindStringIndex(body[j:]); loc2 != nil && loc2[0] == 0 {
						name = body[j : j+loc2[1]]
						i = j + loc2[1]
					}
				}
				if seg.atRoot && depth == 1 {
					currentRoot = key
				}
				_ = name
				if depth >= 1 {
					for len(active) > 0 &&
						frames[active[len(active)-1]].depth >= depth {
						active = active[:len(active)-1]
					}
					parent := -1
					if len(active) > 0 {
						parent = active[len(active)-1]
					}
					frames = append(frames, idFrame{
						depth: depth, parent: parent,
						root: currentRoot, dirs: frameDirs()})
					active = append(active, len(frames)-1)
				}
			default:
				i++
			}
		}
		executes := make([]bool, len(frames))
		for idx, fr := range frames {
			ok := skip == nil || !skip(fr.dirs)
			if ok && fr.parent >= 0 {
				ok = executes[fr.parent]
			}
			executes[idx] = ok
			if ok {
				for _, pend := range fr.pending {
					addValue(fr.root, pend.name, pend.value, pend.named)
				}
			}
		}
	}
	return ids, globals
}

// stringSpans returns [start,end) spans of string and
// block-string literals in a GraphQL fragment.
func stringSpans(s string) [][2]int {
	spans := [][2]int{}
	for i := 0; i < len(s); i++ {
		if s[i] != '"' {
			continue
		}
		if strings.HasPrefix(s[i:], `\"\"\"`) {
			end := strings.Index(s[i+3:], `\"\"\"`)
			if end < 0 {
				return append(spans, [2]int{i, len(s)})
			}
			spans = append(spans, [2]int{i, i + 3 + end + 3})
			i += 3 + end + 2
			continue
		}
		j := i + 1
		for j < len(s) {
			if s[j] == '\\' {
				j += 2
				continue
			}
			if s[j] == '"' {
				break
			}
			j++
		}
		if j >= len(s) {
			return append(spans, [2]int{i, len(s)})
		}
		spans = append(spans, [2]int{i, j + 1})
		i = j
	}
	return spans
}

var sensitiveNames = map[string]bool{
	"password": true, "passwordhash": true, "passwd": true,
	"token": true, "accesstoken": true, "refreshtoken": true,
	"resettoken": true, "secret": true, "apikey": true,
	"privatekey": true, "ssn": true, "creditcard": true,
	"cardnumber": true, "otp": true, "totpsecret": true,
	"sessiontoken": true, "authkey": true,
	// 2026-12-19 sync with exposure/fieldvis vocabulary.
	"totp": true, "mnemonic": true, "seedphrase": true,
	"accesskey": true, "apisecret": true, "clientsecret": true,
	"idtoken": true, "csrftoken": true, "passphrase": true,
	"passcode": true, "sessionid": true, "authorization": true,
	"credential": true, "credentials": true, "authtoken": true,
	"bearertoken": true, "sessionkey": true, "encryptionkey": true,
	"signingkey": true, "pincode": true, "pin": true, "cvv": true,
}

func sensitiveSelected(selected []string) []string {
	out := []string{}
	for _, field := range selected {
		normalised := perfReplacer1.Replace(strings.ToLower(field))
		// Compound names (review 2026-12-27):
		// hashedPassword, mfaSecret, jwt etc.
		compound := false
		if normalised == "secretary" || normalised == "tokencount" ||
			normalised == "tokenizer" || normalised == "passwordless" {
			compound = false
		} else {
			for _, hint := range []string{"password", "secret", "token", "passwd", "passphrase", "apikey", "privatekey", "jwt", "otp", "credential"} {
				if strings.Contains(normalised, hint) {
					compound = true
					break
				}
			}
		}
		if sensitiveNames[normalised] || compound {
			out = append(out, field)
		}
	}
	sort.Strings(out)
	return out
}

var uuidLikeRe = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func uuidLike(v string) bool { return uuidLikeRe.MatchString(v) }

type rootField struct {
	field      string
	key        string // response key: alias when aliased
	directives []directiveUse
	args       string // normalised argument text, merge identity
	conflict   bool   // response key reused for a different field/args
}

// directiveUse is one @skip/@include occurrence with
// its if: condition (literal or $variable), recorded
// so a skipped root/spread is never judged executed
// (2026-12-26).
type directiveUse struct {
	name      string
	condVar   string
	cond      bool
	condKnown bool
}

type envelope struct {
	Query         string         `json:"query"`
	OperationName string         `json:"operationName"`
	Variables     map[string]any `json:"variables"`
	Ext           map[string]any `json:"extensions"`
}

func anyGraphQL(batch []envelope) bool {
	for _, e := range batch {
		if e.Query != "" || e.Ext != nil {
			return true
		}
	}
	return false
}

// rootSubtree returns the data subtree bound to one
// root response key. A sole root whose key is absent
// but which is the lone data key binds to that subtree
// (the alias-fallback shape judgeRoot already accepts);
// multi-root documents never borrow a sibling subtree.
func rootSubtree(response any, root string, sole bool) any {
	obj, ok := response.(map[string]any)
	if !ok {
		return nil
	}
	data, ok := obj["data"].(map[string]any)
	if !ok {
		return nil
	}
	if v, present := data[root]; present {
		return v
	}
	if sole && len(data) == 1 {
		for _, v := range data {
			return v
		}
	}
	return nil
}

// dataHasFieldIn reports whether field appears as a key
// with a real leaf value anywhere in the subtree: an
// empty string / false / null password is not a served
// secret (2026-12-26).
func dataHasFieldIn(subtree any, field string) bool {
	var walk func(v any) bool
	walk = func(v any) bool {
		switch t := v.(type) {
		case map[string]any:
			for k, val := range t {
				if k == field && hasRealLeaf(val) || walk(val) {
					return true
				}
			}
		case []any:
			for _, item := range t {
				if walk(item) {
					return true
				}
			}
		}
		return false
	}
	return walk(subtree)
}

var numericIDRe = regexp.MustCompile(`^[+-]?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)

// canonicalNumericID renders an integer-valued numeric
// ID canonically ("042", "+42", "42.0", "4.2e1" -> "42")
// with exact rational arithmetic, so distinct large IDs
// never collide and fractional IDs never merge with
// integers. Absurd exponents/lengths are refused rather
// than expanded.
func canonicalNumericID(value string) (string, bool) {
	if len(value) > 100 || !numericIDRe.MatchString(value) {
		return "", false
	}
	if i := strings.IndexAny(value, "eE"); i >= 0 {
		exp, err := strconv.Atoi(value[i+1:])
		if err != nil || exp > 1000 || exp < -1000 {
			return "", false
		}
	}
	rat, ok := new(big.Rat).SetString(value)
	if !ok || !rat.IsInt() {
		return "", false
	}
	return rat.Num().String(), true
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("_", "", "-", "")
