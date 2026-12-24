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

// Detail explains the verdict and carries the fix an
// operator would apply if the oracle later confirms it.
func (e Entry) Detail() string {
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
			globalKeys[g.Key()] = true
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
				servedGlobalKeys[g.Key()] = true
				if op.identityK != "" {
					if servedGlobals[g.Key()] == nil {
						servedGlobals[g.Key()] = map[string]bool{}
					}
					servedGlobals[g.Key()][op.identityK] = true
				}
				local := g.LocalID
				if g.Kind == globalid.LocalUUID {
					local = strings.ToLower(local)
				}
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
					// does not change identity.
					k := value
					if uuidLike(value) {
						k = strings.ToLower(value)
					} else if canon, ok := canonicalNumericID(value); ok {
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
			q := u.Query()
			query := q.Get("query")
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
		if strings.TrimSpace(env.Query) == "" {
			// Only a persistedQuery extension is a
			// persisted query; tracing/other extensions
			// are not an operation.
			if _, ok := env.Ext["persistedQuery"]; !ok {
				continue
			}
			ops = append(ops, operation{
				typ: "persisted", rootField: "(persisted-query)",
				endpoint: endpoint, origin: origin,
				identity: displayID, identityK: keyID,
				ids: map[string][]string{}, outcome: "inconclusive",
			})
			continue
		}
		typ, roots, selected, aliases, rootVars, segments := parseDocumentSegments(env.Query, env.OperationName)
		if typ == "" || len(roots) == 0 {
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
			for _, v := range values {
				// A default global ID counts whatever the
				// variable is named, exactly like an
				// explicit variable value (lane N).
				g, isGlobal := globalid.Decode(v)
				if idNameRe.MatchString(name) || idListNameRe.MatchString(name) || isGlobal {
					varIDs = append(varIDs, idRef{leaf: name, top: name, value: v})
				}
				if isGlobal {
					defaultGlobals = append(defaultGlobals, defaultGlobal{name, g})
				}
			}
		}
		attributed := func(top string, root rootField) bool {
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
		// Inline IDs are harvested only from the chosen
		// operation and the fragments it spreads, keyed by
		// root response key: an unselected operation, an
		// unspread fragment, or a same-field sibling alias
		// must not lend its ID to a served root (lane N:
		// each fabricated a cross-identity serve).
		inlineIDs, inlineGlobals := harvestInlineIDs(segments)
		sensitive := sensitiveSelected(selected)
		// Sensitive verdict requires presence in data,
		// under the field name or its response alias,
		// with a non-null value.
		present := []string{}
		for _, f := range sensitive {
			if dataHasField(response, f) {
				present = append(present, f)
				continue
			}
			for _, alias := range aliases[f] {
				if dataHasField(response, alias) {
					present = append(present, f)
					break
				}
			}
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
				sensitive: present,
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
	if q, ok := obj["query"].(string); ok {
		env.Query = q
	}
	if name, ok := obj["operationName"].(string); ok {
		env.OperationName = name
	}
	switch vars := obj["variables"].(type) {
	case map[string]any:
		env.Variables = vars
	case string:
		if decoded, ok := decodeExact(vars); ok {
			if m, ok := decoded.(map[string]any); ok {
				env.Variables = m
			}
		}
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
		if !seen[g.Key()] {
			seen[g.Key()] = true
			out = append(out, g)
		}
	}
	return out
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
	label = strings.Map(func(r rune) rune {
		switch {
		case r < 0x20 || r == 0x7f:
			return ' '
		case isFormatRune(r):
			return -1
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		}
		if folded, ok := lookalikeFold[r]; ok {
			return folded
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return strings.ToLower(fields[0])
	}
	return ""
}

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

var varDefaultRe = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:\[[^\]]*\]!?|[A-Za-z_][A-Za-z0-9_]*!?)\s*=\s*("(?:\\.|[^"\\])*"|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|\[[^\]]*\])`)

// variableDefaults harvests ID-shaped variable default
// values from the chosen operation's variable
// definitions: query($id: ID = "42") sends 42 when no
// variables override it.
func variableDefaults(query, opName string) map[string][]string {
	// Masked text aligns byte-for-byte with the original,
	// so structure is read from the mask and values from
	// the original at the same offsets.
	masked := maskStringsAndComments(query)
	header := query
	// Restrict to the chosen operation definition header
	// when several operations share the document.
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
			return nil
		}
		header = query[m[0] : m[1]+open]
		break
	}
	out := map[string][]string{}
	for _, m := range varDefaultRe.FindAllStringSubmatch(header, -1) {
		name, raw := m[1], m[2]
		if strings.HasPrefix(raw, "[") {
			for _, v := range inlineStringRe.FindAllStringSubmatch(raw, -1) {
				value := v[0]
				if strings.HasPrefix(value, `"`) {
					value = unquoteGraphQLString(v[1])
				}
				if value != "" {
					out[name] = append(out[name], value)
				}
			}
			continue
		}
		if strings.HasPrefix(raw, `"`) && len(raw) >= 2 {
			raw = unquoteGraphQLString(raw[1 : len(raw)-1])
		}
		out[name] = append(out[name], raw)
	}
	return out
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
	if status < 200 || status >= 300 {
		return "inconclusive"
	}
	obj, ok := response.(map[string]any)
	if !ok {
		return "inconclusive"
	}
	errs, hasErrors := obj["errors"].([]any)
	hasErrors = hasErrors && len(errs) > 0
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
	typ, roots, selected, aliases, rootVars, _ := parseDocumentSegments(query, opName)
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
func parseDocumentSegments(query, opName string) (string, []rootField, []string, map[string][]string, map[string]map[string]bool, []docSegment) {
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
			return "", nil, nil, nil, nil, nil
		}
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
			return "", nil, nil, nil, nil, nil
		}
	}
	segments := []docSegment{{
		masked: masked[chosen.start:chosen.end],
		orig:   query[chosen.start:chosen.end],
		atRoot: true,
	}}
	roots, selected, aliases, spreads, rootVars := walkSelection(segments[0].masked)
	// Only fragments actually spread (transitively) from
	// the chosen operation count as selected; a root-level
	// spread contributes its root fields. An unspread
	// fragment definition selects nothing.
	type fragDef struct{ start, end int }
	fragDefs := map[string]fragDef{}
	for _, m := range fragDefRe.FindAllStringSubmatchIndex(masked, -1) {
		if braceDepth(masked[:m[0]]) != 0 {
			continue
		}
		open := selectionBrace(masked[m[1]:])
		if open < 0 {
			continue
		}
		start, end := span(m[1] + open)
		fragDefs[masked[m[2]:m[3]]] = fragDef{start, end}
	}
	seen := map[string]bool{}
	for _, f := range selected {
		seen[f] = true
	}
	seenRoot := map[string]bool{}
	for _, r := range roots {
		seenRoot[r.key] = true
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
		fragRoots, fragSel, fragAliases, fragSpreads, fragRootVars := walkSelection(seg.masked)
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
				if !seenRoot[r.key] {
					seenRoot[r.key] = true
					roots = append(roots, r)
				}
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
		return "", nil, nil, nil, nil, nil
	}
	return chosen.typ, roots, selected, aliases, rootVars, segments
}

// maskStringsAndComments blanks string, block-string and
// comment contents to spaces, preserving length and
// newlines: the mask aligns byte-for-byte with the
// original document.
func maskStringsAndComments(query string) string {
	b := []byte(query)
	blank := func(i int) {
		if b[i] != '\n' {
			b[i] = ' '
		}
	}
	for i := 0; i < len(b); i++ {
		switch {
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
	name    string
	depth   int    // selection depth at the spread (1 = root)
	rootKey string // enclosing root response key when nested
}

var varUseRe = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)`)

// walkSelection walks one selection set returning root
// fields (with response keys), all selected names,
// aliases, fragment spreads, and the variables used in
// each root's subtree (root response key -> variable
// names, wave 18B). Inline fragments (... on Type,
// ... @directive, or bare ... — all valid GraphQL)
// contribute fields at the depth they appear, so a root
// field reached only through one is still a root field.
func walkSelection(body string) ([]rootField, []string, map[string][]string, []spreadRef, map[string]map[string]bool) {
	roots := []rootField{}
	seenRoot := map[string]bool{}
	selected := []string{}
	seenSel := map[string]bool{}
	aliases := map[string][]string{}
	spreads := []spreadRef{}
	rootVars := map[string]map[string]bool{}
	currentRoot := ""
	noteVars := func(text string) {
		if currentRoot == "" {
			return
		}
		for _, m := range varUseRe.FindAllStringSubmatch(text, -1) {
			if rootVars[currentRoot] == nil {
				rootVars[currentRoot] = map[string]bool{}
			}
			rootVars[currentRoot][m[1]] = true
		}
	}
	// Brace stack: true = counted selection brace,
	// false = inline-fragment brace (same depth).
	var stack []bool
	depth := 0
	pendingInline := false
	i := 0
	for i < len(body) {
		c := body[i]
		switch {
		case c == '{':
			if pendingInline {
				stack = append(stack, false)
				pendingInline = false
			} else {
				stack = append(stack, true)
				depth++
			}
			i++
		case c == '}':
			if len(stack) > 0 {
				if stack[len(stack)-1] {
					depth--
				}
				stack = stack[:len(stack)-1]
			}
			i++
			if depth == 0 && len(stack) == 0 {
				return roots, selected, aliases, spreads, rootVars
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
		case c == '@' || c == '$':
			i++
			if loc := identRe.FindStringIndex(body[i:]); loc != nil && loc[0] == 0 {
				i += loc[1]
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
				spreads = append(spreads, spreadRef{name: name, depth: depth, rootKey: currentRoot})
				if depth == 1 {
					currentRoot = ""
				}
			}
		case isIdentStart(c):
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
				if !seenRoot[key] {
					seenRoot[key] = true
					roots = append(roots, rootField{field: name, key: key})
				}
			}
		default:
			i++
		}
	}
	return roots, selected, aliases, spreads, rootVars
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
	if depth <= 0 {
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
	if depth <= 0 {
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

var inlineIDRe = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:"((?:\\.|[^"\\])+)"|(-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?))`)
var inlineIDListRe = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*:\s*\[([^\]]*)\]`)
var inlineStringRe = regexp.MustCompile(`"((?:\\.|[^"\\])*)"|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?`)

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
func harvestInlineIDs(segments []docSegment) (map[string]map[string][]string, map[string][]globalid.GlobalID) {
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
		if g, ok := globalid.Decode(value); ok {
			addID(root, name, value)
			globals[root] = append(globals[root], g)
		}
	}
	harvestArgs := func(root, args string) {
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
				value := v[0]
				if strings.HasPrefix(value, `"`) {
					value = unquoteGraphQLString(v[1])
				}
				addValue(root, name, value, named)
			}
		}
		for _, a := range inlineIDRe.FindAllStringSubmatchIndex(args, -1) {
			name := args[a[2]:a[3]]
			if insideString(a[0]) {
				continue
			}
			value := ""
			if a[4] >= 0 {
				value = unquoteGraphQLString(args[a[4]:a[5]])
			} else if a[6] >= 0 {
				value = args[a[6]:a[7]]
			}
			addValue(root, name, value, idNameRe.MatchString(name))
		}
	}
	for _, seg := range segments {
		body, orig := seg.masked, seg.orig
		currentRoot := seg.rootKey
		var stack []bool
		depth := 0
		pendingInline := false
		pendingDirective := false
		i := 0
		for i < len(body) {
			c := body[i]
			switch {
			case c == '{':
				pendingDirective = false
				if pendingInline {
					stack = append(stack, false)
					pendingInline = false
				} else {
					stack = append(stack, true)
					depth++
				}
				i++
			case c == '}':
				pendingDirective = false
				if len(stack) > 0 {
					if stack[len(stack)-1] {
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
				if pendingDirective {
					pendingDirective = false
				} else if i-start >= 2 {
					harvestArgs(currentRoot, orig[start+1:i-1])
				}
			case c == '@':
				pendingDirective = true
				i++
				if loc := identRe.FindStringIndex(body[i:]); loc != nil && loc[0] == 0 {
					i += loc[1]
				}
			case c == '$':
				i++
				if loc := identRe.FindStringIndex(body[i:]); loc != nil && loc[0] == 0 {
					i += loc[1]
				}
			case c == '.':
				pendingDirective = false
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
				} else if seg.atRoot && depth == 1 {
					// The spread's own segment carries its
					// roots; nothing here owns later args
					// until the next root field.
					currentRoot = ""
				}
			case isIdentStart(c):
				pendingDirective = false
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
			default:
				i++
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
		if sensitiveNames[normalised] {
			out = append(out, field)
		}
	}
	sort.Strings(out)
	return out
}

var uuidLikeRe = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func uuidLike(v string) bool { return uuidLikeRe.MatchString(v) }

type rootField struct {
	field string
	key   string // response key: alias when aliased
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

// dataHasField reports whether field appears as a key
// anywhere in the response data.
func dataHasField(response any, field string) bool {
	obj, ok := response.(map[string]any)
	if !ok {
		return false
	}
	var walk func(v any) bool
	walk = func(v any) bool {
		switch t := v.(type) {
		case map[string]any:
			for k, val := range t {
				if k == field && val != nil || walk(val) {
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
	return walk(obj["data"])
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
