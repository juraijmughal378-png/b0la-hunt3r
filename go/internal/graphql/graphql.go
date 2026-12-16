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
	"encoding/json"
	"fmt"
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
		return fmt.Sprintf("%s: %d object-ID value(s) served to multiple identities (%s) — shared/public objects look identical, so this is a Week 3/4 probe target, not a finding; fix if confirmed: enforce ownership inside the resolver/data layer for every root field, not only the REST handler",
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
	identity  string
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
			key := op.typ + "\x00" + op.rootField + "\x00" + op.endpoint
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
		return entries[i].Endpoint < entries[j].Endpoint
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
	e := Entry{Operation: ops[0].typ, RootField: ops[0].rootField, Endpoint: ops[0].endpoint}
	identities := map[string]bool{}
	servedTo := map[string]bool{}
	idNames := map[string]bool{}
	sensitive := map[string]bool{}
	// ID value -> identities it was served to.
	servedIDs := map[string]map[string]bool{}
	globalTypes := map[string]bool{}
	globalKeys := map[string]bool{}
	servedGlobals := map[string]map[string]bool{}    // global key -> identities
	servedLocalTypes := map[string]map[string]bool{} // local ID -> types served
	for _, op := range ops {
		e.Hits++
		identities[op.identity] = true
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
			idNames[name] = true
		}
		switch op.outcome {
		case "served":
			e.Served++
			servedTo[op.identity] = true
			for _, g := range op.globals {
				if servedGlobals[g.Key()] == nil {
					servedGlobals[g.Key()] = map[string]bool{}
				}
				servedGlobals[g.Key()][op.identity] = true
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
					}
					if servedIDs[k] == nil {
						servedIDs[k] = map[string]bool{}
					}
					servedIDs[k][op.identity] = true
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
	case e.NodeField && e.GlobalIDValues > 0 && e.Served > 0:
		e.Verdict = VerdictNodeGlobalIDServed
	case e.GlobalIDValues > 0 && e.Served > 0:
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
	decode := func(data string, v any) error {
		dec := json.NewDecoder(strings.NewReader(data))
		dec.UseNumber()
		return dec.Decode(v)
	}
	var envelopes []envelope
	var responses []any
	body := strings.TrimSpace(ex.RequestBody)
	if body != "" {
		var single envelope
		var batch []envelope
		if err := decode(body, &batch); err == nil && len(batch) > 0 && anyGraphQL(batch) {
			envelopes = batch
			var respBatch []any
			if err := decode(ex.ResponseBody, &respBatch); err == nil {
				responses = respBatch
			}
		} else if err := decode(body, &single); err == nil && (single.Query != "" || single.Ext != nil) {
			envelopes = []envelope{single}
		}
	}
	if len(envelopes) == 0 {
		if u, err := url.Parse(ex.URL); err == nil {
			q := u.Query()
			query := q.Get("query")
			if query != "" || q.Get("extensions") != "" {
				env := envelope{Query: query, OperationName: q.Get("operationName")}
				if raw := q.Get("variables"); raw != "" {
					_ = decode(raw, &env.Variables)
				}
				if raw := q.Get("extensions"); raw != "" {
					_ = decode(raw, &env.Ext)
				}
				envelopes = []envelope{env}
			}
		}
	}
	if len(envelopes) == 0 {
		return nil
	}
	var singleResponse any
	_ = decode(ex.ResponseBody, &singleResponse)

	ops := []operation{}
	for i, env := range envelopes {
		response := singleResponse
		if i < len(responses) {
			response = responses[i]
		}
		if strings.TrimSpace(env.Query) == "" {
			if env.Ext == nil {
				continue // not a GraphQL operation
			}
			ops = append(ops, operation{
				typ: "persisted", rootField: "(persisted-query)",
				endpoint: endpoint, identity: ex.IdentityLabel,
				ids: map[string][]string{}, outcome: "inconclusive",
			})
			continue
		}
		typ, roots, selected := parseDocumentNamed(env.Query, env.OperationName)
		if typ == "" || len(roots) == 0 {
			continue
		}
		varIDs := map[string][]string{}
		collectIDVariables(env.Variables, varIDs)
		// Global IDs are harvested by VALUE, not variable
		// name: a global ID in variables.cursor/ref/key is
		// the audit gap this closes. The value joins the
		// ID set under its variable name so cross-identity
		// serving is judged exactly like a named ID.
		var varGlobals []globalid.GlobalID
		for _, ref := range globalid.CollectFromVariables(env.Variables) {
			if !ref.IsGlobal {
				continue
			}
			varGlobals = append(varGlobals, ref.Global)
			found := false
			for _, v := range varIDs[ref.Variable] {
				if v == ref.Value {
					found = true
				}
			}
			if !found {
				varIDs[ref.Variable] = append(varIDs[ref.Variable], ref.Value)
			}
		}
		inlineByRoot := inlineIDArgumentsByRoot(env.Query)
		inlineGlobalsByField := map[string][]globalid.GlobalID{}
		for _, ref := range globalid.ScanQuery(env.Query) {
			if ref.IsGlobal && ref.Value != "" {
				inlineGlobalsByField[ref.Field] = append(inlineGlobalsByField[ref.Field], ref.Global)
			}
		}
		sensitive := sensitiveSelected(selected)
		// Sensitive verdict requires presence in data.
		present := []string{}
		for _, f := range sensitive {
			if dataHasField(response, f) {
				present = append(present, f)
			}
		}
		for _, root := range roots {
			ids := map[string][]string{}
			for name, values := range varIDs {
				ids[name] = append([]string{}, values...)
			}
			for name, value := range inlineByRoot[root.field] {
				if _, ok := ids[name]; !ok {
					ids[name] = []string{value}
				}
			}
			globals := dedupeGlobals(append(
				append([]globalid.GlobalID{}, varGlobals...),
				inlineGlobalsByField[root.field]...))
			ops = append(ops, operation{
				typ: typ, rootField: root.field, endpoint: endpoint,
				identity: ex.IdentityLabel, ids: ids,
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

func endpointPath(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Path != "" {
		return u.Path
	}
	return raw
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
	data, hasData := obj["data"].(map[string]any)
	if hasData {
		// root is the response key (alias when aliased).
		// Sibling data never serves an absent root.
		if value, present := data[root]; present && value != nil {
			return "served"
		}
		// Single-root document, single data key under a
		// different name: an alias the reader could not
		// attribute. Multi-root documents never fall
		// back — sibling data must not serve an absent
		// root.
		if aliasFallback && len(data) == 1 {
			for _, value := range data {
				if value != nil {
					return "served"
				}
			}
		}
	}
	if errs, hasErrors := obj["errors"].([]any); hasErrors && len(errs) > 0 {
		return "refused"
	}
	return "inconclusive"
}

var (
	commentRe   = regexp.MustCompile(`#[^\n]*`)
	stringRe    = regexp.MustCompile(`"""[\s\S]*?"""|"(?:\\.|[^"\\])*"`)
	identRe     = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
	operationRe = regexp.MustCompile(`^\s*(query|mutation|subscription)\b`)
)

// parseDocument returns operation type, root fields and all
// selected field names. It is a deliberately small reader,
// not a GraphQL parser: strings and comments are stripped,
// then identifiers are walked with brace depth. Variable
// definitions ($name: Type) and directives (@name) are not
// fields; fragment spreads (...Name) are not fields either.
func parseDocument(query string) (string, []string, []string) {
	typ, roots, selected := parseDocumentNamed(query, "")
	names := []string{}
	for _, r := range roots {
		names = append(names, r.field)
	}
	return typ, names, selected
}

var (
	opDefRe   = regexp.MustCompile(`\b(query|mutation|subscription)\b\s*([A-Za-z_][A-Za-z0-9_]*)?`)
	fragDefRe = regexp.MustCompile(`\bfragment\s+[A-Za-z_][A-Za-z0-9_]*\s+on\s+[A-Za-z_][A-Za-z0-9_]*`)
)

// parseDocumentNamed selects the named operation (or the
// first), wherever it sits in the document — fragment
// definitions may precede it and several operations may
// share one document. Selected fields include fragment
// definition bodies.
func parseDocumentNamed(query, opName string) (string, []rootField, []string) {
	clean := commentRe.ReplaceAllString(stringRe.ReplaceAllString(query, `""`), " ")
	type def struct {
		typ, name, body string
	}
	defs := []def{}
	for _, m := range opDefRe.FindAllStringSubmatchIndex(clean, -1) {
		rest := clean[m[1]:]
		open := strings.Index(rest, "{")
		if open < 0 {
			continue
		}
		name := ""
		if m[4] >= 0 {
			name = clean[m[4]:m[5]]
		}
		defs = append(defs, def{clean[m[2]:m[3]], name, rest[open:]})
	}
	if len(defs) == 0 {
		if strings.HasPrefix(strings.TrimSpace(clean), "{") {
			defs = append(defs, def{"query", "", clean[strings.Index(clean, "{"):]})
		} else {
			return "", nil, nil
		}
	}
	chosen := defs[0]
	for _, d := range defs {
		if opName != "" && d.name == opName {
			chosen = d
			break
		}
	}
	roots, selected := walkSelection(chosen.body)
	// Fragment definition fields count as selected.
	seen := map[string]bool{}
	for _, f := range selected {
		seen[f] = true
	}
	for _, m := range fragDefRe.FindAllStringIndex(clean, -1) {
		rest := clean[m[1]:]
		open := strings.Index(rest, "{")
		if open < 0 {
			continue
		}
		_, fragSel := walkSelection(rest[open:])
		for _, f := range fragSel {
			if !seen[f] {
				seen[f] = true
				selected = append(selected, f)
			}
		}
	}
	if len(roots) == 0 {
		return "", nil, nil
	}
	return chosen.typ, roots, selected
}

// walkSelection walks one selection set returning root
// fields (with response keys) and all selected names.
func walkSelection(body string) ([]rootField, []string) {
	roots := []rootField{}
	seenRoot := map[string]bool{}
	selected := []string{}
	seenSel := map[string]bool{}
	depth := 0
	i := 0
	for i < len(body) {
		c := body[i]
		switch {
		case c == '{':
			depth++
			i++
		case c == '}':
			depth--
			i++
			if depth == 0 {
				return roots, selected
			}
		case c == '(':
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
		case c == '@' || c == '$':
			i++
			if loc := identRe.FindStringIndex(body[i:]); loc != nil && loc[0] == 0 {
				i += loc[1]
			}
		case c == '.':
			for i < len(body) && body[i] == '.' {
				i++
			}
			if loc := identRe.FindStringIndex(body[i:]); loc != nil && loc[0] == 0 {
				i += loc[1]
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
			if name == "on" {
				if loc2 := identRe.FindStringIndex(strings.TrimLeft(body[i:], " \t\r\n")); loc2 != nil {
					i += len(body[i:]) - len(strings.TrimLeft(body[i:], " \t\r\n")) + loc2[1]
				}
				continue
			}
			if !seenSel[name] {
				seenSel[name] = true
				selected = append(selected, name)
			}
			if depth == 1 && !seenRoot[key] {
				seenRoot[key] = true
				roots = append(roots, rootField{field: name, key: key})
			}
		default:
			i++
		}
	}
	return roots, selected
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// idNameRe requires a real boundary before Id/ID/Uuid:
// "valid", "grid", "paid", "android" are not ID names.
var idNameRe = regexp.MustCompile(`(^id$|_id$|[a-z0-9]Id$|_ID$|[a-z]ID$|^uuid$|_uuid$|[a-z]Uuid$|UUID$|^guid$|_guid$|[a-z]Guid$|GUID$)`)

var idListNameRe = regexp.MustCompile(`(^ids$|_ids$|[a-z0-9]Ids$|_IDS$|[a-z]IDs$)`)

// collectIDVariables harvests object-ID values from the
// variables object, recursing into nested inputs in
// sorted-key order (deterministic), including ID lists.
// Numbers keep literal form via json.Number.
func collectIDVariables(vars map[string]any, out map[string][]string) {
	names := make([]string, 0, len(vars))
	for name := range vars {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		value := vars[name]
		switch v := value.(type) {
		case map[string]any:
			collectIDVariables(v, out)
		case []any:
			for _, item := range v {
				if nested, ok := item.(map[string]any); ok {
					collectIDVariables(nested, out)
				} else if idListNameRe.MatchString(name) {
					if sv, ok := scalarID(item); ok {
						out[name] = append(out[name], sv)
					}
				}
			}
		default:
			if idNameRe.MatchString(name) {
				if sv, ok := scalarID(value); ok {
					out[name] = append(out[name], sv)
				}
			}
		}
	}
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

var inlineIDRe = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:"([^"]+)"|(-?[0-9]+))`)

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

// inlineIDArgumentsByRoot harvests inline ID arguments
// attributed to the root field whose argument list holds
// them: user(id:"1") post(id:"2") keeps each ID with its
// own root.
func inlineIDArgumentsByRoot(query string) map[string]map[string]string {
	clean := stripComments(query)
	out := map[string]map[string]string{}
	// Find field(argument-list) occurrences at any depth;
	// attribution to the nearest enclosing root is
	// approximated by the field itself for root fields,
	// which is where ID arguments live in practice.
	fieldArgsRe := regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*\(([^()]*)\)`)
	for _, m := range fieldArgsRe.FindAllStringSubmatch(clean, -1) {
		field, args := m[1], m[2]
		for _, a := range inlineIDRe.FindAllStringSubmatch(args, -1) {
			if !idNameRe.MatchString(a[1]) {
				continue
			}
			value := a[2]
			if value == "" {
				value = a[3]
			}
			if value == "" {
				continue
			}
			if out[field] == nil {
				out[field] = map[string]string{}
			}
			if _, ok := out[field][a[1]]; !ok {
				out[field][a[1]] = value
			}
		}
	}
	return out
}

var sensitiveNames = map[string]bool{
	"password": true, "passwordhash": true, "passwd": true,
	"token": true, "accesstoken": true, "refreshtoken": true,
	"resettoken": true, "secret": true, "apikey": true,
	"privatekey": true, "ssn": true, "creditcard": true,
	"cardnumber": true, "otp": true, "totpsecret": true,
	"sessiontoken": true, "authkey": true,
}

func sensitiveSelected(selected []string) []string {
	out := []string{}
	for _, field := range selected {
		normalised := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(field))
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
				if k == field || walk(val) {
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
