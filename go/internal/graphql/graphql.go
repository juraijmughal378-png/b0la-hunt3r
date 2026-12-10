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

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts, loudest first.
const (
	VerdictCrossIDServed       = "cross_id_served"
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
}

// Detail explains the verdict and carries the fix an
// operator would apply if the oracle later confirms it.
func (e Entry) Detail() string {
	subject := e.Operation + " " + e.RootField
	switch e.Verdict {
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
	ids       map[string]string // variable name -> value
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
	case VerdictCrossIDServed:
		return 0
	case VerdictIntrospectionServed:
		return 1
	case VerdictSensitiveServed:
		return 2
	case VerdictMutationMulti:
		return 3
	case VerdictServed:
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
	for _, op := range ops {
		e.Hits++
		identities[op.identity] = true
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
			for _, f := range op.sensitive {
				sensitive[f] = true
			}
			for name, value := range op.ids {
				k := name + "=" + value
				if servedIDs[k] == nil {
					servedIDs[k] = map[string]bool{}
				}
				servedIDs[k][op.identity] = true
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
	e.Identities = sortedKeys(identities)
	e.ServedTo = sortedKeys(servedTo)
	e.IDVariables = sortedKeys(idNames)
	e.SensitiveFields = sortedKeys(sensitive)
	switch {
	case e.CrossIDValues > 0:
		e.Verdict = VerdictCrossIDServed
	case e.Introspection && e.Served > 0:
		e.Verdict = VerdictIntrospectionServed
	case len(e.SensitiveFields) > 0:
		e.Verdict = VerdictSensitiveServed
	case e.Operation == "mutation" && len(e.ServedTo) >= 2:
		e.Verdict = VerdictMutationMulti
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
	type envelope struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
		Ext       map[string]any `json:"extensions"`
	}
	var envelopes []envelope
	var responses []any
	body := strings.TrimSpace(ex.RequestBody)
	if body != "" {
		var single envelope
		var batch []envelope
		if err := json.Unmarshal([]byte(body), &batch); err == nil && len(batch) > 0 && (batch[0].Query != "" || batch[0].Ext != nil) {
			envelopes = batch
			var respBatch []any
			if err := json.Unmarshal([]byte(ex.ResponseBody), &respBatch); err == nil {
				responses = respBatch
			}
		} else if err := json.Unmarshal([]byte(body), &single); err == nil && (single.Query != "" || single.Ext != nil) {
			envelopes = []envelope{single}
		}
	}
	if len(envelopes) == 0 {
		if u, err := url.Parse(ex.URL); err == nil {
			q := u.Query()
			if query := q.Get("query"); query != "" {
				env := envelope{Query: query}
				if raw := q.Get("variables"); raw != "" {
					_ = json.Unmarshal([]byte(raw), &env.Variables)
				}
				envelopes = []envelope{env}
			}
		}
	}
	if len(envelopes) == 0 {
		return nil
	}
	var singleResponse any
	_ = json.Unmarshal([]byte(ex.ResponseBody), &singleResponse)

	ops := []operation{}
	for i, env := range envelopes {
		response := singleResponse
		if i < len(responses) {
			response = responses[i]
		}
		if strings.TrimSpace(env.Query) == "" {
			ops = append(ops, operation{
				typ: "persisted", rootField: "(persisted-query)",
				endpoint: endpoint, identity: ex.IdentityLabel,
				ids: map[string]string{}, outcome: "inconclusive",
			})
			continue
		}
		typ, roots, selected := parseDocument(env.Query)
		if typ == "" || len(roots) == 0 {
			continue
		}
		ids := map[string]string{}
		collectIDVariables(env.Variables, ids)
		for name, value := range inlineIDArguments(env.Query) {
			if _, ok := ids[name]; !ok {
				ids[name] = value
			}
		}
		sensitive := sensitiveSelected(selected)
		for _, root := range roots {
			ops = append(ops, operation{
				typ: typ, rootField: root, endpoint: endpoint,
				identity: ex.IdentityLabel, ids: ids,
				sensitive: sensitive,
				introspec: root == "__schema" || root == "__type",
				outcome:   judge(ex.Status, response, root),
			})
		}
	}
	return ops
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
		if value, present := data[root]; present && value != nil {
			return "served"
		}
		// Aliased root fields land under the alias; any
		// non-null data value with no errors is a serve.
		if _, hasErrors := obj["errors"]; !hasErrors {
			for _, value := range data {
				if value != nil {
					return "served"
				}
			}
		}
	}
	if _, hasErrors := obj["errors"]; hasErrors {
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
	clean := stringRe.ReplaceAllString(commentRe.ReplaceAllString(query, " "), `""`)
	typ := ""
	rest := clean
	if m := operationRe.FindStringSubmatch(clean); m != nil {
		typ = m[1]
		rest = clean[strings.Index(clean, m[1])+len(m[1]):]
	} else if strings.HasPrefix(strings.TrimSpace(clean), "{") {
		typ = "query"
	} else {
		return "", nil, nil
	}
	// Skip operation name and variable definitions up to
	// the selection set.
	open := strings.Index(rest, "{")
	if open < 0 {
		return "", nil, nil
	}
	body := rest[open:]
	roots := []string{}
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
				return typ, roots, selected
			}
		case c == '(':
			// Argument list: skip balanced parens so
			// argument names are not read as fields.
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
				i += loc[1] // fragment spread name
			}
		case isIdentStart(c):
			loc := identRe.FindStringIndex(body[i:])
			name := body[i : i+loc[1]]
			i += loc[1]
			// Alias: name followed by ':' — the real
			// field is the next identifier.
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
			if name == "on" { // inline fragment type condition
				if loc2 := identRe.FindStringIndex(strings.TrimLeft(body[i:], " \t\r\n")); loc2 != nil {
					i += len(body[i:]) - len(strings.TrimLeft(body[i:], " \t\r\n")) + loc2[1]
				}
				continue
			}
			if !seenSel[name] {
				seenSel[name] = true
				selected = append(selected, name)
			}
			if depth == 1 && !seenRoot[name] {
				seenRoot[name] = true
				roots = append(roots, name)
			}
		default:
			i++
		}
	}
	return typ, roots, selected
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

var idNameRe = regexp.MustCompile(`(?i)(^id$|_id$|Id$|ID$|uuid$|guid$)`)

// collectIDVariables harvests scalar object-ID values from
// the variables object, recursing into nested inputs.
func collectIDVariables(vars map[string]any, out map[string]string) {
	for name, value := range vars {
		switch v := value.(type) {
		case map[string]any:
			collectIDVariables(v, out)
		case []any:
			for _, item := range v {
				if nested, ok := item.(map[string]any); ok {
					collectIDVariables(nested, out)
				}
			}
		case string:
			if idNameRe.MatchString(name) && v != "" {
				out[name] = v
			}
		case float64:
			if idNameRe.MatchString(name) {
				out[name] = strconv.FormatFloat(v, 'f', -1, 64)
			}
		}
	}
}

var inlineIDRe = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:"([^"]+)"|([0-9]+))`)

// inlineIDArguments harvests ID arguments written directly
// in the document, e.g. user(id: "42").
func inlineIDArguments(query string) map[string]string {
	out := map[string]string{}
	for _, m := range inlineIDRe.FindAllStringSubmatch(query, -1) {
		if !idNameRe.MatchString(m[1]) {
			continue
		}
		value := m[2]
		if value == "" {
			value = m[3]
		}
		if value != "" {
			out[m[1]] = value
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
