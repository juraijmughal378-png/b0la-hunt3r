// Package paramtype inventories parameter type-juggling
// shapes in recorded traffic: the same parameter accepted
// in more than one type — scalar, array (id[]=1, id[0]=1),
// object (id[$ne]=x, id[name]=x), or JSON string vs number
// vs bool vs array vs object.
//
// Why it matters: type confusion is a classic auth-bypass
// root cause. Loose comparisons (PHP ==, Node coercion),
// query parsers that build objects from bracket syntax
// (qs-style), and NoSQL drivers that honour operator
// objects all turn "the client sent a different type" into
// "the check compared something the attacker controls".
// A parameter observed in two types, both served, means
// the server parses attacker-chosen structure where a
// scalar was expected.
//
// Verdicts:
//   - paramtype_operator_object (loud): a bracket-object
//     parameter whose subkey is a NoSQL-style operator
//     ($ne, $gt, $where, ...) served 2xx — operator
//     smuggling through the query parser.
//   - paramtype_multi_type (loud): one parameter name on
//     one template served in two or more type families
//     (scalar/array/object, or JSON string/number/bool/
//     array/object/null) across the recording. The purely
//     additive pairs scalar+array and json-string+
//     json-array are excluded — a filter accepting one
//     value or many is a common deliberate contract
//     (panel review 2026-12-12); they stay quiet
//     inventory. Families are only compared within one
//     transport (query/form vs JSON body): the same name
//     as a scalar query parameter and a numeric JSON
//     field is two parsers, not type juggling (wave 34).
//     A scalar value that is itself serialized
//     JSON (embedded-json family) counts as its own
//     family: JSON-in-query parsing is a juggling shape.
//   - paramtype_array_param (quiet): array-syntax
//     parameters served, single family — inventory of
//     where structure is accepted.
//   - paramtype_object_param (quiet): object-syntax
//     parameters (non-operator subkeys) served.
//   - paramtype_refused (quiet): type-variant shapes
//     refused 4xx — validation working.
//
// Values are never recorded, only parameter names and type
// families. Signals, not findings: a multi-type parameter
// may be a deliberate API contract; the oracle decides.
package paramtype

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictOperatorObject = "paramtype_operator_object"
	VerdictMultiType      = "paramtype_multi_type"
	VerdictArrayParam     = "paramtype_array_param"
	VerdictObjectParam    = "paramtype_object_param"
	VerdictRefused        = "paramtype_refused"
)

// operatorSubkeys are bracket subkeys that name query
// operators rather than fields.
var operatorSubkeys = map[string]bool{
	"$ne": true, "$gt": true, "$gte": true, "$lt": true,
	"$lte": true, "$regex": true, "$where": true,
	"$exists": true, "$in": true, "$nin": true,
	"$eq": true, "$or": true, "$and": true,
}

// Entry is one aggregated paramtype signal.
type Entry struct {
	Template   string
	Method     string
	Param      string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Families   []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	fams := strings.Join(e.Families, "+")
	switch e.Verdict {
	case VerdictOperatorObject:
		return fmt.Sprintf("%s %s parameter %s carried an operator object (%s) and was served — query-parser operator smuggling shape; %d hit(s), identities %s, statuses %v — signal only: the driver may ignore it; fix if confirmed: reject non-scalar values for scalar parameters and disable bracket-object parsing for auth fields",
			e.Method, e.Template, e.Param, fams, e.Hits, ids, e.Statuses)
	case VerdictMultiType:
		return fmt.Sprintf("%s %s parameter %s was served in multiple type families (%s) — type-juggling surface; %d hit(s), identities %s, statuses %v — signal only: it may be a deliberate contract; fix if not: enforce one declared type per parameter server-side",
			e.Method, e.Template, e.Param, fams, e.Hits, ids, e.Statuses)
	case VerdictArrayParam:
		return fmt.Sprintf("%s %s parameter %s accepts array syntax (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Param, fams, e.Hits, ids, e.Statuses)
	case VerdictObjectParam:
		return fmt.Sprintf("%s %s parameter %s accepts object syntax (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Param, fams, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s parameter %s type-variant shape (%s) was refused; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Param, fams, e.Hits, ids, e.Statuses)
	}
}

// observation is one parameter sighting in one exchange.
type observation struct {
	template string
	method   string
	param    string
	family   string // scalar, array, object, operator, json-string, ...
	identity string
	status   int
	source   string // "query" (query/form) or "json"
}

// Analyze inventories type-juggling shapes, loud first,
// then method, template, param and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	var obs []observation
	for _, ex := range exchanges {
		template := templateOf(ex.URL)
		method := normalizeMethod(ex.Method)
		identity := normalizeLabel(ex.IdentityLabel)
		for _, o := range queryObservations(ex) {
			o.template, o.method, o.source = template, method, "query"
			o.identity, o.status = identity, ex.Status
			obs = append(obs, o)
		}
		for _, o := range jsonObservations(ex) {
			o.template, o.method, o.source = template, method, "json"
			o.identity, o.status = identity, ex.Status
			obs = append(obs, o)
		}
	}

	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		families   map[string]bool
	}
	groups := map[string]*agg{}
	add := func(o observation, verdict string, loud bool) {
		key := strings.Join([]string{o.method, o.template, o.param, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry: Entry{Template: o.template, Method: o.method,
					Param: o.param, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				families:   map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[o.identity] = true
		g.statuses[o.status] = true
		g.families[o.family] = true
	}

	// Multi-type: served observations grouped by parameter
	// within one transport, two or more distinct families.
	// Query/form families and JSON families come from
	// different parsers, so a scalar query parameter beside
	// a numeric JSON field of the same name is not one
	// parameter juggling types (wave 34).
	servedByParam := map[string][]observation{}
	for _, o := range obs {
		if o.status >= 200 && o.status < 300 {
			key := strings.Join([]string{o.method, o.template, o.param, o.source}, "\x00")
			servedByParam[key] = append(servedByParam[key], o)
		}
	}
	multiType := map[string]bool{}
	for key, list := range servedByParam {
		fams := map[string]bool{}
		for _, o := range list {
			fams[o.family] = true
		}
		// Operator sightings get their own louder verdict;
		// they do not also make a multi-type claim.
		delete(fams, "operator")
		if len(fams) == 2 && additivePair(fams) {
			continue
		}
		if len(fams) >= 2 {
			// key carries the source; the quiet-inventory
			// suppression below is per parameter.
			multiType[strings.Join(strings.Split(key, "\x00")[:3], "\x00")] = true
			for _, o := range list {
				if o.family != "operator" {
					add(o, VerdictMultiType, true)
				}
			}
		}
	}

	for _, o := range obs {
		key := strings.Join([]string{o.method, o.template, o.param}, "\x00")
		served := o.status >= 200 && o.status < 300
		refused := o.status >= 400 && o.status < 500
		switch {
		case o.family == "operator" && served:
			add(o, VerdictOperatorObject, true)
		case o.family == "operator" && refused:
			add(o, VerdictRefused, false)
		case (o.family == "array" || o.family == "object") && refused:
			add(o, VerdictRefused, false)
		case o.family == "array" && served && !multiType[key]:
			add(o, VerdictArrayParam, false)
		case o.family == "object" && served && !multiType[key]:
			add(o, VerdictObjectParam, false)
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Families = sortedKeys(g.families)
		out = append(out, g.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Param != out[j].Param {
			return out[i].Param < out[j].Param
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

// queryObservations reads parameter type families from
// the URL query and a form-encoded body.
func queryObservations(ex models.Exchange) []observation {
	var out []observation
	collect := func(values url.Values) {
		for name, vals := range values {
			base, family := classifyName(name)
			if base == "" {
				continue
			}
			base = foldParam(base)
			if family == "scalar" {
				for _, v := range vals {
					if isEmbeddedJSON(v) {
						out = append(out, observation{param: base, family: "embedded-json"})
					}
				}
			}
			out = append(out, observation{param: base, family: family})
		}
	}
	if u, err := url.Parse(ex.URL); err == nil {
		// Some stacks (Java servlet containers) also
		// split pairs on ';', which url.ParseQuery drops.
		if values, err := url.ParseQuery(strings.ReplaceAll(u.RawQuery, ";", "&")); err == nil {
			collect(values)
		}
	}
	formBody := strings.TrimSpace(strings.TrimPrefix(
		strings.TrimSpace(ex.RequestBody), "\ufeff"))
	if strings.Contains(ex.RequestBody, "=") &&
		!strings.HasPrefix(formBody, "{") &&
		!strings.HasPrefix(formBody, "[") &&
		!strings.HasPrefix(formBody, "<") {
		if values, err := url.ParseQuery(strings.ReplaceAll(ex.RequestBody, ";", "&")); err == nil {
			collect(values)
		}
	}
	return out
}

// classifyName maps a raw parameter name to its base name
// and type family: "id" scalar, "id[]"/"id[0]" array,
// "id[name]" object, "id[$ne]" operator. Every bracket
// group is judged, so a nested operator
// ("id[foo][$ne]", "id[][$ne]") is still an operator and
// an array of objects ("id[0][name]") is object structure.
// Operator names are case-sensitive ($NE is a field).
func classifyName(name string) (string, string) {
	open := strings.Index(name, "[")
	if open < 0 {
		return name, "scalar"
	}
	base := name[:open]
	if base == "" {
		return "", ""
	}
	rest := name[open:]
	family := "scalar" // unclosed bracket: not structure
	for strings.HasPrefix(rest, "[") {
		end := strings.Index(rest, "]")
		if end < 0 {
			break
		}
		inner := rest[1:end]
		switch {
		case operatorSubkeys[inner]:
			return base, "operator"
		case inner != "" && !isAllDigits(inner):
			family = "object"
		case family == "scalar":
			family = "array"
		}
		rest = rest[end+1:]
	}
	return base, family
}

// jsonObservations reads top-level JSON body field type
// families. Nested structure is hpp/injectmark territory;
// the juggling question is the declared field's own type.
// Duplicate keys are all read: parsers disagree on
// first-vs-last, so {"id":"42","id":42} is multi-type.
func jsonObservations(ex models.Exchange) []observation {
	body := strings.TrimSpace(strings.TrimPrefix(
		strings.TrimSpace(ex.RequestBody), "\ufeff"))
	if !strings.HasPrefix(body, "{") {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil
	}
	var out []observation
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil
		}
		name, ok := keyTok.(string)
		if !ok {
			return nil
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil
		}
		if name == "" {
			continue
		}
		out = append(out, observation{param: foldParam(name), family: jsonFamily(raw)})
	}
	if _, err := dec.Token(); err != nil {
		return nil
	}
	// Trailing junk after the object: not a JSON body.
	if dec.More() {
		return nil
	}
	return out
}

func jsonFamily(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	switch {
	case s == "":
		return "json-null"
	case s[0] == '"':
		return "json-string"
	case s[0] == '{':
		return "json-object"
	case s[0] == '[':
		return "json-array"
	case s == "true" || s == "false":
		return "json-bool"
	case s == "null":
		return "json-null"
	default:
		return "json-number"
	}
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// templateOf collapses ID-like path segments so the same
// endpoint groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" {
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = stripControls(seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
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

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

// isIDShaped reports whether a segment is a numeric, UUID
// or ObjectId identifier rather than route structure.
func isIDShaped(seg string) bool {
	if isAllDigits(seg) {
		return true
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' &&
		seg[18] == '-' && seg[23] == '-' {
		return true
	}
	if len(seg) == 24 {
		for _, r := range seg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
		return true
	}
	return false
}

// additivePair reports whether a two-family set is the
// purely additive one-or-many contract shape.
func additivePair(fams map[string]bool) bool {
	return fams["scalar"] && fams["array"] ||
		fams["json-string"] && fams["json-array"]
}

// isEmbeddedJSON reports whether a scalar parameter value
// is itself a serialized JSON object or array. The value
// is judged, never recorded.
func isEmbeddedJSON(v string) bool {
	v = strings.TrimSpace(v)
	if len(v) < 2 || v[0] != '{' && v[0] != '[' {
		return false
	}
	var decoded any
	return json.Unmarshal([]byte(v), &decoded) == nil
}

// normalizeLabel trims an identity label and drops
// control and zero-width characters, so padded
// spellings of one identity aggregate together and a
// label cannot inject lines into a rendered detail.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		if r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return r
	}, s)
}

// foldParam renders a parameter name safe to print:
// controls stripped, ID/token-shaped names folded, and
// overlong names folded rather than echoed whole.
func foldParam(name string) string {
	name = stripControls(name)
	if isIDShaped(name) {
		return "{id}"
	}
	if folded := models.FoldPathSegment(name); folded != name {
		return folded
	}
	if len(name) > 64 {
		return "{param}"
	}
	return name
}
