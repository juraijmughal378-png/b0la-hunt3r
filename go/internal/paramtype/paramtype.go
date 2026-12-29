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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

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
	"$not": true, "$nor": true, "$elemMatch": true,
	"$size": true, "$all": true, "$type": true,
	"$mod": true, "$expr": true, "$text": true,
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

	// origin scopes grouping to one host (2026-12-19):
	// the same path on two hosts is two parameters, not
	// one juggling types. Sort tiebreak only; the
	// displayed template stays path-only.
	origin string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	// Hand-built entries are sanitised like recorded ones:
	// duplicate identities/statuses/families dedupe, bogus
	// statuses and negative hits never print (2026-12-26).
	seen := map[string]bool{}
	scrubbed := []string{}
	for _, id := range e.Identities {
		id = scrubDisplay(id)
		if id != "" && !seen[id] {
			seen[id] = true
			scrubbed = append(scrubbed, id)
		}
	}
	ids := strings.Join(scrubbed, ", ")
	seenFam := map[string]bool{}
	famList := []string{}
	for _, fam := range e.Families {
		fam = scrubDisplay(fam)
		if fam != "" && !seenFam[fam] {
			seenFam[fam] = true
			famList = append(famList, fam)
		}
	}
	fams := strings.Join(famList, "+")
	if e.Hits < 0 {
		e.Hits = 0
	}
	statusSeen := map[int]bool{}
	statuses := []int{}
	for _, st := range e.Statuses {
		if st >= 100 && st <= 599 && !statusSeen[st] {
			statusSeen[st] = true
			statuses = append(statuses, st)
		}
	}
	e.Statuses = statuses
	e.Method = scrubDisplay(e.Method)
	e.Param = scrubDisplay(e.Param)
	e.Template = scrubTemplate(e.Template)
	switch e.Verdict {
	case VerdictOperatorObject:
		return fmt.Sprintf("%s %s parameter %s carried an operator object (%s) and was served — operator smuggling shape; %d hit(s), identities %s, statuses %v — signal only: the driver may ignore it; fix if confirmed: reject non-scalar values for scalar parameters and disable bracket-object parsing for auth fields",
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
	case VerdictRefused:
		return fmt.Sprintf("%s %s parameter %s type-variant shape (%s) was refused; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Param, fams, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s parameter %s type-variant shape (%s) could not be judged from the recording; %d hit(s), identities %s, statuses %v",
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
	origin   string
}

// Analyze inventories type-juggling shapes, loud first,
// then method, template, param and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	var obs []observation
	for _, ex := range exchanges {
		template := templateOf(ex.URL)
		method := normalizeMethod(ex.Method)
		identity := normalizeLabel(ex.IdentityLabel)
		origin := canonicalOrigin(ex.URL)
		for _, o := range queryObservations(ex) {
			o.template, o.method, o.source = template, method, "query"
			o.identity, o.status, o.origin = identity, ex.Status, origin
			obs = append(obs, o)
		}
		for _, o := range jsonObservations(ex) {
			o.template, o.method, o.source = template, method, "json"
			o.identity, o.status, o.origin = identity, ex.Status, origin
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
		key := strings.Join([]string{o.method, o.template, o.param, o.origin, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry: Entry{Template: o.template, Method: o.method,
					Param: o.param, Verdict: verdict, Loud: loud,
					origin: o.origin},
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
			key := strings.Join([]string{o.method, o.template, o.param, o.origin, o.source}, "\x00")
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
			multiType[strings.Join(strings.Split(key, "\x00")[:4], "\x00")] = true
			for _, o := range list {
				if o.family != "operator" {
					add(o, VerdictMultiType, true)
				}
			}
		}
	}

	for _, o := range obs {
		key := strings.Join([]string{o.method, o.template, o.param, o.origin}, "\x00")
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
		if out[i].origin != out[j].origin {
			return out[i].origin < out[j].origin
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
				// An embedded-JSON value is its own
				// family sighting; it does not also
				// count as a plain scalar beside
				// itself (2026-12-19).
				plain := false
				for _, v := range vals {
					if isEmbeddedJSON(v) && jsonOperatorObject(json.RawMessage(v)) {
						// An operator object inside the embedded
						// JSON is the smuggling shape, not a
						// plain embedded-json sighting
						// (2026-12-29 third pass).
						out = append(out, observation{param: base, family: "operator"})
					} else if isEmbeddedJSON(v) {
						out = append(out, observation{param: base, family: "embedded-json"})
					} else {
						plain = true
					}
				}
				if plain {
					out = append(out, observation{param: base, family: family})
				}
				continue
			}
			out = append(out, observation{param: base, family: family})
		}
	}
	if u, err := url.Parse(ex.URL); err == nil {
		// Some stacks (Java servlet containers) also
		// split pairs on ';', which url.ParseQuery drops.
		// One malformed pair must not discard the rest:
		// ParseQuery returns the well-formed pairs
		// alongside its error (2026-12-19).
		values, _ := url.ParseQuery(strings.ReplaceAll(u.RawQuery, ";", "&"))
		collect(values)
	}
	formBody := strings.TrimSpace(strings.TrimPrefix(
		strings.TrimSpace(ex.RequestBody), "\ufeff"))
	// A body that parses as JSON (object, array, or a
	// bare string/number) is not form data, however
	// form-shaped its contents look.
	if strings.Contains(formBody, "=") && !json.Valid([]byte(formBody)) &&
		!strings.HasPrefix(formBody, "{") &&
		!strings.HasPrefix(formBody, "[") &&
		!strings.HasPrefix(formBody, "<") {
		values, _ := url.ParseQuery(strings.ReplaceAll(formBody, ";", "&"))
		collect(values)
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
	// Extra-letter operator spellings ($𝐧𝐞) and format
	// padding fold; fullwidth brackets stay quiet — a
	// query parser does not treat them as structure
	// (hardening pin).
	name = strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		return r
	}, foldExtraLetters(name))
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
		family := jsonFamily(raw)
		// An operator object in a JSON body
		// ({"id":{"$ne":...}}) or a root operator key
		// ({"$where":...}) is the same smuggling shape
		// as id[$ne]=... in the query, not a plain
		// json-object field (2026-12-29).
		if operatorSubkeys[name] || jsonOperatorObject(raw) {
			family = "operator"
		}
		out = append(out, observation{param: foldParam(name), family: family})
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

// jsonOperatorObject reports whether a JSON field value
// carries a NoSQL operator key: directly
// ({"$ne":…}), nested in a wrapper object
// ({"id":{"$ne":…}} under a filter field), or inside an
// array element ({"id":[{"$ne":…}]}) — the same smuggling
// shape at any of those depths (2026-12-29 second pass),
// exactly as the query spelling id[foo][$ne]= already
// counts nested. Every key occurrence is read (duplicate
// keys included); only key names are judged, never
// values, and depth is bounded.
func jsonOperatorObject(raw json.RawMessage) bool {
	return jsonOperatorAtDepth(raw, 4)
}

func jsonOperatorAtDepth(raw json.RawMessage, depth int) bool {
	if depth < 0 {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	// A string-encoded JSON value carries the same
	// operator object as the plain spelling
	// ({"id":"{\"$ne\":…}"} — 2026-12-29 third pass);
	// the shared depth budget bounds the nesting.
	if s, ok := tok.(string); ok {
		trimmed := strings.TrimSpace(s)
		if len(trimmed) >= 2 && (trimmed[0] == '{' || trimmed[0] == '[') {
			return jsonOperatorAtDepth(json.RawMessage(trimmed), depth-1)
		}
		return false
	}
	switch tok {
	case json.Delim('{'):
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return false
			}
			var value json.RawMessage
			if err := dec.Decode(&value); err != nil {
				return false
			}
			if key, ok := keyTok.(string); ok && operatorSubkeys[key] {
				return true
			}
			if jsonOperatorAtDepth(value, depth-1) {
				return true
			}
		}
	case json.Delim('['):
		for dec.More() {
			var value json.RawMessage
			if err := dec.Decode(&value); err != nil {
				return false
			}
			if jsonOperatorAtDepth(value, depth-1) {
				return true
			}
		}
	}
	return false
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
		seg = foldLookalikes(seg)
		if seg == "" {
			continue
		}
		parts = append(parts, displaySegment(seg))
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

// normalizeLabel folds an identity label so lookalike
// spellings of one identity aggregate together, and
// secret/email-shaped or oversized labels never print
// (2026-12-19; sibling shadow/fieldvis direction).
// Distinct redacted labels stay distinct via a hash
// suffix. An invisible-only label is unattributed.
func normalizeLabel(label string) string {
	// Controls become field separators (wave 34 pin:
	// "alice\nFAKE" is alice), format chars strip.
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, label)
	label = foldLookalikes(label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	label = strings.ToLower(fields[0])
	if containsSecretShape(label) || strings.ContainsAny(label, ",;") ||
		utf8.RuneCountInString(label) > 64 {
		return "{redacted}~" + shortHash(label)
	}
	return label
}

// normalizeMethod folds a recorded method so lookalike
// spellings aggregate with the plain verb; a credential
// recorded as a method, or an oversized/non-token
// method, never prints.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, foldLookalikes(method))
	method = strings.ToUpper(method)
	if method == "" {
		return ""
	}
	if containsSecretShape(method) || len(method) > 16 ||
		strings.ContainsFunc(method, func(r rune) bool {
			return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
		}) {
		return "{redacted}"
	}
	return method
}

// isFormatRune reports whether r is a format/bidi/
// variation character that must not ride into output or
// split an aggregation key.
func isFormatRune(r rune) bool {
	switch {
	case r == 0x00ad, r == 0x034f, r == 0x061c, r == 0x180e,
		r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e,
		r >= 0x2060 && r <= 0x2064, r >= 0x2066 && r <= 0x206f,
		r == 0xfeff, r >= 0xfe00 && r <= 0xfe0f,
		r == 0xe0001, r >= 0xe0020 && r <= 0xe007f:
		return true
	}
	return false
}

var lookalikes = map[rune]rune{
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
	'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p',
	'с': 'c', 'х': 'x', 'у': 'y', 'к': 'k', 'і': 'i',
	'ѕ': 's', 'ј': 'j', 'һ': 'h',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I',
	'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P',
	'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z', 'α': 'a', 'ε': 'e',
	'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'χ': 'x', 'ω': 'w', '。': '.',
}

// foldLookalikes strips controls/format characters and
// folds fullwidth and Cyrillic/Greek lookalike letters
// to the Latin letter they imitate, so a spelling
// variant cannot split an aggregation key or hide a
// plain name. Case is preserved.
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || isFormatRune(r) {
			return -1
		}
		if r >= '！' && r <= '～' {
			return r - 0xFEE0
		}
		if folded, ok := lookalikes[r]; ok {
			return folded
		}
		return r
	}, foldExtraLetters(s))
}

var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin",
	"whsec_", "npm_", "pypi-", "xoxe-", "hf_", "glpat-",
}

// containsSecretShape reports whether s carries a
// credential-shaped or email-shaped field anywhere,
// glued or separated.
func containsSecretShape(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r <= 0x20 || strings.ContainsRune(`/:\|,;=`, r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
		if at := strings.Index(field, "@"); at > 0 && at < len(field)-1 {
			return true
		}
	}
	return false
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:3])
}

// credentialPair renders a name=value / name:value
// credential pair safe: the value never prints. The
// second result reports whether s was such a pair.
func credentialPair(s string) (string, bool) {
	for _, sep := range []string{"=", ":"} {
		name, _, found := strings.Cut(s, sep)
		if !found || name == "" {
			continue
		}
		lowered := strings.ToLower(name)
		credential := false
		for _, word := range []string{
			"password", "passwd", "secret", "token",
			"apikey", "api_key", "credential", "auth",
			"session", "cookie", "private",
		} {
			if strings.Contains(lowered, word) {
				credential = true
				break
			}
		}
		if sep == ":" {
			switch lowered {
			case "user", "username", "root", "pwd":
				credential = true
			}
		}
		if credential {
			if containsSecretShape(name) ||
				utf8.RuneCountInString(name) > 64 {
				return "{redacted}~" + shortHash(s), true
			}
			return name + sep + "{redacted}", true
		}
	}
	return s, false
}

// displaySegment renders one template segment safe:
// credential pairs and secret shapes fold, oversized
// segments fold, ID/token shapes fold via models.
func displaySegment(seg string) string {
	if pair, ok := credentialPair(seg); ok {
		return pair
	}
	if containsSecretShape(seg) || utf8.RuneCountInString(seg) > 128 {
		return "{redacted}"
	}
	if strings.Contains(seg, "@") {
		return "{redacted}"
	}
	if isIDShaped(seg) || idSuffixSegment(seg) {
		return "{id}"
	}
	return models.FoldPathSegment(seg)
}

// scrubDisplay renders a hand-built entry field safe
// for Detail: format characters stripped, secret
// shapes redacted.
func scrubDisplay(s string) string {
	s = foldLookalikes(s)
	if pair, ok := credentialPair(s); ok {
		return pair
	}
	if containsSecretShape(s) {
		return "{redacted}"
	}
	return s
}

func scrubTemplate(template string) string {
	parts := strings.Split(template, "/")
	for i, seg := range parts {
		if seg != "" {
			parts[i] = displaySegment(foldLookalikes(seg))
		}
	}
	return strings.Join(parts, "/")
}

// canonicalOrigin scopes grouping to one host:
// scheme/host case, trailing dots, loopback and IP
// spellings, and numeric/default ports fold. A
// malformed port gets its own bucket rather than
// merging with a valid origin. Hostless recordings
// share the empty origin.
func canonicalOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.TrimRight(strings.ToLower(foldHostName(u.Hostname())), ".")
	if atonLoopback(host) {
		host = "localhost"
	} else if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else if v4 := ip.To4(); v4 != nil {
			host = v4.String()
		} else {
			host = ip.String()
		}
	}
	scheme := strings.ToLower(foldLookalikes(u.Scheme))
	origin := scheme + "://" + host
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n > 65535 {
			return origin + ":invalid~" + shortHash(raw)
		}
		if !(scheme == "http" && n == 80 || scheme == "https" && n == 443) {
			origin += ":" + strconv.Itoa(n)
		}
	}
	return origin
}

// foldParam renders a parameter name safe to print and
// stable to group by: lookalikes fold, credential
// pairs and secret/email shapes redact, and folded
// names carry a hash suffix so distinct names never
// merge into one bucket (2026-12-19).
func foldParam(name string) string {
	name = foldLookalikes(name)
	if pair, ok := credentialPair(name); ok {
		return pair
	}
	if containsSecretShape(name) {
		return "{redacted}~" + shortHash(name)
	}
	if isIDShaped(name) {
		return "{id}~" + shortHash(name)
	}
	if folded := models.FoldPathSegment(name); folded != name {
		return folded + "~" + shortHash(name)
	}
	if utf8.RuneCountInString(name) > 64 {
		return "{param}~" + shortHash(name)
	}
	return name
}
