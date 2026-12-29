// Package protopollution is the prototype-pollution
// surface inventory over recorded traffic: the request
// keys that, fed to a JavaScript merge, clone or
// set-by-path, write onto Object.prototype instead of the
// object being built.
//
// Three key shapes carry that risk, at any nesting depth
// and in either recorded body shape:
//
//   - __proto__: {"a": {"__proto__": {…}}}, the dotted or
//     bracketed path a.__proto__.x / a[__proto__][x], and
//     the query/form spellings of the same.
//   - constructor.prototype: the nested object
//     {"constructor": {"prototype": {…}}} and the path
//     spellings constructor.prototype.x and
//     a[constructor][prototype][x].
//   - prototype on its own (a.prototype.x, a nested
//     "prototype" key): the weaker signal — it pollutes
//     only when the merge target is a function or a
//     constructor is reached some other way — kept because
//     path-setting sinks treat it as a pollution step, and
//     never double-counted when it is the second half of
//     constructor.prototype.
//
// JSON bodies are parsed and only object keys are read, so
// the words appearing in a value — a note saying
// "prototype", a field set to "__proto__" — are ignored,
// and a unicode-escaped key ("\u005f\u005fproto…") is
// seen as the key it decodes to. Query strings and
// query/form bodies are read the same way: parameter
// names only, percent-decoded (twice, for a double-encoded
// name), split on dot and bracket path steps; values are
// never read. Key matching is exact and case-sensitive,
// as JavaScript property access is: __Proto__ pollutes
// nothing.
//
// Entries are grouped by (method, endpoint template,
// key) — the endpoint is scheme://host/path with numeric
// and UUID path segments folded to {id} and the query
// string and userinfo stripped; a recording without a
// host templates to its path alone — and judged, loudest
// first:
//
//   - proto_key_served: the key was served 2xx at least
//     once.
//   - proto_key_inconclusive: no 2xx serve and not only
//     4xx refusals (3xx, 5xx, status 0, a refusal mixed
//     with another failure, …) — cannot be judged from
//     the recording alone.
//   - proto_key_refused: every recorded attempt was
//     refused with a 4xx — consistent with the key being
//     rejected, still inventoried.
//
// A verdict is a signal, never a finding. models.Exchange
// records no headers, so there is no Content-Type to show
// which parser, if any, the body reached; a 2xx does not
// prove the key was merged, let alone that a prototype
// was polluted (the server may store, strip or ignore the
// key and still answer 200), and a 4xx may be unrelated
// validation. Confirmation needs a live probe; the
// oracle — never this inventory — decides.
//
// Limits, stated plainly: malformed JSON is not guessed
// at, and response bodies are not read at all — a key
// the server sent is not a surface the client can reach.
// A JSON document carried inside a form field's value and
// multipart field names are read (review 2026-12-28).
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, and bodies never
// recorded — an entry keeps the canonical key name only,
// never any value that rode with it.
package protopollution

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts, in reporting (severity) order.
const (
	VerdictProtoKeyServed       = "proto_key_served"
	VerdictProtoKeyInconclusive = "proto_key_inconclusive"
	VerdictProtoKeyRefused      = "proto_key_refused"
)

// Canonical pollution keys. These names are all that is
// ever kept about a body: which key it carried, never a
// value.
const (
	KeyProto                = "__proto__"
	KeyConstructorPrototype = "constructor.prototype"
	KeyPrototype            = "prototype"
)

// keyOrder is the fixed reporting order for keys found in
// one exchange.
var keyOrder = []string{KeyProto, KeyConstructorPrototype, KeyPrototype}

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe = regexp.MustCompile(`^\d+$`)
)

// maxJSONDepth bounds the key walk over a parsed body.
// The parser has already accepted the document; this only
// keeps a pathological recording from walking forever.
const maxJSONDepth = 512

// Entry is one (method, endpoint template, key) inventory
// row: who sent the key, the statuses seen, the hit count
// and the loudest verdict. No part of any request body or
// query value is recorded.
type Entry struct {
	Method     string   // uppercased recorded method
	Endpoint   string   // scheme://host/path template; no query, no userinfo
	Verdict    string   // one of the Verdict* constants
	Key        string   // one of the Key* constants; name only
	Identities []string // every identity that sent it, sorted
	Hits       int      // recorded exchanges in the group carrying this key
	Statuses   []int    // distinct statuses seen, sorted
}

// Detail explains the entry in one sentence. It is
// value-free: the key name only, never any part of the
// body or query that carried it.
func (e Entry) Detail() string {
	e = reviewCleanEntry(e)
	where := fmt.Sprintf("%s %s carried the prototype-pollution key %s", e.Method, e.Endpoint, e.Key)
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s; values not recorded",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	served, refused := false, len(e.Statuses) > 0
	for _, s := range e.Statuses {
		if s >= 200 && s < 300 {
			served = true
		}
		if s < 400 || s >= 500 {
			refused = false
		}
	}
	switch {
	case e.Verdict == VerdictProtoKeyServed && served:
		return fmt.Sprintf("%s and was served 2xx (%s) — signal only: a 2xx does not prove the key was merged or a prototype polluted; confirm live whether it reaches a merge/clone/set-by-path sink; fix if confirmed: reject or strip __proto__, constructor and prototype keys before merging untrusted input, or merge into null-prototype objects / Maps",
			where, seen)
	case e.Verdict == VerdictProtoKeyRefused && refused:
		return fmt.Sprintf("%s and every recorded attempt was refused 4xx (%s) — consistent with the key being rejected",
			where, seen)
	case e.Verdict == VerdictProtoKeyInconclusive:
		return fmt.Sprintf("%s with no 2xx serve and not only 4xx refusals (%s) — cannot be judged from the recording alone",
			where, seen)
	default:
		return fmt.Sprintf("%s — verdict not judged from this entry (%s); signal only",
			where, seen)
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, status := range statuses {
		parts = append(parts, strconv.Itoa(status))
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories prototype-pollution keys in the
// recorded request bodies and URL query strings, loudest
// verdict first, then method, endpoint and key order.
// Response bodies are not read.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		served     bool
	}
	groups := map[string]*entryAgg{}
	for _, ex := range exchanges {
		keys := detectKeys(ex)
		if len(keys) == 0 {
			continue
		}
		method := cleanMethod(ex.Method)
		endpoint := endpointTemplate(ex.URL)
		for _, key := range keys {
			groupKey := method + "\x00" + endpoint + "\x00" + key
			agg, ok := groups[groupKey]
			if !ok {
				agg = &entryAgg{
					entry:      Entry{Method: method, Endpoint: endpoint, Key: key},
					identities: map[string]bool{},
					statuses:   map[int]bool{},
				}
				groups[groupKey] = agg
			}
			agg.entry.Hits++
			if id := cleanIdentity(ex.IdentityLabel); id != "" {
				agg.identities[id] = true
			}
			agg.statuses[ex.Status] = true
			if ex.Status >= 200 && ex.Status < 300 {
				agg.served = true
			}
		}
	}
	out := []Entry{}
	for _, agg := range groups {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identities)
		entry.Statuses = sortedStatuses(agg.statuses)
		switch {
		case agg.served:
			entry.Verdict = VerdictProtoKeyServed
		case onlyRefused(entry.Statuses):
			entry.Verdict = VerdictProtoKeyRefused
		default:
			entry.Verdict = VerdictProtoKeyInconclusive
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].Verdict) != rank(out[j].Verdict) {
			return rank(out[i].Verdict) < rank(out[j].Verdict)
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Endpoint != out[j].Endpoint {
			return out[i].Endpoint < out[j].Endpoint
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictProtoKeyServed:
		return 0
	case VerdictProtoKeyInconclusive:
		return 1
	default: // VerdictProtoKeyRefused
		return 2
	}
}

// onlyRefused reports whether every status is a 4xx
// refusal. A refusal mixed with any other failure is
// inconclusive, not refused.
func onlyRefused(statuses []int) bool {
	if len(statuses) == 0 {
		return false
	}
	for _, status := range statuses {
		if status < 400 || status >= 500 {
			return false
		}
	}
	return true
}

// detectKeys returns the canonical pollution keys present
// in one exchange's URL query string and request body, in
// fixed order, each at most once however often it appears.
func detectKeys(ex models.Exchange) []string {
	// Keyword prefilter (wave 40): a pollution key can
	// only arrive spelled literally, percent-encoded or
	// unicode-escaped, so a recording with none of those
	// shapes is never parsed or split, however huge.
	if !mayCarryKey(ex.URL) && !mayCarryKey(ex.RequestBody) {
		return nil
	}
	found := map[string]bool{}
	if query := rawQuery(ex.URL); query != "" {
		scanQuery(query, found)
	}
	scanBody(ex.RequestBody, found)
	out := []string{}
	for _, key := range keyOrder {
		if found[key] {
			out = append(out, key)
		}
	}
	return out
}

func mayCarryKey(s string) bool {
	return strings.Contains(s, "proto") ||
		strings.Contains(s, "constructor") ||
		strings.Contains(s, "%") ||
		strings.Contains(s, `\u`)
}

// rawQuery extracts the query string from a recorded URL,
// falling back to a manual split for a URL too malformed
// for url.Parse. The fragment is never part of it.
func rawQuery(rawURL string) string {
	if parsed, err := url.Parse(rawURL); err == nil {
		return parsed.RawQuery
	}
	rest := rawURL
	if i := strings.Index(rest, "#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.Index(rest, "?"); i >= 0 {
		return rest[i+1:]
	}
	return ""
}

// scanBody reads one request body. A body that parses as
// JSON is walked by object keys only; anything else is
// read as a query/form string by parameter names only. A
// body that opens like JSON but does not parse is left
// alone rather than guessed at.
func scanBody(body string, found map[string]bool) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if trimmed == "" {
		return
	}
	// A JSON body is judged as JSON even when a value in
	// it mentions content-disposition (2026-12-29): the
	// multipart dispatch must not divert the key walk.
	if trimmed[0] == '{' || trimmed[0] == '[' {
		if parsed, err := jsonx.Parse([]byte(trimmed)); err == nil {
			scanJSON(parsed, "", 0, found)
			// Duplicate keys (2026-12-29b): the parsed
			// walk is last-wins; the raw walk sees
			// shadowed first branches too.
			scanJSONRawKeys(trimmed, found)
		}
		return
	}
	if strings.Contains(strings.ToLower(body), "content-disposition") {
		scanMultipartFieldNames(body, found)
		return
	}
	scanQuery(trimmed, found)
}

// scanJSON walks a parsed JSON value by keys. parentLast
// is the last path step of the key this value sat under,
// so a "prototype" key directly under "constructor" —
// however either was spelled — is the constructor.prototype
// pair, not the bare key. Array elements reset the parent:
// {"constructor": [{"prototype": …}]} is not the pair.
// String values are never inspected.
func scanJSON(value any, parentLast string, depth int, found map[string]bool) {
	if depth > maxJSONDepth {
		return
	}
	switch v := value.(type) {
	case *jsonx.Object:
		for _, key := range v.Keys {
			segments := pathSegments(key)
			scanSegments(segments, parentLast, found)
			childParent := parentLast
			if len(segments) > 0 {
				childParent = segments[len(segments)-1]
			}
			scanJSON(v.Values[key], childParent, depth+1, found)
		}
	case []any:
		for _, item := range v {
			scanJSON(item, "", depth+1, found)
		}
	}
}

// scanQuery reads a query/form string by parameter names
// only: each &- or ;-separated pair contributes the part
// before its first "=", percent-decoded once and, when it
// still carries an escape, twice. Values are never read,
// so a benign value naming a pollution key stays benign.
// A valueless pair that is itself a JSON document (a
// percent-encoded body with no field name) is walked as
// JSON.
func scanQuery(query string, found map[string]bool) {
	pairs := strings.FieldsFunc(query, func(r rune) bool {
		return r == '&' || r == ';'
	})
	for _, pair := range pairs {
		rawName, rawValue, hasValue := strings.Cut(pair, "=")
		name := unescape(rawName)
		scanName(name, hasValue, found)
		if hasValue {
			// A JSON document carried in a form
			// field's value (data={"__proto__":...})
			// reaches the same merge as a JSON body
			// (review 2026-12-28).
			scanJSONValue(unescape(rawValue), found)
		}
		if strings.Contains(name, "%") {
			if again := unescape(name); again != name {
				scanName(again, hasValue, found)
			}
		}
	}
}

func scanName(name string, hasValue bool, found map[string]bool) {
	trimmed := strings.TrimSpace(name)
	if !hasValue && trimmed != "" && (trimmed[0] == '{' || trimmed[0] == '[') {
		if parsed, err := jsonx.Parse([]byte(trimmed)); err == nil {
			scanJSON(parsed, "", 0, found)
			scanJSONRawKeys(trimmed, found)
			return
		}
	}
	scanSegments(pathSegments(name), "", found)
}

func unescape(s string) string {
	if decoded, err := url.QueryUnescape(s); err == nil {
		return decoded
	}
	return s
}

// pathSegments splits a key or parameter name into path
// steps on dots and brackets: a.__proto__.x,
// a[__proto__][x] and a["__proto__"] all yield the step
// __proto__. Empty steps (a[]) are dropped.
//
// Matching is exact, as JavaScript property access is
// (hardening 2026-12-16): a step with surrounding spaces
// (" __proto__ ") or literal quotes ('__proto__' as a
// JSON key) is a different key and pollutes nothing, so
// steps are never trimmed; only a quoted bracket step
// (a["__proto__"]) has its quotes stripped. An unbalanced
// bracket is not a path at all — the whole name is one
// literal key.
func pathSegments(name string) []string {
	if !balancedBrackets(name) {
		return []string{name}
	}
	segments := []string{}
	add := func(segment string) {
		if segment != "" {
			segments = append(segments, segment)
		}
	}
	start := 0
	for i := 0; i < len(name); {
		switch name[i] {
		case '.':
			add(name[start:i])
			i++
			start = i
		case '[':
			add(name[start:i])
			close := strings.IndexByte(name[i:], ']')
			content := name[i+1 : i+close]
			if len(content) >= 2 &&
				(content[0] == '"' || content[0] == '\'') &&
				content[len(content)-1] == content[0] {
				content = content[1 : len(content)-1]
			}
			add(content)
			i += close + 1
			start = i
		default:
			i++
		}
	}
	add(name[start:])
	return segments
}

// balancedBrackets reports whether every '[' closes with a
// ']' before any nested '[' and no ']' stands alone.
func balancedBrackets(name string) bool {
	open := false
	for i := 0; i < len(name); i++ {
		switch name[i] {
		case '[':
			if open {
				return false
			}
			open = true
		case ']':
			if !open {
				return false
			}
			open = false
		}
	}
	return !open
}

// scanSegments records the pollution keys in one key's
// path steps. parentLast is the step before the first
// one (the enclosing JSON key's last step, or ""), so a
// leading "prototype" under "constructor" completes the
// pair instead of counting as the bare key.
func scanSegments(segments []string, parentLast string, found map[string]bool) {
	for i, segment := range segments {
		switch segment {
		case KeyProto:
			found[KeyProto] = true
		case KeyPrototype:
			previous := parentLast
			if i > 0 {
				previous = segments[i-1]
			}
			if previous == "constructor" {
				found[KeyConstructorPrototype] = true
			} else {
				found[KeyPrototype] = true
			}
		}
	}
}

// endpointTemplate renders scheme://host/path with
// numeric and UUID path segments folded to {id}. The
// query string, fragment, matrix parameters and any
// userinfo are stripped, so no value can land in an
// entry; scheme and host are lower-cased, one trailing
// host dot and a default port fold away so spellings of
// one endpoint group together, while a non-default port
// stays distinct (wave 40). A recording without a host
// templates to its path alone, a scheme-relative one to
// //host/path, and a malformed URL to "/".
func endpointTemplate(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		seg, _, _ = strings.Cut(seg, ";")
		if seg == "" {
			continue
		}
		if numericRe.MatchString(seg) || uuidRe.MatchString(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments,
				reviewSegment(seg))
		}
	}
	endpoint := "/" + strings.Join(segments, "/")
	if parsed.Host != "" {
		host := reviewHost(parsed.Hostname())
		if strings.Contains(host, ":") {
			host = "[" + host + "]" // IPv6 literal
		}
		port := strings.TrimLeft(parsed.Port(), "0")
		if parsed.Port() != "" && port == "" {
			port = "0"
		}
		scheme := strings.ToLower(parsed.Scheme)
		if scheme == "https" && port == "443" ||
			scheme == "http" && port == "80" {
			port = ""
		}
		if port != "" {
			host += ":" + port
		}
		if scheme != "" {
			endpoint = scheme + "://" + host + endpoint
		} else {
			endpoint = "//" + host + endpoint
		}
	}
	return reviewScrubEndpoint(endpoint)
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for status := range set {
		out = append(out, status)
	}
	sort.Ints(out)
	return out
}

// cleanIdentity normalises an identity label for
// aggregation and Detail: whitespace (including
// newlines) collapses, so padding cannot split one
// identity or inject a fake detail line.
func cleanIdentity(label string) string {
	return reviewLabel(label)
}

// cleanMethod normalises a recorded method: control
// bytes vanish, whitespace collapses, upper case.
func cleanMethod(method string) string {
	return reviewMethod(method)
}

// cleanSegment percent-encodes control bytes in a path
// segment so a decoded %0A cannot inject a detail line.
func cleanSegment(seg string) string {
	var b strings.Builder
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if c < 0x20 || c == 0x7f {
			const hex = "0123456789ABCDEF"
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xf])
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
