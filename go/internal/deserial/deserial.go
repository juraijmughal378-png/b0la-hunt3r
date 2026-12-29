// Package deserial is the unsafe-deserialization surface
// inventory over recorded traffic: request bodies that
// hand the server a serialized object graph to rebuild.
//
// Split from internal/xxe on 2026-12-10 (wave 7): the
// xxe module conflated two different questions — "does
// an XML parser resolve external references?" and "does
// a native decoder rebuild arbitrary types?" — with
// different parsers, different fixes and different
// confirmation probes. The verdict families are now
// cleanly separated: xxe owns external_entity_served,
// deserial owns deserialization_marker_served, and each
// has its own CLI command, signals module name and
// remediation. Marker detection itself is unchanged
// from the combined module; no shape was added or
// dropped in the split.
//
// Markers are serialized objects in formats whose
// decoder rebuilds arbitrary types: Java serialization
// (a base64 token starting rO0AB…, hex aced0005…, or the
// raw AC ED 00 05 magic), a well-formed PHP serialized
// object (O:<len>:"<class>":<count>:{…} or the
// Serializable C: form, with the length matching the
// class name), .NET BinaryFormatter (a
// base64 token starting AAEAAAD/////…, the raw/hex header
// bytes, or its fully qualified type name at a token
// boundary), a YAML !!python/object, /name or /module tag
// (including the /apply and /new forms), and a Python pickle — raw
// protocol-0 text with a strong opcode prefix, raw
// protocol 2–5 bytes, or a contiguous base64-ish token
// that decodes to a protocol 0–5 pickle stream ending
// in the STOP opcode. Encodings a receiving stack may
// unwrap first are read too (UTF-16, up to two
// percent-decoding passes, JSON escapes and HTML
// entities), so an encoded serialized field is not
// invisible merely for being encoded.
//
// Entries are grouped by (method, endpoint template,
// marker kind) — the endpoint is scheme://host/path
// with numeric and UUID path segments folded to {id}
// and the query string and userinfo stripped — and
// judged, loudest first:
//
//   - deserialization_marker_served: a marker was
//     served 2xx at least once.
//   - marker_inconclusive: no 2xx serve and not only
//     4xx refusals — cannot be judged from the
//     recording alone.
//   - marker_refused: every recorded attempt was
//     refused with a 4xx — consistent with the marker
//     being rejected, still inventoried.
//
// A verdict is a signal, never a finding. Content-Type
// is not judged, so nothing shows which decoder, if
// any, the body reached; a 2xx does not prove the
// object was deserialized (the server may store, ignore
// or field-reject the body and still answer 200), and a
// 4xx may be unrelated validation. Confirmation needs a
// live probe; the oracle — never this inventory —
// decides.
//
// Limits, stated plainly: pickle detection is
// deliberately conservative ("safely detectable"): a
// base64-ish token must decode whole to a recognised
// pickle header ending in STOP, so a pickle split
// across lines, truncated, or nested inside another
// encoding is missed rather than guessed at. Java hex
// must carry the full aced0005 magic-and-version at a
// token boundary, not a bare aced substring inside a
// longer hex value. Benign JSON and YAML without these
// markers are ignored.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, and bodies
// never recorded — an entry keeps the marker kind only,
// never any part of the body that carried it.
package deserial

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts, in reporting (severity) order.
const (
	VerdictDeserializationMarkerServed = "deserialization_marker_served"
	VerdictMarkerInconclusive          = "marker_inconclusive"
	VerdictMarkerRefused               = "marker_refused"
)

// Marker kinds. These are all that is ever kept about a
// body: which kind of marker it carried, never the body.
const (
	MarkerJavaSerialized        = "java_serialized"
	MarkerPHPSerializedObject   = "php_serialized_object"
	MarkerDotNetBinaryFormatter = "dotnet_binary_formatter"
	MarkerYAMLUnsafeTag         = "yaml_python_object_tag"
	MarkerPythonPickle          = "python_pickle"
	MarkerRubyMarshal           = "ruby_marshal"
	MarkerJSONTypeName          = "json_type_name"
	MarkerNodeSerialize         = "node_serialize_function"
	MarkerYAMLObjectTag         = "yaml_object_tag"
	MarkerJavaXMLDecoder        = "java_xml_decoder"
)

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe = regexp.MustCompile(`^\d+$`)

	// Java hex: the AC ED magic plus 00 05 stream version
	// at a token boundary (a quote, '=', whitespace, …),
	// so aced inside a longer hex identifier is ignored
	// while a hex stream continuing past the magic counts.
	javaHexRe = regexp.MustCompile(`(?i)(?:^|[^0-9a-z_])(?:0x)?aced0005`)
	// .NET BinaryFormatter header bytes in hex, likewise
	// at a token boundary (an underscore glues an
	// identifier together, so _aced0005… is a name, not
	// a stream).
	dotNetHexRe = regexp.MustCompile(`(?i)(?:^|[^0-9a-z_])(?:0x)?0001000000ffffffff`)

	// PHP serialized object: O:<class-name length>:"<class>":
	// <property count>:{… (or the Serializable C: form
	// with its data length), with the quotes optionally
	// JSON-escaped, at a token boundary so the tail of a
	// longer word cannot match. The declared length is
	// checked against the class name in hasPHPObject, so a
	// prose mention with a lying length does not inventory.
	phpObjectRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])([OC]):(\d+):\\?"([A-Za-z_\\][A-Za-z0-9_\\]*)\\?":(\d+):\{`)

	// YAML unsafe construction tags: !!python/object and
	// its /apply and /new forms, plus the expanded
	// tag:yaml.org spelling, at a tag boundary (a tag
	// glued to a plain scalar, x!!python/object, is scalar
	// text a YAML parser does not read as a tag). RE2 has
	// no lookahead, so the following delimiter is consumed.
	yamlTagRe = regexp.MustCompile(`(?:^|[\s:\[\{,\-?"'=])(?:!!python/(?:object(?:/(?:apply|new))?|name|module)(?:$|[\s:\]\},\"'])|!<tag:yaml\.org,2002:python/(?:object(?:/(?:apply|new))?|name|module)(?::[^>\s]+)?>)`)

	// Pickle protocol 0 in raw text: only strong opcode
	// prefixes (dict/list memo, GLOBAL of a module whose
	// reconstruction is the classic payload shape, INST),
	// with real or JSON-escaped newlines.
	pickleTextRe = regexp.MustCompile(`(?:^|[\s"':=(\[{,;])(?:\(dp\d+|\(lp\d+|c(?:__builtin__|__main__|builtins|posix|os|nt|subprocess|codecs|commands|pty|webbrowser)(?:\r\n|\n|\\r\\n|\\n)|\(i[\w.]+(?:\r\n|\n|\\r\\n|\\n)[\w]+(?:\r\n|\n|\\r\\n|\\n))`)

	// Contiguous base64-ish tokens (standard or URL-safe
	// alphabet) long enough to hold a pickle stream.
	base64TokenRe = regexp.MustCompile(`[A-Za-z0-9+/=_-]{12,}`)
)

// Raw magic/header bytes as they appear in a recorded
// body string.
const (
	javaRawMagic    = "\xac\xed\x00\x05"
	dotNetRawHeader = "\x00\x01\x00\x00\x00\xff\xff\xff\xff"
	dotNetTypeName  = "System.Runtime.Serialization.Formatters.Binary.BinaryFormatter"
	maxBase64Token  = 1 << 20 // decode cap; longer tokens are not guessed at
)

// Entry is one (method, endpoint template, marker kind)
// inventory row: who sent the marker, the statuses seen,
// the hit count and the loudest verdict. No part of any
// request body is recorded.
type Entry struct {
	Method     string   // uppercased recorded method
	Endpoint   string   // scheme://host/path template; no query, no userinfo
	Verdict    string   // one of the Verdict* constants
	Marker     string   // one of the Marker* constants; kind only
	Identities []string // every identity that sent it, sorted
	Hits       int      // recorded exchanges in the group carrying this marker
	Statuses   []int    // distinct statuses seen, sorted
}

// Detail explains the entry in one sentence. It is
// value-free: the marker kind only, never any part of
// the body that carried it.
func (e Entry) Detail() string {
	// Scrub even hand-built entries and never claim more
	// than the statuses support.
	method := normalizeMethod(e.Method)
	endpoint := e.Endpoint
	if parsed := endpointTemplate(endpoint); parsed != "/" || endpoint == "/" {
		endpoint = parsed
	} else {
		endpoint = "/"
	}
	marker := e.Marker
	switch marker {
	case MarkerJavaSerialized, MarkerPHPSerializedObject,
		MarkerDotNetBinaryFormatter, MarkerYAMLUnsafeTag,
		MarkerPythonPickle, MarkerRubyMarshal,
		MarkerJSONTypeName, MarkerNodeSerialize,
		MarkerYAMLObjectTag, MarkerJavaXMLDecoder:
	default:
		marker = "{redacted}"
	}
	ids := []string{}
	for _, id := range e.Identities {
		if label := normalizeLabel(id); label != "" {
			ids = append(ids, label)
		}
	}
	statuses := reviewCleanStatuses(e.Statuses)
	where := fmt.Sprintf("%s %s carried a %s marker", method, endpoint, marker)
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s; body not recorded",
		reviewClampHits(e.Hits), strings.Join(reviewDedupeStrings(ids), ", "),
		joinStatuses(statuses))
	served := false
	for _, st := range statuses {
		if st >= 200 && st < 300 {
			served = true
		}
	}
	// A hit count contradicting the statuses (0 hits
	// beside a 200, fewer hits than distinct statuses)
	// supports no verdict claim (2026-12-29).
	supported := e.Hits > 0 && e.Hits >= len(statuses)
	switch {
	case supported && e.Verdict == VerdictDeserializationMarkerServed && served:
		return fmt.Sprintf("%s and was served 2xx (%s) — signal only: a 2xx does not prove the server deserialized it; confirm live whether the format reaches a decoder; fix if confirmed: do not deserialize untrusted input — use a data-only format, or sign and allowlist types",
			where, seen)
	case supported && e.Verdict == VerdictMarkerRefused && onlyRefused(statuses):
		return fmt.Sprintf("%s and every recorded attempt was refused 4xx (%s) — consistent with the marker being rejected",
			where, seen)
	case supported && e.Verdict == VerdictMarkerInconclusive:
		return fmt.Sprintf("%s with no 2xx serve and not only 4xx refusals (%s) — cannot be judged from the recording alone",
			where, seen)
	default:
		return fmt.Sprintf("%s (%s) — verdict not supported by the recorded statuses; cannot be judged from the recording alone",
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

// Analyze inventories deserialization markers in the
// recorded request bodies, loudest verdict first, then
// method, endpoint and marker order. Response bodies
// are not read: a marker the server sent is not a
// surface the client can reach.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		served     bool
	}
	groups := map[string]*entryAgg{}
	for _, ex := range exchanges {
		markers := detectMarkers(ex.RequestBody)
		if len(markers) == 0 {
			continue
		}
		method := normalizeMethod(ex.Method)
		endpoint := endpointTemplate(ex.URL)
		for _, marker := range markers {
			key := method + "\x00" + endpoint + "\x00" + marker
			agg, ok := groups[key]
			if !ok {
				agg = &entryAgg{
					entry:      Entry{Method: method, Endpoint: endpoint, Marker: marker},
					identities: map[string]bool{},
					statuses:   map[int]bool{},
				}
				groups[key] = agg
			}
			agg.entry.Hits++
			agg.identities[normalizeLabel(ex.IdentityLabel)] = true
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
			entry.Verdict = VerdictDeserializationMarkerServed
		case onlyRefused(entry.Statuses):
			entry.Verdict = VerdictMarkerRefused
		default:
			entry.Verdict = VerdictMarkerInconclusive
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
		return out[i].Marker < out[j].Marker
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictDeserializationMarkerServed:
		return 0
	case VerdictMarkerInconclusive:
		return 1
	default: // VerdictMarkerRefused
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

// detectMarkers returns the marker kinds present in one
// request body, in a fixed order, each at most once.
// Encodings a receiving stack may unwrap before a decoder
// are read as well as the body as recorded: UTF-16, up
// to two percent-decoding passes, JSON escapes and HTML
// entities, in any order, bounded by depth. The body
// itself is never retained; the seen-set keeps hashes,
// not copies.
func detectMarkers(body string) []string {
	if body == "" {
		return nil
	}
	found := map[string]bool{}
	seen := map[[32]byte]bool{}
	var scan func(string, int)
	scan = func(text string, depth int) {
		if text == "" || depth > 3 || len(found) == 10 {
			return
		}
		key := sha256.Sum256([]byte(text))
		if seen[key] {
			return
		}
		seen[key] = true
		scanBody(text, found)
		if decoded, ok := decodeUTF16(text); ok {
			scan(decoded, depth+1)
		}
		if strings.ContainsAny(text, "%+") {
			// Tolerant decoding: an invalid escape elsewhere
			// in the body must not blind the pass (url
			// unescaping fails the whole string on one %zz).
			for _, plusAsSpace := range []bool{false, true} {
				if decoded := tolerantUnescape(text, plusAsSpace); decoded != text {
					scan(decoded, depth+1)
				}
			}
		}
		if hasJSONEscape(text) {
			if decoded := decodeJSONEscapes(text); decoded != text {
				scan(decoded, depth+1)
			}
		}
		if strings.Contains(text, "&") && hasHTMLEntity(text) {
			if decoded := html.UnescapeString(text); decoded != text {
				scan(decoded, depth+1)
			}
		}
	}
	scan(body, 0)
	out := []string{}
	for _, marker := range []string{
		MarkerJavaSerialized,
		MarkerPHPSerializedObject,
		MarkerDotNetBinaryFormatter,
		MarkerYAMLUnsafeTag,
		MarkerPythonPickle,
		MarkerRubyMarshal,
		MarkerJSONTypeName,
		MarkerNodeSerialize,
		MarkerYAMLObjectTag,
		MarkerJavaXMLDecoder,
	} {
		if found[marker] {
			out = append(out, marker)
		}
	}
	return out
}

// hasJSONEscape reports whether the text carries a JSON
// string escape a JSON decoder would unwrap: \uXXXX or
// one of the simple escapes (\/ hides the slashes of a
// base64 or YAML marker, \t/\n the whitespace of an XML
// declaration, \" its quotes).
func hasJSONEscape(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '\\' && strings.IndexByte(`"\/bfnrtu`, s[i+1]) >= 0 {
			return true
		}
	}
	return false
}

// decodeJSONEscapes decodes JSON string escapes in one
// pass — \uXXXX with surrogate pairs and the simple
// escapes — so a JSON-carried marker spelled with them
// reads as the marker it carries. An invalid escape is
// left literal instead of failing the whole body.
func decodeJSONEscapes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		switch s[i+1] {
		case '"', '\\', '/':
			b.WriteByte(s[i+1])
			i++
		case 'b':
			b.WriteByte('\b')
			i++
		case 'f':
			b.WriteByte('\f')
			i++
		case 'n':
			b.WriteByte('\n')
			i++
		case 'r':
			b.WriteByte('\r')
			i++
		case 't':
			b.WriteByte('\t')
			i++
		case 'u':
			r, ok := 0, false
			if i+5 < len(s) {
				r, ok = hex4(s[i+2 : i+6])
			}
			if !ok {
				b.WriteByte(s[i])
				continue
			}
			i += 5
			if r >= 0xd800 && r <= 0xdbff && i+6 < len(s) &&
				s[i+1] == '\\' && s[i+2] == 'u' {
				if lo, ok := hex4(s[i+3 : i+7]); ok && lo >= 0xdc00 && lo <= 0xdfff {
					r = 0x10000 + (r-0xd800)<<10 + (lo - 0xdc00)
					i += 6
				}
			}
			b.WriteRune(rune(r))
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func hex4(s string) (int, bool) {
	v := 0
	for i := 0; i < len(s); i++ {
		v <<= 4
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			v |= int(c - '0')
		case c >= 'a' && c <= 'f':
			v |= int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= int(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

func scanBody(body string, found map[string]bool) {
	if hasBase64PrefixToken(body, "rO0AB") ||
		strings.Contains(body, javaRawMagic) ||
		javaHexRe.MatchString(body) {
		found[MarkerJavaSerialized] = true
	}
	if hasPHPObject(body) {
		found[MarkerPHPSerializedObject] = true
	}
	if hasBase64PrefixToken(body, "AAEAAAD/////") ||
		hasBase64PrefixToken(body, "AAEAAAD_____") ||
		strings.Contains(body, dotNetRawHeader) ||
		hasBoundedName(body, dotNetTypeName) ||
		dotNetHexRe.MatchString(body) {
		found[MarkerDotNetBinaryFormatter] = true
	}
	if yamlTagRe.MatchString(body) {
		found[MarkerYAMLUnsafeTag] = true
	}
	if pickleTextRe.MatchString(body) || hasRawPickle(body) || hasBase64Pickle(body) {
		found[MarkerPythonPickle] = true
	}
	// Further type-reconstruction formats
	// (review 2026-12-28).
	if hasRubyMarshal(body) {
		found[MarkerRubyMarshal] = true
	}
	if hasJSONTypeName(body) {
		found[MarkerJSONTypeName] = true
	}
	if strings.Contains(body, "_$$ND_FUNC$$_") {
		found[MarkerNodeSerialize] = true
	}
	if yamlObjectTagRe.MatchString(body) {
		found[MarkerYAMLObjectTag] = true
	}
	if hasJavaXMLDecoder(body) {
		found[MarkerJavaXMLDecoder] = true
	}
}

// isBase64Char reports whether a byte is in the standard or
// URL-safe base64 alphabet (padding included).
func isBase64Char(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
		c >= '0' && c <= '9' || c == '+' || c == '/' ||
		c == '-' || c == '_' || c == '='
}

// hasBase64PrefixToken reports whether a base64 token starting
// with prefix appears at a token boundary with enough token
// after it to be a stream, not a prose mention of the prefix or
// a coincidence glued inside a longer token.
func hasBase64PrefixToken(body, prefix string) bool {
	for start := 0; start+len(prefix) <= len(body); {
		i := strings.Index(body[start:], prefix)
		if i < 0 {
			return false
		}
		i += start
		start = i + 1
		// '=' before the token is a form-field separator, not
		// token glue; any other base64 character means the
		// prefix is mid-token.
		if i > 0 && body[i-1] != '=' && isBase64Char(body[i-1]) {
			continue
		}
		end := i + len(prefix)
		for end < len(body) && isBase64Char(body[end]) {
			end++
		}
		if end-i >= 8 && end-i >= len(prefix)+4 {
			return true
		}
	}
	return false
}

// hasBoundedName reports whether name appears not glued to an
// identifier or dot on either side, so a longer type name that
// merely contains it (…BinaryFormatterFactory) does not count.
func hasBoundedName(body, name string) bool {
	for start := 0; start+len(name) <= len(body); {
		i := strings.Index(body[start:], name)
		if i < 0 {
			return false
		}
		i += start
		start = i + 1
		beforeOK := i == 0 || !isNameChar(body[i-1])
		after := i + len(name)
		afterOK := after == len(body) || !isNameChar(body[after])
		if beforeOK && afterOK {
			return true
		}
	}
	return false
}

func isNameChar(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
		c >= '0' && c <= '9' || c == '_' || c == '.'
}

// hasPHPObject reports whether the body carries a well-formed
// PHP serialized object: the declared class-name length matches
// the class name as unserialize would read it (JSON-escaped
// backslashes in a namespaced name count once), and the block
// after the opening brace is exactly what the declaration
// promises — a truncated O:8:"stdClass":0:{, a count-1 object
// with an empty block, or a count-2 object with one property
// are fragments unserialize rejects, not object graphs
// (2026-12-29; the old any-later-brace check also rescanned
// the tail at every candidate, quadratic on fragment noise).
func hasPHPObject(body string) bool {
	for _, loc := range phpObjectRe.FindAllStringSubmatchIndex(body, -1) {
		declared, err := strconv.Atoi(body[loc[4]:loc[5]])
		if err != nil {
			continue
		}
		count, err := strconv.Atoi(body[loc[8]:loc[9]])
		if err != nil {
			continue
		}
		// The capture may swallow the backslash of an escaped
		// closing quote; a class name never ends in one.
		class := strings.ReplaceAll(strings.TrimSuffix(body[loc[6]:loc[7]], `\`), `\\`, `\`)
		if len(class) != declared {
			continue
		}
		if _, ok := phpBlockEnd(body[loc[1]:], body[loc[2]], count, 0); ok {
			return true
		}
	}
	return false
}

// phpBlockEnd validates the block after an O:/C: header's
// opening brace and returns the offset just past its closing
// brace. For O: the block holds exactly count properties
// (string key, serialized value); for C: exactly count data
// bytes. Depth-bounded; every step consumes input, so the
// scan is linear in the block.
func phpBlockEnd(s string, kind byte, count, depth int) (int, bool) {
	if depth > 64 || count < 0 {
		return 0, false
	}
	if kind == 'C' {
		if count < len(s) && s[count] == '}' {
			return count + 1, true
		}
		return 0, false
	}
	pos := 0
	for i := 0; i < count; i++ {
		next, ok := phpStringEnd(s, pos, 's')
		if !ok {
			return 0, false
		}
		pos, ok = phpValueEnd(s, next, depth+1)
		if !ok {
			return 0, false
		}
	}
	if pos < len(s) && s[pos] == '}' {
		return pos + 1, true
	}
	return 0, false
}

// phpNumber reads a non-negative decimal integer at pos,
// terminated by term, returning the offset past term.
func phpNumber(s string, pos int, term byte) (int, int, bool) {
	start := pos
	for pos < len(s) && s[pos] >= '0' && s[pos] <= '9' {
		pos++
	}
	if pos == start || pos >= len(s) || s[pos] != term {
		return 0, 0, false
	}
	n, err := strconv.Atoi(s[start:pos])
	if err != nil {
		return 0, 0, false
	}
	return n, pos + 1, true
}

// phpStringEnd validates an s:<len>:"<bytes>"; token (or the
// E: enum spelling) at pos, quotes optionally JSON-escaped,
// the declared length matching the bytes as written.
func phpStringEnd(s string, pos int, kind byte) (int, bool) {
	if pos+1 >= len(s) || s[pos] != kind || s[pos+1] != ':' {
		return 0, false
	}
	length, next, ok := phpNumber(s, pos+2, ':')
	if !ok {
		return 0, false
	}
	pos = next
	if pos < len(s) && s[pos] == '\\' {
		pos++
	}
	if pos >= len(s) || s[pos] != '"' {
		return 0, false
	}
	pos++
	if length > len(s)-pos {
		return 0, false
	}
	pos += length
	if pos < len(s) && s[pos] == '\\' {
		pos++
	}
	if pos+1 >= len(s) || s[pos] != '"' || s[pos+1] != ';' {
		return 0, false
	}
	return pos + 2, true
}

// phpValueEnd validates one serialized value at pos and
// returns the offset just past it.
func phpValueEnd(s string, pos, depth int) (int, bool) {
	if depth > 64 || pos >= len(s) {
		return 0, false
	}
	switch s[pos] {
	case 'N':
		if pos+1 < len(s) && s[pos+1] == ';' {
			return pos + 2, true
		}
	case 'b':
		if pos+3 < len(s) && s[pos+1] == ':' &&
			(s[pos+2] == '0' || s[pos+2] == '1') && s[pos+3] == ';' {
			return pos + 4, true
		}
	case 'i', 'r', 'R':
		if pos+1 < len(s) && s[pos+1] == ':' {
			next := pos + 2
			if s[pos] == 'i' && next < len(s) && s[next] == '-' {
				next++
			}
			_, end, ok := phpNumber(s, next, ';')
			return end, ok
		}
	case 'd':
		if pos+1 < len(s) && s[pos+1] == ':' {
			if end := strings.IndexByte(s[pos+2:], ';'); end > 0 {
				return pos + 2 + end + 1, true
			}
		}
	case 's', 'E':
		return phpStringEnd(s, pos, s[pos])
	case 'a':
		if pos+1 >= len(s) || s[pos+1] != ':' {
			return 0, false
		}
		count, next, ok := phpNumber(s, pos+2, ':')
		if !ok || next >= len(s) || s[next] != '{' {
			return 0, false
		}
		pos = next + 1
		for i := 0; i < count; i++ {
			if pos < len(s) && s[pos] == 'i' {
				pos, ok = phpValueEnd(s, pos, depth+1)
			} else {
				pos, ok = phpStringEnd(s, pos, 's')
			}
			if !ok {
				return 0, false
			}
			pos, ok = phpValueEnd(s, pos, depth+1)
			if !ok {
				return 0, false
			}
		}
		if pos < len(s) && s[pos] == '}' {
			return pos + 1, true
		}
	case 'O', 'C':
		kind := s[pos]
		if pos+1 >= len(s) || s[pos+1] != ':' {
			return 0, false
		}
		declared, next, ok := phpNumber(s, pos+2, ':')
		if !ok {
			return 0, false
		}
		pos = next
		if pos < len(s) && s[pos] == '\\' {
			pos++
		}
		if pos >= len(s) || s[pos] != '"' || declared > len(s)-pos-1 {
			return 0, false
		}
		pos += 1 + declared
		if pos < len(s) && s[pos] == '\\' {
			pos++
		}
		if pos+1 >= len(s) || s[pos] != '"' || s[pos+1] != ':' {
			return 0, false
		}
		count, next, ok := phpNumber(s, pos+2, ':')
		if !ok || next >= len(s) || s[next] != '{' {
			return 0, false
		}
		end, ok := phpBlockEnd(s[next+1:], kind, count, depth+1)
		if ok {
			return next + 1 + end, true
		}
	}
	return 0, false
}

// tolerantUnescape percent-decodes one pass, leaving invalid
// escapes literal instead of failing the whole body.
func tolerantUnescape(body string, plusAsSpace bool) string {
	var out strings.Builder
	out.Grow(len(body))
	for i := 0; i < len(body); i++ {
		switch {
		case body[i] == '%' && i+2 < len(body) && isHex(body[i+1]) && isHex(body[i+2]):
			out.WriteByte(hexValue(body[i+1])<<4 | hexValue(body[i+2]))
			i += 2
		case body[i] == '+' && plusAsSpace:
			out.WriteByte(' ')
		default:
			out.WriteByte(body[i])
		}
	}
	return out.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func hexValue(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// hasRawPickle reports whether the body carries raw
// protocol 2–5 pickle bytes: the 0x80 protocol byte, a
// plausible first opcode, and a STOP opcode somewhere
// after it.
func hasRawPickle(body string) bool {
	// A STOP byte exists after position i+2 iff the last
	// '.' in the body is past it. Computing that once
	// keeps the scan linear; rescanning the tail at every
	// candidate header was quadratic on header-shaped
	// noise with no STOP (wave-8 review).
	lastStop := strings.LastIndexByte(body, '.')
	if lastStop < 0 {
		return false
	}
	for i := 0; i+2 < len(body) && i+2 < lastStop; i++ {
		if body[i] != 0x80 || body[i+1] < 2 || body[i+1] > 5 {
			continue
		}
		if isPickleOpcode(body[i+2]) {
			return true
		}
	}
	return false
}

// hasBase64Pickle reports whether any contiguous
// base64-ish token in the body decodes whole to a
// pickle stream.
func hasBase64Pickle(body string) bool {
	for _, token := range base64TokenRe.FindAllString(body, -1) {
		if len(token) > maxBase64Token {
			continue
		}
		// A form field glues its name to the value with '='
		// (data=<pickle>); the value after each '=' is a
		// candidate token too.
		candidates := []string{token}
		// Only the first few '=' splits are candidates: a
		// form value sits after the first '=', and trying
		// every suffix of a separator-stuffed token would
		// make decoding quadratic (wave 51).
		for i, splits := 0, 0; i < len(token) && splits < 3; i++ {
			if token[i] == '=' && i+1 < len(token) {
				candidates = append(candidates, token[i+1:])
				splits++
			}
		}
		for _, candidate := range candidates {
			if decodesToPickle(candidate) {
				return true
			}
		}
	}
	return false
}

// decodesToPickle reports whether one base64-ish token decodes
// whole to a pickle stream.
func decodesToPickle(token string) bool {
	trimmed := strings.TrimRight(token, "=")
	if strings.ContainsAny(trimmed, "-_") {
		trimmed = perfReplacer1.Replace(trimmed)
	}
	decoded, err := base64.RawStdEncoding.DecodeString(trimmed)
	if err != nil {
		return false
	}
	return isPickleStream(decoded)
}

// isPickleStream reports whether decoded bytes are a
// whole pickle stream ending in the STOP opcode '.'.
func isPickleStream(b []byte) bool {
	if len(b) < 4 || b[len(b)-1] != '.' {
		return false
	}
	if b[0] == 0x80 && b[1] >= 2 && b[1] <= 5 {
		return isPickleOpcode(b[2])
	}
	s := string(b)
	for _, prefix := range []string{
		"(dp", "(lp",
		"c__builtin__\n", "c__main__\n", "cbuiltins\n",
		"cposix\n", "cos\n", "cnt\n", "csubprocess\n",
		"ccodecs\n", "ccommands\n", "cpty\n", "cwebbrowser\n",
	} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// isPickleOpcode reports whether a byte is a plausible
// first opcode after a protocol header.
func isPickleOpcode(op byte) bool {
	switch op {
	case 0x95, // FRAME
		'c',           // GLOBAL
		'}', ']', ')', // EMPTY_DICT / EMPTY_LIST / EMPTY_TUPLE
		'q', 'r', // BINPUT / LONG_BINPUT
		0x8c, 'X', 'T', 'U', 'S', // string constructors
		'N', 0x88, 0x89, // NONE / NEWTRUE / NEWFALSE
		'K', 'M', 'J', 'G', 'F', 'I', 'L', // int/float constructors
		0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94: // EMPTY_SET … MEMOIZE
		return true
	}
	return false
}

// hasHTMLEntity reports whether the text carries an HTML
// entity spelling that could hide markup, its quotes or
// its whitespace (&lt;, &quot;, &Tab;, &NewLine;, &#…;,
// uppercase forms included).
func hasHTMLEntity(text string) bool {
	lower := asciiLower(text)
	for _, entity := range []string{
		"&lt;", "&gt;", "&quot;", "&apos;", "&amp;", "&#",
		"&tab;", "&newline;",
	} {
		if strings.Contains(lower, entity) {
			return true
		}
	}
	return false
}

// asciiLower lower-cases ASCII only, preserving byte
// offsets into the original body.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// decodeUTF16 decodes a UTF-16LE/BE body (BOM or the
// telltale NUL pattern of ASCII markup) to UTF-8 text.
func decodeUTF16(s string) (string, bool) {
	bigEndian := false
	rest := s
	switch {
	case strings.HasPrefix(s, "\xff\xfe"):
		rest = s[2:]
	case strings.HasPrefix(s, "\xfe\xff"):
		bigEndian = true
		rest = s[2:]
	default:
		if len(s) < 4 {
			return "", false
		}
		// Bare UTF-16 ASCII markup: NULs on one side only.
		le, be := 0, 0
		for i := 0; i+1 < len(s) && i < 64; i += 2 {
			if s[i] != 0 && s[i+1] == 0 {
				le++
			}
			if s[i] == 0 && s[i+1] != 0 {
				be++
			}
		}
		if le >= 4 && be == 0 {
		} else if be >= 4 && le == 0 {
			bigEndian = true
		} else {
			return "", false
		}
	}
	var b strings.Builder
	for i := 0; i+1 < len(rest); i += 2 {
		var r rune
		if bigEndian {
			r = rune(rest[i])<<8 | rune(rest[i+1])
		} else {
			r = rune(rest[i]) | rune(rest[i+1])<<8
		}
		if r >= 0xd800 && r <= 0xdbff && i+3 < len(rest) {
			var lo rune
			if bigEndian {
				lo = rune(rest[i+2])<<8 | rune(rest[i+3])
			} else {
				lo = rune(rest[i+2]) | rune(rest[i+3])<<8
			}
			if lo >= 0xdc00 && lo <= 0xdfff {
				r = 0x10000 + (r-0xd800)<<10 + (lo - 0xdc00)
				i += 2
			}
		}
		b.WriteRune(r)
	}
	return b.String(), true
}

// endpointTemplate renders scheme://host/path with
// numeric and UUID segments folded to {id}. The query
// string, fragment and any userinfo are stripped.
func endpointTemplate(rawURL string) string {
	parsed, err := url.Parse(browserURLSpelling(rawURL))
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		seg = cleanSegment(seg)
		if seg == "" {
			continue
		}
		if numericRe.MatchString(seg) || uuidRe.MatchString(seg) {
			segments = append(segments, "{id}")
		} else if folded, ok := reviewSegment(seg); ok {
			segments = append(segments, folded)
		} else {
			segments = append(segments, models.FoldPathSegment(folded))
		}
	}
	endpoint := "/" + strings.Join(segments, "/")
	if parsed.Host != "" {
		scheme := strings.ToLower(parsed.Scheme)
		host := canonicalHostPort(scheme, parsed.Host)
		if scheme == "" {
			// Protocol-relative: no scheme was recorded, so
			// none is forged into the template.
			endpoint = "//" + host + endpoint
		} else {
			endpoint = scheme + "://" + host + endpoint
		}
	}
	return endpoint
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

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("-", "+", "_", "/")
