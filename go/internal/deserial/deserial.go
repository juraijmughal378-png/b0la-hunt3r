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
// object (O:<len>:"<class>":<count>:{…} with the length
// matching the class name), .NET BinaryFormatter (a
// base64 token starting AAEAAAD/////…, the raw/hex header
// bytes, or its fully qualified type name at a token
// boundary), a YAML !!python/object, /name or /module tag
// (including the /apply and /new forms), and a Python pickle — raw
// protocol-0 text with a strong opcode prefix, raw
// protocol 2–5 bytes, or a contiguous base64-ish token
// that decodes to a protocol 0–5 pickle stream ending
// in the STOP opcode. One percent-decoding pass is
// tried as well as the body as recorded, so a
// form-encoded serialized field is not invisible merely
// for being encoded.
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
	"encoding/base64"
	"fmt"
	"net"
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
)

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe = regexp.MustCompile(`^\d+$`)

	// Java hex: the AC ED magic plus 00 05 stream version
	// at a token boundary (a quote, '=', whitespace, …),
	// so aced inside a longer hex identifier is ignored
	// while a hex stream continuing past the magic counts.
	javaHexRe = regexp.MustCompile(`(?i)(?:^|[^0-9a-z])aced0005`)
	// .NET BinaryFormatter header bytes in hex, likewise
	// at a token boundary.
	dotNetHexRe = regexp.MustCompile(`(?i)(?:^|[^0-9a-z])0001000000ffffffff`)

	// PHP serialized object: O:<class-name length>:"<class>":
	// <property count>:{…, with the quotes optionally
	// JSON-escaped, at a token boundary so the tail of a
	// longer word cannot match. The declared length is
	// checked against the class name in hasPHPObject, so a
	// prose mention with a lying length does not inventory.
	phpObjectRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])O:(\d+):\\?"([A-Za-z_\\][A-Za-z0-9_\\]*)\\?":\d+:\{`)

	// YAML unsafe construction tags: !!python/object and
	// its /apply and /new forms, plus the expanded
	// tag:yaml.org spelling. RE2 has no lookahead, so the
	// following delimiter is consumed.
	yamlTagRe = regexp.MustCompile(`(?:!!python/(?:object(?:/(?:apply|new))?|name|module)(?:$|[\s:\]\},])|!<tag:yaml\.org,2002:python/(?:object(?:/(?:apply|new))?|name|module)(?::[^>\s]+)?>)`)

	// Pickle protocol 0 in raw text: only strong opcode
	// prefixes (dict/list memo, GLOBAL of a module whose
	// reconstruction is the classic payload shape, INST),
	// with real or JSON-escaped newlines.
	pickleTextRe = regexp.MustCompile(`(?:^|[\s"':=(\[{,;])(?:\(dp\d+|\(lp\d+|c(?:__builtin__|__main__|builtins|posix|os|subprocess)(?:\r\n|\n|\\r\\n|\\n)|\(i[\w.]+(?:\r\n|\n|\\r\\n|\\n)[\w]+(?:\r\n|\n|\\r\\n|\\n))`)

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
	where := fmt.Sprintf("%s %s carried a %s marker", e.Method, e.Endpoint, e.Marker)
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s; body not recorded",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictDeserializationMarkerServed:
		return fmt.Sprintf("%s and was served 2xx (%s) — signal only: a 2xx does not prove the server deserialized it; confirm live whether the format reaches a decoder; fix if confirmed: do not deserialize untrusted input — use a data-only format, or sign and allowlist types",
			where, seen)
	case VerdictMarkerRefused:
		return fmt.Sprintf("%s and every recorded attempt was refused 4xx (%s) — consistent with the marker being rejected",
			where, seen)
	default:
		return fmt.Sprintf("%s with no 2xx serve and not only 4xx refusals (%s) — cannot be judged from the recording alone",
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
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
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
			agg.identities[ex.IdentityLabel] = true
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
// The body as recorded and one percent-decoded pass are
// both read; the body itself is never retained.
func detectMarkers(body string) []string {
	if body == "" {
		return nil
	}
	found := map[string]bool{}
	scanBody(body, found)
	if strings.Contains(body, "%") || strings.Contains(body, "+") {
		// Tolerant one-pass decoding: an invalid escape elsewhere
		// in the body must not blind the pass (url.PathUnescape
		// fails the whole string on one %zz).
		for _, plusAsSpace := range []bool{false, true} {
			if decoded := tolerantUnescape(body, plusAsSpace); decoded != body {
				scanBody(decoded, found)
			}
		}
	}
	out := []string{}
	for _, marker := range []string{
		MarkerJavaSerialized,
		MarkerPHPSerializedObject,
		MarkerDotNetBinaryFormatter,
		MarkerYAMLUnsafeTag,
		MarkerPythonPickle,
	} {
		if found[marker] {
			out = append(out, marker)
		}
	}
	return out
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
// backslashes in a namespaced name count once).
func hasPHPObject(body string) bool {
	for _, match := range phpObjectRe.FindAllStringSubmatch(body, -1) {
		declared, err := strconv.Atoi(match[1])
		if err != nil {
			continue
		}
		// The capture may swallow the backslash of an escaped
		// closing quote; a class name never ends in one.
		class := strings.ReplaceAll(strings.TrimSuffix(match[2], `\`), `\\`, `\`)
		if len(class) == declared {
			return true
		}
	}
	return false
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
		for i := 0; i < len(token); i++ {
			if token[i] == '=' && i+1 < len(token) {
				candidates = append(candidates, token[i+1:])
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
		trimmed = strings.NewReplacer("-", "+", "_", "/").Replace(trimmed)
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
		"cposix\n", "cos\n", "csubprocess\n",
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

// endpointTemplate renders scheme://host/path with
// numeric and UUID segments folded to {id}. The query
// string, fragment and any userinfo are stripped.
func endpointTemplate(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		if numericRe.MatchString(seg) || uuidRe.MatchString(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	endpoint := "/" + strings.Join(segments, "/")
	if parsed.Host != "" {
		scheme := strings.ToLower(parsed.Scheme)
		host := foldHost(scheme, parsed.Host)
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

// foldHost lowercases a host and folds the spellings that name
// the same authority: a trailing root dot and the scheme's
// default port (with or without leading zeros).
func foldHost(scheme, host string) string {
	host = strings.ToLower(host)
	if hostname, port, err := net.SplitHostPort(host); err == nil {
		if code, err := strconv.Atoi(port); err == nil &&
			(scheme == "https" && code == 443 || scheme == "http" && code == 80) {
			host = hostname
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
		}
	}
	return strings.TrimSuffix(host, ".")
}
