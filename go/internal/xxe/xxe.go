// Package xxe is the XXE and unsafe-deserialization
// surface inventory over recorded traffic: the request
// bodies that hand the server a document or object graph
// to reconstruct.
//
// Two families ride in recorded request bodies. The first
// is XML with an external reference: a DOCTYPE declaring
// an ENTITY (plain or parameter, %name) with a SYSTEM or
// PUBLIC identifier, or a DOCTYPE naming an external DTD
// subset — the shapes that make a parser fetch a file or
// URL the sender chose (XXE) when DTD processing is on.
// The second is a serialized object in a format whose
// decoder rebuilds arbitrary types: Java serialization
// (base64 rO0AB…, hex aced0005…, or the raw AC ED 00 05
// magic), a PHP serialized object (O:<len>:"…"), .NET
// BinaryFormatter (its base64 AAEAAAD/////… header, the
// raw/hex header bytes, or its fully qualified type
// name), a YAML !!python/object tag (including the
// /apply and /new forms), and a Python pickle — raw
// protocol-0 text with a strong opcode prefix, raw
// protocol 2–5 bytes, or a contiguous base64-ish token
// that decodes to a protocol 0–5 pickle stream ending in
// the STOP opcode. One percent-decoding pass is tried as
// well as the body as recorded, so a form-encoded XML or
// serialized field is not invisible merely for being
// encoded.
//
// Entries are grouped by (method, endpoint template,
// marker kind) — the endpoint is scheme://host/path with
// numeric and UUID path segments folded to {id} and the
// query string and userinfo stripped; a recording without
// a host templates to its path alone — and judged,
// loudest first:
//
//   - external_entity_served: an external entity or
//     external DTD declaration (DOCTYPE ENTITY SYSTEM /
//     PUBLIC) was served 2xx at least once.
//   - deserialization_marker_served: a deserialization
//     marker was served 2xx at least once.
//   - marker_inconclusive: no 2xx serve and not only 4xx
//     refusals (3xx, 5xx, status 0, a refusal mixed with
//     another failure, …) — cannot be judged from the
//     recording alone.
//   - marker_refused: every recorded attempt was refused
//     with a 4xx — consistent with the marker being
//     rejected, still inventoried.
//
// A verdict is a signal, never a finding. models.Exchange
// records no headers, so there is no Content-Type to show
// which parser, if any, the body reached; a 2xx does not
// prove the entity was resolved or the object
// deserialized (the server may store, ignore or
// field-reject the body and still answer 200), and a 4xx
// may be unrelated validation. Confirmation needs a live
// probe; the oracle — never this inventory — decides.
//
// Limits, stated plainly: internal ENTITY declarations
// alone and bare entity references (&name;) are not
// inventoried — only external SYSTEM/PUBLIC declarations
// are — so internal-entity expansion (billion laughs) is
// out of scope here. Pickle detection is deliberately
// conservative ("safely detectable"): a base64-ish token
// must decode whole to a recognised pickle header ending
// in STOP, so a pickle split across lines, truncated, or
// nested inside another encoding is missed rather than
// guessed at. Java hex must carry the full aced0005
// magic-and-version at a token boundary, not a bare aced
// substring inside a longer hex value. Benign XML, JSON
// and YAML without these markers are ignored.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, and bodies never
// recorded — an entry keeps the marker kind only, never
// any part of the body that carried it.
package xxe

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts, in reporting (severity) order.
const (
	VerdictExternalEntityServed        = "external_entity_served"
	VerdictDeserializationMarkerServed = "deserialization_marker_served"
	VerdictMarkerInconclusive          = "marker_inconclusive"
	VerdictMarkerRefused               = "marker_refused"
)

// Marker kinds. These are all that is ever kept about a
// body: which kind of marker it carried, never the body.
const (
	MarkerXMLExternalEntity     = "xml_external_entity"
	MarkerXMLExternalDTD        = "xml_external_dtd"
	MarkerJavaSerialized        = "java_serialized"
	MarkerPHPSerializedObject   = "php_serialized_object"
	MarkerDotNetBinaryFormatter = "dotnet_binary_formatter"
	MarkerYAMLUnsafeTag         = "yaml_python_object_tag"
	MarkerPythonPickle          = "python_pickle"
)

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe = regexp.MustCompile(`^\d+$`)

	// A DOCTYPE must be present before an external entity
	// declaration counts; the declaration itself is
	// <!ENTITY name SYSTEM "…">, <!ENTITY % name SYSTEM
	// "…"> or the PUBLIC forms. Keywords are matched
	// case-insensitively: a lenient parser may accept a
	// spelling a strict one rejects, and the structure
	// required here does not occur in benign XML. The
	// quote may be JSON-escaped (SYSTEM \"…\").
	doctypeRe        = regexp.MustCompile(`(?i)<!DOCTYPE\s`)
	externalEntityRe = regexp.MustCompile(`(?i)<!ENTITY\s+(?:%\s*)?\S+\s+(?:SYSTEM|PUBLIC)\s+\\?["']`)
	externalDTDRe    = regexp.MustCompile(`(?i)<!DOCTYPE\s+\S+\s+(?:SYSTEM|PUBLIC)\s+\\?["']`)

	// Java hex: the AC ED magic plus 00 05 stream version
	// at a token boundary (a quote, '=', whitespace, …),
	// so aced inside a longer hex identifier is ignored
	// while a hex stream continuing past the magic counts.
	javaHexRe = regexp.MustCompile(`(?i)(?:^|[^0-9a-z])aced0005`)
	// .NET BinaryFormatter header bytes in hex, likewise
	// at a token boundary.
	dotNetHexRe = regexp.MustCompile(`(?i)(?:^|[^0-9a-z])0001000000ffffffff`)

	// PHP serialized object: O:<class-name length>:"…",
	// with the quote optionally JSON-escaped, at a token
	// boundary so the tail of a longer word cannot match.
	phpObjectRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])O:\d+:\\?"`)

	// YAML unsafe construction tags: !!python/object and
	// its /apply and /new forms, plus the expanded
	// tag:yaml.org spelling. RE2 has no lookahead, so the
	// following delimiter is consumed.
	yamlTagRe = regexp.MustCompile(`(?:!!python/object(?:/(?:apply|new))?(?:$|[\s:\]\},])|!<tag:yaml\.org,2002:python/object(?:/(?:apply|new))?(?::[^>\s]+)?>)`)

	// Pickle protocol 0 in raw text: only strong opcode
	// prefixes (dict/list memo, GLOBAL of a module whose
	// reconstruction is the classic payload shape, INST),
	// with real or JSON-escaped newlines.
	pickleTextRe = regexp.MustCompile(`(?:^|[\s"':=(\[{,;])(?:\(dp\d+|\(lp\d+|c(?:__builtin__|__main__|builtins|posix|os|subprocess)(?:\n|\\n)|\(i[\w.]+(?:\n|\\n)[\w]+(?:\n|\\n))`)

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
	case VerdictExternalEntityServed:
		return fmt.Sprintf("%s and was served 2xx (%s) — signal only: a 2xx does not prove the external reference was resolved; confirm live whether the parser fetches it; fix if confirmed: disable DTD processing and external entities in the XML parser",
			where, seen)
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

// Analyze inventories XXE/deserialization markers in the
// recorded request bodies, loudest verdict first, then
// method, endpoint and marker order. Response bodies are
// not read: a marker the server sent is not a surface the
// client can reach.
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
		case agg.served && isXMLMarker(entry.Marker):
			entry.Verdict = VerdictExternalEntityServed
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
	case VerdictExternalEntityServed:
		return 0
	case VerdictDeserializationMarkerServed:
		return 1
	case VerdictMarkerInconclusive:
		return 2
	default: // VerdictMarkerRefused
		return 3
	}
}

func isXMLMarker(marker string) bool {
	return marker == MarkerXMLExternalEntity || marker == MarkerXMLExternalDTD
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
// request body, in a fixed order, each at most once. The
// body as recorded and one percent-decoded pass are both
// read; the body itself is never retained.
func detectMarkers(body string) []string {
	if body == "" {
		return nil
	}
	found := map[string]bool{}
	scanBody(body, found)
	if strings.Contains(body, "%") {
		// Both decodings are tried and unioned with the body
		// as recorded: PathUnescape preserves '+', so a
		// base64 field is not corrupted by decoding a
		// neighbouring field, while QueryUnescape reads a
		// form-encoded field's '+' as the space it encodes.
		for _, unescape := range []func(string) (string, error){
			url.PathUnescape, url.QueryUnescape,
		} {
			if decoded, err := unescape(body); err == nil && decoded != body {
				scanBody(decoded, found)
			}
		}
	}
	out := []string{}
	for _, marker := range []string{
		MarkerXMLExternalEntity,
		MarkerXMLExternalDTD,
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
	if loc := doctypeRe.FindStringIndex(body); loc != nil {
		rest := body[loc[0]:]
		if externalEntityRe.MatchString(rest) {
			found[MarkerXMLExternalEntity] = true
		}
		if externalDTDRe.MatchString(rest) {
			found[MarkerXMLExternalDTD] = true
		}
	}
	if strings.Contains(body, "rO0AB") ||
		strings.Contains(body, javaRawMagic) ||
		javaHexRe.MatchString(body) {
		found[MarkerJavaSerialized] = true
	}
	if phpObjectRe.MatchString(body) {
		found[MarkerPHPSerializedObject] = true
	}
	if strings.Contains(body, "AAEAAAD/////") ||
		strings.Contains(body, "AAEAAAD_____") ||
		strings.Contains(body, dotNetRawHeader) ||
		strings.Contains(body, dotNetTypeName) ||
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

// hasRawPickle reports whether the body carries raw
// protocol 2–5 pickle bytes: the 0x80 protocol byte, a
// plausible first opcode, and a STOP opcode somewhere
// after it. The protocol byte alone is common in binary
// data; the opcode-and-STOP shape is what makes it a
// pickle marker rather than a guess.
func hasRawPickle(body string) bool {
	for i := 0; i+2 < len(body); i++ {
		if body[i] != 0x80 || body[i+1] < 2 || body[i+1] > 5 {
			continue
		}
		if !isPickleOpcode(body[i+2]) {
			continue
		}
		if strings.IndexByte(body[i+3:], '.') >= 0 {
			return true
		}
	}
	return false
}

// hasBase64Pickle reports whether any contiguous
// base64-ish token in the body decodes whole to a pickle
// stream. Tokens are tried as recorded and, when they
// carry URL-safe characters, translated; padding may be
// present or omitted.
func hasBase64Pickle(body string) bool {
	for _, token := range base64TokenRe.FindAllString(body, -1) {
		if len(token) > maxBase64Token {
			continue
		}
		trimmed := strings.TrimRight(token, "=")
		if strings.ContainsAny(trimmed, "-_") {
			trimmed = strings.NewReplacer("-", "+", "_", "/").Replace(trimmed)
		}
		decoded, err := base64.RawStdEncoding.DecodeString(trimmed)
		if err != nil {
			continue
		}
		if isPickleStream(decoded) {
			return true
		}
	}
	return false
}

// isPickleStream reports whether decoded bytes are a
// whole pickle stream: a protocol 2–5 header with a
// plausible first opcode, or a protocol-0 strong prefix,
// ending in the STOP opcode '.'.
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
// first opcode after a protocol header: FRAME (protocol
// 4/5), GLOBAL, the empty-container opcodes, memo and
// string/number/bool constructors, and the protocol 4/5
// stack opcodes.
func isPickleOpcode(op byte) bool {
	switch op {
	case 0x95, // FRAME
		'c',           // GLOBAL
		'}', ']', ')', // EMPTY_DICT / EMPTY_LIST / EMPTY_TUPLE
		'q', 'r', // BINPUT / LONG_BINPUT
		0x8c, 'X', 'T', 'U', 'S', // SHORT_BINUNICODE / BINUNICODE / BINSTRING / SHORT_BINSTRING / STRING
		'N', 0x88, 0x89, // NONE / NEWTRUE / NEWFALSE
		'K', 'M', 'J', 'G', 'F', 'I', 'L', // int/float constructors
		0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94: // EMPTY_SET … MEMOIZE
		return true
	}
	return false
}

// endpointTemplate renders scheme://host/path with
// numeric and UUID segments folded to {id}. The query
// string, fragment and any userinfo are stripped, so no
// credential value can land in an entry; scheme and host
// are lowercased and a trailing slash is dropped so
// spellings of one endpoint group together. A recording
// without a host templates to its path alone, and a
// malformed URL to "/".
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
			segments = append(segments, seg)
		}
	}
	endpoint := "/" + strings.Join(segments, "/")
	if parsed.Host != "" {
		endpoint = strings.ToLower(parsed.Scheme) + "://" +
			strings.ToLower(parsed.Host) + endpoint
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
