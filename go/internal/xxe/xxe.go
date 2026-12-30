// Package xxe is the XXE surface inventory over
// recorded traffic: request bodies that hand the server
// an XML document with an external reference to resolve.
//
// A marker is XML with a DOCTYPE declaring an ENTITY
// (plain or parameter, %name) with a SYSTEM or PUBLIC
// identifier, or a DOCTYPE naming an external DTD
// subset — the shapes that make a parser fetch a file
// or URL the sender chose (XXE) when DTD processing is
// on. Encodings a receiving stack may unwrap first are
// read too (UTF-16, two percent-decoding passes, JSON
// escapes, HTML entities), so an encoded XML field
// is not invisible merely for being encoded; a marker
// quoted in a comment, CDATA section, processing
// instruction or quoted literal, or trailing outside
// the internal subset, resolves nothing and is not
// inventoried.
//
// Split note (2026-12-10, wave 7): this module
// previously also carried the unsafe-deserialization
// markers (Java/PHP/.NET/YAML/pickle). Those moved to
// internal/deserial with their own verdict family, CLI
// command and remediation — XML external-reference
// resolution and native object reconstruction are
// different parsers with different fixes. Detection of
// the XML shapes here is unchanged.
//
// Entries are grouped by (method, endpoint template,
// marker kind) — the endpoint is scheme://host/path
// with numeric and UUID path segments folded to {id}
// and the query string and userinfo stripped; a
// recording without a host templates to its path alone
// — and judged, loudest first:
//
//   - external_entity_served: an external entity or
//     external DTD declaration was served 2xx at least
//     once.
//   - marker_inconclusive: no 2xx serve and not only
//     4xx refusals (3xx, 5xx, status 0, a refusal mixed
//     with another failure, …) — cannot be judged from
//     the recording alone.
//   - marker_refused: every recorded attempt was
//     refused with a 4xx — consistent with the marker
//     being rejected, still inventoried.
//
// A verdict is a signal, never a finding. Content-Type
// is not judged here, so nothing shows which parser, if
// any, the body reached; a 2xx does not prove the
// entity was resolved (the server may store, ignore or
// field-reject the body and still answer 200), and a
// 4xx may be unrelated validation. Confirmation needs a
// live probe; the oracle — never this inventory —
// decides.
//
// Limits, stated plainly: internal ENTITY declarations
// alone and bare entity references (&name;) are not
// inventoried — only external SYSTEM/PUBLIC
// declarations are — so internal-entity expansion
// (billion laughs) is out of scope here. Benign XML
// without these markers is ignored.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, and bodies
// never recorded — an entry keeps the marker kind only,
// never any part of the body that carried it.
package xxe

import (
	"crypto/sha256"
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
	VerdictExternalEntityServed = "external_entity_served"
	VerdictMarkerInconclusive   = "marker_inconclusive"
	VerdictMarkerRefused        = "marker_refused"
)

// Marker kinds. These are all that is ever kept about a
// body: which kind of marker it carried, never the body.
const (
	MarkerXMLExternalEntity  = "xml_external_entity"
	MarkerXMLExternalDTD     = "xml_external_dtd"
	MarkerXMLExternalInclude = "xml_external_include"
	MarkerXMLStylesheetPI    = "xml_stylesheet_pi"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^-?\d+$`)

	// A DOCTYPE must be present before an external entity
	// declaration counts; the declaration itself is
	// <!ENTITY name SYSTEM "…">, <!ENTITY % name SYSTEM
	// "…"> or the PUBLIC forms. Keywords are matched
	// case-insensitively: a lenient parser may accept a
	// spelling a strict one rejects, and the structure
	// required here does not occur in benign XML. The
	// quote may be JSON-escaped (SYSTEM \"…\").
	// XML whitespace is space/tab/CR/LF only — a form
	// feed separator is not a declaration a parser reads.
	// PUBLIC needs both literals; SYSTEM one. Names must
	// be XML names and a parameter entity needs whitespace
	// after its %; literals close with the quote that
	// opened them (the other quote may appear inside);
	// and the declaration must actually close — an entity
	// decl with garbage after its literal, or none of the
	// closing '>', and a DOCTYPE head with garbage after
	// its external identifier, are declarations no parser
	// reads. An unparsed entity's NDATA tail and a comment
	// or PI trailing the external identifier still count.
	// The system identifier is captured (groups 1-4): an
	// empty or fragment-only literal names the current
	// document and fetches nothing (wave 7, 2026-12-30).
	externalEntityRe = regexp.MustCompile(`(?i)^<!ENTITY[ \t\r\n]+(?:%[ \t\r\n]+)?(?:\p{L}|_|:)(?:\p{L}|\p{N}|[_.:-])*[ \t\r\n]+(?:SYSTEM[ \t\r\n]+(?:\\?"([^"]*)\\?"|\\?'([^']*)\\?')|PUBLIC[ \t\r\n]+(?:\\?"[^"]*\\?"|\\?'[^']*\\?')[ \t\r\n]+(?:\\?"([^"]*)\\?"|\\?'([^']*)\\?'))(?:[ \t\r\n]+NDATA[ \t\r\n]+(?:\p{L}|_|:)(?:\p{L}|\p{N}|[_.:-])*)?[ \t\r\n]*>`)
	// An internal parameter-entity declaration whose
	// literal is itself markup: <!ENTITY % a "<!ENTITY
	// x SYSTEM '…'>">. The literal is inert until a
	// %a; reference between declarations expands it
	// (wave 6A) — hasExternalEntity tracks both halves.
	peInternalRe  = regexp.MustCompile(`(?i)^<!ENTITY[ \t\r\n]+%[ \t\r\n]+((?:\p{L}|_|:)(?:\p{L}|\p{N}|[_.:-])*)[ \t\r\n]+(?:"([^"]*)"|'([^']*)')[ \t\r\n]*>`)
	peRefRe       = regexp.MustCompile(`^%((?:\p{L}|_|:)(?:\p{L}|\p{N}|[_.:-])*);`)
	externalDTDRe = regexp.MustCompile(`(?i)^[ \t\r\n]+(?:\p{L}|_|:)(?:\p{L}|\p{N}|[_.:-])*[ \t\r\n]+(?:SYSTEM[ \t\r\n]+(?:\\?"([^"]*)\\?"|\\?'([^']*)\\?')|PUBLIC[ \t\r\n]+(?:\\?"[^"]*\\?"|\\?'[^']*\\?')[ \t\r\n]+(?:\\?"([^"]*)\\?"|\\?'([^']*)\\?'))(?:[ \t\r\n]+(?:<!--(?:[^-]|-[^-])*-->|<\?[^?]*\?>))*[ \t\r\n]*$`)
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
	// Hand-built entries are scrubbed the same way
	// Analyze scrubs recorded ones (2026-12-23).
	marker := e.Marker
	if marker != MarkerXMLExternalEntity && marker != MarkerXMLExternalDTD &&
		marker != MarkerXMLExternalInclude && marker != MarkerXMLStylesheetPI {
		marker = "{redacted}"
	}
	identities := []string{}
	seenID := map[string]bool{}
	for _, identity := range e.Identities {
		if cleaned := normalizeLabel(identity); cleaned != "" && !seenID[cleaned] {
			seenID[cleaned] = true
			identities = append(identities, cleaned)
		}
	}
	where := fmt.Sprintf("%s %s carried a %s marker",
		normalizeMethod(e.Method), endpointTemplate(e.Endpoint), marker)
	statuses := reviewDedupeInts(e.Statuses)
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s; body not recorded",
		reviewClampHits(e.Hits), strings.Join(identities, ", "), joinStatuses(statuses))
	// A hand-built verdict its own statuses refute
	// claims nothing (2026-12-26).
	served := false
	for _, status := range statuses {
		if status >= 200 && status < 300 {
			served = true
		}
	}
	verdict := e.Verdict
	if verdict == VerdictExternalEntityServed && !served {
		verdict = VerdictMarkerInconclusive
	}
	if verdict == VerdictMarkerRefused && !onlyRefused(statuses) {
		verdict = VerdictMarkerInconclusive
	}
	switch verdict {
	case VerdictExternalEntityServed:
		return fmt.Sprintf("%s and was served 2xx (%s) — signal only: a 2xx does not prove the external reference was resolved; confirm live whether the parser fetches it; fix if confirmed: disable DTD processing and external entities in the XML parser",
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

// Analyze inventories XXE markers in the recorded
// request bodies, loudest verdict first, then method,
// endpoint and marker order. Response bodies are not
// read: a marker the server sent is not a surface the
// client can reach. Deserialization markers are
// internal/deserial's axis, not this module's.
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
			entry.Verdict = VerdictExternalEntityServed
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
// Encodings a receiving stack may unwrap before the XML
// parser are read as well as the body as recorded: UTF-16,
// up to two percent-decoding passes, JSON escapes and
// HTML entities. The body itself is never retained.
func detectMarkers(body string) []string {
	if body == "" {
		return nil
	}
	found := map[string]bool{}
	// Hashes, not copies: a huge body's encoded variants
	// must not each be retained for the seen-set.
	seen := map[[32]byte]bool{}
	var scan func(string, int)
	scan = func(text string, depth int) {
		if text == "" || depth > 3 || len(found) == 4 {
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
			// Tolerant decoding: an invalid escape in a
			// sibling field must not blind the pass (url
			// unescaping fails the whole string on %zz).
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
		MarkerXMLExternalEntity,
		MarkerXMLExternalDTD,
		MarkerXMLExternalInclude,
		MarkerXMLStylesheetPI,
	} {
		if found[marker] {
			out = append(out, marker)
		}
	}
	return out
}

// scanBody finds DOCTYPE declarations outside comments,
// CDATA sections and processing instructions. An external
// DTD is read from the declaration head; an external
// entity only from inside the internal subset [...] —
// an ENTITY quoted in a comment or trailing after the
// root element resolves nothing.
func scanBody(body string, found map[string]bool) {
	lower := asciiLower(body)
	// Open-element stack, for namespace scope: a prefix
	// means its nearest in-scope binding, so an inner
	// wrapper rebinding it changes what an inclusion
	// element is (2026-12-29b).
	var frames []nsFrame
	i := 0
	for i < len(body) {
		lt := strings.IndexByte(body[i:], '<')
		if lt < 0 {
			return
		}
		i += lt
		switch {
		case strings.HasPrefix(body[i:], "<!--"):
			end := strings.Index(body[i+4:], "-->")
			if end < 0 {
				return
			}
			i += 4 + end + 3
		case strings.HasPrefix(lower[i:], "<![cdata["):
			end := strings.Index(body[i:], "]]>")
			if end < 0 {
				return
			}
			i += end + 3
		case strings.HasPrefix(body[i:], "<?"):
			end := strings.Index(body[i+2:], "?>")
			if end < 0 {
				return
			}
			if isExternalStylesheetPI(body[i : i+2+end]) {
				found[MarkerXMLStylesheetPI] = true
			}
			i += 2 + end + 2
		case strings.HasPrefix(lower[i:], "<!doctype") &&
			i+9 < len(body) && isXMLSpace(body[i+9]):
			head, subset, next := parseDoctype(body, i+9)
			if externalIDNamesDocument(externalDTDRe, head) {
				found[MarkerXMLExternalDTD] = true
			}
			if subset != "" && hasExternalEntity(subset) {
				found[MarkerXMLExternalEntity] = true
			}
			i = next
		default:
			// An element tag: skip it quote-aware so markup
			// quoted inside an attribute value is inert.
			if i+1 < len(body) && (isNameStart(body[i+1]) || body[i+1] == '/') {
				next := skipTag(body, i)
				tag := body[i:next]
				if body[i+1] == '/' {
					// Close the matching open element and
					// anything left open inside it; its
					// bindings leave scope with it.
					name := tagName(tag)
					for j := len(frames) - 1; j >= 0; j-- {
						if frames[j].name == name {
							frames = frames[:j]
							break
						}
					}
				} else {
					own := tagNamespaces(tag)
					if isExternalInclude(tag, own, frames) {
						found[MarkerXMLExternalInclude] = true
					}
					if !strings.HasSuffix(strings.TrimSpace(tag), "/>") {
						frames = append(frames, nsFrame{tagName(tag), own})
					}
				}
				i = next
			} else {
				i++
			}
		}
	}
}

func isNameStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c >= 0x80
}

// skipTag returns the index just past the '>' ending the
// tag at body[i], honouring quoted attribute values.
func skipTag(body string, i int) int {
	var quote byte
	for i < len(body) {
		c := body[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '>':
			return i + 1
		}
		i++
	}
	return len(body)
}

// parseDoctype splits a DOCTYPE declaration (starting
// just past "<!DOCTYPE") into its head (name and external
// identifier, before any internal subset), the internal
// subset contents, and the index just past the closing
// '>'. Quoted literals may contain brackets; a
// JSON-escaped quote does not close a literal the same
// way in both readings, so \" is treated as a quote
// boundary only when it opens one.
func parseDoctype(body string, i int) (head, subset string, next int) {
	start := i
	var quote byte
	subsetStart := -1
	subsetClosed := false
	for i < len(body) {
		c := body[i]
		if quote == 0 && strings.HasPrefix(body[i:], "<!--") {
			end := strings.Index(body[i+4:], "-->")
			if end < 0 {
				break
			}
			i += 4 + end + 3
			continue
		}
		if quote == 0 && strings.HasPrefix(body[i:], "<?") {
			end := strings.Index(body[i+2:], "?>")
			if end < 0 {
				break
			}
			i += 2 + end + 2
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			i++
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '[':
			if subsetStart < 0 {
				subsetStart = i
				head = body[start:i]
			}
		case ']':
			if subsetStart >= 0 && !subsetClosed {
				subset = body[subsetStart+1 : i]
				subsetClosed = true
			}
		case '>':
			// A '>' inside the internal subset ends a
			// markup declaration, not the DOCTYPE.
			if subsetStart >= 0 && !subsetClosed {
				break
			}
			if subsetStart < 0 {
				head = body[start:i]
			}
			return head, subset, i + 1
		}
		i++
	}
	if subsetStart < 0 {
		head = body[start:]
	} else if !subsetClosed {
		subset = body[subsetStart+1:]
	}
	return head, subset, len(body)
}

// externalIDNamesDocument reports whether an external
// entity/DTD declaration's system identifier (capture
// groups 1-4 of externalEntityRe/externalDTDRe) names a
// document other than the current one. An empty or
// fragment-only literal fetches nothing, so it is not an
// external reference (wave 7, 2026-12-30, href sibling);
// a percent-encoded '#' is path data, not a fragment
// delimiter, and still names a document. Character
// references are not decoded: a system literal is not an
// attribute value, so "&#35;frag" is the literal it
// spells.
func externalIDNamesDocument(re *regexp.Regexp, s string) bool {
	m := re.FindStringSubmatchIndex(s)
	if m == nil {
		return false
	}
	for g := 1; g <= 4; g++ {
		if m[2*g] >= 0 {
			value := strings.TrimSpace(s[m[2*g]:m[2*g+1]])
			return value != "" && !strings.HasPrefix(value, "#")
		}
	}
	return false
}

// hasExternalEntity reports whether the internal subset
// carries an external entity declaration a parser reads:
// a <!ENTITY … SYSTEM/PUBLIC …> at declaration level, not
// one quoted inside a comment, processing instruction,
// CDATA section or a quoted literal (an internal entity's
// value, an attribute default), and not one split by a
// comment, which is not a declaration a parser reads.
// The one quoted form that does count (wave 6A) is the
// parameter-entity wrap: <!ENTITY % a "<!ENTITY x SYSTEM
// '…'>"> %a; — a %name; reference between declarations
// expands its literal as markup. Declared-but-unreferenced
// and referenced-before-declared wraps expand nothing.
func hasExternalEntity(subset string) bool {
	return hasExternalEntityDepth(subset, 0)
}

func hasExternalEntityDepth(subset string, depth int) bool {
	if depth > 4 {
		return false
	}
	lower := asciiLower(subset)
	peValues := map[string]string{}
	// Expansion verdicts memoise per name: many
	// references to one large literal must not rescan
	// it every time (quadratic on a hostile subset).
	peExpanded := map[string]bool{}
	for i := 0; i < len(subset); {
		switch {
		case strings.HasPrefix(subset[i:], "<!--"):
			end := strings.Index(subset[i+4:], "-->")
			if end < 0 {
				return false
			}
			i += 4 + end + 3
		case strings.HasPrefix(lower[i:], "<![cdata["):
			end := strings.Index(subset[i:], "]]>")
			if end < 0 {
				return false
			}
			i += end + 3
		case strings.HasPrefix(subset[i:], "<?"):
			end := strings.Index(subset[i+2:], "?>")
			if end < 0 {
				return false
			}
			i += 2 + end + 2
		case subset[i] == '"' || subset[i] == '\'':
			end := strings.IndexByte(subset[i+1:], subset[i])
			if end < 0 {
				return false
			}
			i += end + 2
		case strings.HasPrefix(lower[i:], "<!entity") &&
			i+8 < len(subset) && isXMLSpace(subset[i+8]):
			if externalIDNamesDocument(externalEntityRe, subset[i:]) {
				return true
			}
			if m := peInternalRe.FindStringSubmatchIndex(subset[i:]); m != nil {
				name := subset[i+m[2] : i+m[3]]
				value := ""
				if m[4] >= 0 {
					value = subset[i+m[4] : i+m[5]]
				} else if m[6] >= 0 {
					value = subset[i+m[6] : i+m[7]]
				}
				// The first declaration binds the name.
				if _, ok := peValues[name]; !ok {
					peValues[name] = value
				}
				i += m[1]
				continue
			}
			i += 8
		case subset[i] == '%':
			if m := peRefRe.FindStringSubmatchIndex(subset[i:]); m != nil {
				name := subset[i+m[2] : i+m[3]]
				if value, ok := peValues[name]; ok {
					expanded, seen := peExpanded[name]
					if !seen {
						expanded = hasExternalEntityDepth(value, depth+1)
						peExpanded[name] = expanded
					}
					if expanded {
						return true
					}
				}
				i += m[1]
				continue
			}
			i++
		default:
			i++
		}
	}
	return false
}

// tolerantUnescape percent-decodes one pass, leaving
// invalid escapes literal instead of failing the body.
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

func isXMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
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

// endpointTemplate renders scheme://host/path with
// numeric (negative included), UUID and ObjectId
// segments folded to {id} (wave 6A: the sibling ID
// rule). The query string, fragment and any userinfo
// are stripped, so no credential value can land in an
// entry; scheme and host are lowercased, dot segments
// resolve and backslash separates the way servers
// resolve them, an over-long segment redacts instead
// of printing verbatim, and a trailing slash is
// dropped so spellings of one endpoint group together.
// A recording without a host templates to its path
// alone, and a malformed URL to "/".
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
		for _, part := range strings.Split(seg, "\\") {
			part = cleanSegment(part)
			switch part {
			case "":
				continue
			case ".":
				continue
			case "..":
				if len(segments) > 0 {
					segments = segments[:len(segments)-1]
				}
				continue
			}
			switch {
			case numericRe.MatchString(part) || uuidRe.MatchString(part) ||
				objectIDRe.MatchString(part):
				segments = append(segments, "{id}")
			case containsSecretPrefix(part) || reviewIDSegment(part):
				segments = append(segments, "{redacted}")
			case len([]rune(part)) > 128:
				segments = append(segments, "{redacted}")
			default:
				segments = append(segments, models.FoldPathSegment(part))
			}
		}
	}
	endpoint := "/" + strings.Join(segments, "/")
	switch {
	case parsed.Host != "" && parsed.Scheme != "":
		endpoint = strings.ToLower(parsed.Scheme) + "://" +
			canonicalHostPort(parsed.Scheme, parsed.Host) + endpoint
	case parsed.Host != "":
		endpoint = "//" + canonicalHostPort("", parsed.Host) + endpoint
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
