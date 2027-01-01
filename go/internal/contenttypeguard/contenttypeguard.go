// Package contenttypeguard inventories declared
// Content-Type versus body-shape agreement in recorded
// responses.
//
// Why it matters: when the declared type and the body
// disagree, the browser's sniffer decides — and it can
// be talked into rendering attacker-influenced bytes as
// HTML. HTML-shaped bytes served as text/plain or an
// image type are the classic stored-XSS-by-upload shape
// (safe only while X-Content-Type-Options: nosniff
// holds everywhere); JSON or plain text served as
// text/html renders as a page, turning API error bodies
// into markup. A text type with no charset leaves the
// encoding to sniffing as well (charsetguard judges the
// charset value itself).
//
// Content-Type is on the recorder's value allowlist, so
// its recorded value is judged. Limitation, stated
// plainly: without captured headers (ResponseHeaders
// nil = not captured) the declared type is unjudgeable
// and the exchange is skipped — never read as "missing".
// A present-but-valueless content-type record (value
// dropped as over-long at capture) is likewise skipped.
//
// Verdicts:
//   - contenttypeguard_html_body_non_html_type (loud):
//     HTML/SVG-shaped body declared as a non-HTML type.
//   - contenttypeguard_non_html_body_html_type (loud):
//     JSON/text/XML-shaped body declared text/html.
//   - contenttypeguard_missing_content_type (quiet, loud
//     when the body is HTML/SVG-shaped): headers captured,
//     no Content-Type present — the sniffer decides alone.
//   - contenttypeguard_missing_charset (quiet): text/*
//     type with no charset parameter.
//   - contenttypeguard_declared_sniffed_mismatch
//     (quiet): declared and sniffed categories disagree
//     in a non-HTML way (e.g. JSON as text/plain).
//   - contenttypeguard_type_matches_body (quiet):
//     declared category matches the body shape — the
//     good shape (suppressed when charset is missing).
//
// Only type categories are recorded — never raw header
// parameters or body bytes. Signals, not findings: a
// mismatch behind nosniff and a strict CSP may be safe.
package contenttypeguard

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictHTMLBodyNonHTMLType = "contenttypeguard_html_body_non_html_type"
	VerdictNonHTMLBodyHTMLType = "contenttypeguard_non_html_body_html_type"
	VerdictMissingContentType  = "contenttypeguard_missing_content_type"
	VerdictMissingCharset      = "contenttypeguard_missing_charset"
	VerdictDeclaredMismatch    = "contenttypeguard_declared_sniffed_mismatch"
	VerdictTypeMatchesBody     = "contenttypeguard_type_matches_body"
)

// maxBodyScan bounds the body sniffed per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated contenttypeguard signal.
// Shapes carries "declared->sniffed" categories only.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Shapes     []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	// Scrub every rendered field (2026-12-25 guard
	// sample 4): a hand-built entry must not leak a
	// secret-shaped method, template, identity or shape,
	// nor mint an unbounded/negative Detail line.
	e.Method = normalizeMethod(e.Method)
	e.Template = scrubTemplateDetail(e.Template)
	if e.Hits < 0 {
		e.Hits = 0
	}
	seenStatus := map[int]bool{}
	cleanStatuses := []int{}
	for _, st := range e.Statuses {
		if st < 100 || st > 599 || seenStatus[st] {
			continue
		}
		seenStatus[st] = true
		cleanStatuses = append(cleanStatuses, st)
		if len(cleanStatuses) == 64 {
			break
		}
	}
	sort.Ints(cleanStatuses)
	e.Statuses = cleanStatuses
	seen := map[string]bool{}
	cleanIDs := []string{}
	for _, id := range e.Identities {
		if cleaned := normalizeLabel(id); cleaned != "" && !seen[cleaned] {
			seen[cleaned] = true
			cleanIDs = append(cleanIDs, cleaned)
			if len(cleanIDs) == 64 {
				break
			}
		}
	}
	cleanShapes := []string{}
	for _, shape := range e.Shapes {
		cleanShapes = append(cleanShapes, scrubShape(shape))
		if len(cleanShapes) == 64 {
			break
		}
	}
	ids := strings.Join(cleanIDs, ", ")
	shapes := strings.Join(cleanShapes, ", ")
	switch e.Verdict {
	case VerdictHTMLBodyNonHTMLType:
		// Neutral wording: this verdict also fires for an
		// SVG body under text/html (html->svg), where
		// "HTML-shaped under a non-HTML type" would state
		// the opposite of the recorded shape (lane D
		// 2027-01-01).
		return signalOnlyDetail(fmt.Sprintf("%s %s served an HTML/SVG-shaped body under a mismatched content type (%s) — content sniffing can render it as a page (stored-XSS-by-upload shape); %d hit(s), identities %s, statuses %v — signal only: nosniff may already neutralise it; fix if confirmed: serve user content from a separate origin with nosniff and an attachment disposition",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	case VerdictNonHTMLBodyHTMLType:
		return signalOnlyDetail(fmt.Sprintf("%s %s served a non-HTML body as text/html (%s) — API/error bytes render as markup; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: declare the real content type",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	case VerdictMissingContentType:
		return signalOnlyDetail(fmt.Sprintf("%s %s served a response with no Content-Type (%s) — the browser sniffs the type itself; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	case VerdictMissingCharset:
		return signalOnlyDetail(fmt.Sprintf("%s %s served a text type with no charset parameter (%s) — encoding is left to sniffing; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	case VerdictDeclaredMismatch:
		return signalOnlyDetail(fmt.Sprintf("%s %s served a body whose shape disagrees with the declared content type (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	default:
		return signalOnlyDetail(fmt.Sprintf("%s %s served a content type matching the body shape (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	}
}

// Analyze inventories content-type/body agreement in
// recorded responses, loud first, then method, template
// and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shape string) {
		method := normalizeMethod(ex.Method)
		// Origin scopes grouping (2026-12-25 guard sample
		// 4): the template is path-only, so the same path
		// on different origins must not pool hits or
		// identities. The key is never rendered.
		origin := originKey(ex.URL)
		// Loud is part of the key: a missing Content-Type
		// is loud over an HTML/SVG body and quiet over any
		// other, and the two must not merge into whichever
		// arrived first (wave 41 CU).
		loudKey := "quiet"
		if loud {
			loudKey = "loud"
		}
		key := strings.Join([]string{origin, method, template, verdict, loudKey}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				origin:     origin,
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				shapes:     map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if label := normalizeLabel(ex.IdentityLabel); label != "" {
			g.identities[label] = true
		}
		g.statuses[ex.Status] = true
		if shape != "" {
			g.shapes[shape] = true
		}
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		if ex.ResponseHeaders == nil {
			continue // declared type unjudgeable
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if strings.Trim(body, " \t\r\n\f\v\ufeff") == "" {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		sniffed := sniffCategory(body)

		// Duplicate Content-Type records are judged each:
		// which duplicate a stack reads is stack-dependent,
		// so judging only the first can miss the loud shape
		// (wave 12 AD). Identical duplicates count once.
		values := models.HeaderValues(ex.ResponseHeaders, "content-type")
		if len(values) == 0 {
			if models.HasHeader(ex.ResponseHeaders, "content-type") {
				continue // present, value unrecorded: unjudgeable
			}
			// No declared type at all leaves the sniffer
			// fully in charge: an HTML/SVG body here is at
			// least as loud as one under a wrong type
			// (wave 41 CU).
			add(ex, template, VerdictMissingContentType,
				sniffed == "html" || sniffed == "svg",
				"declared:absent->"+sniffed)
			continue
		}
		seenValue := map[string]bool{}
		seenAdd := map[string]bool{}
		addOnce := func(verdict string, loud bool, shape string) {
			if key := verdict + "\x00" + shape; !seenAdd[key] {
				seenAdd[key] = true
				add(ex, template, verdict, loud, shape)
			}
		}
		// Copies folded into one record by a proxy
		// ("application/json, text/html") are the same
		// ambiguity as duplicate records, so each comma
		// part is judged too; a comma inside a quoted
		// parameter is not a fold (lane D 2027-01-01).
		var folded []string
		for _, value := range values {
			folded = append(folded, splitQuotedSep(value, ',')...)
		}
		for _, ct := range folded {
			ct = strings.TrimSpace(ct)
			if ct == "" || seenValue[ct] {
				continue
			}
			seenValue[ct] = true
			declared := declaredCategory(ct)
			shape := declared + "->" + sniffed
			missingCharset := isTextType(ct) && !hasCharsetParam(ct)

			loud := false
			switch {
			case (sniffed == "html" && declared != "html") ||
				(sniffed == "svg" && declared != "svg"):
				addOnce(VerdictHTMLBodyNonHTMLType, true, shape)
				loud = true
			case declared == "html" &&
				(sniffed == "json" || sniffed == "text" || sniffed == "xml"):
				addOnce(VerdictNonHTMLBodyHTMLType, true, shape)
				loud = true
			}
			if missingCharset {
				addOnce(VerdictMissingCharset, false, shape)
			}
			if loud {
				continue
			}
			switch {
			case compatible(declared, sniffed):
				if !missingCharset {
					addOnce(VerdictTypeMatchesBody, false, shape)
				}
			case declared == "other" || declared == "octet-stream" ||
				sniffed == "binary":
				// Unknown/opaque declared types and generic
				// binary bodies prove no disagreement. A text body
				// under a known non-text type (image, pdf,
				// json, media…) does disagree (wave 41 CU:
				// it was silently suppressed).
			default:
				addOnce(VerdictDeclaredMismatch, false, shape)
			}
		}
	}

	type ranked struct {
		entry  Entry
		origin string
	}
	rankedOut := make([]ranked, 0, len(groups))
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		rankedOut = append(rankedOut, ranked{g.entry, g.origin})
	}
	sort.Slice(rankedOut, func(i, j int) bool {
		a, b := rankedOut[i], rankedOut[j]
		if a.entry.Loud != b.entry.Loud {
			return a.entry.Loud
		}
		if a.entry.Method != b.entry.Method {
			return a.entry.Method < b.entry.Method
		}
		if a.entry.Template != b.entry.Template {
			return a.entry.Template < b.entry.Template
		}
		if a.entry.Verdict != b.entry.Verdict {
			return a.entry.Verdict < b.entry.Verdict
		}
		return a.origin < b.origin
	})
	out := make([]Entry, 0, len(rankedOut))
	for _, r := range rankedOut {
		out = append(out, r.entry)
	}
	return out
}

// declaredCategory buckets a recorded content type.
// Only known categories are named; anything else is
// "other" so planted header text is never recorded.
func declaredCategory(contentType string) string {
	mt := mediaTypeOf(contentType)
	switch {
	case mt == "text/html" || mt == "application/xhtml+xml":
		return "html"
	case mt == "image/svg+xml":
		return "svg"
	case mt == "application/json" || mt == "text/json" ||
		mt == "application/x-ndjson" || mt == "application/jsonlines" ||
		strings.HasSuffix(mt, "+json"):
		return "json"
	case mt == "application/xml" || mt == "text/xml" ||
		strings.HasSuffix(mt, "+xml"):
		return "xml"
	case strings.HasPrefix(mt, "image/"):
		return "image"
	case mt == "application/pdf":
		return "pdf"
	case mt == "application/zip" || mt == "application/gzip" ||
		mt == "application/x-gzip" || mt == "application/x-tar" ||
		mt == "application/x-bzip2" || mt == "application/x-7z-compressed" ||
		mt == "application/vnd.rar" || mt == "application/zstd":
		return "archive"
	case mt == "text/javascript" || mt == "application/javascript" ||
		mt == "text/ecmascript" || mt == "application/ecmascript":
		return "script"
	case mt == "text/css":
		return "style"
	case mt == "text/plain" || mt == "text/csv" ||
		strings.HasPrefix(mt, "text/"):
		return "text"
	case strings.HasPrefix(mt, "audio/") ||
		strings.HasPrefix(mt, "video/"):
		return "media"
	case strings.HasPrefix(mt, "font/") ||
		mt == "application/font-woff" || mt == "application/font-woff2" ||
		mt == "application/x-font-ttf" || mt == "application/x-font-otf":
		return "font"
	case mt == "application/wasm":
		return "wasm"
	case mt == "application/octet-stream":
		return "octet-stream"
	default:
		return "other"
	}
}

// mediaTypeOf returns the lower-cased essence, or "" for
// a value that is not a token/token media type at all.
func mediaTypeOf(contentType string) string {
	mt, _, _ := strings.Cut(contentType, ";")
	// BOM/zero-width padding is not part of the type
	// (wave 15 AO).
	mt = strings.Trim(mt, " \t\r\n\uFEFF\u200B")
	mt = strings.ToLower(strings.TrimSpace(mt))
	typ, subtype, ok := strings.Cut(mt, "/")
	if !ok || !isMIMEToken(typ) || !isMIMEToken(subtype) {
		return ""
	}
	return mt
}

func isMIMEToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			continue
		}
		switch c {
		case '!', '#', '$', '&', '^', '_', '.', '+', '-':
			continue
		}
		return false
	}
	return true
}

func isTextType(contentType string) bool {
	return strings.HasPrefix(mediaTypeOf(contentType), "text/")
}

// hasCharsetParam parses parameters as MIME parameters:
// semicolons inside a quoted value do not split, single
// quotes do not quote, and the first charset parameter
// wins (a later one cannot rescue an empty first).
func hasCharsetParam(contentType string) bool {
	_, params, ok := strings.Cut(contentType, ";")
	if !ok {
		return false
	}
	for _, p := range splitMIMEParams(params) {
		name, value, ok := strings.Cut(p, "=")
		// BOM/zero-width padding around the parameter name
		// is padding, as around the media type (wave 41 CU).
		name = strings.Trim(name, " \t\r\n\uFEFF\u200B")
		if !ok || !strings.EqualFold(name, "charset") {
			continue
		}
		value = strings.Trim(value, " \t\r\n\uFEFF\u200B")
		if strings.HasPrefix(value, `"`) {
			if len(value) < 2 || !strings.HasSuffix(value, `"`) {
				return false
			}
			value = strings.TrimSpace(unescapeQuoted(value[1 : len(value)-1]))
		} else if strings.ContainsAny(value, `"'`) {
			return false
		}
		return value != ""
	}
	return false
}

func splitMIMEParams(params string) []string {
	return splitQuotedSep(params, ';')
}

// splitQuotedSep splits s on sep outside double quotes,
// honouring backslash escapes inside them.
func splitQuotedSep(s string, sep byte) []string {
	var parts []string
	inQuotes := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if inQuotes {
				i++
			}
		case '"':
			inQuotes = !inQuotes
		default:
			if s[i] == sep && !inQuotes {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, s[start:])
}

func unescapeQuoted(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// sniffCategory classifies the body shape: html, svg,
// json, xml, image, pdf, archive, text or binary. Tag
// names need a real boundary (<htmlx> is not HTML),
// leading comments/PIs/doctypes are stepped over, an
// <html> inside an XML root stays XML, and UTF-16 HTML
// (which a browser renders) shapes as HTML.
func sniffCategory(body string) string {
	if decoded, ok := decodeUTF16(body); ok {
		body = decoded
	}
	trimmed := trimBOMSpace(body)
	switch {
	case strings.HasPrefix(trimmed, "\x89PNG"),
		strings.HasPrefix(trimmed, "\xff\xd8\xff"),
		strings.HasPrefix(trimmed, "GIF8"),
		isWebP(trimmed), isFTYPImage(trimmed),
		strings.HasPrefix(trimmed, "\x00\x00\x01\x00"),
		strings.HasPrefix(trimmed, "\x00\x00\x02\x00"), // CUR
		strings.HasPrefix(trimmed, "II*\x00"),
		strings.HasPrefix(trimmed, "MM\x00*"),
		isBMP(trimmed),
		strings.HasPrefix(trimmed, "\xff\x0a"), // JPEG XL codestream
		strings.HasPrefix(trimmed, "\x00\x00\x00\x0cJXL "):
		return "image"
	case strings.HasPrefix(trimmed, "%PDF-"):
		return "pdf"
	case strings.HasPrefix(trimmed, "PK\x03\x04"),
		strings.HasPrefix(trimmed, "PK\x05\x06"), // empty zip
		strings.HasPrefix(trimmed, "PK\x07\x08"), // spanned zip
		strings.HasPrefix(trimmed, "\x1f\x8b"),
		strings.HasPrefix(trimmed, "BZh"),
		strings.HasPrefix(trimmed, "\xfd7zXZ\x00"),
		strings.HasPrefix(trimmed, "7z\xbc\xaf\x27\x1c"),
		strings.HasPrefix(trimmed, "Rar!\x1a\x07"),
		strings.HasPrefix(trimmed, "\x28\xb5\x2f\xfd"),
		strings.HasPrefix(trimmed, "\x04\x22\x4d\x18"): // LZ4 frame
		return "archive"
	case isFTYPMedia(trimmed),
		strings.HasPrefix(trimmed, "\x1aE\xdf\xa3"), // WebM/Matroska
		strings.HasPrefix(trimmed, "ID3"),
		strings.HasPrefix(trimmed, "\xff\xfb"), // MP3 frame
		strings.HasPrefix(trimmed, "OggS"),
		strings.HasPrefix(trimmed, "fLaC"),
		isWAV(trimmed):
		return "media"
	case strings.HasPrefix(trimmed, "wOFF"),
		strings.HasPrefix(trimmed, "wOF2"),
		strings.HasPrefix(trimmed, "\x00\x01\x00\x00"), // TTF
		strings.HasPrefix(trimmed, "OTTO"),
		strings.HasPrefix(trimmed, "ttcf"):
		return "font"
	case strings.HasPrefix(trimmed, "\x00asm"):
		return "wasm"
	}
	if shape, ok := sniffMarkup(trimmed); ok {
		return shape
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if json.Valid([]byte(trimmed)) {
			return "json"
		}
		// A truncated (scan-capped) JSON body shapes as
		// JSON; a closed opener with trailing garbage
		// does not.
		if looksJSONish(trimmed) && !jsonClosesEarly(trimmed) &&
			!strings.HasSuffix(trimmed, "}") &&
			!strings.HasSuffix(trimmed, "]") {
			return "json"
		}
		// NDJSON: one JSON value per line shapes as JSON,
		// not generic text (wave 41 CU).
		if looksNDJSON(trimmed) {
			return "json"
		}
		return "text"
	}
	if json.Valid([]byte(trimmed)) {
		return "json" // scalar: 123, "ok", true, null
	}
	if !utf8.ValidString(trimmed) || hasControlBytes(trimmed) {
		return "binary"
	}
	return "text"
}

// trimLeadingBOMSpace trims only the head: trimming
// both ends per leading comment rescanned a long
// trailing space run every iteration (wave 15 AO).
func trimLeadingBOMSpace(s string) string {
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		if r != '\ufeff' && !isSpaceRune(r) {
			return s
		}
		s = s[size:]
	}
	return s
}

func isSpaceRune(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\v', '\f', '\r', 0x85, 0xa0,
		0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

func trimBOMSpace(s string) string {
	for {
		trimmed := strings.TrimSpace(strings.TrimPrefix(s, "\ufeff"))
		if trimmed == s {
			return s
		}
		s = trimmed
	}
}

// isBMP requires the reserved header bytes to be zero so
// plain text starting "BM" is not an image (wave 41 CU).
func isBMP(s string) bool {
	return len(s) >= 14 && s[:2] == "BM" &&
		s[6] == 0 && s[7] == 0 && s[8] == 0 && s[9] == 0
}

func isFTYPMedia(s string) bool {
	return len(s) >= 12 && s[4:8] == "ftyp" && !isFTYPImage(s)
}

func isWAV(s string) bool {
	return len(s) >= 12 && s[:4] == "RIFF" && s[8:12] == "WAVE"
}

// looksNDJSON reports at least two lines that are each a
// complete JSON object/array (checking at most the first
// 16 non-empty lines, so a scan-capped tail cannot veto).
func looksNDJSON(s string) bool {
	checked := 0
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if checked >= 16 {
			break
		}
		if !(strings.HasPrefix(line, "{") || strings.HasPrefix(line, "[")) ||
			!json.Valid([]byte(line)) {
			return false
		}
		checked++
	}
	return checked >= 2
}

func isWebP(s string) bool {
	return len(s) >= 12 && s[:4] == "RIFF" && s[8:12] == "WEBP"
}

func isFTYPImage(s string) bool {
	if len(s) < 12 || s[4:8] != "ftyp" {
		return false
	}
	switch s[8:12] {
	case "avif", "avis", "heic", "heix", "hevc", "mif1", "mif2":
		return true
	}
	return false
}

// decodeUTF16 converts a UTF-16 body head (BOM or the
// <\0 pattern) to text so markup sniffing sees it.
func decodeUTF16(body string) (string, bool) {
	var littleEndian bool
	switch {
	case strings.HasPrefix(body, "\xff\xfe"):
		littleEndian, body = true, body[2:]
	case strings.HasPrefix(body, "\xfe\xff"):
		body = body[2:]
	case isUTF16NoBOM(body, true):
		littleEndian = true
	case isUTF16NoBOM(body, false):
	default:
		return "", false
	}
	if len(body) > 4096 {
		body = body[:4096]
	}
	var b strings.Builder
	for i := 0; i+1 < len(body); i += 2 {
		var unit uint16
		if littleEndian {
			unit = uint16(body[i]) | uint16(body[i+1])<<8
		} else {
			unit = uint16(body[i])<<8 | uint16(body[i+1])
		}
		if unit >= 0xD800 && unit <= 0xDFFF {
			continue
		}
		b.WriteRune(rune(unit))
	}
	return b.String(), true
}

// isUTF16NoBOM reports the alternating-NUL pattern of
// UTF-16 text without a BOM: printable ASCII in one
// byte lane, NUL in the other, for the first pairs
// (wave 15 AO: JSON/text, not only '<' markup).
func isUTF16NoBOM(body string, littleEndian bool) bool {
	if len(body) < 8 {
		return false
	}
	for i := 0; i < 8; i += 2 {
		lo, hi := body[i], body[i+1]
		if !littleEndian {
			lo, hi = hi, lo
		}
		if hi != 0 || lo < 0x09 || lo > 0x7e {
			return false
		}
	}
	return true
}

// sniffMarkup classifies a body that opens with markup,
// stepping over comments, processing instructions and
// doctypes to the root/fragment tag.
func sniffMarkup(s string) (string, bool) {
	// Prefix checks fold case on the head only: lowering
	// the whole remaining body per comment made a body
	// of many comments quadratic (wave 44).
	for {
		s = trimLeadingBOMSpace(s)
		switch {
		case hasPrefixFold(s, "<!--"):
			rest := s[4:]
			switch {
			case strings.HasPrefix(rest, ">"):
				s = rest[1:] // abrupt close <!-->
			case strings.HasPrefix(rest, "->"):
				s = rest[2:] // abrupt close <!--->
			default:
				end, width := commentEnd(rest)
				if end < 0 {
					return "text", true
				}
				s = rest[end+width:]
			}
		case hasPrefixFold(s, "<?"):
			end := strings.Index(s[2:], "?>")
			if end < 0 {
				return "xml", true
			}
			s = s[2+end+2:]
		case hasPrefixFold(s, "<!doctype") &&
			len(s) > 9 && isMarkupSpace(s[9]):
			end := doctypeEnd(s)
			if end < 0 {
				return "xml", true
			}
			fields := strings.Fields(strings.ToLower(s[:end]))
			if len(fields) >= 2 && fields[1] == "html" {
				return "html", true
			}
			s = s[end+1:]
		default:
			goto root
		}
	}
root:
	if !strings.HasPrefix(s, "<") {
		return "", false
	}
	rest := s[1:]
	rest = strings.TrimPrefix(rest, "/")
	end := 0
	for end < len(rest) && (rest[end] >= 'a' && rest[end] <= 'z' ||
		rest[end] >= 'A' && rest[end] <= 'Z' ||
		rest[end] >= '0' && rest[end] <= '9' || rest[end] == '-') {
		end++
	}
	if end == 0 {
		return "", false // "< 3" is text, not markup
	}
	// The name must end at a real delimiter: in
	// <html:foo> / <html=1> the element name runs on
	// and is not the HTML element (wave 15 AO).
	if end < len(rest) && !isMarkupSpace(rest[end]) &&
		rest[end] != '/' && rest[end] != '>' {
		return "xml", true
	}
	name := strings.ToLower(rest[:end])
	if name == "svg" {
		return "svg", true
	}
	if name == "math" && h29bMathAnnotationHTML(s) {
		return "html", true
	}
	if htmlTags[name] {
		return "html", true
	}
	return "xml", true
}

// hasPrefixFold is ASCII case-insensitive HasPrefix
// without lowering the whole string.
func hasPrefixFold(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		a, b := s[i], prefix[i]
		if a >= 'A' && a <= 'Z' {
			a += 'a' - 'A'
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}

// commentEnd finds the earliest "-->" or abrupt "--!>"
// closing a comment in one forward scan. Searching the
// whole remaining body for each spelling per comment
// made many-comment bodies quadratic (wave 12 AD).
func commentEnd(rest string) (end, width int) {
	for i := 0; i < len(rest); {
		j := strings.Index(rest[i:], "--")
		if j < 0 {
			return -1, 3
		}
		j += i
		if j+2 < len(rest) && rest[j+2] == '>' {
			return j, 3
		}
		if j+3 < len(rest) && rest[j+2] == '!' && rest[j+3] == '>' {
			return j, 4
		}
		i = j + 1
	}
	return -1, 3
}

// doctypeEnd finds the '>' closing a doctype, stepping
// over an internal subset ([ ... ]) and quoted strings:
// the '>' ending an ENTITY declaration inside the subset
// must not hide the root element after it (wave 12 AD).
func doctypeEnd(s string) int {
	depth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '[':
			depth++
		case ']':
			if depth > 0 {
				depth--
			}
		case '>':
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func isMarkupSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

// htmlTags are element names whose fragment shape is
// HTML (a bare <form>, <a>, <iframe>… — calibration
// 2026-12-14 caught fragments sniffed as xml/text).
var htmlTags = map[string]bool{
	"html": true, "head": true, "body": true, "script": true,
	"style": true, "title": true, "meta": true, "link": true,
	"base": true, "form": true, "input": true, "button": true,
	"select": true, "textarea": true, "label": true,
	"fieldset": true, "legend": true, "output": true,
	"a": true, "img": true, "iframe": true, "video": true,
	"audio": true, "source": true, "picture": true,
	"canvas": true, "map": true, "area": true, "object": true,
	"embed": true, "div": true, "span": true, "p": true,
	"table": true, "ul": true, "ol": true, "li": true,
	"h1": true, "h2": true, "h3": true, "h4": true,
	"h5": true, "h6": true, "section": true, "article": true,
	"nav": true, "header": true, "footer": true, "main": true,
	"aside": true, "figure": true, "figcaption": true,
	"blockquote": true, "pre": true, "code": true,
	"details": true, "summary": true, "dialog": true,
	"template": true, "slot": true, "hr": true, "br": true,
	"strong": true, "em": true, "small": true, "sub": true,
	"sup": true, "mark": true, "abbr": true, "cite": true,
	"q": true, "time": true, "data": true, "address": true,
	"progress": true, "meter": true, "search": true,
	"menu": true, "dl": true, "dt": true, "dd": true,
	// <b> and <font> are WHATWG mimesniff HTML signatures
	// (wave 12 AD: they shaped as xml, never loud).
	"b": true, "font": true,
	// Remaining standard/legacy HTML elements (wave 41 CU:
	// <i onclick>, <td>, <option>, <noscript>… fragments
	// shaped as xml, so the loud verdict never fired).
	"i": true, "u": true, "s": true, "tt": true, "big": true,
	"strike": true, "center": true, "nobr": true, "wbr": true,
	"acronym": true, "applet": true, "basefont": true,
	"bgsound": true, "blink": true, "dir": true,
	"frame": true, "frameset": true, "isindex": true,
	"keygen": true, "listing": true, "marquee": true,
	"menuitem": true, "multicol": true, "nextid": true,
	"noscript": true, "plaintext": true, "spacer": true,
	"xmp": true, "caption": true, "col": true,
	"colgroup": true, "thead": true, "tbody": true,
	"tfoot": true, "tr": true, "td": true, "th": true,
	"datalist": true, "optgroup": true, "option": true,
	"ins": true, "del": true, "kbd": true, "samp": true,
	"var": true, "dfn": true, "bdo": true, "bdi": true,
	"ruby": true, "rt": true, "rp": true, "hgroup": true,
	"portal": true,
	// <image> is rewritten to <img> by the HTML parser,
	// so <image onerror> is a live HTML fragment;
	// <noembed>/<noframes> are <noscript>'s legacy
	// siblings (hardening 2026-12-29).
	"image": true, "noembed": true, "noframes": true,
}

// jsonClosesEarly reports whether the opening bracket
// balances before the end of the body — trailing garbage
// after a complete value, not truncation.
func jsonClosesEarly(s string) bool {
	depth := 0
	inString := false
	for i := 0; i < len(s); i++ {
		switch {
		case inString && s[i] == '\\':
			i++
		case s[i] == '"':
			inString = !inString
		case !inString && (s[i] == '{' || s[i] == '['):
			depth++
		case !inString && (s[i] == '}' || s[i] == ']'):
			depth--
			if depth == 0 {
				return strings.TrimSpace(s[i+1:]) != ""
			}
			if depth < 0 {
				return true
			}
		}
	}
	return false
}

// looksJSONish covers bodies truncated by the scan cap:
// a JSON opener with JSON punctuation early on.
func looksJSONish(s string) bool {
	head := s
	if len(head) > 512 {
		head = head[:512]
	}
	return strings.Contains(head, `":`) || strings.HasPrefix(s, "[{") ||
		strings.HasPrefix(s, "[]") || strings.HasPrefix(s, "{}")
}

func hasControlBytes(s string) bool {
	for i := 0; i < len(s) && i < 512; i++ {
		if s[i] < 0x09 || (s[i] > 0x0d && s[i] < 0x20) || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// compatible reports whether declared and sniffed
// categories agree, allowing text bodies under script /
// style / text types and anything under octet-stream.
func compatible(declared, sniffed string) bool {
	if declared == sniffed {
		return true
	}
	switch declared {
	case "script", "style", "text":
		return sniffed == "text"
	case "octet-stream":
		return sniffed == "binary" || sniffed == "archive" ||
			sniffed == "image" || sniffed == "pdf" ||
			sniffed == "media" || sniffed == "font" ||
			sniffed == "wasm"
	case "xml":
		return sniffed == "svg"
	}
	return false
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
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
		seg = foldLabelString(stripControls(seg))
		if seg == "" {
			continue
		}
		if containsSecretShape(seg) {
			parts = append(parts, "{redacted}")
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, foldSegmentReview(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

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

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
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

// normalizeLabel folds identity padding: control and
// zero-width characters cannot split aggregation or
// inject detail lines; only the first field is kept.
func normalizeLabel(label string) string {
	// Disguised spellings fold and secret-shaped labels
	// redact (2026-12-25 guard sample 4); only the first
	// field is kept, as before.
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 ||
			r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if r >= 0x200b && r <= 0x202e || r == 0xfeff ||
			r >= 0x2060 && r <= 0x2069 || r >= 0xfe00 && r <= 0xfe0f {
			return -1
		}
		return foldLabelRune(r)
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	first := strings.ToLower(fields[0])
	if containsSecretShape(label) || strings.ContainsAny(label, ",;") || len([]rune(first)) > 64 {
		return redactedHash(strings.ToLower(strings.Join(fields, " ")))
	}
	return first
}

// normalizeMethod upper-cases a method and drops
// whitespace/control characters inside it ("G ET" = GET),
// including Unicode spaces, line/paragraph separators and
// zero-widths (wave 12 AD).
func normalizeMethod(method string) string {
	if containsSecretShape(method) {
		return "{redacted}"
	}
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || isSeparatorRune(r) {
			return -1
		}
		return foldLabelRune(r)
	}, method)
	method = strings.ToUpper(method)
	if len(method) > 32 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 ||
			r == 0x2028 || r == 0x2029 ||
			r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return r
	}, s)
}

// isSeparatorRune reports Unicode space/separator and
// zero-width runes that must not split aggregation.
func isSeparatorRune(r rune) bool {
	return r == 0x7f || r == 0x85 || r == 0xa0 ||
		r == 0x1680 || r >= 0x2000 && r <= 0x200d ||
		r == 0x2028 || r == 0x2029 || r == 0x202f ||
		r == 0x205f || r == 0x3000 || r == 0xfeff
}
