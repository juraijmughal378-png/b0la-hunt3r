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
//   - contenttypeguard_missing_content_type (quiet):
//     headers captured, no Content-Type present.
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
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictHTMLBodyNonHTMLType:
		return fmt.Sprintf("%s %s served an HTML-shaped body under a non-HTML content type (%s) — content sniffing can render it as a page (stored-XSS-by-upload shape); %d hit(s), identities %s, statuses %v — signal only: nosniff may already neutralise it; fix if confirmed: serve user content from a separate origin with nosniff and an attachment disposition",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictNonHTMLBodyHTMLType:
		return fmt.Sprintf("%s %s served a non-HTML body as text/html (%s) — API/error bytes render as markup; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: declare the real content type",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictMissingContentType:
		return fmt.Sprintf("%s %s served a response with no Content-Type (%s) — the browser sniffs the type itself; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictMissingCharset:
		return fmt.Sprintf("%s %s served a text type with no charset parameter (%s) — encoding is left to sniffing; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictDeclaredMismatch:
		return fmt.Sprintf("%s %s served a body whose shape disagrees with the declared content type (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s served a content type matching the body shape (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories content-type/body agreement in
// recorded responses, loud first, then method, template
// and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shape string) {
		method := normalizeMethod(ex.Method)
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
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

		ct, hasValue := models.HeaderValue(ex.ResponseHeaders, "content-type")
		if !hasValue {
			if models.HasHeader(ex.ResponseHeaders, "content-type") {
				continue // present, value unrecorded: unjudgeable
			}
			add(ex, template, VerdictMissingContentType, false,
				"declared:absent->"+sniffed)
			continue
		}
		declared := declaredCategory(ct)
		shape := declared + "->" + sniffed
		missingCharset := isTextType(ct) && !hasCharsetParam(ct)

		loud := false
		switch {
		case (sniffed == "html" && declared != "html") ||
			(sniffed == "svg" && declared != "svg"):
			add(ex, template, VerdictHTMLBodyNonHTMLType, true, shape)
			loud = true
		case declared == "html" &&
			(sniffed == "json" || sniffed == "text" || sniffed == "xml"):
			add(ex, template, VerdictNonHTMLBodyHTMLType, true, shape)
			loud = true
		}
		if missingCharset {
			add(ex, template, VerdictMissingCharset, false, shape)
		}
		if loud {
			continue
		}
		switch {
		case compatible(declared, sniffed):
			if !missingCharset {
				add(ex, template, VerdictTypeMatchesBody, false, shape)
			}
		case declared == "other" || sniffed == "binary" || sniffed == "text":
			// Unknown declared types and generic text /
			// binary bodies prove no disagreement.
		default:
			add(ex, template, VerdictDeclaredMismatch, false, shape)
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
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
		return out[i].Verdict < out[j].Verdict
	})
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
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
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
	case mt == "text/javascript" || mt == "application/javascript":
		return "script"
	case mt == "text/css":
		return "style"
	case mt == "text/plain" || mt == "text/csv" ||
		strings.HasPrefix(mt, "text/"):
		return "text"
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
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "charset") {
			continue
		}
		value = strings.TrimSpace(value)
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
	var parts []string
	inQuotes := false
	start := 0
	for i := 0; i < len(params); i++ {
		switch params[i] {
		case '\\':
			if inQuotes {
				i++
			}
		case '"':
			inQuotes = !inQuotes
		case ';':
			if !inQuotes {
				parts = append(parts, params[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, params[start:])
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
		strings.HasPrefix(trimmed, "II*\x00"),
		strings.HasPrefix(trimmed, "MM\x00*"):
		return "image"
	case strings.HasPrefix(trimmed, "%PDF-"):
		return "pdf"
	case strings.HasPrefix(trimmed, "PK\x03\x04"),
		strings.HasPrefix(trimmed, "\x1f\x8b"),
		strings.HasPrefix(trimmed, "BZh"),
		strings.HasPrefix(trimmed, "\xfd7zXZ\x00"),
		strings.HasPrefix(trimmed, "7z\xbc\xaf\x27\x1c"),
		strings.HasPrefix(trimmed, "Rar!\x1a\x07"),
		strings.HasPrefix(trimmed, "\x28\xb5\x2f\xfd"):
		return "archive"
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

func trimBOMSpace(s string) string {
	for {
		trimmed := strings.TrimSpace(strings.TrimPrefix(s, "\ufeff"))
		if trimmed == s {
			return s
		}
		s = trimmed
	}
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
	case len(body) >= 4 && body[0] == '<' && body[1] == 0 && body[3] == 0:
		littleEndian = true
	case len(body) >= 4 && body[0] == 0 && body[1] == '<' && body[2] == 0:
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

// sniffMarkup classifies a body that opens with markup,
// stepping over comments, processing instructions and
// doctypes to the root/fragment tag.
func sniffMarkup(s string) (string, bool) {
	// Prefix checks fold case on the head only: lowering
	// the whole remaining body per comment made a body
	// of many comments quadratic (wave 44).
	for {
		s = trimBOMSpace(s)
		switch {
		case hasPrefixFold(s, "<!--"):
			rest := s[4:]
			switch {
			case strings.HasPrefix(rest, ">"):
				s = rest[1:] // abrupt close <!-->
			case strings.HasPrefix(rest, "->"):
				s = rest[2:] // abrupt close <!--->
			default:
				end, width := -1, 3
				if i := strings.Index(rest, "-->"); i >= 0 {
					end = i
				}
				if i := strings.Index(rest, "--!>"); i >= 0 &&
					(end < 0 || i < end) {
					end, width = i, 4
				}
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
			end := strings.IndexByte(s, '>')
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
	name := strings.ToLower(rest[:end])
	if name == "svg" {
		return "svg", true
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
			sniffed == "image" || sniffed == "pdf"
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
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 ||
			r == 0x2028 || r == 0x2029 {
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
// whitespace/control characters inside it ("G ET" = GET).
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || r == 0xa0 {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}
