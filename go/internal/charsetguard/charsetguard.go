// Package charsetguard inventories character-encoding
// declarations on HTML responses in recorded traffic:
// the Content-Type charset parameter and <meta charset>
// / http-equiv declarations.
//
// Why it matters: with no declared charset the browser
// sniffs the encoding, and sniffing can be steered —
// the classic case is UTF-7, where +ADw-script+AD4-
// decodes to markup in a page the server thought was
// inert text. A meta declaration that starts after the
// first 1024 bytes is outside the HTML prescan window
// and is ignored, which is the same as having none. A
// header/meta conflict leaves the winner to browser
// precedence rules. UTF-8 declared early (header or
// meta within the prescan window) is the good shape.
//
// Content-Type is on the recorder's value allowlist, so
// its charset parameter is judged when headers were
// captured. Limitation, stated plainly: when headers
// were not captured (ResponseHeaders nil), only the
// meta declaration can be seen, so a missing meta is
// reported as missing with shape "meta:absent+header:
// not-captured" — the header may still have declared
// it. Only charset categories are recorded; a known
// non-UTF-8 name is named from a fixed list, anything
// else is "other" so planted header text never lands
// in a report.
//
// Verdicts:
//   - charsetguard_dangerous_charset (loud): UTF-7
//     family or x-user-defined declared in header or
//     meta — encoding-sniffing XSS shape.
//   - charsetguard_charset_conflict (quiet): header and
//     meta declare different charsets.
//   - charsetguard_non_utf8_charset (quiet): a legacy
//     charset (windows-1252, shift_jis, …) declared.
//   - charsetguard_late_charset (quiet): meta charset
//     starts after byte 1024 and no header charset
//     covers it — outside the prescan window.
//   - charsetguard_missing_charset (quiet): HTML with
//     no charset declaration found.
//   - charsetguard_utf8_early (quiet): UTF-8 declared
//     in the header or in an early meta — good shape.
//
// Signals, not findings: a non-UTF-8 charset may be a
// deliberate legacy requirement.
package charsetguard

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictDangerousCharset = "charsetguard_dangerous_charset"
	VerdictCharsetConflict  = "charsetguard_charset_conflict"
	VerdictNonUTF8Charset   = "charsetguard_non_utf8_charset"
	VerdictLateCharset      = "charsetguard_late_charset"
	VerdictMissingCharset   = "charsetguard_missing_charset"
	VerdictUTF8Early        = "charsetguard_utf8_early"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

// prescanWindow is the HTML standard's byte window in
// which a meta charset declaration must start.
const prescanWindow = 1024

// Entry is one aggregated charsetguard signal. Shapes
// carries "source:category" only.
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
	// Scrub every rendered field (wave-9 review
	// 2026-12-26): a hand-built entry must not leak a
	// secret-shaped method/template/identity/shape or
	// inflate counts.
	e.Method = normalizeMethod(e.Method)
	e.Template = scrubTemplateReview(e.Template)
	if e.Hits < 0 {
		e.Hits = 0
	}
	e.Statuses = cleanStatusesReview(e.Statuses)
	seenID := map[string]bool{}
	cleanIDs := []string{}
	for _, id := range e.Identities {
		if c := normalizeLabel(id); c != "" && !seenID[c] {
			seenID[c] = true
			cleanIDs = append(cleanIDs, c)
			if len(cleanIDs) == 64 {
				break
			}
		}
	}
	cleanShapes := []string{}
	seenShape := map[string]bool{}
	for _, shape := range e.Shapes {
		if c := scrubShapeReview(shape); !seenShape[c] {
			seenShape[c] = true
			cleanShapes = append(cleanShapes, c)
			if len(cleanShapes) == 64 {
				break
			}
		}
	}
	ids := strings.Join(cleanIDs, ", ")
	shapes := strings.Join(cleanShapes, ", ")
	switch e.Verdict {
	case VerdictDangerousCharset:
		return fmt.Sprintf("%s %s declares a dangerous charset (%s) — UTF-7/x-user-defined decoding turns inert text into markup in sniffing browsers; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: declare charset=utf-8 in the Content-Type header",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCharsetConflict:
		return fmt.Sprintf("%s %s declares conflicting charsets in header and meta (%s) — the winner is left to browser precedence; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictNonUTF8Charset:
		return fmt.Sprintf("%s %s declares a non-UTF-8 charset (%s) — legacy encoding surface; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictLateCharset:
		return fmt.Sprintf("%s %s declares its meta charset after the first %d bytes (%s) — outside the prescan window, so browsers ignore it; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, prescanWindow, shapes, e.Hits, ids, e.Statuses)
	case VerdictMissingCharset:
		return fmt.Sprintf("%s %s serves HTML with no charset declaration found (%s) — encoding is left to sniffing; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s declares UTF-8 early (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories charset declarations on HTML
// responses, loud first, then method, template and
// verdict.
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
		key := strings.Join([]string{originKeyReview(ex.URL), method, template, verdict}, "\x00")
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
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		// A captured HTML content type is itself the
		// evidence this is an HTML response: gating on
		// body shape first skipped a declared
		// text/html; charset=utf-7 whose body was a
		// <body>/<header> fragment or plain text, which
		// the browser still decodes in that charset
		// (hardening 2026-12-29). Body shape decides
		// only when no HTML type was captured.
		if !isHTMLBody(body) && !hasHTMLContentType(ex) {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		// A captured non-HTML content type means this is
		// not an HTML response to judge (contenttypeguard
		// owns the mismatch); a missing/unrecorded type
		// leaves the body shape as the evidence. Duplicate
		// Content-Type records are judged each (wave 15
		// AO, parity with contenttypeguard): which
		// duplicate a stack reads is stack-dependent, so
		// a clean first must not hide a dangerous second.
		template := templateOf(ex.URL)
		metaCharset, metaAt := metaCharsetOf(body)
		metaCat := charsetCategory(metaCharset)
		// A meta starting outside the prescan window is
		// ignored by browsers: it cannot be the dangerous
		// declaration, conflict with the header, or cover
		// a missing header.
		earlyMeta := metaCharset
		if metaAt >= prescanWindow {
			earlyMeta = ""
		}
		earlyMetaCat := charsetCategory(earlyMeta)
		// Review 2026-12-28 second pass: a UTF-8 BOM
		// outranks transport and prescan declarations
		// in encoding determination.
		hasBOM := strings.HasPrefix(body, "\ufeff")
		seenAdd := map[string]bool{}
		judge := func(headerCharset string, headerKnown bool) {
			headerCat := charsetCategory(headerCharset)
			addOnce := func(verdict string, loud bool, shape string) {
				if key := verdict + "\x00" + shape; !seenAdd[key] {
					seenAdd[key] = true
					add(ex, template, verdict, loud, shape)
				}
			}
			switch {
			case hasBOM:
				addOnce(VerdictUTF8Early, false, "bom:utf-8")
			case headerCat == "dangerous" || earlyMetaCat == "dangerous":
				source := "meta"
				if headerCat == "dangerous" {
					source = "header"
				}
				addOnce(VerdictDangerousCharset, true, source+":dangerous")
			case headerCharset != "" && earlyMeta != "" &&
				normalizeCharset(headerCharset) != normalizeCharset(earlyMeta):
				addOnce(VerdictCharsetConflict, false,
					"header:"+headerCat+"+meta:"+earlyMetaCat)
			case headerCharset != "":
				if headerCat == "utf-8" {
					addOnce(VerdictUTF8Early, false, "header:utf-8")
				} else {
					addOnce(VerdictNonUTF8Charset, false, "header:"+headerCat)
				}
			case metaCharset != "" && metaAt >= prescanWindow:
				addOnce(VerdictLateCharset, false, "meta:late-"+metaCat)
			case metaCharset != "":
				if metaCat == "utf-8" {
					addOnce(VerdictUTF8Early, false, "meta:utf-8")
				} else {
					addOnce(VerdictNonUTF8Charset, false, "meta:"+metaCat)
				}
			default:
				shape := "none:missing"
				if !headerKnown {
					shape = "meta:absent+header:not-captured"
				}
				addOnce(VerdictMissingCharset, false, shape)
			}
		}
		if ex.ResponseHeaders == nil {
			judge("", false)
			continue
		}
		values := models.HeaderValues(ex.ResponseHeaders, "content-type")
		if len(values) == 0 {
			// Captured headers settle the header side,
			// unless the content-type value itself was
			// dropped at capture (present, valueless).
			judge("", !models.HasHeader(ex.ResponseHeaders, "content-type"))
			continue
		}
		seenValue := map[string]bool{}
		for _, ct := range values {
			if seenValue[ct] {
				continue
			}
			seenValue[ct] = true
			if mt := mediaTypeOf(ct); mt != "text/html" &&
				mt != "application/xhtml+xml" {
				continue // this duplicate is not HTML to judge
			}
			if charsets := charsetParams(ct); len(charsets) > 0 {
				for _, cs := range charsets {
					judge(cs, true)
				}
			} else {
				judge("", true)
			}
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

var htmlEvidenceRe = regexp.MustCompile(
	`(?i)<(!doctype\s+html|(html|head)([\s/>]|$))`)

func isHTMLBody(body string) bool {
	head := body
	if len(head) > 2048 {
		head = head[:2048]
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(head, "\ufeff"))
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return false // JSON quoting markup is not HTML
	}
	// Commented markup is not evidence.
	for {
		start := strings.Index(head, "<!--")
		if start < 0 {
			break
		}
		end := strings.Index(head[start+4:], "-->")
		if end < 0 {
			head = head[:start]
			break
		}
		head = head[:start] + head[start+4+end+3:]
	}
	return htmlEvidenceRe.MatchString(head)
}

// hasHTMLContentType reports whether any captured
// Content-Type duplicate declares an HTML media type.
func hasHTMLContentType(ex models.Exchange) bool {
	for _, ct := range models.HeaderValues(ex.ResponseHeaders, "content-type") {
		if mt := mediaTypeOf(ct); mt == "text/html" ||
			mt == "application/xhtml+xml" {
			return true
		}
	}
	return false
}

func mediaTypeOf(contentType string) string {
	mt, _, _ := strings.Cut(contentType, ";")
	// BOM/zero-width padding is not part of the type
	// (wave 15 AO).
	mt = strings.Trim(mt, " \t\r\n\uFEFF\u200B")
	return strings.ToLower(strings.TrimSpace(mt))
}

// charsetParam extracts the charset parameter value from
// a content type, or "".
func charsetParam(contentType string) string {
	if all := charsetParams(contentType); len(all) > 0 {
		return all[0]
	}
	return ""
}

// charsetParams extracts every charset parameter value
// (2026-12-29c): a duplicate charset parameter is
// judged like a duplicate Content-Type record, since
// which duplicate a stack reads is stack-dependent.
func charsetParams(contentType string) []string {
	_, params, _ := strings.Cut(contentType, ";")
	var out []string
	for _, p := range splitParams(params) {
		name, value, ok := strings.Cut(p, "=")
		// BOM/zero-width padding around the parameter
		// name/value is padding, as in contenttypeguard
		// (wave 9, 2026-12-30).
		name = strings.Trim(name, " \t\r\n\uFEFF\u200B")
		if ok && strings.EqualFold(name, "charset") {
			value = strings.Trim(value, " \t\r\n\uFEFF\u200B")
			out = append(out, strings.Trim(strings.TrimSpace(value), `"`))
		}
	}
	return out
}

// splitParams splits a parameter list on semicolons
// outside quoted strings.
func splitParams(params string) []string {
	var out []string
	inQuote := false
	start := 0
	for i := 0; i < len(params); i++ {
		switch params[i] {
		case '\\':
			if inQuote {
				i++ // escaped quote does not end the value
			}
		case '"':
			inQuote = !inQuote
		case ';':
			if !inQuote {
				out = append(out, params[start:i])
				start = i + 1
			}
		}
	}
	return append(out, params[start:])
}

// metaCharsetOf returns the first meta-declared charset
// and the byte offset its tag starts at, or ("", -1).
// Only real meta elements count: declarations quoted in
// comments, script/style/textarea/title raw text or
// template content are inert, and a charset= string
// inside another attribute's value is not a declaration.
func metaCharsetOf(body string) (string, int) {
	result, at := "", -1
	scanMetaTags(body, func(attrs map[string]string, offset int) bool {
		if cs, ok := attrs["charset"]; ok && strings.TrimSpace(cs) != "" {
			result, at = cs, offset
			return false
		}
		if strings.EqualFold(strings.TrimSpace(attrs["http-equiv"]), "content-type") {
			if cs := charsetParam(attrs["content"]); cs != "" {
				result, at = cs, offset
				return false
			}
		}
		return true
	})
	return result, at
}

var rawTextElements = map[string]bool{
	"script": true, "style": true, "textarea": true,
	"title": true, "xmp": true, "iframe": true,
	"noembed": true, "noframes": true,
}

// scanMetaTags calls fn for every real <meta> start tag
// outside comments/template/raw text, with its byte
// offset; fn returning false stops the scan.
func scanMetaTags(body string, fn func(attrs map[string]string, offset int) bool) {
	lower := strings.ToLower(body)
	templateDepth := 0
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			return
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			// Abrupt comment closes are complete comments.
			if strings.HasPrefix(body[i:], "<!-->") {
				i += 5
				continue
			}
			if strings.HasPrefix(body[i:], "<!--->") {
				i += 6
				continue
			}
			end := strings.Index(body[i+4:], "-->")
			if bang := strings.Index(body[i+4:], "--!>"); bang >= 0 &&
				(end < 0 || bang < end) {
				end = bang
				i += 4 + end + 4
				continue
			}
			if end < 0 {
				return
			}
			i += 4 + end + 3
			continue
		}
		k := i + 1
		closing := false
		if k < len(body) && body[k] == '/' {
			closing = true
			k++
		}
		start := k
		// A tag name starts with an ASCII letter: <3 is
		// text, and treating "3" as a tag would swallow
		// the next real tag as its attributes.
		if k < len(body) && isASCIIAlpha(body[k]) {
			for k < len(body) && (isASCIIAlnum(body[k]) || body[k] == '-') {
				k++
			}
		}
		if start == k {
			// Only bogus-comment openers (<! <? </) hide
			// markup to the next '>'; a stray '<' is text
			// and the next tag is real. Scanning to '>'
			// for every stray '<' was quadratic (wave
			// 15 AO).
			if i+1 < len(body) && (body[i+1] == '!' ||
				body[i+1] == '?' || body[i+1] == '/') {
				if gt := strings.IndexByte(body[i:], '>'); gt >= 0 {
					i += gt + 1
				} else {
					return
				}
			} else {
				i++
			}
			continue
		}
		name := lower[start:k]
		offset := i
		attrs, end := parseTagAttrs(body, k)
		if end < 0 {
			return
		}
		i = end
		if closing {
			if name == "template" && templateDepth > 0 {
				templateDepth--
			}
			continue
		}
		if name == "plaintext" {
			return
		}
		if rawTextElements[name] {
			close := rawTextClose(lower, name, i)
			if close < 0 {
				return
			}
			gt := strings.IndexByte(body[close:], '>')
			if gt < 0 {
				return
			}
			i = close + gt + 1
			continue
		}
		if templateDepth > 0 {
			if name == "template" {
				templateDepth++
			}
			continue
		}
		if name == "template" {
			templateDepth = 1
			continue
		}
		if name == "meta" && !fn(attrs, offset) {
			return
		}
	}
}

func rawTextClose(lower, name string, from int) int {
	needle := "</" + name
	for {
		i := strings.Index(lower[from:], needle)
		if i < 0 {
			return -1
		}
		i += from
		after := i + len(needle)
		if after >= len(lower) ||
			strings.ContainsRune(" \t\n\f\r/>", rune(lower[after])) {
			return i
		}
		from = after
	}
}

// parseTagAttrs parses attributes to the closing ">":
// exact lower-cased names, first duplicate wins, quoted
// values consumed whole.
func parseTagAttrs(s string, i int) (map[string]string, int) {
	attrs := map[string]string{}
	for i < len(s) {
		for i < len(s) && (isHTMLSpace(s[i]) || s[i] == '/') {
			i++
		}
		if i >= len(s) {
			return nil, -1
		}
		if s[i] == '>' {
			return attrs, i + 1
		}
		start := i
		for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '=' &&
			s[i] != '/' && s[i] != '>' {
			i++
		}
		name := strings.ToLower(s[start:i])
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		value := ""
		if i < len(s) && s[i] == '=' {
			i++
			for i < len(s) && isHTMLSpace(s[i]) {
				i++
			}
			if i < len(s) && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				i++
				vstart := i
				for i < len(s) && s[i] != q {
					i++
				}
				value = s[vstart:i]
				if i < len(s) {
					i++
				}
			} else {
				vstart := i
				for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '>' {
					i++
				}
				value = s[vstart:i]
			}
		}
		if name != "" {
			if _, dup := attrs[name]; !dup {
				// Attribute values are entity-decoded
				// by the HTML parser, so
				// charset="utf&#45;7" declares utf-7
				// (2026-12-29b).
				attrs[name] = html.UnescapeString(value)
			}
		}
	}
	return nil, -1
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

func isASCIIAlpha(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9'
}

func normalizeCharset(cs string) string {
	cs = strings.ToLower(strings.TrimSpace(cs))
	// Spaced quoted spellings (charset=" utf-8 ") name
	// the same label (wave 15 AO).
	cs = strings.Trim(strings.TrimSpace(strings.Trim(cs, `"`)),
		" \t\r\n\uFEFF\u200B")
	switch cs {
	case "utf8", "unicode-1-1-utf-8", "unicode11utf8",
		"unicode20utf8", "x-unicode20utf8":
		return "utf-8"
	case "latin1", "iso8859-1", "iso88591":
		return "iso-8859-1"
	}
	return cs
}

// knownNonUTF8 names legacy charsets that may be
// recorded verbatim; anything else is "other".
var knownNonUTF8 = map[string]bool{
	"iso-8859-1": true, "iso-8859-2": true, "iso-8859-15": true,
	"windows-1250": true, "windows-1251": true, "windows-1252": true,
	"windows-1256": true, "shift_jis": true, "euc-jp": true,
	"iso-2022-jp": true, "euc-kr": true, "gb2312": true, "gbk": true,
	"big5": true, "koi8-r": true, "utf-16": true, "utf-16le": true,
	"utf-16be": true, "us-ascii": true, "ascii": true,
}

// charsetCategory buckets a declared charset: "",
// "utf-8", "dangerous", a known legacy name, or "other".
func charsetCategory(cs string) string {
	n := normalizeCharset(cs)
	switch {
	case n == "":
		return ""
	case n == "utf-8":
		return "utf-8"
	case n == "utf-7" || n == "utf7" || strings.HasPrefix(n, "x-utf-7") ||
		n == "x-user-defined" || n == "csunicode11utf7" ||
		// Review 2026-12-28: labels the Encoding
		// Standard maps to the replacement encoding.
		n == "replacement" || n == "csiso2022kr" ||
		n == "iso-2022-cn" ||
		n == "iso-2022-cn-ext" || n == "hz-gb-2312" ||
		n == "unicode-1-1-utf-7" || n == "unicode-2-0-utf-7" ||
		n == "x-unicode-2-0-utf-7":
		return "dangerous"
	case knownNonUTF8[n]:
		return n
	default:
		return "other"
	}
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

// normalizeLabel folds identity padding (see domsink),
// including Unicode separators (wave 15 AO parity with
// contenttypeguard).
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 ||
			r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return foldExtraRune(r)
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	if secretShapeReview(label) || len([]rune(fields[0])) > 64 {
		return redactedHashReview(strings.Join(fields, " "))
	}
	return fields[0]
}

func normalizeMethod(method string) string {
	if secretShapeReview(method) {
		return "{redacted}"
	}
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || isSeparatorRune(r) {
			return -1
		}
		return foldExtraRune(r)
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
