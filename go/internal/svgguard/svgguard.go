// Package svgguard inventories SVG shapes in recorded
// responses: inline <svg> in HTML and served SVG
// documents (image/svg+xml or a .svg path).
//
// Why it matters: SVG is XML that can carry script. An
// SVG served as a document — or inlined into a page —
// executes its <script>, on* event handlers and
// javascript: links with the serving origin's
// privileges, which makes an "image" upload a stored-XSS
// vector. <foreignObject> embeds arbitrary HTML inside
// the SVG and is inventoried quietly: legitimate in
// diagrams, but exactly where HTML injection hides. A
// clean SVG is inventoried as coverage.
//
// Verdicts:
//   - svgguard_script_in_svg (loud): <script> element
//     inside an SVG block.
//   - svgguard_event_handler (loud): on* event-handler
//     attribute inside an SVG block.
//   - svgguard_javascript_href (loud): href/xlink:href
//     with a javascript: target (entity/whitespace
//     obfuscation normalised before judging), including
//     an <animate>/<set> that retargets href to one and
//     a form action / button-or-input formaction with
//     one inside <foreignObject> HTML (2026-12-29).
//   - svgguard_foreign_object (quiet): <foreignObject>
//     element — embedded HTML surface.
//   - svgguard_clean_svg (quiet): SVG block with none of
//     the above.
//
// Context (inline/served), feature and handler-name
// categories are recorded; attribute values, link
// targets and script bodies never are. Hits count
// occurrences for loud/foreignObject verdicts and SVG
// blocks for the clean verdict. Signals, not findings:
// a served SVG loaded only via <img> does not execute,
// and a first-party diagram may carry its own script.
package svgguard

import (
	"encoding/base64"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictScriptInSVG    = "svgguard_script_in_svg"
	VerdictEventHandler   = "svgguard_event_handler"
	VerdictJavaScriptHref = "svgguard_javascript_href"
	VerdictForeignObject  = "svgguard_foreign_object"
	VerdictCleanSVG       = "svgguard_clean_svg"
)

// knownSVGEvents is the set of event-handler content
// attributes a browser actually compiles (HTML global
// handlers plus the SVG animation/zoom handlers). An
// unknown on* attribute (onbanana=, oncustomthing=) is
// inert markup, not a handler (wave 61; this supersedes
// the wave-8 "other" pin for unknown names).
var knownSVGEvents = map[string]bool{
	"onabort": true, "onactivate": true, "onafterprint": true,
	"onanimationcancel": true, "onanimationend": true,
	"onanimationiteration": true, "onanimationstart": true,
	"onauxclick": true, "onbeforeinput": true,
	"onbeforematch": true, "onbeforeprint": true,
	"onbeforetoggle": true, "onbeforeunload": true,
	"onbegin": true, "onbeforexrselect": true,
	"onblur": true, "oncancel": true,
	"oncanplay": true, "oncanplaythrough": true,
	"onchange": true, "onclick": true, "onclose": true, "oncommand": true,
	"oncontentvisibilityautostatechange": true,
	"oncontextlost":                      true, "oncontextmenu": true,
	"oncontextrestored": true, "oncopy": true,
	"oncuechange": true, "oncut": true, "ondblclick": true,
	"ondrag": true, "ondragend": true, "ondragenter": true,
	"ondragleave": true, "ondragover": true,
	"ondragstart": true, "ondrop": true,
	"ondurationchange": true, "onemptied": true,
	"onend": true, "onended": true,
	"onenterpictureinpicture": true, "onerror": true,
	"onfocus": true, "onfocusin": true, "onfocusout": true,
	"onformdata": true, "ongotpointercapture": true,
	"onhashchange": true, "oninput": true, "oninvalid": true,
	"onkeydown": true, "onkeypress": true, "onkeyup": true,
	"onlanguagechange": true, "onleavepictureinpicture": true,
	"onload": true, "onloadeddata": true,
	"onloadedmetadata": true, "onloadstart": true,
	"onlostpointercapture": true, "onmessage": true,
	"onmessageerror": true, "onmousedown": true,
	"onmouseenter": true, "onmouseleave": true,
	"onmousemove": true, "onmouseout": true,
	"onmouseover": true, "onmouseup": true,
	"onmousewheel": true, "onoffline": true, "ononline": true,
	"onpagehide": true, "onpageshow": true, "onpaste": true,
	"onpause": true, "onplay": true, "onplaying": true,
	"onpointercancel": true, "onpointerdown": true,
	"onpointerenter": true, "onpointerleave": true,
	"onpointermove": true, "onpointerout": true,
	"onpointerover": true, "onpointerrawupdate": true,
	"onpointerup": true, "onpopstate": true,
	"onprogress": true, "onratechange": true,
	"onreadystatechange": true, "onrepeat": true,
	"onrejectionhandled": true, "onreset": true,
	"onresize": true, "onscroll": true, "onscrollend": true,
	"onsearch": true, "onsecuritypolicyviolation": true,
	"onseeked": true, "onseeking": true, "onselect": true,
	"onshow": true, "onslotchange": true, "onstalled": true,
	"onstorage": true, "onsubmit": true, "onsuspend": true,
	"ontimeupdate": true, "ontoggle": true,
	"ontouchcancel": true, "ontouchend": true,
	"ontouchmove": true, "ontouchstart": true,
	"ontransitioncancel": true, "ontransitionend": true,
	"ontransitionrun": true, "ontransitionstart": true,
	"onunhandledrejection": true, "onunload": true,
	"onvolumechange": true, "onwaiting": true,
	"onwebkitanimationend": true, "onwebkitanimationstart": true,
	"onwebkittransitionend": true, "onwheel": true,
	"onzoom": true,
}

// maxBodyScan bounds the HTML/SVG scanned per response.
const maxBodyScan = 256 * 1024

var svgOpenRe = regexp.MustCompile(`(?is)<svg\b`)

// nestedCarrierRe matches the elements that can carry a
// whole nested document (iframe srcdoc, a data: document
// in iframe/object/embed): the SVG inside one may be
// percent- or base64-encoded, with no literal <svg in
// the outer body for svgOpenRe to find (2026-12-29c).
var nestedCarrierRe = regexp.MustCompile(`(?is)<(?:iframe|object|embed)\b`)

// Entry is one aggregated svgguard signal. Shapes carries
// "inline:script"/"served:event-handler:onload" style
// shapes only — never attribute values or script bodies.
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
	method := reviewMethod(e.Method)
	template := reviewScrubTemplate(e.Template)
	ids := strings.Join(reviewDedupeLabels(e.Identities), ", ")
	shapeList := []string{}
	for _, s := range e.Shapes {
		shapeList = append(shapeList, reviewScrubShape(s))
	}
	shapes := strings.Join(shapeList, ", ")
	hits := reviewClampNonNeg(e.Hits)
	statuses := reviewCleanStatuses(e.Statuses)
	switch e.Verdict {
	case VerdictScriptInSVG:
		return fmt.Sprintf("%s %s carries SVG (%s) with a <script> element — script in an SVG document or inline SVG runs with the serving origin's privileges; %d hit(s), identities %s, statuses %v — signal only: confirm the SVG is first-party and never user-uploaded; fix if confirmed: strip script from uploaded SVG or serve it from a separate origin with a sandboxing CSP",
			method, template, shapes, hits, ids, statuses)
	case VerdictEventHandler:
		return fmt.Sprintf("%s %s carries SVG (%s) with on* event handlers — handlers in an SVG document or inline SVG run with the serving origin's privileges; %d hit(s), identities %s, statuses %v — signal only: confirm the SVG is first-party and never user-uploaded; fix if confirmed: strip event handlers from uploaded SVG",
			method, template, shapes, hits, ids, statuses)
	case VerdictJavaScriptHref:
		return fmt.Sprintf("%s %s carries SVG (%s) with a javascript: href — clicking it runs script in the serving origin; %d hit(s), identities %s, statuses %v — signal only: confirm the link is intended; fix if confirmed: remove javascript: targets from SVG links",
			method, template, shapes, hits, ids, statuses)
	case VerdictForeignObject:
		return fmt.Sprintf("%s %s carries SVG (%s) with <foreignObject> — embedded HTML inside the SVG, inventoried as injection surface; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	case VerdictCleanSVG:
		return fmt.Sprintf("%s %s carries clean SVG (%s) with no script, handlers or javascript: links; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	default:
		return fmt.Sprintf("%s %s carries SVG (%s) with an unrecognised verdict — not judged; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	}
}

// Analyze inventories SVG shapes in served responses,
// loud first, then method, template and verdict.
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
		pageURL, _ := url.Parse(ex.URL)
		origin := ""
		if pageURL != nil {
			origin = reviewOrigin(pageURL)
		}
		key := strings.Join([]string{origin, method, template, verdict}, "\x00")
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
		if identity := normalizeIdentity(ex.IdentityLabel); identity != "" {
			g.identities[identity] = true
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
		if !svgOpenRe.MatchString(body) &&
			!nestedCarrierRe.MatchString(body) {
			continue
		}
		// A JSON body quoting SVG markup is data, not a
		// document a browser parses as HTML/SVG.
		if essence, ok := contentTypeEssence(ex); ok &&
			(essence == "application/json" ||
				strings.HasSuffix(essence, "+json")) {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		context := "inline"
		if isServedSVG(ex, page) {
			context = "served"
		}
		scanSVG(body, context, xmlMode(ex, page),
			func(verdict string, loud bool, shape string) {
				add(ex, template, verdict, loud, shape)
			})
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

// contentTypeEssence is the lower-cased media type before
// any parameters, so a note parameter mentioning a type
// does not become that type.
func contentTypeEssence(ex models.Exchange) (string, bool) {
	ct, ok := models.HeaderValue(ex.ResponseHeaders, "Content-Type")
	if !ok {
		return "", false
	}
	if i := strings.Index(ct, ";"); i >= 0 {
		ct = ct[:i]
	}
	return strings.ToLower(strings.TrimSpace(ct)), true
}

// isServedSVG reports whether the response itself is an
// SVG document, by content-type essence or .svg path,
// rather than HTML carrying inline SVG.
func isServedSVG(ex models.Exchange, page *url.URL) bool {
	if essence, ok := contentTypeEssence(ex); ok &&
		essence == "image/svg+xml" {
		return true
	}
	path := strings.ToLower(page.Path)
	return strings.HasSuffix(path, ".svg") ||
		strings.HasSuffix(path, ".svgz")
}

// xmlMode reports whether the body is parsed as XML (case-
// sensitive names) rather than HTML: an XML content-type
// essence, or a .svg path with no content type. A .svg path
// served as text/html is HTML-parsed, as a browser does.
func xmlMode(ex models.Exchange, page *url.URL) bool {
	if essence, ok := contentTypeEssence(ex); ok {
		switch essence {
		case "image/svg+xml", "application/xml", "text/xml",
			"application/xhtml+xml":
			return true
		}
		return false
	}
	path := strings.ToLower(page.Path)
	return strings.HasSuffix(path, ".svg") ||
		strings.HasSuffix(path, ".svgz")
}

// isJavaScriptTarget judges an HTML attribute value as a
// javascript: target. isJavaScriptTargetMode does the
// same for the document's actual mode: in XML only the
// five predefined entities and valid numeric references
// decode (an undefined &Tab; is a well-formedness error,
// not a tab), and literal tab/newline in an attribute
// value normalise to a space before judging, while a
// character-reference tab/newline survives to the URL
// parser.
func isJavaScriptTarget(raw string) bool {
	return isJavaScriptTargetMode(raw, false)
}

func isJavaScriptTargetMode(raw string, xml bool) bool {
	decoded, ok := decodeAttrValue(raw, xml)
	return ok && isJavaScriptDecoded(decoded)
}

// isJavaScriptDecoded applies the WHATWG URL cleanup a
// browser's scheme check does: tab/LF/CR vanish anywhere
// and leading/trailing C0 controls and spaces strip, then
// the scheme is judged. An internal space or other
// control (java script:, java\x01script:) is not URL
// whitespace and keeps the target relative, as does a
// leading non-breaking space.
func isJavaScriptDecoded(decoded string) bool {
	var b strings.Builder
	b.Grow(len(decoded))
	for i := 0; i < len(decoded); i++ {
		if c := decoded[i]; c != '\t' && c != '\n' && c != '\r' {
			b.WriteByte(c)
		}
	}
	s := b.String()
	for len(s) > 0 && s[0] <= ' ' {
		s = s[1:]
	}
	return strings.HasPrefix(asciiLower(s), "javascript:")
}

// decodeAttrValue decodes an attribute value exactly
// once, in the document's mode. ok is false for an XML
// value a parser would reject outright (undefined or
// malformed entity, invalid character reference, a
// literal "<"), which makes the whole document inert.
func decodeAttrValue(raw string, xml bool) (string, bool) {
	if !xml {
		return html.UnescapeString(
			strings.ReplaceAll(raw, "\x00", "\ufffd")), true
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		switch c := raw[i]; c {
		case '\t', '\n', '\r':
			b.WriteByte(' ')
			i++
		case '<':
			return "", false
		case '&':
			semi := strings.IndexByte(raw[i:], ';')
			if semi < 0 {
				return "", false
			}
			entity := raw[i+1 : i+semi]
			switch entity {
			case "amp":
				b.WriteByte('&')
			case "lt":
				b.WriteByte('<')
			case "gt":
				b.WriteByte('>')
			case "quot":
				b.WriteByte('"')
			case "apos":
				b.WriteByte('\'')
			default:
				r, ok := xmlCharRef(entity)
				if !ok {
					return "", false
				}
				b.WriteRune(r)
			}
			i += semi + 1
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String(), true
}

// decodeDataDocument decodes a data: URL attribute
// value that loads as a document — image/svg+xml (XML)
// or text/html / application/xhtml+xml — returning the
// nested document text. Percent-encoding and base64
// payloads both decode; any other mediatype (text/plain
// included, the data: default) is not a document a
// browser renders as markup. ok is false for a value
// that is not such a data: URL.
func decodeDataDocument(raw string, xml bool) (string, bool, bool) {
	decoded, ok := decodeAttrValue(raw, xml)
	if !ok {
		return "", false, false
	}
	// URL cleanup: tab/LF/CR vanish anywhere and leading/
	// trailing C0 controls and spaces strip.
	var b strings.Builder
	for i := 0; i < len(decoded); i++ {
		if c := decoded[i]; c != '\t' && c != '\n' && c != '\r' {
			b.WriteByte(c)
		}
	}
	s := b.String()
	for len(s) > 0 && s[0] <= ' ' {
		s = s[1:]
	}
	for len(s) > 0 && s[len(s)-1] <= ' ' {
		s = s[:len(s)-1]
	}
	if len(s) < 5 || !strings.EqualFold(s[:5], "data:") {
		return "", false, false
	}
	rest := s[5:]
	comma := strings.IndexByte(rest, ',')
	if comma < 0 {
		return "", false, false
	}
	meta, payload := rest[:comma], rest[comma+1:]
	parts := strings.Split(meta, ";")
	mediatype := asciiLower(strings.TrimSpace(parts[0]))
	nestedXML := false
	switch mediatype {
	case "image/svg+xml", "application/xhtml+xml":
		nestedXML = true
	case "text/html":
	default:
		return "", false, false
	}
	if len(parts) > 1 &&
		strings.EqualFold(strings.TrimSpace(parts[len(parts)-1]), "base64") {
		// Forgiving base64: whitespace is dropped and
		// missing padding restored.
		payload = strings.Map(func(r rune) rune {
			if r == ' ' || r == '\t' || r == '\n' || r == '\f' || r == '\r' {
				return -1
			}
			return r
		}, payload)
		if rem := len(payload) % 4; rem != 0 {
			payload += strings.Repeat("=", 4-rem)
		}
		raw, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			return "", false, false
		}
		return string(raw), nestedXML, true
	}
	if unescaped, err := url.PathUnescape(payload); err == nil {
		payload = unescaped
	}
	return payload, nestedXML, true
}

// xmlCharRef parses a numeric character reference body
// ("#106" / "#x6a") and reports the rune only when it is
// a character XML allows.
func xmlCharRef(entity string) (rune, bool) {
	if len(entity) < 2 || entity[0] != '#' {
		return 0, false
	}
	digits, base := entity[1:], 10
	if len(digits) > 1 && digits[0] == 'x' {
		digits, base = digits[1:], 16
	}
	if digits == "" || len(digits) > 7 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(digits); i++ {
		d := digits[i]
		var v int
		switch {
		case d >= '0' && d <= '9':
			v = int(d - '0')
		case base == 16 && d >= 'a' && d <= 'f':
			v = int(d-'a') + 10
		case base == 16 && d >= 'A' && d <= 'F':
			v = int(d-'A') + 10
		default:
			return 0, false
		}
		n = n*base + v
	}
	if n == 0x9 || n == 0xa || n == 0xd ||
		n >= 0x20 && n <= 0xd7ff ||
		n >= 0xe000 && n <= 0xfffd ||
		n >= 0x10000 && n <= 0x10ffff {
		return rune(n), true
	}
	return 0, false
}

// asciiLower lower-cases ASCII letters only, preserving
// byte length so indices into the original stay valid on
// unicode input (a Kelvin sign or dotted capital I must
// not shift offsets the way strings.ToLower does).
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func asciiUpper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - ('a' - 'A')
		}
	}
	return string(b)
}

// normalizeIdentity folds an identity label for
// aggregation and Detail: padding, internal whitespace
// (including newlines) and zero-width/bidi dressing
// cannot split one identity or inject a fake detail
// line. Only the first field is the identity.
func normalizeIdentity(label string) string { return reviewLabel(label) }

// normalizeMethod folds a recorded method for grouping:
// whitespace/control/zero-width dressing vanishes and the
// token upper-cases, so " post ", "PO\nST" and POST are
// one method and none can inject a detail line.
func normalizeMethod(method string) string { return reviewMethod(method) }

type svgAttr struct{ name, value string }

// scanSVG walks real tags in the body, tracking SVG element
// depth. Comments, CDATA, processing instructions, text
// content, template content, plaintext and raw-text element
// content are inert; only attributes on tags inside an SVG
// element (or the svg tag itself) are judged, by exact
// name, first duplicate wins. Nested, unclosed and
// self-closing SVG elements are blocks as a browser builds
// them.
func scanSVG(body, context string, xml bool,
	add func(verdict string, loud bool, shape string)) {
	scanSVGAt(body, context, xml, add, 0)
}

func scanSVGAt(body, context string, xml bool,
	add func(verdict string, loud bool, shape string),
	nestedDepth int) {
	depth := 0
	mathDepth := 0
	templateDepth := 0
	// integration is the stack of HTML integration points
	// (SVG foreignObject/desc/title, MathML annotation-xml
	// and text integration points) currently open.
	// integrationBase is the stack length at entry to the
	// innermost <svg>: inside a nested svg the outer
	// integration point no longer makes the content HTML,
	// and closing that svg restores it. savedBases and
	// savedMathBases restore the same state for nested
	// svg/math elements. Effective integration depth is
	// len(integration)-integrationBase.
	var integration []string
	// elemStack is the open-element stack (local names),
	// so an animate/set element's parent — its SMIL
	// target — is known (review 2026-12-28b). Raw-text
	// and HTML template/void elements never open here:
	// their close is consumed with their content or they
	// have no children.
	var elemStack []string
	integrationBase := 0
	var savedBases, savedMathBases []int
	// foreign is the stack of open svg/math elements with
	// the state at their entry, so a breakout start tag
	// (wave 42) can pop foreign content back to the HTML
	// content or integration point it was opened from.
	type foreignFrame struct {
		kind            string
		fromHTML        bool
		depth           int
		mathDepth       int
		integrationBase int
		savedBases      int
		savedMathBases  int
		integration     int
	}
	var foreign []foreignFrame
	dropForeignFrame := func(kind string) {
		for k := len(foreign) - 1; k >= 0; k-- {
			if foreign[k].kind == kind {
				foreign = foreign[:k]
				return
			}
		}
	}
	effective := func() int { return len(integration) - integrationBase }
	// htmlContent reports whether the parser is in HTML
	// content (not pure SVG/MathML foreign content), where
	// raw-text, template, plaintext and bogus-comment
	// rules apply. Inside pure foreign content a
	// <textarea>/<title>/<noscript> is an ordinary element
	// whose children are elements too, and a CDATA section
	// is real character data.
	htmlContent := func() bool {
		return effective() > 0 || depth == 0 && mathDepth == 0
	}
	// inForeignObject reports whether a foreignObject
	// integration point is open in the current SVG: its
	// HTML children are rendered (a form there submits),
	// unlike desc/title integration content.
	inForeignObject := func() bool {
		for k := integrationBase; k < len(integration); k++ {
			if integration[k] == "foreignobject" {
				return true
			}
		}
		return false
	}
	blockFound := false
	emit := func(verdict string, loud bool, shape string) {
		add(verdict, loud, context+":"+shape)
		blockFound = true
	}
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			break
		}
		i += j
		rest := body[i:]
		switch {
		case strings.HasPrefix(rest, "<!--"):
			i += skipComment(rest, xml)
			continue
		case strings.HasPrefix(rest, "<![CDATA["):
			if xml || !htmlContent() {
				end := strings.Index(rest[9:], "]]>")
				if end < 0 {
					i = len(body)
				} else {
					i += 9 + end + 3
				}
			} else if gt := strings.IndexByte(rest, '>'); gt >= 0 {
				// In HTML content a CDATA opener is a
				// bogus comment ending at the first ">":
				// markup after it is live.
				i += gt + 1
			} else {
				i = len(body)
			}
			continue
		case strings.HasPrefix(rest, "<!"):
			i += skipDeclaration(rest)
			continue
		case strings.HasPrefix(rest, "<?"):
			if xml {
				end := strings.Index(rest[2:], "?>")
				if end < 0 {
					i = len(body)
				} else {
					i += 2 + end + 2
				}
			} else if end := strings.IndexByte(rest, '>'); end < 0 {
				i = len(body)
			} else {
				i += end + 1
			}
			continue
		}
		// A bogus comment (</ followed by a non-letter, or
		// the dropped </>) runs to the next ">": markup
		// spelled inside it is inert.
		if strings.HasPrefix(rest, "</") && len(rest) > 2 &&
			!isASCIILetter(rest[2]) {
			if gt := strings.IndexByte(rest, '>'); gt >= 0 {
				i += gt + 1
			} else {
				i = len(body)
			}
			continue
		}
		name, attrs, selfClosing, next, closing, ok := parseTag(rest, xml)
		if !ok {
			i++
			continue
		}
		i += next
		local := localName(name, xml)
		// In foreign content a self-closing slash is
		// acknowledged; in HTML content it is ignored, so
		// <script/> and <template/> still open their
		// inert content.
		foreignSelfClosing := selfClosing && !htmlContent()
		if closing {
			if !xml && local == "template" && templateDepth > 0 {
				templateDepth--
				continue
			}
			if templateDepth > 0 {
				continue
			}
			elemStack = review28bPopTo(elemStack, local)
			if local == "svg" && depth > 0 {
				dropForeignFrame("svg")
				depth--
				integration = integration[:integrationBase]
				if n := len(savedBases); n > 0 {
					integrationBase = savedBases[n-1]
					savedBases = savedBases[:n-1]
				}
				if depth == 0 {
					if !blockFound {
						add(VerdictCleanSVG, false, context+":clean")
					}
					blockFound = false
				}
				continue
			}
			if !xml && local == "math" && mathDepth > 0 {
				dropForeignFrame("math")
				mathDepth--
				if n := len(savedMathBases); n > 0 {
					integration = integration[:savedMathBases[n-1]]
					savedMathBases = savedMathBases[:n-1]
				}
				continue
			}
			if !xml {
				// Closing an integration point pops it
				// (and anything opened inside it).
				for k := len(integration) - 1; k >= integrationBase; k-- {
					if integration[k] == local {
						integration = integration[:k]
						break
					}
				}
			}
			continue
		}
		if templateDepth > 0 {
			// Template content is inert until cloned:
			// only nested templates and raw-text content
			// (whose close tag could hide a </template>
			// spelling) change the state.
			switch {
			case !xml && local == "template" && !foreignSelfClosing:
				templateDepth++
			case !xml && isRawTextElement(local) && !foreignSelfClosing:
				i += skipRawText(body[i:], local)
			}
			continue
		}
		isSVG := local == "svg"
		// A breakout start tag in pure foreign content
		// (div, p, img, font with color/face/size, ...)
		// pops the parser out of SVG/MathML back to the
		// HTML content or integration point the foreign
		// element was opened from, and is itself an HTML
		// element: its handlers are not SVG handlers and
		// what follows is no longer inside the SVG block
		// (wave 42). At an integration point the same tag
		// is ordinary HTML content and breaks nothing.
		brokeOut := false
		if !xml && !htmlContent() && isBreakoutTag(local, attrs) {
			brokeOut = true
			hadSVG := depth > 0
			if len(foreign) == 0 {
				depth, mathDepth = 0, 0
				integration = integration[:integrationBase]
				savedBases, savedMathBases = nil, nil
			}
			for len(foreign) > 0 {
				frame := foreign[len(foreign)-1]
				foreign = foreign[:len(foreign)-1]
				depth, mathDepth = frame.depth, frame.mathDepth
				integrationBase = frame.integrationBase
				savedBases = savedBases[:frame.savedBases]
				savedMathBases = savedMathBases[:frame.savedMathBases]
				integration = integration[:frame.integration]
				if frame.fromHTML {
					break
				}
			}
			if len(foreign) == 0 && depth == 0 && mathDepth == 0 &&
				effective() == 0 {
				integration = integration[:integrationBase]
			}
			if hadSVG && depth == 0 {
				if !blockFound {
					add(VerdictCleanSVG, false, context+":clean")
				}
				blockFound = false
			}
			// The breakout pops the foreign elements;
			// the stack restarts from this HTML element.
			elemStack = nil
		}
		parent := ""
		if n := len(elemStack); n > 0 {
			parent = elemStack[n-1]
		}
		inside := depth > 0 || isSVG
		// A nested document — an iframe srcdoc, or a
		// data: URL an iframe/object/embed loads as a
		// document — renders its SVG with the serving
		// origin's privileges, script and handlers
		// included, so collection recurses into it
		// (2026-12-29c; depth capped, each level is an
		// attribute value inside the last). Only where
		// the carrier is a real HTML element: in HTML
		// content or at an integration point, or in an
		// XML document. The same spelling in pure SVG
		// content is a foreign element and loads
		// nothing, and an SVG loaded as an image
		// (<img>/<use>/<image>) never runs script, so
		// those carriers are not recursed into. A
		// srcdoc shadows the src, as in a browser.
		if nestedDepth < 8 && (xml || htmlContent()) {
			switch local {
			case "iframe":
				if raw, ok := attrValue(attrs, "srcdoc", xml); ok {
					if doc, ok := decodeAttrValue(raw, xml); ok && doc != "" {
						scanSVGAt(doc, context, false, add, nestedDepth+1)
					}
				} else if raw, ok := attrValue(attrs, "src", xml); ok {
					if doc, nestedXML, ok := decodeDataDocument(raw, xml); ok {
						scanSVGAt(doc, context, nestedXML, add, nestedDepth+1)
					}
				}
			case "object":
				if raw, ok := attrValue(attrs, "data", xml); ok {
					if doc, nestedXML, ok := decodeDataDocument(raw, xml); ok {
						scanSVGAt(doc, context, nestedXML, add, nestedDepth+1)
					}
				}
			case "embed":
				if raw, ok := attrValue(attrs, "src", xml); ok {
					if doc, nestedXML, ok := decodeDataDocument(raw, xml); ok {
						scanSVGAt(doc, context, nestedXML, add, nestedDepth+1)
					}
				}
			}
		}
		if inside && !brokeOut {
			// href and xlink:href are duplicate spellings
			// of one link target, and the plain href wins
			// when both are present (SVG2), whatever
			// their order: a shadowed xlink:href naming
			// javascript: navigates nowhere (2026-12-29b).
			_, hasPlainHref := attrValue(attrs, "href", xml)
			for _, attr := range attrs {
				attrName := attr.name
				if !xml {
					attrName = asciiLower(attrName)
				}
				if knownSVGEvents[attrName] {
					emit(VerdictEventHandler, true,
						"event-handler:"+attrName)
				}
				// Only a link navigates: href on use/image/
				// mpath/animate/feImage/script is a resource
				// or target reference, never run as script
				// (review 2026-12-28).
				if (local == "a" || local == "area") &&
					isHrefAttr(attrName, xml) &&
					(attrName == "href" || !hasPlainHref) &&
					isJavaScriptTargetMode(attr.value, xml) {
					emit(VerdictJavaScriptHref, true, "javascript-href")
				}
				// A form action / formaction with a
				// javascript: target runs script on submit
				// exactly like a javascript: link, but only
				// where the form is real HTML: inside a
				// <foreignObject> integration point (or an
				// XML document, where an XHTML-namespaced
				// form is judged by local name like a link).
				// A form in pure SVG content is a foreign
				// element and submits nothing (2026-12-29).
				if (xml || inForeignObject()) &&
					isJavaScriptTargetMode(attr.value, xml) &&
					(local == "form" && attrName == "action" ||
						(local == "button" || local == "input") &&
							attrName == "formaction") {
					emit(VerdictJavaScriptHref, true,
						"javascript-form-action")
				}
			}
			if depth > 0 && local == "script" &&
				scriptTypeExecutable(attrs, xml) {
				emit(VerdictScriptInSVG, true, "script")
			}
			// The animate/set target is its parent (or a
			// fragment-named element): only a link target
			// navigates to the javascript: value (review
			// 2026-12-28b).
			if depth > 0 && (local == "animate" || local == "set") &&
				animateJavaScriptHref(attrs, xml) &&
				review28bAnimateTargetsLink(parent, attrs, xml) {
				emit(VerdictJavaScriptHref, true,
					"animate-javascript-href")
			}
			if depth > 0 && isForeignObject(local, xml) {
				emit(VerdictForeignObject, false, "foreign-object")
			}
		}
		if isSVG {
			if selfClosing {
				if depth == 0 && !blockFound {
					add(VerdictCleanSVG, false, context+":clean")
				}
				if depth == 0 {
					blockFound = false
				}
			} else {
				if !xml {
					foreign = append(foreign, foreignFrame{
						kind: "svg", fromHTML: htmlContent(),
						depth: depth, mathDepth: mathDepth,
						integrationBase: integrationBase,
						savedBases:      len(savedBases),
						savedMathBases:  len(savedMathBases),
						integration:     len(integration),
					})
				}
				savedBases = append(savedBases, integrationBase)
				integrationBase = len(integration)
				depth++
				elemStack = append(elemStack, local)
			}
			continue
		}
		if !xml && local == "math" && !selfClosing {
			foreign = append(foreign, foreignFrame{
				kind: "math", fromHTML: htmlContent(),
				depth: depth, mathDepth: mathDepth,
				integrationBase: integrationBase,
				savedBases:      len(savedBases),
				savedMathBases:  len(savedMathBases),
				integration:     len(integration),
			})
			savedMathBases = append(savedMathBases, len(integration))
			mathDepth++
			elemStack = append(elemStack, local)
			continue
		}
		// An integration point opened in pure foreign
		// content switches its children to HTML rules.
		// The same tag in HTML content is an ordinary (or
		// raw-text) HTML element and opens nothing.
		wasHTML := htmlContent()
		// Nested integration-named elements inside an
		// integration point are ordinary HTML elements,
		// but they are still pushed so their close tag
		// does not pop the outer integration point.
		// A title there is RCDATA and raw-skipped below,
		// so it is not pushed.
		if !xml && !foreignSelfClosing &&
			!(wasHTML && local == "title") &&
			isIntegrationPoint(local, depth, mathDepth, attrs) {
			integration = append(integration, local)
		}
		if !xml && local == "plaintext" && wasHTML {
			break // the rest of the document is text
		}
		if !xml && local == "template" {
			// Only an HTML template element has inert
			// contents. A template in pure SVG/MathML
			// content is an ordinary foreign element
			// whose children are live elements (wave 42;
			// this supersedes the wave-61 template-in-svg
			// pin).
			if wasHTML && !foreignSelfClosing {
				templateDepth = 1
			}
			if !wasHTML && !foreignSelfClosing {
				// A foreign template is a live element.
				elemStack = append(elemStack, local)
			}
			continue
		}
		if !xml && isRawTextElement(local) && !foreignSelfClosing &&
			(wasHTML || local == "script") {
			// Script content is script data in both
			// worlds. The other raw-text names are
			// ordinary foreign elements in pure SVG/
			// MathML content: their children (a script
			// inside <svg><textarea>, say) are elements
			// a browser builds, so they are scanned.
			i += skipRawText(body[i:], local)
		}
		// Open the element on the stack unless it cannot
		// have element children here: an acknowledged
		// self-closing foreign element, an HTML void
		// element, or a raw-text element whose content
		// (and close tag) was just consumed.
		if !foreignSelfClosing &&
			!(selfClosing && local == "math") &&
			!(wasHTML && review28bVoidHTML(local)) &&
			!(!xml && isRawTextElement(local) &&
				(wasHTML || local == "script")) {
			elemStack = append(elemStack, local)
		}
	}
	if depth > 0 && !blockFound {
		add(VerdictCleanSVG, false, context+":clean")
	}
}

// isBreakoutTag reports whether a start tag in pure
// foreign content breaks out of SVG/MathML: the HTML
// parser's breakout list, plus font carrying a color,
// face or size attribute (a plain font is an SVG element
// and stays).
func isBreakoutTag(local string, attrs []svgAttr) bool {
	switch local {
	case "b", "big", "blockquote", "body", "br", "center",
		"code", "dd", "div", "dl", "dt", "em", "embed",
		"h1", "h2", "h3", "h4", "h5", "h6", "head", "hr",
		"i", "img", "li", "listing", "menu", "meta", "nobr",
		"ol", "p", "pre", "ruby", "s", "small", "span",
		"strike", "strong", "sub", "sup", "table", "tt",
		"u", "ul", "var":
		return true
	case "font":
		for _, attr := range attrs {
			switch asciiLower(attr.name) {
			case "color", "face", "size":
				return true
			}
		}
	}
	return false
}

// isIntegrationPoint reports whether an element opened in
// pure foreign content is an HTML integration point:
// SVG foreignObject/desc/title, MathML annotation-xml
// with an HTML encoding, and the MathML text integration
// points.
func isIntegrationPoint(local string, depth, mathDepth int,
	attrs []svgAttr) bool {
	if depth > 0 {
		switch local {
		case "foreignobject", "desc", "title":
			return true
		}
	}
	if mathDepth > 0 {
		switch local {
		case "mi", "mo", "mn", "ms", "mtext":
			return true
		case "annotation-xml":
			enc, ok := attrValue(attrs, "encoding", false)
			if !ok {
				return false
			}
			decoded, ok := decodeAttrValue(enc, false)
			if !ok {
				return false
			}
			decoded = asciiLower(strings.TrimSpace(decoded))
			return decoded == "text/html" ||
				decoded == "application/xhtml+xml"
		}
	}
	return false
}

// isHrefAttr reports whether an attribute name is the
// link target: href or xlink:href in HTML, and in XML any
// namespace-prefixed href (x:href bound to the xlink
// namespace is the same attribute; element names are
// likewise judged by local name in XML mode).
func isHrefAttr(attrName string, xml bool) bool {
	if attrName == "href" || attrName == "xlink:href" {
		return true
	}
	if !xml {
		return false
	}
	i := strings.LastIndex(attrName, ":")
	return i > 0 && attrName[i+1:] == "href"
}

func isForeignObject(local string, xml bool) bool {
	return local == "foreignObject" ||
		!xml && local == "foreignobject"
}

func isASCIILetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// skipComment returns the bytes a comment at the start of
// rest consumes. In HTML the abrupt closes <!--> and
// <!---> and the incorrect --!> close end the comment and
// live markup after them counts; in XML only --> closes
// (the other spellings are not well-formed). The scan is
// a single pass over "--" occurrences, so many comments
// stay linear.
func skipComment(rest string, xml bool) int {
	if !xml {
		if strings.HasPrefix(rest, "<!-->") {
			return 5
		}
		if strings.HasPrefix(rest, "<!--->") {
			return 6
		}
	}
	for from := 4; from < len(rest); {
		j := strings.Index(rest[from:], "--")
		if j < 0 {
			return len(rest)
		}
		j += from
		if j+2 < len(rest) && rest[j+2] == '>' {
			return j + 3
		}
		if !xml && j+3 < len(rest) && rest[j+2] == '!' &&
			rest[j+3] == '>' {
			return j + 4
		}
		from = j + 1
	}
	return len(rest)
}

// attrValue returns the first attribute with the given
// name (exact in XML, ASCII-folded in HTML), raw.
func attrValue(attrs []svgAttr, name string, xml bool) (string, bool) {
	for _, attr := range attrs {
		attrName := attr.name
		if !xml {
			attrName = asciiLower(attrName)
		}
		if attrName == name {
			return attr.value, true
		}
	}
	return "", false
}

// scriptTypeExecutable reports whether a script element's
// type lets it run: absent/empty, a JavaScript MIME type
// essence, or module. A data block such as
// type="application/json" inside SVG executes nothing.
func scriptTypeExecutable(attrs []svgAttr, xml bool) bool {
	raw, ok := attrValue(attrs, "type", xml)
	if !ok {
		return true
	}
	decoded, ok := decodeAttrValue(raw, xml)
	if !ok {
		return false
	}
	essence := asciiLower(strings.TrimSpace(decoded))
	if i := strings.Index(essence, ";"); i >= 0 {
		essence = strings.TrimSpace(essence[:i])
	}
	switch essence {
	case "", "module", "text/javascript",
		"application/javascript", "text/ecmascript",
		"application/ecmascript", "text/jscript",
		"text/livescript", "application/x-javascript",
		"text/x-javascript":
		return true
	}
	return false
}

// animateJavaScriptHref reports whether an <animate> or
// <set> retargets href/xlink:href to a javascript: URL
// (values list, to, from or by), which a click on the
// animated link then runs. The attributeName value is
// case-sensitive: HREF names no real attribute.
func animateJavaScriptHref(attrs []svgAttr, xml bool) bool {
	nameAttr := "attributename"
	if xml {
		nameAttr = "attributeName"
	}
	raw, ok := attrValue(attrs, nameAttr, xml)
	if !ok {
		return false
	}
	target, ok := decodeAttrValue(raw, xml)
	if !ok || !isHrefAttr(target, xml) {
		return false
	}
	// attributeType="CSS" animates a CSS property named
	// href, which does not exist: the link target is
	// never retargeted.
	typeAttr := "attributetype"
	if xml {
		typeAttr = "attributeType"
	}
	if rawType, ok := attrValue(attrs, typeAttr, xml); ok {
		if decoded, ok := decodeAttrValue(rawType, xml); ok &&
			decoded == "CSS" {
			return false
		}
	}
	for _, name := range []string{"values", "to", "from", "by"} {
		raw, ok := attrValue(attrs, name, xml)
		if !ok {
			continue
		}
		decoded, ok := decodeAttrValue(raw, xml)
		if !ok {
			continue
		}
		candidates := []string{decoded}
		if name == "values" {
			candidates = strings.Split(decoded, ";")
		}
		for _, candidate := range candidates {
			if isJavaScriptDecoded(candidate) {
				return true
			}
		}
	}
	return false
}

// localName folds a tag name for comparison: HTML names are
// case-insensitive; XML names are exact, with any namespace
// prefix stripped to the local part.
func localName(name string, xml bool) string {
	if xml {
		if i := strings.LastIndex(name, ":"); i >= 0 {
			return name[i+1:]
		}
		return name
	}
	return asciiLower(name)
}

// isRawTextElement lists the HTML elements whose content
// is raw text or RCDATA: markup spelled inside is text,
// not elements. Noscript content is raw text while
// scripting is enabled, which is the recorded-page case.
func isRawTextElement(name string) bool {
	switch name {
	case "script", "style", "textarea", "title", "xmp",
		"iframe", "noembed", "noframes", "noscript":
		return true
	}
	return false
}

// skipDeclaration skips a <! ... > declaration, honouring a
// bracketed internal subset and quoted strings inside it.
func skipDeclaration(rest string) int {
	depth := 0
	var quote byte
	for i := 2; i < len(rest); i++ {
		c := rest[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '[':
			depth++
		case ']':
			depth--
		case '>':
			if depth <= 0 {
				return i + 1
			}
		}
	}
	return len(rest)
}

// skipRawText skips raw-text content up to and including
// the matching close tag. The search folds ASCII case in
// place — no lower-cased copy of the remaining body, so
// unicode before the close tag cannot shift offsets and
// many raw-text elements stay linear.
func skipRawText(rest, name string) int {
	if name == "script" {
		return skipScriptText(rest)
	}
	for from := 0; ; {
		i := strings.Index(rest[from:], "</")
		if i < 0 {
			return len(rest)
		}
		i += from
		if equalFoldASCII(rest[i+2:], name) {
			after := i + 2 + len(name)
			if after >= len(rest) || isTagDelimiter(rest[after]) {
				if gt := strings.IndexByte(rest[after:], '>'); gt >= 0 {
					return after + gt + 1
				}
				return len(rest)
			}
		}
		from = i + 2
	}
}

// skipScriptText is skipRawText for script, honouring the
// HTML script-data escaped states: inside <!-- ... --> a
// nested <script> double-escapes, and the next </script>
// only drops back to escaped instead of closing the
// element, so markup quoted there stays inert.
func skipScriptText(rest string) int {
	const (
		normal = iota
		escaped
		doubleEscaped
	)
	state := normal
	for i := 0; i < len(rest); {
		if state == escaped && strings.HasPrefix(rest[i:], "-->") {
			state = normal
			i += 3
			continue
		}
		if rest[i] != '<' {
			i++
			continue
		}
		switch {
		case strings.HasPrefix(rest[i:], "<!--"):
			if state == normal {
				state = escaped
			}
			i += 4
		case equalFoldASCII(rest[i+1:], "/script") &&
			(i+8 >= len(rest) || isTagDelimiter(rest[i+8])):
			if state == doubleEscaped {
				state = escaped
				i += 8
				continue
			}
			if gt := strings.IndexByte(rest[i:], '>'); gt >= 0 {
				return i + gt + 1
			}
			return len(rest)
		case state == escaped && equalFoldASCII(rest[i+1:], "script") &&
			(i+7 >= len(rest) || isTagDelimiter(rest[i+7])):
			state = doubleEscaped
			i += 7
		default:
			i++
		}
	}
	return len(rest)
}

func isTagDelimiter(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' ||
		c == '\r' || c == '/' || c == '>'
}

// equalFoldASCII reports whether s begins with the
// lower-case ASCII word, folding A-Z only.
func equalFoldASCII(s, word string) bool {
	if len(s) < len(word) {
		return false
	}
	for i := 0; i < len(word); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != word[i] {
			return false
		}
	}
	return true
}

// parseTag parses one tag at the start of rest (which
// begins with <): name, attributes in order (first
// duplicate wins — folded in HTML, exact in XML, where
// HREF and href are different attributes), self-closing
// flag, bytes consumed and closing flag. Attribute values
// are returned raw; entity decoding is the judgement's
// job, exactly once. A "<" not starting a name is text.
func parseTag(rest string, xml bool) (name string, attrs []svgAttr,
	selfClosing bool, next int, closing bool, ok bool) {
	i := 1
	if i < len(rest) && rest[i] == '/' {
		closing = true
		i++
	}
	if i >= len(rest) || !isASCIILetter(rest[i]) &&
		!(xml && (rest[i] == '_' || rest[i] == ':' ||
			rest[i] >= 0x80)) {
		return "", nil, false, 0, false, false
	}
	start := i
	for i < len(rest) && !isTagSpace(rest[i]) && rest[i] != '/' &&
		rest[i] != '>' {
		i++
	}
	name = rest[start:i]
	var seen map[string]bool
	for i < len(rest) {
		for i < len(rest) && isTagSpace(rest[i]) {
			i++
		}
		if i >= len(rest) {
			break
		}
		if rest[i] == '>' {
			return name, attrs, selfClosing, i + 1, closing, true
		}
		if rest[i] == '/' {
			// Self-closing only when the slash is
			// immediately before >: <svg / > is an open
			// svg element (the slash is a parse error
			// the tokenizer recovers from), in HTML and
			// XML alike (wave 42).
			if i+1 < len(rest) && rest[i+1] == '>' {
				return name, attrs, true, i + 2, closing, true
			}
			i++
			continue
		}
		attrStart := i
		for i < len(rest) && !isTagSpace(rest[i]) && rest[i] != '=' &&
			rest[i] != '/' && rest[i] != '>' {
			i++
		}
		attrName := rest[attrStart:i]
		for i < len(rest) && isTagSpace(rest[i]) {
			i++
		}
		value := ""
		if i < len(rest) && rest[i] == '=' {
			i++
			for i < len(rest) && isTagSpace(rest[i]) {
				i++
			}
			if i < len(rest) && (rest[i] == '"' || rest[i] == '\'') {
				quote := rest[i]
				i++
				valueStart := i
				for i < len(rest) && rest[i] != quote {
					i++
				}
				value = rest[valueStart:i]
				if i < len(rest) {
					i++
				}
			} else {
				valueStart := i
				for i < len(rest) && !isTagSpace(rest[i]) &&
					rest[i] != '>' {
					i++
				}
				value = rest[valueStart:i]
			}
		}
		if attrName != "" {
			key := attrName
			if !xml {
				key = asciiLower(attrName)
			}
			if seen == nil {
				seen = map[string]bool{}
			}
			if !seen[key] {
				seen[key] = true
				attrs = append(attrs, svgAttr{attrName, value})
			}
		}
	}
	return name, attrs, selfClosing, len(rest), closing, true
}

func isTagSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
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
		seg = strings.Map(func(r rune) rune {
			if r >= 0x200b && r <= 0x200f || r == 0xfeff ||
				r >= 0x202a && r <= 0x202e || r == 0x2028 ||
				r == 0x2029 || r >= 0x2060 && r <= 0x2064 {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, reviewSegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

// cleanSegment percent-encodes control bytes in a path
// segment so a decoded %0A cannot inject a detail line.
func cleanSegment(seg string) string {
	needs := false
	for i := 0; i < len(seg); i++ {
		if seg[i] < 0x20 || seg[i] == 0x7f {
			needs = true
			break
		}
	}
	if !needs {
		return seg
	}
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
