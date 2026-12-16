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
//     obfuscation normalised before judging).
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

var knownSVGEvents = map[string]bool{
	"onload": true, "onerror": true, "onclick": true,
	"onmouseover": true, "onmouseout": true, "onfocus": true,
	"onblur": true, "onbegin": true, "onend": true,
	"onrepeat": true, "onactivate": true, "onresize": true,
	"onscroll": true, "onunload": true, "onabort": true,
	"onkeydown": true, "onkeyup": true, "onkeypress": true,
	"onmousedown": true, "onmouseup": true, "onmousemove": true,
	"onanimationstart": true, "onanimationend": true,
	"ontransitionend": true, "onpointerdown": true,
	"onpointerup": true, "ontouchstart": true, "ontouchend": true,
}

// maxBodyScan bounds the HTML/SVG scanned per response.
const maxBodyScan = 256 * 1024

var svgOpenRe = regexp.MustCompile(`(?is)<svg\b`)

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
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictScriptInSVG:
		return fmt.Sprintf("%s %s carries SVG (%s) with a <script> element — script in an SVG document or inline SVG runs with the serving origin's privileges; %d hit(s), identities %s, statuses %v — signal only: confirm the SVG is first-party and never user-uploaded; fix if confirmed: strip script from uploaded SVG or serve it from a separate origin with a sandboxing CSP",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictEventHandler:
		return fmt.Sprintf("%s %s carries SVG (%s) with on* event handlers — handlers in an SVG document or inline SVG run with the serving origin's privileges; %d hit(s), identities %s, statuses %v — signal only: confirm the SVG is first-party and never user-uploaded; fix if confirmed: strip event handlers from uploaded SVG",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictJavaScriptHref:
		return fmt.Sprintf("%s %s carries SVG (%s) with a javascript: href — clicking it runs script in the serving origin; %d hit(s), identities %s, statuses %v — signal only: confirm the link is intended; fix if confirmed: remove javascript: targets from SVG links",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictForeignObject:
		return fmt.Sprintf("%s %s carries SVG (%s) with <foreignObject> — embedded HTML inside the SVG, inventoried as injection surface; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries clean SVG (%s) with no script, handlers or javascript: links; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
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
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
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
		g.identities[ex.IdentityLabel] = true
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
		if !svgOpenRe.MatchString(body) {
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
	return strings.HasSuffix(strings.ToLower(page.Path), ".svg")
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
	return strings.HasSuffix(strings.ToLower(page.Path), ".svg")
}

// isJavaScriptTarget normalises a link target the way a
// browser's scheme check effectively does — character
// references decoded once, whitespace/control characters
// removed — then judges the scheme. A non-breaking space
// is not URL whitespace and keeps the target relative.
func isJavaScriptTarget(raw string) bool {
	decoded := html.UnescapeString(raw)
	var b strings.Builder
	for _, r := range decoded {
		if r > ' ' && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return strings.HasPrefix(strings.ToLower(b.String()), "javascript:")
}

type svgAttr struct{ name, value string }

// scanSVG walks real tags in the body, tracking SVG element
// depth. Comments, CDATA, processing instructions, text
// content and raw-text element content are inert; only
// attributes on tags inside an SVG element (or the svg tag
// itself) are judged, by exact name, first duplicate wins.
// Nested, unclosed and self-closing SVG elements are blocks
// as a browser builds them.
func scanSVG(body, context string, xml bool,
	add func(verdict string, loud bool, shape string)) {
	depth := 0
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
			end := strings.Index(rest[4:], "-->")
			if end < 0 {
				i = len(body)
			} else {
				i += 4 + end + 3
			}
			continue
		case strings.HasPrefix(rest, "<![CDATA["):
			end := strings.Index(rest[9:], "]]>")
			if end < 0 {
				i = len(body)
			} else {
				i += 9 + end + 3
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
		name, attrs, selfClosing, next, closing, ok := parseTag(rest)
		if !ok {
			i++
			continue
		}
		i += next
		local := localName(name, xml)
		if closing {
			if local == "svg" && depth > 0 {
				depth--
				if depth == 0 {
					if !blockFound {
						add(VerdictCleanSVG, false, context+":clean")
					}
					blockFound = false
				}
			}
			continue
		}
		isSVG := local == "svg"
		inside := depth > 0 || isSVG
		if inside {
			for _, attr := range attrs {
				attrName := attr.name
				if !xml {
					attrName = strings.ToLower(attrName)
				}
				if isHandlerName(attrName) {
					handler := attrName
					if !knownSVGEvents[handler] {
						handler = "other"
					}
					emit(VerdictEventHandler, true,
						"event-handler:"+handler)
				}
				if (attrName == "href" || attrName == "xlink:href") &&
					isJavaScriptTarget(attr.value) {
					emit(VerdictJavaScriptHref, true, "javascript-href")
				}
			}
			if depth > 0 && local == "script" {
				emit(VerdictScriptInSVG, true, "script")
			}
			if depth > 0 && (local == "foreignObject" ||
				!xml && local == "foreignobject") {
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
				if depth == 0 {
					// blockFound already reflects the
					// svg tag's own attributes.
				}
				depth++
			}
			continue
		}
		if !xml && !selfClosing && isRawTextElement(local) {
			i += skipRawText(body[i:], local)
		}
	}
	if depth > 0 && !blockFound {
		add(VerdictCleanSVG, false, context+":clean")
	}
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
	return strings.ToLower(name)
}

func isHandlerName(name string) bool {
	if len(name) < 3 || !strings.HasPrefix(name, "on") {
		return false
	}
	for _, r := range name[2:] {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return true
}

func isRawTextElement(name string) bool {
	switch name {
	case "script", "style", "textarea", "title":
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
// the matching close tag.
func skipRawText(rest, name string) int {
	lower := strings.ToLower(rest)
	needle := "</" + name
	for from := 0; ; {
		i := strings.Index(lower[from:], needle)
		if i < 0 {
			return len(rest)
		}
		i += from
		after := i + len(needle)
		if after >= len(rest) || strings.ContainsRune(
			" \t\n\f\r/>", rune(rest[after])) {
			if gt := strings.IndexByte(rest[after:], '>'); gt >= 0 {
				return after + gt + 1
			}
			return len(rest)
		}
		from = after
	}
}

// parseTag parses one tag at the start of rest (which
// begins with <): name, attributes in order (first
// duplicate wins, decided by the caller-visible list),
// self-closing flag, bytes consumed and closing flag.
// Attribute values are returned raw; entity decoding is
// the judgement's job, exactly once.
func parseTag(rest string) (name string, attrs []svgAttr,
	selfClosing bool, next int, closing bool, ok bool) {
	i := 1
	if i < len(rest) && rest[i] == '/' {
		closing = true
		i++
	}
	start := i
	for i < len(rest) && !isTagSpace(rest[i]) && rest[i] != '/' &&
		rest[i] != '>' {
		i++
	}
	if start == i {
		return "", nil, false, 0, false, false
	}
	name = rest[start:i]
	seen := map[string]bool{}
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
			// Self-closing only when the slash is the
			// last thing before >.
			j := i + 1
			for j < len(rest) && isTagSpace(rest[j]) {
				j++
			}
			if j < len(rest) && rest[j] == '>' {
				return name, attrs, true, j + 1, closing, true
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
		if attrName != "" && !seen[strings.ToLower(attrName)] {
			seen[strings.ToLower(attrName)] = true
			attrs = append(attrs, svgAttr{attrName, value})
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
