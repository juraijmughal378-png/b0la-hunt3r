package styleguard

import (
	"html"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// HTML surface, wave 37 + wave 42 foreign content: only
// markup a browser would act on is scanned. Comments
// (including abrupt <!--> and --!> closes), doctypes and
// bogus comments are skipped, quoted attribute values may
// contain '>', and the content of raw-text elements
// (script with its double-escape states, style, textarea,
// title, iframe fallback, xmp, noembed, noframes,
// noscript) and HTML template content is inert text,
// never markup. A <plaintext> tag in HTML content makes
// the rest of the document text.
//
// In pure SVG/MathML foreign content those rules invert
// (wave 42, mirroring svgguard): the raw-text names other
// than script are ordinary elements whose children are
// elements, a template is a live foreign element, CDATA
// is character data, self-closing slashes are
// acknowledged, and breakout start tags (div, p, img,
// font with color/face/size, ...) pop back to HTML
// content. At HTML integration points (foreignObject,
// desc, title, annotation-xml with an HTML encoding,
// MathML text integration points) HTML rules apply again.
// A foreign <style> element's sheet is its child text
// (entities decoded, CDATA literal), collected while its
// child elements are still scanned.

type htmlTag struct {
	name        string
	attrs       map[string]string
	content     string
	selfClosing bool
}

func scanTags(body string) []htmlTag {
	var tags []htmlTag
	lower := asciiLower(body)
	depth, mathDepth := 0, 0
	var integration []string
	integrationBase := 0
	var savedBases, savedMathBases []int
	effective := func() int { return len(integration) - integrationBase }
	htmlContent := func() bool {
		return effective() > 0 || depth == 0 && mathDepth == 0
	}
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
	// HTML template entry snapshots the foreign state by
	// length; the template contents fragment cannot pop
	// elements opened outside it, and closing the template
	// restores the outer state exactly.
	type snapshot struct {
		depth, mathDepth, integrationBase int
		integration, savedBases           int
		savedMathBases, foreign           int
	}
	type templateFrame struct {
		html         bool
		shadow       bool
		snap         snapshot
		foreignDepth int
	}
	var templates []templateFrame
	templateDepth := 0
	takeSnapshot := func() snapshot {
		return snapshot{depth, mathDepth, integrationBase,
			len(integration), len(savedBases),
			len(savedMathBases), len(foreign)}
	}
	// Foreign style collectors: child text of an open
	// foreign <style>, appended only at nesting depth 0
	// so descendant element text stays out of the sheet.
	type styleCollector struct {
		tagIndex     int
		nested       int
		foreignDepth int
		text         strings.Builder
	}
	var collectors []*styleCollector
	appendText := func(s string, decode bool) {
		if templateDepth > 0 || s == "" {
			return
		}
		if decode {
			s = html.UnescapeString(s)
		}
		for _, c := range collectors {
			if c.nested == 0 {
				c.text.WriteString(s)
			}
		}
	}
	finalizeCollectors := func() {
		kept := collectors[:0]
		for _, c := range collectors {
			if c.foreignDepth > depth+mathDepth {
				tags[c.tagIndex].content = c.text.String()
			} else {
				kept = append(kept, c)
			}
		}
		collectors = kept
	}

	i := 0
	for i < len(body) {
		lt := strings.IndexByte(body[i:], '<')
		if lt < 0 {
			appendText(body[i:], true)
			break
		}
		appendText(body[i:i+lt], true)
		i += lt
		rest := body[i:]
		switch {
		case strings.HasPrefix(rest, "<!--"):
			i = skipComment(body, i)
			continue
		case strings.HasPrefix(rest, "<![CDATA["):
			if !htmlContent() {
				end := strings.Index(rest[9:], "]]>")
				if end < 0 {
					appendText(rest[9:], false)
					i = len(body)
				} else {
					appendText(rest[9:9+end], false)
					i += 9 + end + 3
				}
			} else if gt := strings.IndexByte(rest, '>'); gt >= 0 {
				// Bogus comment in HTML content.
				i += gt + 1
			} else {
				i = len(body)
			}
			continue
		case strings.HasPrefix(rest, "<!"):
			if strings.HasPrefix(lower[i:], "<!doctype") {
				i = tagEnd(body, i)
			} else if gt := strings.IndexByte(rest, '>'); gt >= 0 {
				i += gt + 1
			} else {
				i = len(body)
			}
			continue
		case strings.HasPrefix(rest, "<?"):
			if gt := strings.IndexByte(rest, '>'); gt >= 0 {
				i += gt + 1
			} else {
				i = len(body)
			}
			continue
		case strings.HasPrefix(rest, "</"):
			if len(rest) <= 2 || !isASCIILetter(rest[2]) {
				// Bogus comment / dropped </>.
				if gt := strings.IndexByte(rest, '>'); gt >= 0 {
					i += gt + 1
				} else {
					i = len(body)
				}
				continue
			}
			name, next := parseCloseTag(body, lower, i)
			i = next
			if name == "template" && len(templates) > 0 &&
				!templates[len(templates)-1].html {
				templates = templates[:len(templates)-1]
				continue
			}
			if name == "template" && templateDepth > 0 {
				frame := templates[len(templates)-1]
				templates = templates[:len(templates)-1]
				templateDepth--
				depth, mathDepth = frame.snap.depth, frame.snap.mathDepth
				integrationBase = frame.snap.integrationBase
				integration = integration[:frame.snap.integration]
				savedBases = savedBases[:frame.snap.savedBases]
				savedMathBases = savedMathBases[:frame.snap.savedMathBases]
				foreign = foreign[:frame.snap.foreign]
				continue
			}
			// Guards: a close inside template contents
			// cannot pop foreign elements opened outside
			// the template.
			minDepth, minMath, minIntegration := 0, 0, integrationBase
			if templateDepth > 0 {
				snap := templates[len(templates)-1].snap
				// Innermost HTML template snapshot is the
				// last html frame; foreign frames above it
				// carry no snapshot.
				for k := len(templates) - 1; k >= 0; k-- {
					if templates[k].html {
						snap = templates[k].snap
						break
					}
				}
				minDepth, minMath = snap.depth, snap.mathDepth
				if snap.integration > minIntegration {
					minIntegration = snap.integration
				}
			}
			switch {
			case name == "svg" && depth > minDepth:
				dropForeignFrame("svg")
				depth--
				integration = integration[:integrationBase]
				if n := len(savedBases); n > 0 {
					integrationBase = savedBases[n-1]
					savedBases = savedBases[:n-1]
				}
			case name == "math" && mathDepth > minMath:
				dropForeignFrame("math")
				mathDepth--
				if n := len(savedMathBases); n > 0 {
					integration = integration[:savedMathBases[n-1]]
					savedMathBases = savedMathBases[:n-1]
				}
			default:
				for k := len(integration) - 1; k >= minIntegration; k-- {
					if integration[k] == name {
						integration = integration[:k]
						break
					}
				}
			}
			// Foreign template markers opened inside the
			// element just closed are gone with it.
			for len(templates) > 0 &&
				!templates[len(templates)-1].html &&
				templates[len(templates)-1].foreignDepth > depth+mathDepth {
				templates = templates[:len(templates)-1]
			}
			if templateDepth == 0 && len(collectors) > 0 {
				top := collectors[len(collectors)-1]
				if name == "style" && top.nested == 0 {
					tags[top.tagIndex].content = top.text.String()
					collectors = collectors[:len(collectors)-1]
					for _, c := range collectors {
						if c.nested > 0 {
							c.nested--
						}
					}
				} else {
					for _, c := range collectors {
						if c.nested > 0 {
							c.nested--
						}
					}
				}
				finalizeCollectors()
			}
			continue
		case i+1 >= len(body) || !isASCIILetter(body[i+1]):
			appendText("<", false)
			i++
			continue
		}
		tag, next := parseTag(body, i)
		i = next
		wasHTML := htmlContent()
		foreignSelfClosing := tag.selfClosing && !wasHTML
		brokeOut := false
		popped := 0
		if !wasHTML && isBreakoutTag(tag) {
			brokeOut = true
			minForeign := 0
			if templateDepth > 0 {
				for k := len(templates) - 1; k >= 0; k-- {
					if templates[k].html {
						minForeign = templates[k].snap.foreign
						break
					}
				}
			}
			for len(foreign) > minForeign {
				frame := foreign[len(foreign)-1]
				foreign = foreign[:len(foreign)-1]
				popped++
				depth, mathDepth = frame.depth, frame.mathDepth
				integrationBase = frame.integrationBase
				savedBases = savedBases[:frame.savedBases]
				savedMathBases = savedMathBases[:frame.savedMathBases]
				integration = integration[:frame.integration]
				if frame.fromHTML {
					break
				}
			}
			if popped == 0 && templateDepth == 0 {
				depth, mathDepth = 0, 0
				integration = integration[:integrationBase]
				savedBases, savedMathBases = nil, nil
			}
			for len(templates) > 0 &&
				!templates[len(templates)-1].html &&
				templates[len(templates)-1].foreignDepth > depth+mathDepth {
				templates = templates[:len(templates)-1]
			}
			wasHTML = htmlContent()
			foreignSelfClosing = false
		}
		tagIndex := -1
		if templateDepth == 0 {
			tags = append(tags, tag)
			tagIndex = len(tags) - 1
		}
		if wasHTML && tag.name == "plaintext" && templateDepth == 0 {
			for _, c := range collectors {
				tags[c.tagIndex].content = c.text.String()
			}
			return tags
		}
		if wasHTML && tag.name == "plaintext" {
			// Plaintext inside template contents swallows
			// the rest of the document as text.
			break
		}
		rawSkip := !foreignSelfClosing &&
			(tag.name == "script" ||
				wasHTML && isRawTextName(tag.name))
		// Collector nesting: raw-skipped and HTML template
		// elements consume their own close tag, void and
		// acknowledged self-closing elements stay closed.
		if templateDepth == 0 && len(collectors) > 0 {
			if brokeOut {
				for _, c := range collectors {
					c.nested -= popped
					if !isVoidName(tag.name) {
						c.nested++
					}
					if c.nested < 0 {
						c.nested = 0
					}
				}
				finalizeCollectors()
			} else if !rawSkip && !(wasHTML && tag.name == "template") &&
				!foreignSelfClosing &&
				!(wasHTML && isVoidName(tag.name)) &&
				!(wasHTML && tag.selfClosing &&
					(tag.name == "svg" || tag.name == "math")) {
				for _, c := range collectors {
					c.nested++
				}
			}
		}
		switch {
		case tag.name == "svg" && !tag.selfClosing:
			foreign = append(foreign, foreignFrame{
				kind: "svg", fromHTML: wasHTML,
				depth: depth, mathDepth: mathDepth,
				integrationBase: integrationBase,
				savedBases:      len(savedBases),
				savedMathBases:  len(savedMathBases),
				integration:     len(integration),
			})
			savedBases = append(savedBases, integrationBase)
			integrationBase = len(integration)
			depth++
		case tag.name == "math" && !tag.selfClosing:
			foreign = append(foreign, foreignFrame{
				kind: "math", fromHTML: wasHTML,
				depth: depth, mathDepth: mathDepth,
				integrationBase: integrationBase,
				savedBases:      len(savedBases),
				savedMathBases:  len(savedMathBases),
				integration:     len(integration),
			})
			savedMathBases = append(savedMathBases, len(integration))
			mathDepth++
		case tag.name == "template" && wasHTML:
			// A declarative shadow root
			// (shadowrootmode=open/closed) is not an
			// inert template: the parser moves its
			// contents into the host's shadow root, so
			// its style blocks and inline styles apply
			// like top-level ones (2026-12-29c). Inside
			// an inert template it stays inert until
			// cloned, like everything else there. The
			// shadow frame only matches the close tag,
			// so it cannot pop an outer inert template.
			if templateDepth == 0 && isShadowRootTemplate(tag) {
				templates = append(templates, templateFrame{
					shadow: true,
				})
			} else {
				templates = append(templates, templateFrame{
					html: true, snap: takeSnapshot(),
				})
				templateDepth++
			}
		case tag.name == "template" && templateDepth > 0:
			templates = append(templates, templateFrame{
				foreignDepth: depth + mathDepth,
			})
		default:
			if !foreignSelfClosing &&
				!(wasHTML && tag.name == "title") &&
				isIntegrationPoint(tag, depth, mathDepth) {
				integration = append(integration, tag.name)
			}
		}
		if tag.name == "style" && !wasHTML && !tag.selfClosing &&
			templateDepth == 0 {
			collectors = append(collectors, &styleCollector{
				tagIndex:     tagIndex,
				foreignDepth: depth + mathDepth,
			})
			continue
		}
		if rawSkip {
			if tag.name == "script" {
				i = skipScriptText(body, lower, i)
			} else {
				content, after := rawTextContent(body, lower, i, tag.name)
				if tag.name == "style" && tagIndex >= 0 {
					tags[tagIndex].content = content
				}
				i = after
			}
		}
	}
	for _, c := range collectors {
		tags[c.tagIndex].content = c.text.String()
	}
	return tags
}

func isRawTextName(name string) bool {
	switch name {
	case "style", "textarea", "title", "xmp", "iframe",
		"noembed", "noframes", "noscript":
		return true
	}
	return false
}

func isVoidName(name string) bool {
	switch name {
	case "area", "base", "br", "col", "embed", "hr", "img",
		"input", "link", "meta", "param", "source", "track",
		"wbr":
		return true
	}
	return false
}

// isShadowRootTemplate reports whether a template
// declares a declarative shadow root: shadowrootmode is
// an enumerated attribute, so open/closed match ASCII
// case-insensitively (the value is already entity-decoded
// and a duplicate attribute keeps its first value, as
// parseTag records). Any other value declares nothing
// and the template stays inert.
func isShadowRootTemplate(tag htmlTag) bool {
	mode, ok := tag.attrs["shadowrootmode"]
	if !ok {
		return false
	}
	mode = asciiLower(mode)
	return mode == "open" || mode == "closed"
}

// isBreakoutTag reports whether a start tag in pure
// foreign content breaks out of SVG/MathML (the HTML
// parser's breakout list, plus font with color/face/size).
func isBreakoutTag(tag htmlTag) bool {
	switch tag.name {
	case "b", "big", "blockquote", "body", "br", "center",
		"code", "dd", "div", "dl", "dt", "em", "embed",
		"h1", "h2", "h3", "h4", "h5", "h6", "head", "hr",
		"i", "img", "li", "listing", "menu", "meta", "nobr",
		"ol", "p", "pre", "ruby", "s", "small", "span",
		"strike", "strong", "sub", "sup", "table", "tt",
		"u", "ul", "var":
		return true
	case "font":
		for _, attr := range []string{"color", "face", "size"} {
			if _, ok := tag.attrs[attr]; ok {
				return true
			}
		}
	}
	return false
}

// isIntegrationPoint reports whether an element opened in
// pure foreign content is an HTML integration point.
func isIntegrationPoint(tag htmlTag, depth, mathDepth int) bool {
	if depth > 0 {
		switch tag.name {
		case "foreignobject", "desc", "title":
			return true
		}
	}
	if mathDepth > 0 {
		switch tag.name {
		case "mi", "mo", "mn", "ms", "mtext":
			return true
		case "annotation-xml":
			enc := asciiLower(strings.TrimSpace(tag.attrs["encoding"]))
			return enc == "text/html" ||
				enc == "application/xhtml+xml"
		}
	}
	return false
}

// skipComment returns the index just past a comment at
// body[i:], in a single pass over "--" occurrences so
// many comments stay linear. The abrupt <!--> / <!--->
// and incorrect --!> closes end the comment.
func skipComment(body string, i int) int {
	rest := body[i:]
	if strings.HasPrefix(rest, "<!-->") {
		return i + 5
	}
	if strings.HasPrefix(rest, "<!--->") {
		return i + 6
	}
	for from := 4; from < len(rest); {
		j := strings.Index(rest[from:], "--")
		if j < 0 {
			return len(body)
		}
		j += from
		if j+2 < len(rest) && rest[j+2] == '>' {
			return i + j + 3
		}
		if j+3 < len(rest) && rest[j+2] == '!' && rest[j+3] == '>' {
			return i + j + 4
		}
		from = j + 1
	}
	return len(body)
}

// tagEnd returns the index just past the tag starting at
// body[i:], honouring quoted attribute values.
func tagEnd(body string, i int) int {
	var quote byte
	for j := i + 1; j < len(body); j++ {
		c := body[j]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '>':
			return j + 1
		}
	}
	return len(body)
}

func parseCloseTag(body, lower string, i int) (string, int) {
	j := i + 2
	start := j
	for j < len(body) && !isHTMLSpace(body[j]) && body[j] != '/' &&
		body[j] != '>' {
		j++
	}
	return lower[start:j], tagEnd(body, i)
}

func parseTag(body string, start int) (htmlTag, int) {
	i := start + 1
	nameStart := i
	for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '/' && body[i] != '>' {
		i++
	}
	tag := htmlTag{name: asciiLower(body[nameStart:i]), attrs: map[string]string{}}
	for i < len(body) {
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		if i >= len(body) {
			break
		}
		if body[i] == '>' {
			i++
			break
		}
		if body[i] == '/' {
			// Self-closing only when the slash is
			// immediately before >: <svg / > stays open.
			if i+1 < len(body) && body[i+1] == '>' {
				tag.selfClosing = true
				i += 2
				break
			}
			i++
			continue
		}
		attrStart := i
		for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '=' && body[i] != '/' && body[i] != '>' {
			i++
		}
		name := asciiLower(body[attrStart:i])
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		value := ""
		if i < len(body) && body[i] == '=' {
			i++
			for i < len(body) && isHTMLSpace(body[i]) {
				i++
			}
			if i < len(body) && (body[i] == '"' || body[i] == '\'') {
				quote := body[i]
				i++
				valueStart := i
				for i < len(body) && body[i] != quote {
					i++
				}
				value = body[valueStart:i]
				if i < len(body) {
					i++
				}
			} else {
				valueStart := i
				for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '>' {
					i++
				}
				value = body[valueStart:i]
			}
		}
		if name != "" {
			if _, seen := tag.attrs[name]; !seen {
				tag.attrs[name] = html.UnescapeString(
					strings.ReplaceAll(value, "\x00", "\ufffd"))
			}
		}
	}
	return tag, i
}

func rawTextContent(body, lower string, i int, name string) (string, int) {
	close := "</" + name
	for from := i; ; {
		idx := strings.Index(lower[from:], close)
		if idx < 0 {
			return body[i:], len(body)
		}
		at := from + idx
		after := at + len(close)
		if after >= len(body) || strings.ContainsRune(" \t\n\f\r/>", rune(body[after])) {
			return body[i:at], tagEnd(body, at)
		}
		from = after
	}
}

// skipScriptText skips script data from body[i:] to just
// past the close tag, honouring the script-data escaped
// states: inside <!-- ... --> a nested <script>
// double-escapes, and the next </script> only drops back
// to escaped instead of closing the element.
func skipScriptText(body, lower string, i int) int {
	const (
		normal = iota
		escaped
		doubleEscaped
	)
	state := normal
	for j := i; j < len(body); {
		if state == escaped && strings.HasPrefix(body[j:], "-->") {
			state = normal
			j += 3
			continue
		}
		if body[j] != '<' {
			j++
			continue
		}
		switch {
		case strings.HasPrefix(body[j:], "<!--"):
			if state == normal {
				state = escaped
			}
			j += 4
		case strings.HasPrefix(lower[j:], "</script") &&
			(j+8 >= len(body) || isTagDelimiter(body[j+8])):
			if state == doubleEscaped {
				state = escaped
				j += 8
				continue
			}
			return tagEnd(body, j)
		case state == escaped && strings.HasPrefix(lower[j:], "<script") &&
			(j+7 >= len(body) || isTagDelimiter(body[j+7])):
			state = doubleEscaped
			j += 7
		default:
			j++
		}
	}
	return len(body)
}

func isTagDelimiter(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' ||
		c == '\r' || c == '/' || c == '>'
}

func isASCIILetter(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func isHTMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\f' || b == '\r'
}

// asciiLower/asciiUpper fold ASCII letters only,
// preserving byte length so offsets into the original
// stay valid on unicode input (a Kelvin sign or dotted
// capital I must not shift offsets the way
// strings.ToLower does).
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

// isDressing reports zero-width/bidi/line-separator
// runes that must not split an identity or method or
// inject a fake detail line.
func isDressing(r rune) bool {
	return r >= 0x200b && r <= 0x200f || r == 0xfeff ||
		r >= 0x202a && r <= 0x202e || r == 0x2028 ||
		r == 0x2029 || r >= 0x2060 && r <= 0x2064
}

// normalizeLabel drops control and dressing characters
// from an identity label and collapses whitespace, so
// padded spellings aggregate together and a label
// cannot inject lines into a rendered detail.
func normalizeLabel(label string) string { return reviewLabel(label) }

// normalizeMethod upper-cases a method and drops
// whitespace, control and dressing characters inside it.
func normalizeMethod(method string) string { return reviewMethod(method) }

// parsePage parses a recorded page or reference URL.
// Browsers percent-decode the host before resolving it;
// Go's parser rejects escapes there, so a host that only
// parses after decoding is decoded and re-parsed.
func parsePage(raw string) (*url.URL, error) {
	page, err := url.Parse(raw)
	if err == nil {
		return page, nil
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		return page, err
	}
	rest := raw[i+3:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, derr := url.PathUnescape(hostport)
	if derr != nil || decoded == hostport {
		return page, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return page, err
		}
	}
	return url.Parse(raw[:i+3] + userinfo + decoded + suffix)
}

// resolveRef resolves a reference against the page the way
// a browser does, including special-scheme references
// without slashes: a same-scheme https:host/path is a
// relative path on the page origin, while a
// different-scheme http:host/path names that host.
func resolveRef(page *url.URL, raw string) (*url.URL, error) {
	raw = normalizeRef(raw)
	if i := strings.Index(raw, ":"); i > 0 {
		scheme := asciiLower(raw[:i])
		if (scheme == "http" || scheme == "https") &&
			!strings.HasPrefix(raw[i+1:], "//") {
			rest := strings.TrimLeft(raw[i+1:], "/\\")
			if strings.EqualFold(scheme, page.Scheme) {
				return page.ResolveReference(&url.URL{Path: rest}), nil
			}
			return parsePage(scheme + "://" + rest)
		}
	}
	ref, err := parsePage(raw)
	if err != nil {
		return nil, err
	}
	return page.ResolveReference(ref), nil
}

// canonicalHost folds host spellings browsers treat as one
// host: case, percent-encoding, inet_aton IPv4 forms and
// IPv6 spellings. localhost is not folded to 127.0.0.1 —
// they are different origins.
func canonicalHost(host string) string {
	host = strings.Trim(host, "[]")
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = strings.TrimSuffix(asciiLower(host), ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if ip, ok := atonIPv4(host); ok {
		return ip.String()
	}
	return host
}

func atonIPv4(host string) (net.IP, bool) {
	parsePart := func(s string) (uint64, bool) {
		base := 10
		if strings.HasPrefix(s, "0x") {
			base, s = 16, s[2:]
		} else if len(s) > 1 && s[0] == '0' {
			base = 8
		}
		if s == "" {
			return 0, false
		}
		n, err := strconv.ParseUint(s, base, 64)
		return n, err == nil
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil, false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		n, ok := parsePart(part)
		if !ok {
			return nil, false
		}
		limit := uint64(256)
		if i == len(parts)-1 {
			limit = 1 << (8 * (5 - len(parts)))
		}
		if n >= limit {
			return nil, false
		}
		values[i] = n
	}
	var addr uint32
	switch len(parts) {
	case 1:
		addr = uint32(values[0])
	case 2:
		addr = uint32(values[0])<<24 | uint32(values[1])
	case 3:
		addr = uint32(values[0])<<24 | uint32(values[1])<<16 | uint32(values[2])
	case 4:
		addr = uint32(values[0])<<24 | uint32(values[1])<<16 |
			uint32(values[2])<<8 | uint32(values[3])
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr)), true
}

// isLoopbackHost reports whether the host is one browsers
// treat as a secure context even over http: localhost and
// *.localhost (trailing dot included), any loopback IP,
// and inet_aton spellings of 127/8.
func isLoopbackHost(host string) bool {
	host = strings.Trim(host, "[]")
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = strings.TrimSuffix(asciiLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	ip, ok := atonIPv4(host)
	return ok && ip.IsLoopback()
}

// normalizeRef applies the URL cleanups browsers perform
// before parsing: tab/LF/CR removed everywhere, leading
// and trailing C0 controls/space trimmed, and backslashes
// read as slashes in special-scheme and protocol-relative
// references.
func normalizeRef(ref string) string {
	ref = wsStripReplacer.Replace(ref)
	ref = strings.Trim(ref, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	lower := asciiLower(ref)
	special := strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:")
	if len(ref) >= 2 && (ref[0] == '/' || ref[0] == '\\') && (ref[1] == '/' || ref[1] == '\\') {
		special = true
		ref = "//" + ref[2:]
	}
	if special {
		head, tail := ref, ""
		if i := strings.IndexAny(ref, "?#"); i >= 0 {
			head, tail = ref[:i], ref[i:]
		}
		ref = strings.ReplaceAll(head, "\\", "/") + tail
	}
	return ref
}
