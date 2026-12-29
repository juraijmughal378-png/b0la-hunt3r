package mediaguard

import (
	"html"
	"strconv"
	"strings"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// This file is the hardening-wave HTML surface shared in
// shape with the other HTML guards: only real elements
// are scanned. Comments, template content and the raw /
// RCDATA content of script/style/textarea/title (and
// friends) are inert, attribute names match exactly with
// quoted values consumed whole and entity-decoded, the
// first duplicate attribute wins, and a ">" inside a
// quoted value does not truncate the tag.

// htmlTag is one parsed start tag. Content carries the
// raw text of script/style/textarea/title elements.
type htmlTag struct {
	name    string
	attrs   map[string]string
	content string
	// mediaHasSrc: nearest open video/audio ancestor
	// carries a src attribute (source children are then
	// ignored by resource selection).
	mediaHasSrc bool
}

var rawTextElements = map[string]bool{
	"script": true, "style": true, "textarea": true,
	"title": true, "xmp": true, "iframe": true,
	"noembed": true, "noframes": true,
	// With scripting on, noscript content is text.
	"noscript": true,
}

// scanTags calls fn for every start tag outside comments
// and template content, in document order.
func scanTags(body string, fn func(htmlTag)) {
	lower := asciiLower(body)
	templateDepth := 0
	var stack []foreignFrame
	// shadowStack holds the open-element stack length at
	// each open declarative shadow root, restored when
	// its template closes: shadow content is a separate
	// tree, so elements left open inside it do not leak
	// into the outer document (2026-12-29 third pass).
	var shadowStack []int
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			return
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			// Abrupt closes <!--> and --!> end the comment
			// immediately; live markup after them counts.
			if strings.HasPrefix(body[i:], "<!-->") {
				i += 5
				continue
			}
			if strings.HasPrefix(body[i:], "<!--->") {
				i += 6
				continue
			}
			end := strings.Index(body[i+4:], "-->")
			bang := strings.Index(body[i+4:], "--!>")
			if bang >= 0 && (end < 0 || bang < end) {
				i += 4 + bang + 4
				continue
			}
			if end < 0 {
				return // unterminated comment: rest is inert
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
		for k < len(body) && (isASCIIAlnum(body[k]) || body[k] == '-') {
			k++
		}
		if start == k {
			// <!doctype, <?pi, stray "<": bogus comment to ">".
			if gt := strings.IndexByte(body[i:], '>'); gt >= 0 {
				i += gt + 1
			} else {
				return
			}
			continue
		}
		name := lower[start:k]
		attrs, end := parseTagAttrs(body, k)
		if end < 0 {
			return // unterminated tag
		}
		i = end
		if closing {
			if name == "template" && templateDepth > 0 {
				templateDepth--
			} else if name == "template" && len(shadowStack) > 0 {
				stack = stack[:shadowStack[len(shadowStack)-1]]
				shadowStack = shadowStack[:len(shadowStack)-1]
				continue
			}
			if templateDepth == 0 {
				stack = popFrame(stack, name)
			}
			continue
		}
		if name == "plaintext" {
			return
		}
		content := ""
		if rawTextElements[name] {
			close := rawTextClose(lower, name, i)
			if close < 0 {
				content = body[i:]
				i = len(body)
			} else {
				content = body[i:close]
				gt := strings.IndexByte(body[close:], '>')
				if gt < 0 {
					i = len(body)
				} else {
					i = close + gt + 1
				}
			}
		}
		if templateDepth > 0 {
			if name == "template" {
				templateDepth++
			}
			continue
		}
		if name == "template" {
			// A declarative shadow root renders its
			// content in the host's shadow tree, unlike
			// a plain template: scan it as live markup
			// when the mode is open/closed, the parent
			// is a valid shadow host (a custom element
			// or a listed element) with no shadow root
			// yet, and it is not foreign content.
			mode := strings.TrimSpace(attrs["shadowrootmode"])
			if (strings.EqualFold(mode, "open") ||
				strings.EqualFold(mode, "closed")) &&
				len(stack) > 0 && !inForeign(stack) &&
				!stack[len(stack)-1].hasShadow &&
				validShadowHost(stack[len(stack)-1].name) {
				stack[len(stack)-1].hasShadow = true
				shadowStack = append(shadowStack, len(stack))
				continue
			}
			templateDepth = 1
			continue
		}
		stack = popBreakout(stack, name, attrs)
		emit := !inForeign(stack)
		mediaHasSrc := false
		for j := len(stack) - 1; j >= 0; j-- {
			if stack[j].name == "video" || stack[j].name == "audio" {
				mediaHasSrc = stack[j].hasSrc
				break
			}
		}
		if !rawTextElements[name] {
			selfClosing := end >= 2 && body[end-2:end] == "/>"
			stack = pushFrame(stack, name, attrs, selfClosing)
		}
		if emit {
			fn(htmlTag{name: name, attrs: attrs, content: content,
				mediaHasSrc: mediaHasSrc})
		}
	}
}

// rawTextClose finds a real </name close tag (name
// followed by whitespace, / or >) at or after from.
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

// parseTagAttrs parses attributes from just after a tag
// name to the closing ">", returning the attribute map
// (lower-cased exact names, first duplicate wins, values
// entity-decoded) and the index just past ">", or -1 if
// the tag never closes.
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
				attrs[name] = html.UnescapeString(value)
			}
		}
	}
	return nil, -1
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

func isASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9'
}

// cleanURLRef applies WHATWG URL cleanup to a reference
// against an http(s) base: leading/trailing C0 controls
// and spaces strip, tab/LF/CR vanish anywhere, and
// backslashes in the scheme/authority/path part (before
// any ? or #) read as slashes for special schemes. NBSP
// is not stripped.
func cleanURLRef(raw string) string {
	raw = strings.Trim(raw, "\x00\x01\x02\x03\x04\x05\x06\x07\x08"+
		"\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17"+
		"\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	raw = wsStripReplacer.Replace(raw)
	if scheme := urlSchemeOf(raw); scheme != "" &&
		scheme != "http" && scheme != "https" {
		return raw // opaque scheme: backslashes are data
	}
	cut := len(raw)
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		cut = i
	}
	return strings.ReplaceAll(raw[:cut], `\`, "/") + raw[cut:]
}

// urlSchemeOf returns the lower-cased scheme of raw, or
// "" for a relative reference.
func urlSchemeOf(raw string) string {
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == ':' && i > 0 {
			return strings.ToLower(raw[:i])
		}
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.')) {
			return ""
		}
	}
	return ""
}

// canonicalHostname folds a hostname the way WHATWG URL
// parsing does for origin comparison: lower case, one
// trailing dot dropped, fullwidth/ideographic-dot and
// punycode spellings folded (reviewHost), and IPv4
// spellings (127.1, 0x7f000001, 0177.0.0.1, 2130706433)
// in dotted decimal.
func canonicalHostname(host string) string {
	host = reviewHost(host)
	if ip, ok := parseWHATWGIPv4(host); ok {
		return ip
	}
	return host
}

func parseWHATWGIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 || len(parts) > 4 {
		return "", false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		n, ok := parseIPv4Part(part)
		if !ok {
			return "", false
		}
		nums[i] = n
	}
	for i := 0; i < len(nums)-1; i++ {
		if nums[i] > 255 {
			return "", false
		}
	}
	last := nums[len(nums)-1]
	if last >= uint64(1)<<(8*(5-len(nums))) {
		return "", false
	}
	var addr uint32
	for i := 0; i < len(nums)-1; i++ {
		addr |= uint32(nums[i]) << (8 * (3 - i))
	}
	addr |= uint32(last)
	return strconv.Itoa(int(addr>>24)) + "." +
		strconv.Itoa(int(addr>>16&0xff)) + "." +
		strconv.Itoa(int(addr>>8&0xff)) + "." +
		strconv.Itoa(int(addr&0xff)), true
}

func parseIPv4Part(part string) (uint64, bool) {
	base := 10
	digits := part
	switch {
	case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
		base, digits = 16, part[2:]
	case len(part) > 1 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	if digits == "" {
		return 0, true // "0x" / "0" spell zero in WHATWG parsing
	}
	n, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// asciiLower lower-cases ASCII only, preserving byte
// offsets (strings.ToLower shifts them on Kelvin-sign /
// dotted-I input, misaligning every index into body).
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// Foreign content (third pass 2026-12-28): inside SVG
// or MathML, elements are foreign elements, not HTML
// ones, until an integration point (foreignObject,
// annotation-xml with an HTML encoding, MathML text
// integration points) or a breakout element pops back
// to HTML content. Only HTML-context tags are scanned.
type foreignFrame struct {
	name      string
	foreign   bool // children are foreign content
	hasSrc    bool // video/audio src attribute present
	hasShadow bool // a declarative shadow root attached
}

// validShadowHost reports whether name can host a
// declarative shadow root: a custom element (hyphenated)
// or one of the elements the DOM spec lists.
func validShadowHost(name string) bool {
	if strings.Contains(name, "-") {
		return true
	}
	switch name {
	case "article", "aside", "blockquote", "body", "div",
		"footer", "h1", "h2", "h3", "h4", "h5", "h6",
		"header", "main", "nav", "p", "section", "span":
		return true
	}
	return false
}

var breakoutElements = map[string]bool{
	"b": true, "big": true, "blockquote": true, "body": true,
	"br": true, "center": true, "code": true, "dd": true,
	"div": true, "dl": true, "dt": true, "em": true,
	"embed": true, "h1": true, "h2": true, "h3": true,
	"h4": true, "h5": true, "h6": true, "head": true,
	"hr": true, "i": true, "img": true, "li": true,
	"listing": true, "menu": true, "meta": true, "nobr": true,
	"ol": true, "p": true, "pre": true, "ruby": true,
	"s": true, "small": true, "span": true, "strong": true,
	"strike": true, "sub": true, "sup": true, "table": true,
	"tt": true, "u": true, "ul": true, "var": true,
}

var voidElements = map[string]bool{
	"area": true, "base": true, "br": true, "col": true,
	"embed": true, "hr": true, "img": true, "input": true,
	"link": true, "meta": true, "param": true, "source": true,
	"track": true, "wbr": true,
}

// integrationPoint reports whether name, inside the
// innermost foreign root on stack, is an HTML integration
// point whose children parse as HTML: SVG foreignObject
// and desc, MathML text integration points, and
// annotation-xml with an HTML encoding (2026-12-29: desc
// was missing, and each point only counts in its own
// foreign vocabulary).
func integrationPoint(stack []foreignFrame, name string,
	attrs map[string]string) bool {
	root := ""
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i].name == "svg" || stack[i].name == "math" {
			root = stack[i].name
			break
		}
	}
	switch name {
	case "foreignobject", "desc":
		return root == "svg"
	case "mi", "mo", "mn", "ms", "mtext":
		return root == "math"
	case "annotation-xml":
		enc := strings.ToLower(strings.TrimSpace(attrs["encoding"]))
		return root == "math" &&
			(enc == "text/html" || enc == "application/xhtml+xml")
	}
	return false
}

// foreignContext reports whether the open-element stack
// is currently inside foreign content, applying the
// breakout rule for a start tag named name.
func popBreakout(stack []foreignFrame, name string,
	attrs map[string]string) []foreignFrame {
	// A font start tag breaks out of foreign content only
	// when it carries a color, face or size attribute.
	if name == "font" {
		_, color := attrs["color"]
		_, face := attrs["face"]
		_, size := attrs["size"]
		if !color && !face && !size {
			return stack
		}
	} else if !breakoutElements[name] {
		return stack
	}
	for len(stack) > 0 && stack[len(stack)-1].foreign {
		stack = stack[:len(stack)-1]
	}
	return stack
}

func inForeign(stack []foreignFrame) bool {
	return len(stack) > 0 && stack[len(stack)-1].foreign
}

func pushFrame(stack []foreignFrame, name string,
	attrs map[string]string, selfClosing bool) []foreignFrame {
	if selfClosing || voidElements[name] {
		return stack
	}
	foreign := name == "svg" || name == "math" ||
		(inForeign(stack) && !integrationPoint(stack, name, attrs))
	_, hasSrc := attrs["src"]
	return append(stack, foreignFrame{name: name, foreign: foreign, hasSrc: hasSrc})
}

func popFrame(stack []foreignFrame, name string) []foreignFrame {
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i].name == name {
			return stack[:i]
		}
	}
	return stack
}
