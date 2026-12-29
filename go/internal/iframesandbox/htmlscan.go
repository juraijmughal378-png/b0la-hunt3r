package iframesandbox

import (
	"html"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Wave 37 HTML surface: only markup a browser would act on
// is scanned. Comments (including abrupt <!--> and --!>
// closes), doctypes and bogus comments are skipped, quoted
// attribute values may contain '>', and the content of
// raw-text elements (script, style, textarea, title,
// iframe fallback, xmp, noembed, noframes, noscript) and
// template content is inert text, never markup. A
// <plaintext> tag makes the rest of the document text.

type htmlTag struct {
	name    string
	attrs   map[string]string
	content string
}

func scanTags(body string) []htmlTag {
	var tags []htmlTag
	var stack []foreignFrame
	// "In select"/"in frameset" modes (2026-12-29b)
	// ignore iframe/base tokens; script and template
	// are still processed in select.
	inSelect := false
	framesetDepth := 0
	framesetDone := false
	lower := strings.ToLower(body)
	i := 0
	for i < len(body) {
		lt := strings.IndexByte(body[i:], '<')
		if lt < 0 {
			break
		}
		i += lt
		switch {
		case strings.HasPrefix(body[i:], "<!--"):
			i = skipComment(body, i)
			continue
		case i+1 < len(body) && (body[i+1] == '!' || body[i+1] == '?' || body[i+1] == '/'):
			end := strings.IndexByte(body[i:], '>')
			if end < 0 {
				return tags
			}
			if body[i+1] == '/' {
				name := lower[i+2 : i+end]
				if j := strings.IndexAny(name, " \t\n\f\r/>"); j >= 0 {
					name = name[:j]
				}
				if !inForeign(stack) {
					switch name {
					case "select":
						inSelect = false
					case "frameset":
						if framesetDepth > 0 {
							framesetDepth--
							if framesetDepth == 0 {
								framesetDone = true
							}
						}
					}
				}
				stack = popFrame(stack, name)
			}
			i += end + 1
			continue
		case i+1 >= len(body) || !isASCIILetter(body[i+1]):
			i++
			continue
		}
		tag, next := parseTag(body, i)
		selfClosing := next >= 2 && body[next-2:next] == "/>"
		i = next
		if tag.name == "plaintext" {
			if inSelect || framesetDepth > 0 || framesetDone {
				continue
			}
			tags = append(tags, tag)
			return tags
		}
		stack = popBreakout(stack, tag.name, tag.attrs)
		emit := !inForeign(stack)
		if emit && inSelect {
			switch tag.name {
			case "script", "template", "input", "keygen", "textarea", "table":
				if tag.name != "script" && tag.name != "template" {
					inSelect = false
				}
			case "select":
				inSelect = false
				emit = false
			default:
				emit = false
				continue
			}
		} else if emit && (framesetDepth > 0 || framesetDone) {
			switch tag.name {
			case "script", "frame", "frameset", "noframes":
				if framesetDone && tag.name != "script" {
					emit = false
					continue
				}
				if tag.name == "frameset" && framesetDepth > 0 {
					framesetDepth++
				}
			default:
				emit = false
				continue
			}
		} else if emit {
			switch tag.name {
			case "select":
				inSelect = true
			case "frameset":
				framesetDepth = 1
			}
		}
		switch {
		case (tag.name == "title" || tag.name == "desc") && inForeign(stack):
			// SVG desc/title are HTML integration
			// points (2026-12-29): their children are
			// live HTML, not raw text.
			stack = pushFrame(stack, tag.name, tag.attrs, selfClosing)
		case tag.name == "script" || tag.name == "style" ||
			tag.name == "textarea" || tag.name == "title" ||
			tag.name == "iframe" || tag.name == "xmp" ||
			tag.name == "noembed" || tag.name == "noframes" ||
			tag.name == "noscript":
			content, after := rawTextContent(body, lower, i, tag.name)
			tag.content = content
			i = after
		case tag.name == "template":
			i = skipTemplate(body, lower, i)
		default:
			stack = pushFrame(stack, tag.name, tag.attrs, selfClosing)
		}
		if emit {
			tags = append(tags, tag)
		}
	}
	return tags
}

func skipComment(body string, i int) int {
	rest := body[i+4:]
	if strings.HasPrefix(rest, ">") {
		return i + 5
	}
	if strings.HasPrefix(rest, "->") {
		return i + 6
	}
	end, width := -1, 0
	if j := strings.Index(rest, "-->"); j >= 0 {
		end, width = j, 3
	}
	if j := strings.Index(rest, "--!>"); j >= 0 && (end < 0 || j < end) {
		end, width = j, 4
	}
	if end < 0 {
		return len(body)
	}
	return i + 4 + end + width
}

func parseTag(body string, start int) (htmlTag, int) {
	i := start + 1
	nameStart := i
	for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '/' && body[i] != '>' {
		i++
	}
	tag := htmlTag{name: strings.ToLower(body[nameStart:i]), attrs: map[string]string{}}
	for i < len(body) {
		for i < len(body) && (isHTMLSpace(body[i]) || body[i] == '/') {
			i++
		}
		if i >= len(body) {
			break
		}
		if body[i] == '>' {
			i++
			break
		}
		attrStart := i
		for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '=' && body[i] != '/' && body[i] != '>' {
			i++
		}
		name := strings.ToLower(body[attrStart:i])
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
				tag.attrs[name] = html.UnescapeString(value)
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
			end := strings.IndexByte(body[at:], '>')
			if end < 0 {
				return body[i:at], len(body)
			}
			return body[i:at], at + end + 1
		}
		from = after
	}
}

func skipTemplate(body, lower string, i int) int {
	depth := 1
	for i < len(body) {
		open := indexTag(lower, i, "<template")
		close := indexTag(lower, i, "</template")
		if close < 0 {
			return len(body)
		}
		if open >= 0 && open < close {
			depth++
			i = open + len("<template")
			continue
		}
		depth--
		end := strings.IndexByte(body[close:], '>')
		if end < 0 {
			return len(body)
		}
		i = close + end + 1
		if depth == 0 {
			return i
		}
	}
	return i
}

func indexTag(lower string, from int, prefix string) int {
	for {
		idx := strings.Index(lower[from:], prefix)
		if idx < 0 {
			return -1
		}
		at := from + idx
		after := at + len(prefix)
		if after >= len(lower) || strings.ContainsRune(" \t\n\f\r/>", rune(lower[after])) {
			return at
		}
		from = after
	}
}

func isASCIILetter(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func isHTMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\f' || b == '\r'
}

// normalizeLabel trims an identity label and drops control
// characters, so padded spellings aggregate together and a
// label cannot inject lines into a rendered detail.
func normalizeLabel(label string) string {
	return reviewLabel(label)
}

// normalizeMethod upper-cases a method and drops whitespace
// and control characters inside it.
func normalizeMethod(method string) string {
	return reviewMethod(method)
}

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
		scheme := strings.ToLower(raw[:i])
		if scheme == "http" || scheme == "https" {
			rest := strings.TrimLeft(raw[i+1:], "/\\")
			if len(raw[i+1:])-len(rest) >= 2 {
				// https:///host: extra slashes are
				// ignored, the next segment is the
				// authority even for the page scheme.
				return parsePage(scheme + "://" + rest)
			}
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
	host = strings.ToLower(strings.Trim(host, "[]"))
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if ip, ok := atonIPv4(host); ok {
		return ip.String()
	}
	// IDNA spellings of one host fold together:
	// punycode vs unicode, ideographic dots, fullwidth.
	return reviewHost(host)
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

// Foreign content (third pass 2026-12-28): inside SVG
// or MathML, elements are foreign elements, not HTML
// ones, until an integration point (foreignObject,
// annotation-xml with an HTML encoding, MathML text
// integration points) or a breakout element pops back
// to HTML content. Only HTML-context tags are scanned.
type foreignFrame struct {
	name    string
	foreign bool // children are foreign content
	hasSrc  bool // video/audio src attribute present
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

func integrationPoint(name string, attrs map[string]string) bool {
	switch name {
	case "foreignobject", "desc", "title", "mi", "mo", "mn", "ms", "mtext":
		return true
	case "annotation-xml":
		enc := strings.ToLower(strings.TrimSpace(attrs["encoding"]))
		return enc == "text/html" || enc == "application/xhtml+xml"
	}
	return false
}

// foreignContext reports whether the open-element stack
// is currently inside foreign content, applying the
// breakout rule for a start tag named name.
func popBreakout(stack []foreignFrame, name string,
	attrs map[string]string) []foreignFrame {
	// <font> breaks out only with color/face/size
	// (2026-12-29).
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
		(inForeign(stack) && !integrationPoint(name, attrs))
	_, hasSrc := attrs["src"]
	return append(stack, foreignFrame{name, foreign, hasSrc})
}

func popFrame(stack []foreignFrame, name string) []foreignFrame {
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i].name == name {
			return stack[:i]
		}
	}
	return stack
}
