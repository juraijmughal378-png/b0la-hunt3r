package soapguard

// The XML string scanner. It walks tags without parsing
// or resolving anything: no external entity expansion
// ever, no DTD processing, attribute values are read
// only to find a tag's end and to spot a SOAP/WSDL
// namespace URI, and element text is read only inside a
// faultstring, only to categorise it, and never retained.
// Comments, CDATA sections, processing instructions and
// declarations are skipped, so markup quoted inside them
// does not count as surface. Every scan is capped at
// maxScanBytes.

import (
	"html"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// tag is one scanned element tag. attrs is the raw
// attribute text, used transiently for namespace checks
// and never retained in an entry.
type tag struct {
	name        string // qualified name as written
	local       string // local name after any prefix
	attrs       string
	closing     bool
	selfClosing bool
	end         int // index just past '>' in the scanned body
}

// nextTag returns the first element tag at or after
// start, skipping text, comments, CDATA, processing
// instructions and declarations. ok is false when no
// complete tag remains.
func nextTag(body string, start int) (tag, bool) {
	for i := start; i < len(body); {
		lt := strings.IndexByte(body[i:], '<')
		if lt < 0 {
			return tag{}, false
		}
		i += lt
		rest := body[i:]
		switch {
		case strings.HasPrefix(rest, "<!--"):
			end := strings.Index(rest[4:], "-->")
			if end < 0 {
				return tag{}, false
			}
			i += 4 + end + 3
		case strings.HasPrefix(rest, "<![CDATA["):
			end := strings.Index(rest[9:], "]]>")
			if end < 0 {
				return tag{}, false
			}
			i += 9 + end + 3
		case strings.HasPrefix(rest, "<?"):
			end := strings.Index(rest[2:], "?>")
			if end < 0 {
				return tag{}, false
			}
			i += 2 + end + 2
		case strings.HasPrefix(rest, "<!"):
			// Declaration (DOCTYPE etc.): skip to '>',
			// honouring an internal subset in brackets.
			end := declarationEnd(rest)
			if end < 0 {
				return tag{}, false
			}
			i += end
		default:
			// A '<' that cannot start an element name
			// (quoted text, a stray comparison, a doubled
			// '<<') is text, not a tag: skip it and keep
			// scanning, so one stray byte cannot blind the
			// inventory to the envelope after it. A named
			// but unterminated tag still ends the scan —
			// the rest of the body is inside that tag.
			if !startsTagName(rest) {
				i++
				continue
			}
			t, ok := parseTag(body, i)
			if !ok {
				return tag{}, false
			}
			return t, true
		}
	}
	return tag{}, false
}

// startsTagName reports whether rest (beginning at '<')
// can start an element tag: '<' or '</' followed by a
// name-start byte (letter, '_' or a UTF-8 lead byte —
// XML names are unicode and cannot start with a digit,
// '-' or '.').
func startsTagName(rest string) bool {
	i := 1
	if i < len(rest) && rest[i] == '/' {
		i++
	}
	if i >= len(rest) {
		return false
	}
	c := rest[i]
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
		c == '_' || c >= 0x80
}

// declarationEnd returns the index just past the '>'
// ending a <!...> declaration, or -1. A bracketed
// internal subset may itself contain '>' characters;
// quoted literals inside it may contain brackets.
func declarationEnd(rest string) int {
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
				return i + 1
			}
		}
	}
	return -1
}

// parseTag parses the element tag starting at body[i]
// (a '<'). The tag end honours quoted attribute values,
// so a '>' inside quotes does not end the tag.
func parseTag(body string, i int) (tag, bool) {
	j := i + 1
	t := tag{}
	if j < len(body) && body[j] == '/' {
		t.closing = true
		j++
	}
	nameStart := j
	for j < len(body) && isNameByte(body[j]) {
		j++
	}
	if j == nameStart {
		return tag{}, false
	}
	t.name = body[nameStart:j]
	t.local = foldExtraLetters(localName(t.name))
	// Scan attributes to the closing '>', quote-aware.
	var quote byte
	for j < len(body) {
		c := body[j]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
		} else if c == '"' || c == '\'' {
			quote = c
		} else if c == '>' {
			t.attrs = body[nameStart+len(t.name) : j]
			t.selfClosing = !t.closing && strings.HasSuffix(strings.TrimSpace(t.attrs), "/")
			t.end = j + 1
			return t, true
		}
		j++
	}
	return tag{}, false
}

// isNameByte reports whether c can appear in an element
// qualified name as scanned here (prefix colon included).
func isNameByte(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
		('0' <= c && c <= '9') || c == '_' || c == '-' || c == '.' || c == ':' ||
		c >= 0x80 // XML names are unicode; UTF-8 bytes pass through
}

// localName strips a namespace prefix: soap:Envelope
// becomes Envelope.
func localName(name string) string {
	if i := strings.LastIndexByte(name, ':'); i >= 0 {
		return name[i+1:]
	}
	return name
}

// capped returns body truncated to the scan cap.
func capped(body string) string {
	if len(body) > maxScanBytes {
		return body[:maxScanBytes]
	}
	return body
}

// envelopeScan is what one body shows as SOAP: whether a
// SOAP Envelope element is present, the operation (first
// element inside Body, local name only) and whether a
// WS-Security Security element sits inside the envelope
// Header.
type envelopeScan struct {
	envelope    bool
	operation   string
	hasSecurity bool
}

// soapNamespace reports whether raw attribute text
// declares a SOAP envelope namespace. Only an xmlns
// declaration value counts: the URI quoted in an
// unrelated attribute is data, not a namespace binding,
// and must not turn a business Envelope into SOAP
// surface (or a fake Security into WS-Security).
func soapNamespace(attrs string) bool {
	return namespaceDeclares(attrs, "schemas.xmlsoap.org/soap/envelope", true) ||
		namespaceDeclares(attrs, "www.w3.org/2003/05/soap-envelope", true)
}

// namespaceDeclares reports whether attrs carries an
// xmlns (or xmlns:prefix) declaration whose value
// contains marker. With boundary set, the character
// after the marker must not extend the URI's last
// segment, so .../soap/envelopeXYZ is not the SOAP
// envelope namespace while .../soap/envelope/ is.
func namespaceDeclares(attrs, marker string, boundary bool) bool {
	for _, attr := range parseAttrs(attrs) {
		if attr.name != "xmlns" && !strings.HasPrefix(attr.name, "xmlns:") {
			continue
		}
		if namespaceValueMatches(attr.value, marker, boundary) {
			return true
		}
	}
	return false
}

// decodeXMLRefs decodes the references XML itself
// defines in an attribute value — the five predefined
// entities and decimal/hex character references — so a
// namespace URI spelled "wssecur&#105;ty" compares as the
// URI the parser binds (2026-12-29b review). One pass
// only: "&amp;#105;" decodes to the literal text
// "&#105;". Anything else (an HTML-only named entity, a
// malformed reference) stays literal, as an XML parser
// would reject or keep it rather than decode it.
func decodeXMLRefs(value string) string {
	if !strings.Contains(value, "&") {
		return value
	}
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); {
		if value[i] != '&' {
			b.WriteByte(value[i])
			i++
			continue
		}
		semi := strings.IndexByte(value[i:], ';')
		if semi < 0 || semi > 12 {
			b.WriteByte(value[i])
			i++
			continue
		}
		ref := value[i+1 : i+semi]
		decoded := ""
		switch ref {
		case "amp":
			decoded = "&"
		case "lt":
			decoded = "<"
		case "gt":
			decoded = ">"
		case "quot":
			decoded = "\""
		case "apos":
			decoded = "'"
		default:
			if strings.HasPrefix(ref, "#x") || strings.HasPrefix(ref, "#X") {
				if n, err := strconv.ParseInt(ref[2:], 16, 32); err == nil &&
					n > 0 && n <= 0x10FFFF {
					decoded = string(rune(n))
				}
			} else if strings.HasPrefix(ref, "#") {
				if n, err := strconv.ParseInt(ref[1:], 10, 32); err == nil &&
					n > 0 && n <= 0x10FFFF {
					decoded = string(rune(n))
				}
			}
		}
		if decoded == "" {
			b.WriteByte(value[i])
			i++
			continue
		}
		b.WriteString(decoded)
		i += semi + 1
	}
	return b.String()
}

func namespaceValueMatches(value, marker string, boundary bool) bool {
	value = decodeXMLRefs(value)
	i := strings.Index(value, marker)
	if i < 0 {
		return false
	}
	if boundary {
		rest := value[i+len(marker):]
		if rest != "" && rest[0] != '/' && rest[0] != '#' &&
			rest[0] != '&' && rest[0] != '?' {
			return false
		}
	}
	return true
}

// elementPrefix returns a qualified name's prefix, or ""
// for an unprefixed (default-namespace) name.
func elementPrefix(name string) string {
	if i := strings.IndexByte(name, ':'); i >= 0 {
		return foldExtraLetters(name[:i])
	}
	return ""
}

// namespaceBound reports whether prefix is bound to a
// namespace containing marker, judged on the binding for
// that exact prefix (xmlns for the default namespace) —
// a declaration for some other prefix binds nothing for
// this element, so <x:Security> beside an unused
// xmlns:sec="...wssecurity..." is not WS-Security and
// <e:Envelope> beside xmlns:other="...soap/envelope" is
// not SOAP. Scopes are innermost first and the first
// declaration of the prefix decides: an inner rebinding
// to a foreign URI shadows an ancestor's real binding,
// exactly as XML namespace scoping does.
func namespaceBound(scopes []string, prefix, marker string, boundary bool) bool {
	want := "xmlns"
	if prefix != "" {
		want = "xmlns:" + prefix
	}
	for _, scope := range scopes {
		for _, attr := range parseAttrs(scope) {
			if attr.name == want {
				return namespaceValueMatches(attr.value, marker, boundary)
			}
		}
	}
	return false
}

// soapNamespaceBound reports whether an element's own
// prefix (or the default namespace) is bound to a SOAP
// envelope namespace on the element itself.
func soapNamespaceBound(t tag) bool {
	prefix := elementPrefix(t.name)
	return namespaceBound([]string{t.attrs}, prefix,
		"schemas.xmlsoap.org/soap/envelope", true) ||
		namespaceBound([]string{t.attrs}, prefix,
			"www.w3.org/2003/05/soap-envelope", true)
}

type attribute struct{ name, value string }

// parseAttrs tokenises raw attribute text into name/value
// pairs, honouring quoted values so a value containing
// spaces or '=' stays one value. Valueless attributes
// render with an empty value. Transient only: values are
// judged for namespace shape and never retained.
func parseAttrs(attrs string) []attribute {
	var out []attribute
	i := 0
	for i < len(attrs) {
		for i < len(attrs) && (attrs[i] == ' ' || attrs[i] == '\t' ||
			attrs[i] == '\r' || attrs[i] == '\n' || attrs[i] == '/') {
			i++
		}
		start := i
		for i < len(attrs) && attrs[i] != '=' && attrs[i] != ' ' &&
			attrs[i] != '\t' && attrs[i] != '\r' && attrs[i] != '\n' &&
			attrs[i] != '/' {
			i++
		}
		if i == start {
			break
		}
		name := attrs[start:i]
		for i < len(attrs) && (attrs[i] == ' ' || attrs[i] == '\t') {
			i++
		}
		value := ""
		if i < len(attrs) && attrs[i] == '=' {
			i++
			for i < len(attrs) && (attrs[i] == ' ' || attrs[i] == '\t') {
				i++
			}
			if i < len(attrs) && (attrs[i] == '"' || attrs[i] == '\'') {
				quote := attrs[i]
				i++
				start = i
				for i < len(attrs) && attrs[i] != quote {
					i++
				}
				value = attrs[start:i]
				if i < len(attrs) {
					i++
				}
			} else {
				start = i
				for i < len(attrs) && attrs[i] != ' ' && attrs[i] != '\t' &&
					attrs[i] != '/' {
					i++
				}
				value = attrs[start:i]
			}
		}
		out = append(out, attribute{foldExtraLetters(name), value})
	}
	return out
}

// scanEnvelope scans one body for a SOAP envelope, its
// header Security element and its body operation. The
// walk is structural: Header and Body are envelope
// children in either order (a Header after the Body still
// carries WS-Security), a Security or Header nested in
// the Body is payload, and mismatched/unclosed inner
// elements cannot swallow the rest of the envelope — a
// closing tag pops through any unclosed elements above
// the element it closes. An envelope that yields neither
// an operation nor Security (an empty or self-closing
// example quoted ahead of the real one) does not end the
// scan: a later envelope in the same body is still judged,
// while a sibling Body after a self-closing envelope is
// not that envelope's operation.
func scanEnvelope(body string) envelopeScan {
	body = capped(body)
	var out envelopeScan
	pos := 0
	for {
		// Find the next Envelope element. A conventional
		// SOAP prefix counts on its own; any other name
		// (custom prefix or unprefixed) counts only when
		// its prefix/default namespace is bound to a SOAP
		// namespace on the element, so a business
		// Envelope, or one beside an unused SOAP
		// declaration for another prefix, is not surface.
		var envelope tag
		found := false
		for {
			t, ok := nextTag(body, pos)
			if !ok {
				return out
			}
			pos = t.end
			if t.closing || t.local != "Envelope" {
				continue
			}
			if soapNamespaceBound(t) || conventionalSOAPPrefix(t.name) {
				envelope, found = t, true
				out.envelope = true
				break
			}
		}
		if !found {
			return out
		}
		if envelope.selfClosing {
			continue
		}
		// Walk this envelope's children.
		var headerStack []tag // open elements inside Header, Header first
		var bodyStack []tag   // open elements inside Body, Body first
		closed := false
		bodyChildSeen := false
		for !closed {
			t, ok := nextTag(body, pos)
			if !ok {
				return out
			}
			pos = t.end
			switch {
			case len(headerStack) > 0:
				if t.closing {
					headerStack = popThrough(headerStack, t.name)
					continue
				}
				// Scopes innermost first: the element,
				// its header ancestors, the envelope.
				scopes := []string{t.attrs}
				for i := len(headerStack) - 1; i >= 0; i-- {
					scopes = append(scopes, headerStack[i].attrs)
				}
				scopes = append(scopes, envelope.attrs)
				if isWSSecurity(t, scopes) {
					out.hasSecurity = true
				}
				if !t.selfClosing {
					headerStack = append(headerStack, t)
				}
			case len(bodyStack) > 0:
				if t.closing {
					bodyStack = popThrough(bodyStack, t.name)
					continue
				}
				if len(bodyStack) == 1 && !bodyChildSeen {
					// First element child of Body; a name
					// that is not recordable does not let a
					// later sibling pose as the operation.
					bodyChildSeen = true
					out.operation = cleanOperation(t.local)
				}
				if !t.selfClosing {
					bodyStack = append(bodyStack, t)
				}
			case t.closing:
				if t.local == "Envelope" {
					closed = true
				}
				// A stray closing tag is ignored.
			case t.local == "Header":
				if !t.selfClosing {
					headerStack = []tag{t}
				}
			case t.local == "Body":
				if !t.selfClosing {
					bodyStack = []tag{t}
				}
			}
		}
		if out.operation != "" || out.hasSecurity {
			return out
		}
		// Empty envelope: keep looking for a later one.
	}
}

// popThrough pops a stack of open elements through the
// element a closing tag names, discarding any unclosed
// elements above it. A closing tag naming nothing on the
// stack leaves it unchanged.
func popThrough(stack []tag, name string) []tag {
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i].name == name {
			return stack[:i]
		}
	}
	return stack
}

// conventionalSOAPPrefix reports whether a qualified
// Envelope name uses a conventional SOAP prefix. A custom
// prefix counts only with a SOAP namespace declared.
func conventionalSOAPPrefix(name string) bool {
	i := strings.IndexByte(name, ':')
	if i < 0 {
		return false
	}
	switch strings.ToLower(foldExtraLetters(name[:i])) {
	case "soap", "env", "soapenv", "soap-env", "s", "soap12":
		return true
	}
	return false
}

// isWSSecurity reports whether a header element is a
// WS-Security Security element: the conventional wsse
// prefix, or the element's own prefix (or the default
// namespace) bound to a WS-Security namespace on the
// element or an ancestor, innermost binding winning. A
// foreign Security element — including one beside an
// unused wssecurity declaration for another prefix, or
// under a prefix rebound to a foreign URI — is payload,
// and must not suppress the no-WS-Security verdict.
func isWSSecurity(t tag, scopes []string) bool {
	if t.local != "Security" {
		return false
	}
	// A header block targeted at the SOAP "none" role
	// must not be processed by any node (2026-12-29
	// review): it is decoration, not security for the
	// recipient, and must not suppress the loud verdict.
	// Any other role/actor value may name this endpoint,
	// which the recording cannot rule out, so it counts.
	for _, attr := range parseAttrs(t.attrs) {
		if localName(attr.name) != "role" && localName(attr.name) != "actor" {
			continue
		}
		// Only an envelope-namespace role/actor targets
		// the block (2026-12-29c review): an unprefixed
		// role is in no namespace and a foreign prefix
		// binds some other vocabulary, so a duplicate fake
		// beside the real attribute must not override it.
		// A conventional SOAP prefix counts unbound, as it
		// does for the Envelope element itself.
		prefix := elementPrefix(attr.name)
		if prefix == "" ||
			(!conventionalSOAPPrefix(attr.name) &&
				!namespaceBound(scopes, prefix,
					"schemas.xmlsoap.org/soap/envelope", true) &&
				!namespaceBound(scopes, prefix,
					"www.w3.org/2003/05/soap-envelope", true)) {
			continue
		}
		value := strings.ToLower(strings.TrimSpace(html.UnescapeString(attr.value)))
		value = strings.TrimSuffix(value, "/")
		if strings.HasSuffix(value, "/role/none") ||
			strings.HasSuffix(value, "/actor/none") {
			return false
		}
	}
	if prefix := elementPrefix(t.name); strings.EqualFold(prefix, "wsse") {
		return true
	}
	return namespaceBound(scopes, elementPrefix(t.name), "wssecurity", false)
}

// cleanOperation validates an element local name as a
// recordable operation: plausible XML name shape (unicode
// letters allowed), capped length, and not token-shaped.
func cleanOperation(name string) string {
	name = foldExtraLetters(name)
	if name == "" || len(name) > maxOperationBytes ||
		models.IsTokenPathSegment(name) {
		return ""
	}
	for i, r := range name {
		letter := unicode.IsLetter(r) || r == '_'
		if i == 0 {
			if !letter {
				return ""
			}
		} else if !letter && !unicode.IsDigit(r) && r != '-' && r != '.' {
			return ""
		}
	}
	return name
}

// wsdlShaped reports whether a body is a WSDL document:
// a definitions element carrying either its prefix (or
// the default namespace) bound to the WSDL namespace, or
// WSDL vocabulary (a types, message, portType, binding
// or service element) inside the definitions element.
// Vocabulary outside or before definitions is some other
// document that happens to use those common element
// names, and a WSDL declaration for an unused prefix
// binds nothing.
func wsdlShaped(body string) bool {
	body = capped(body)
	var stack []tag // open definitions elements
	pos := 0
	for {
		t, ok := nextTag(body, pos)
		if !ok {
			return false
		}
		pos = t.end
		if t.closing {
			stack = popThrough(stack, t.name)
			continue
		}
		switch t.local {
		case "definitions":
			if namespaceBound([]string{t.attrs}, elementPrefix(t.name),
				"schemas.xmlsoap.org/wsdl", true) {
				return true
			}
			if !t.selfClosing {
				stack = append(stack, t)
			}
		case "types", "message", "portType", "binding", "service":
			if len(stack) > 0 {
				return true
			}
		}
	}
}

// faultCategories categorises the detail shapes in a
// SOAP Fault's faultstring (SOAP 1.1) or Reason/Text
// (SOAP 1.2). It returns category names only —
// "exception", "sql", "stack", "path" — unioned across
// every faultstring/Text in every Fault in the body: a
// generic first fault (or a first faultstring carrying
// only one category) must not hide the detail a later
// one carries. Nil when there is no Fault or its text
// carries no such shape. The fault text is read
// transiently and never retained; entities are not
// expanded beyond character references in the text.
func faultCategories(body string) []string {
	body = capped(body)
	pos := 0
	faultDepth := 0
	found := map[string]bool{}
	for {
		t, ok := nextTag(body, pos)
		if !ok {
			break
		}
		pos = t.end
		if t.local == "Fault" {
			switch {
			case t.closing:
				if faultDepth > 0 {
					faultDepth--
				}
			case !t.selfClosing:
				faultDepth++
			}
			continue
		}
		if faultDepth == 0 || t.closing || t.selfClosing {
			continue
		}
		if t.local != "faultstring" && t.local != "Text" {
			continue
		}
		// Element text up to the next '<', or a CDATA
		// section's content. Entities are decoded before
		// categorising; the text is never retained.
		for _, cat := range categoriseFaultText(faultText(body, pos, t.local)) {
			found[cat] = true
		}
	}
	var cats []string
	for _, cat := range []string{"exception", "sql", "stack", "path"} {
		if found[cat] {
			cats = append(cats, cat)
		}
	}
	return cats
}

// faultText gathers the text of a faultstring/Text element
// starting at pos, including text nested in child elements
// and CDATA sections, up to its closing tag. The text is
// categorised transiently and never retained.
func faultText(body string, pos int, local string) string {
	var b strings.Builder
	depth := 1
	for pos < len(body) && depth > 0 {
		if strings.HasPrefix(body[pos:], "<![CDATA[") {
			end := strings.Index(body[pos+9:], "]]>")
			if end < 0 {
				break
			}
			b.WriteString(body[pos+9 : pos+9+end])
			pos += 9 + end + 3
			continue
		}
		if body[pos] == '<' {
			t, ok := nextTag(body, pos)
			if !ok {
				break
			}
			if t.local == local {
				if t.closing {
					depth--
				} else if !t.selfClosing {
					depth++
				}
			}
			pos = t.end
			continue
		}
		end := strings.IndexByte(body[pos:], '<')
		if end < 0 {
			b.WriteString(html.UnescapeString(body[pos:]))
			break
		}
		b.WriteString(html.UnescapeString(body[pos : pos+end]))
		pos += end
	}
	return b.String()
}

// categoriseFaultText maps fault text to detail
// categories by shape markers. The text itself is never
// returned or stored.
func categoriseFaultText(text string) []string {
	lower := strings.ToLower(foldExtraLetters(text))
	var cats []string
	if containsAny(lower, "exception", "traceback", "nullpointer",
		"nullreference", "fatal error", "panic:") {
		cats = append(cats, "exception")
	}
	if containsAny(lower, "sql", "ora-", "duplicate entry",
		"syntax error near", "odbc", "jdbc") {
		cats = append(cats, "sql")
	}
	if containsAny(lower, "stack trace", "at java.", "at system.",
		"at org.", "at com.", ".java:", "goroutine ") {
		cats = append(cats, "stack")
	}
	if containsAny(lower, "/home/", "/var/", "/etc/", "/usr/",
		"/opt/", "/srv/", "/root/", "\\users\\", "file path") ||
		windowsDrivePath(lower) {
		cats = append(cats, "path")
	}
	return cats
}

func containsAny(s string, markers ...string) bool {
	for _, marker := range markers {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

// windowsDrivePath reports whether lower-cased fault
// text carries a Windows drive path (any drive letter,
// not just C:): a letter, a colon and a backslash, not
// preceded by another letter (so "abc:\x" in prose is
// not a drive).
func windowsDrivePath(lower string) bool {
	for i := 0; i+2 < len(lower); i++ {
		if lower[i] >= 'a' && lower[i] <= 'z' &&
			lower[i+1] == ':' && lower[i+2] == '\\' &&
			(i == 0 || lower[i-1] < 'a' || lower[i-1] > 'z') {
			return true
		}
	}
	return false
}
