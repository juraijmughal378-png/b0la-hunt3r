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
	"strings"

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
			t, ok := parseTag(body, i)
			if !ok {
				return tag{}, false
			}
			return t, true
		}
	}
	return tag{}, false
}

// declarationEnd returns the index just past the '>'
// ending a <!...> declaration, or -1. A bracketed
// internal subset may itself contain '>' characters.
func declarationEnd(rest string) int {
	depth := 0
	for i := 2; i < len(rest); i++ {
		switch rest[i] {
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
	t.local = localName(t.name)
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
		('0' <= c && c <= '9') || c == '_' || c == '-' || c == '.' || c == ':'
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
// declares a SOAP envelope namespace.
func soapNamespace(attrs string) bool {
	return strings.Contains(attrs, "schemas.xmlsoap.org/soap/envelope") ||
		strings.Contains(attrs, "www.w3.org/2003/05/soap-envelope")
}

// scanEnvelope scans one body for a SOAP envelope, its
// header Security element and its body operation.
func scanEnvelope(body string) envelopeScan {
	body = capped(body)
	var out envelopeScan
	pos := 0
	// Find the Envelope element. A prefixed *:Envelope
	// counts; an unprefixed Envelope counts only with a
	// SOAP namespace declared on it, so an HTML or
	// business <Envelope> element is not SOAP surface.
	for {
		t, ok := nextTag(body, pos)
		if !ok {
			return out
		}
		pos = t.end
		if t.closing || t.local != "Envelope" {
			continue
		}
		if strings.Contains(t.name, ":") || soapNamespace(t.attrs) {
			out.envelope = true
			break
		}
	}
	// Walk the envelope's children: Header (looking for a
	// Security element inside it) then Body (its first
	// child element is the operation). A Security element
	// inside Body is payload, not WS-Security, and never
	// counts.
	inHeader := 0
	for {
		t, ok := nextTag(body, pos)
		if !ok {
			return out
		}
		pos = t.end
		if inHeader > 0 {
			switch {
			case t.closing:
				inHeader--
			case !t.selfClosing:
				if t.local == "Security" {
					out.hasSecurity = true
				}
				inHeader++
			default:
				if t.local == "Security" {
					out.hasSecurity = true
				}
			}
			continue
		}
		if t.closing {
			if t.local == "Envelope" {
				return out
			}
			continue
		}
		switch t.local {
		case "Header":
			if !t.selfClosing {
				inHeader = 1
			}
		case "Body":
			if t.selfClosing {
				return out
			}
			op, ok := nextTag(body, pos)
			if ok && !op.closing {
				out.operation = cleanOperation(op.local)
			}
			return out
		}
	}
}

// cleanOperation validates an element local name as a
// recordable operation: plausible XML name shape, capped
// length, and not token-shaped. Anything else records as
// "" — an element name is the one body-derived string an
// entry keeps, so it is kept on a short leash.
func cleanOperation(name string) string {
	if name == "" || len(name) > maxOperationBytes ||
		models.IsTokenPathSegment(name) {
		return ""
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		letter := ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || c == '_'
		if i == 0 {
			if !letter {
				return ""
			}
		} else if !letter && !('0' <= c && c <= '9') && c != '-' && c != '.' {
			return ""
		}
	}
	return name
}

// wsdlShaped reports whether a body is a WSDL document:
// a definitions element plus WSDL vocabulary (a types,
// message, portType, binding or service element, or the
// WSDL namespace on the definitions element).
func wsdlShaped(body string) bool {
	body = capped(body)
	definitions := false
	vocabulary := false
	pos := 0
	for {
		t, ok := nextTag(body, pos)
		if !ok {
			break
		}
		pos = t.end
		if t.closing {
			continue
		}
		switch t.local {
		case "definitions":
			definitions = true
			if strings.Contains(t.attrs, "schemas.xmlsoap.org/wsdl") {
				vocabulary = true
			}
		case "types", "message", "portType", "binding", "service":
			vocabulary = true
		}
		if definitions && vocabulary {
			return true
		}
	}
	return false
}

// faultCategories categorises the detail shapes in a
// SOAP Fault's faultstring (SOAP 1.1) or Reason/Text
// (SOAP 1.2). It returns category names only —
// "exception", "sql", "stack", "path" — and nil when
// there is no Fault or its text carries no such shape.
// The fault text is read transiently and never retained;
// entities are not expanded.
func faultCategories(body string) []string {
	body = capped(body)
	pos := 0
	inFault := false
	for {
		t, ok := nextTag(body, pos)
		if !ok {
			return nil
		}
		pos = t.end
		if !inFault {
			if !t.closing && t.local == "Fault" && !t.selfClosing {
				inFault = true
			}
			continue
		}
		if t.closing && t.local == "Fault" {
			return nil
		}
		if t.closing || t.selfClosing {
			continue
		}
		if t.local != "faultstring" && t.local != "Text" {
			continue
		}
		// Element text up to the next '<'.
		end := strings.IndexByte(body[pos:], '<')
		text := body[pos:]
		if end >= 0 {
			text = body[pos : pos+end]
		}
		if cats := categoriseFaultText(text); len(cats) > 0 {
			return cats
		}
		// Generic fault text: keep scanning — a second
		// faultstring/Text (another language) may carry
		// the detail.
	}
}

// categoriseFaultText maps fault text to detail
// categories by shape markers. The text itself is never
// returned or stored.
func categoriseFaultText(text string) []string {
	lower := strings.ToLower(text)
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
		"/opt/", "c:\\", "\\users\\", "file path") {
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
