package xxe

import (
	"regexp"
	"strings"
)

// externalIncludeRe matches an XInclude/XSLT inclusion
// element carrying an href: <xi:include href=...>,
// <xsl:include href=...>, <xsl:import href=...>. The
// processor fetches the named document, which is the
// same external-reference surface as an external entity
// (review 2026-12-28).
var externalIncludeRe = regexp.MustCompile(
	`(?i)^<([a-z_][a-z0-9_.-]*):(include|import)(?:[ \t\r\n][^>]*)?[ \t\r\n]href[ \t\r\n]*=`)

// defaultIncludeRe is the unprefixed spelling: a bare
// <include href=...> is the XInclude/XSLT element when a
// default-namespace binding puts it in that namespace
// (2026-12-29c).
var defaultIncludeRe = regexp.MustCompile(
	`(?i)^<(include|import)(?:[ \t\r\n][^>]*)?[ \t\r\n]href[ \t\r\n]*=`)

// nsFrame is one open element and the namespace prefix
// bindings it declares (prefix and URI lower-cased; nil
// when it declares none).
type nsFrame struct {
	name     string
	bindings map[string]string
}

// tagName reads an element tag's name as spelled:
// "<q:include ...>" and "</q:include>" both read
// "q:include". End tags match start tags by this exact
// spelling, as XML requires.
func tagName(tag string) string {
	i := 1
	if i < len(tag) && tag[i] == '/' {
		i++
	}
	start := i
	for i < len(tag) && !isXMLSpace(tag[i]) && tag[i] != '/' && tag[i] != '>' {
		i++
	}
	return tag[start:i]
}

// tagNamespaces reads the xmlns:prefix bindings one
// start tag declares. Attributes are walked quote-aware
// so a binding spelled inside another attribute's value
// declares nothing; a duplicated binding keeps its first
// value, the reading a lenient parser keeps.
func tagNamespaces(tag string) map[string]string {
	var bindings map[string]string
	i := 1 + len(tagName(tag))
	for i < len(tag) {
		for i < len(tag) && (isXMLSpace(tag[i]) || tag[i] == '/') {
			i++
		}
		if i >= len(tag) || tag[i] == '>' {
			break
		}
		start := i
		for i < len(tag) && !isXMLSpace(tag[i]) && tag[i] != '=' &&
			tag[i] != '/' && tag[i] != '>' {
			i++
		}
		name := asciiLower(tag[start:i])
		for i < len(tag) && isXMLSpace(tag[i]) {
			i++
		}
		value := ""
		if i < len(tag) && tag[i] == '=' {
			i++
			for i < len(tag) && isXMLSpace(tag[i]) {
				i++
			}
			if i < len(tag) && (tag[i] == '"' || tag[i] == '\'') {
				quote := tag[i]
				i++
				start = i
				for i < len(tag) && tag[i] != quote {
					i++
				}
				value = tag[start:i]
				if i < len(tag) {
					i++
				}
			} else {
				start = i
				for i < len(tag) && !isXMLSpace(tag[i]) && tag[i] != '>' {
					i++
				}
				value = tag[start:i]
			}
		}
		if name == "xmlns" || strings.HasPrefix(name, "xmlns:") &&
			len(name) > len("xmlns:") {
			// The default-namespace binding is keyed by
			// the empty prefix (2026-12-29c).
			prefix := strings.TrimPrefix(name, "xmlns:")
			if name == "xmlns" {
				prefix = ""
			}
			if bindings == nil {
				bindings = map[string]string{}
			}
			if _, dup := bindings[prefix]; !dup {
				bindings[prefix] = asciiLower(strings.TrimSpace(value))
			}
		}
	}
	return bindings
}

// isExternalInclude reports whether one element tag is an
// inclusion element. The conventional xi/xsl prefixes
// count as spelled; any other prefix must resolve, by
// its nearest in-scope binding (the tag's own, then the
// open-element stack innermost out), to the XInclude or
// XSLT namespace, so a same-named element in an unrelated
// vocabulary (a templating <t:include href>) stays quiet
// — including one whose prefix an inner wrapper rebound
// away from XInclude, which a whole-body binding search
// flagged on the outer declaration (2026-12-29b).
func isExternalInclude(tag string, own map[string]string, frames []nsFrame) bool {
	m := externalIncludeRe.FindStringSubmatch(tag)
	if m == nil {
		// Unprefixed: only a default-namespace binding
		// to XInclude/XSLT makes it an inclusion
		// element; unbound or rebound to another
		// vocabulary it stays quiet (2026-12-29c).
		dm := defaultIncludeRe.FindStringSubmatch(tag)
		if dm == nil {
			return false
		}
		uri, bound := own[""]
		for i := len(frames) - 1; !bound && i >= 0; i-- {
			uri, bound = frames[i].bindings[""]
		}
		if !bound {
			return false
		}
		if uri == "http://www.w3.org/2001/xinclude" {
			return strings.ToLower(dm[1]) == "include"
		}
		return uri == "http://www.w3.org/1999/xsl/transform"
	}
	prefix, local := strings.ToLower(m[1]), strings.ToLower(m[2])
	if prefix == "xi" && local == "include" {
		return true
	}
	if prefix == "xsl" {
		return true
	}
	uri, bound := own[prefix]
	for i := len(frames) - 1; !bound && i >= 0; i-- {
		uri, bound = frames[i].bindings[prefix]
	}
	return bound && (uri == "http://www.w3.org/2001/xinclude" ||
		uri == "http://www.w3.org/1999/xsl/transform")
}
