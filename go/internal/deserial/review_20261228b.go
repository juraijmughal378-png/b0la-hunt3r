package deserial

import (
	"regexp"
	"strings"
)

// javaXMLDecoderRe matches a Java XMLDecoder document
// head: <java ... class="java.beans.XMLDecoder">. The
// decoder then instantiates the classes the document
// names (review 2026-12-28b). A plain <java> element
// without that class stays quiet.
var javaXMLDecoderRe = regexp.MustCompile(
	`(?i)<java(?:[ \t\r\n][^>]*)?[ \t\r\n]class[ \t\r\n]*=[ \t\r\n]*(?:"java\.beans\.XMLDecoder"|'java\.beans\.XMLDecoder')`)

func hasJavaXMLDecoder(body string) bool {
	return javaXMLDecoderRe.MatchString(body)
}

// jsonTypeNameMatchRe is jsonTypeNameRe with the key and
// class name captured, so a "__type" naming the
// BinaryFormatter itself counts once, under its .NET
// marker, not again as a JSON type name.
var jsonTypeNameMatchRe = regexp.MustCompile(
	`"(@type|@class|\$type|__type)"[ \t\r\n]*:[ \t\r\n]*"([A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+)`)

func hasJSONTypeName(body string) bool {
	for _, m := range jsonTypeNameMatchRe.FindAllStringSubmatch(body, -1) {
		// The unicode-escaped spelling captures only
		// up to the escape, a strict prefix of the
		// type name.
		if m[1] == "__type" && (strings.HasPrefix(m[2], dotNetTypeName) ||
			(strings.HasPrefix(dotNetTypeName, m[2]) && strings.Count(m[2], ".") >= 4)) {
			continue
		}
		return true
	}
	return false
}
