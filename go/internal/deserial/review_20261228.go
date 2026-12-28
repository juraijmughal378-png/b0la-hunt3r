package deserial

import (
	"regexp"
	"strings"
)

var (
	// JSON polymorphic type names: Jackson/Fastjson
	// "@type"/"@class" and Newtonsoft "$type" carrying a
	// dotted class name the decoder instantiates. A
	// bare word ("@type":"Person", JSON-LD) is not a
	// class name and stays quiet (review 2026-12-28).
	jsonTypeNameRe = regexp.MustCompile(
		`"(?:@type|@class|\$type|__type)"[ \t\r\n]*:[ \t\r\n]*"[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+`)
	// YAML object-construction tags beyond python:
	// Psych !ruby/object and SnakeYAML !!com.example.Bean
	// (a dotted class tag). Standard !!str/!!int tags
	// carry no dot and stay quiet.
	yamlObjectTagRe = regexp.MustCompile(
		`(?:^|[\s:\[\{,\-?"'=])(?:!{1,2}ruby/(?:object|hash|array|struct|class|module|regexp|range|symbol|exception|data|marshal)(?::[^\s\]]*)?(?:$|[\s:\]\},"'])|!![a-z][a-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+(?:$|[\s:\]\},"'])|!<tag:yaml\.org,2002:(?:ruby/[^>\s]+|[a-z][a-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+)>)`)
)

// hasRubyMarshal reports a Ruby Marshal stream: the raw
// 04 08 version bytes followed by a Marshal type code,
// or a base64 token starting BAh (the same bytes
// encoded) at a token boundary.
func hasRubyMarshal(body string) bool {
	if hasBase64PrefixToken(body, "BAh") {
		return true
	}
	for i := 0; i+2 < len(body); i++ {
		if body[i] == 0x04 && body[i+1] == 0x08 &&
			strings.IndexByte("0TFiIlfbcoCuUsa[{}/:;eMmdS", body[i+2]) >= 0 {
			return true
		}
	}
	return false
}
