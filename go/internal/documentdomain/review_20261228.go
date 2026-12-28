package documentdomain

import (
	"regexp"
	"strings"
)

// Review 2026-12-28: Reflect.set(document, "domain", v)
// and Object.defineProperty(document, "domain", {...})
// write document.domain without an assignment operator.
// The property name arrives as a lexed literal
// placeholder; only the exact "domain" literal counts.
var reflectDomainRe = regexp.MustCompile(
	`\b(?:Reflect\s*\.\s*set|Object\s*\.\s*defineProperty)\s*\(\s*` +
		`(?:(?:window|self|globalThis|top|parent)\s*\.\s*)?document\s*,\s*` +
		"\x01([0-9]+)\x02")

// reflectDomainShapes returns one assignment shape per
// Reflect.set / defineProperty write of document.domain
// in lexed code.
func reflectDomainShapes(code string, literals []string) []string {
	var out []string
	for _, m := range reflectDomainRe.FindAllStringSubmatchIndex(code, -1) {
		if m[0] > 0 {
			prev := code[m[0]-1]
			if prev == '.' || prev == '$' || prev == '_' ||
				prev >= 'a' && prev <= 'z' ||
				prev >= 'A' && prev <= 'Z' ||
				prev >= '0' && prev <= '9' {
				continue // foo.Reflect.set is not the global
			}
		}
		if literalValue(literals, code[m[2]:m[3]]) != "domain" {
			continue
		}
		rest := strings.TrimSpace(code[m[1]:])
		kind := "expression"
		if strings.HasPrefix(rest, ",") {
			kind = rhsKind(rest[1:])
		}
		out = append(out, "assignment:"+kind)
	}
	return out
}

// Review 2026-12-28b: Object.assign(document,
// {domain: v}) writes document.domain too. Only a
// top-level "domain" key of an object-literal source
// counts — a nested {dataset: {domain: v}} key and a
// lookalike target stay quiet.
var objectAssignRe = regexp.MustCompile(
	`\bObject\s*\.\s*assign\s*\(\s*` +
		`(?:(?:window|self|globalThis|top|parent)\s*\.\s*)?document\s*,`)

var assignDomainKeyRe = regexp.MustCompile(
	`^(?:get\s+|\.\s*)?domain\s*(?::|\(|$)`)

var assignLiteralKeyRe = regexp.MustCompile(
	"^\x01([0-9]+)\x02\\s*:")

// objectAssignShapes returns one assignment shape per
// Object.assign write of document.domain in lexed code.
func objectAssignShapes(code string, literals []string) []string {
	var out []string
	for _, m := range objectAssignRe.FindAllStringIndex(code, -1) {
		if m[0] > 0 {
			prev := code[m[0]-1]
			if prev == '.' || prev == '$' || prev == '_' ||
				prev >= 'a' && prev <= 'z' ||
				prev >= 'A' && prev <= 'Z' ||
				prev >= '0' && prev <= '9' {
				continue // foo.Object.assign is not the global
			}
		}
		// Walk the source arguments; each object-literal
		// argument's top-level keys are judged.
		rest := code[m[1]:]
		for {
			rest = strings.TrimSpace(rest)
			if rest == "" || rest[0] == ')' {
				break
			}
			if rest[0] == '{' {
				obj, n := balancedBraces(rest)
				if kind, ok := assignDomainKind(obj, literals); ok {
					out = append(out, "assignment:"+kind)
				}
				rest = rest[n:]
			}
			// Skip to the next top-level argument.
			depth := 0
			i := 0
			for i < len(rest) {
				switch rest[i] {
				case '(', '[', '{':
					depth++
				case ')', ']', '}':
					if depth == 0 {
						i = len(rest)
						continue
					}
					depth--
				case ',':
					if depth == 0 {
						i++
						goto nextArg
					}
				}
				i++
			}
		nextArg:
			rest = rest[i:]
			if i == 0 {
				break
			}
		}
	}
	return out
}

// balancedBraces returns the {...} span starting at s[0]
// and its length (len(s) when unbalanced).
func balancedBraces(s string) (string, int) {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[:i+1], i + 1
			}
		}
	}
	return s, len(s)
}

// assignDomainKind reports whether an object literal has
// a top-level domain key, and the value kind behind it.
func assignDomainKind(obj string, literals []string) (string, bool) {
	inner := strings.TrimSpace(obj)
	inner = strings.TrimPrefix(inner, "{")
	inner = strings.TrimSuffix(inner, "}")
	// Split into top-level entries.
	var entries []string
	depth, start := 0, 0
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				entries = append(entries, inner[start:i])
				start = i + 1
			}
		}
	}
	entries = append(entries, inner[start:])
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if m := assignDomainKeyRe.FindStringIndex(entry); m != nil {
			rest := strings.TrimSpace(entry[m[1]:])
			if strings.HasPrefix(entry[m[0]:m[1]], "domain") &&
				!strings.Contains(entry[m[0]:m[1]], ":") {
				return "expression", true // shorthand/method
			}
			return rhsKind(rest), true
		}
		if m := assignLiteralKeyRe.FindStringSubmatchIndex(entry); m != nil &&
			literalValue(literals, entry[m[2]:m[3]]) == "domain" {
			return rhsKind(entry[m[1]:]), true
		}
	}
	return "", false
}
