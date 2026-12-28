package bluetoothguard

import (
	"regexp"
	"strings"
)

// Review 2026-12-28c: a snippet-local navigator shadows the
// platform object. Bare navigator references in such a
// snippet are renamed before scanning so no shape matches
// them, while a qualified window.navigator (preceded by a
// dot) still matches. A declaration bound from the global
// object (const navigator = window.navigator, or the
// destructured spelling) binds the platform object itself
// and does not shadow.

var review28cNavShadowRes = []*regexp.Regexp{
	regexp.MustCompile(`\b(?:const|let|var|class|function|import|catch)\s*\(?\s*navigator\b`),
	regexp.MustCompile(`\bfunction\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\((?:[^)]*?,)?\s*navigator\s*(?:,|\)|=)`),
	regexp.MustCompile(`\bnavigator\s*=>`),
	regexp.MustCompile(`\((?:[^)]*?,)?\s*navigator\s*(?:,|\)|=)(?:[^)]*\))?\s*=>`),
	regexp.MustCompile(`\b(?:const|let|var)\s*(?:\{(?:[^}]*?,)?\s*navigator\s*(?:[,}=])|\{[^}]*:\s*navigator\s*(?:[,}=])|\[(?:[^\]]*?,)?\s*navigator\s*(?:[,=\]]))`),
	regexp.MustCompile(`\bcatch\s*\(\s*\{[^}]*\bnavigator\b`),
	regexp.MustCompile(`\bimport\s*\{[^}]*\bnavigator\b`),
}

// A method parameter binds navigator too:
// const o = { m(navigator) { ... } } / class X { m(navigator) {} }.
// Group 1 is the method name, checked against keywords so a
// control statement (if (navigator) { ... }) never shadows.
var review28cNavMethodParamRe = regexp.MustCompile(
	`(?:^|[{,;}])\s*(?:async\s+|static\s+|get\s+|set\s+|\*\s*)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\((?:[^)]*?,)?\s*navigator\s*(?:,|\)|=)(?:[^)]*\))?\s*\{`)

var review28cNavDeclGlobalRe = regexp.MustCompile(
	`\b(?:const|let|var)\s+(?:navigator\s*=\s*(?:window|self|globalThis)\s*\.\s*navigator\b|\{\s*navigator\s*(?:=[^}]*)?\}\s*=\s*(?:window|self|globalThis)\b)`)

var review28cNavigatorWordRe = regexp.MustCompile(`\bnavigator\b`)

func review28cNavigatorShadowed(code string) bool {
	shadows := 0
	for _, re := range review28cNavShadowRes {
		shadows += len(re.FindAllString(code, -1))
	}
	for _, m := range review28cNavMethodParamRe.FindAllStringSubmatch(code, -1) {
		switch m[1] {
		case "if", "for", "while", "switch", "with", "catch",
			"function", "return", "typeof", "else", "do":
			continue
		}
		shadows++
	}
	if shadows == 0 {
		return false
	}
	return shadows > len(review28cNavDeclGlobalRe.FindAllString(code, -1))
}

// review28cShadowNavigator renames bare navigator references
// in a snippet that shadows the name; qualified references
// (window.navigator) are left for the normal shapes.
func review28cShadowNavigator(code string) string {
	if !review28cNavigatorShadowed(code) {
		return code
	}
	var out strings.Builder
	last := 0
	for _, m := range review28cNavigatorWordRe.FindAllStringIndex(code, -1) {
		p := m[0] - 1
		for p >= 0 && (code[p] == ' ' || code[p] == '\t' ||
			code[p] == '\n' || code[p] == '\r') {
			p--
		}
		if p >= 0 && code[p] == '.' {
			continue // qualified: window.navigator etc.
		}
		out.WriteString(code[last:m[0]])
		out.WriteString("navigatorShadowedLocal")
		last = m[1]
	}
	out.WriteString(code[last:])
	return out.String()
}
