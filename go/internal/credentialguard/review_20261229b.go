package credentialguard

import (
	"regexp"
	"strings"
)

// Review 2026-12-29b helpers: nested destructures
// whose navigator entry is not first, whose
// credentials entry is not first inside it, or which
// repeat the navigator entry —
// {location:l, navigator:{credentials:c}} = window
// binds the same credentials object as the plain
// nested spelling nestedDestructureRe reaches.

var (
	nestedNavEntryRe = regexp.MustCompile(
		`(?:^|[^\w$.])navigator\s*:\s*\{`)
	nestedRHSRe = regexp.MustCompile(
		`^\s*=\s*\(?\s*(?:window|globalThis|self)\b`)
)

// nestedCredAliases returns the credentials bindings a
// nested destructure from the global object declares,
// in any entry position, duplicates included.
func nestedCredAliases(code string) []aliasDecl {
	var out []aliasDecl
	for _, m := range nestedNavEntryRe.FindAllStringIndex(code, -1) {
		innerStart := m[1]
		innerEnd := matchingBrace(code, innerStart-1)
		if innerEnd < 0 {
			continue
		}
		// The enclosing destructure must close and be
		// assigned from the global object.
		depth := 1
		outerEnd := -1
		for i := innerEnd + 1; i < len(code); i++ {
			switch code[i] {
			case '{', '[', '(':
				depth++
			case '}', ']', ')':
				depth--
				if depth == 0 {
					outerEnd = i
					i = len(code)
				}
			}
		}
		if outerEnd < 0 {
			continue
		}
		rhs := nestedRHSRe.FindStringIndex(code[outerEnd+1:])
		if rhs == nil {
			continue
		}
		declEnd := outerEnd + 1 + rhs[1]
		for _, entry := range splitTopLevel(code[innerStart:innerEnd]) {
			key, alias, found := strings.Cut(entry, ":")
			key = strings.TrimPrefix(strings.TrimSpace(key), ".")
			if !found {
				alias = key
			}
			alias = strings.TrimSpace(strings.SplitN(alias, "=", 2)[0])
			if key == "credentials" && identRe.MatchString(alias) {
				out = append(out, aliasDecl{alias, "", declEnd})
			}
		}
	}
	return out
}
