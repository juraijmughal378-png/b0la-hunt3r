package syncguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
)

// Review 2026-12-28: a tracked name rebound as a function
// parameter, catch binding or for-loop binding shadows the
// tracked registration/manager exactly as an arrow parameter
// already did; scope-blind by design, as there.
func reviewRebindRe(name string) *regexp.Regexp {
	q := regexp.QuoteMeta(name)
	return regexcache.MustCompile(`\b` + q +
		`\s*(?:\+\+|--|=>|[+\-*/%&|^]?=)` +
		`|\bfunction\s*\*?\s*(?:[A-Za-z_$][\w$]*)?\s*\([^)]*\b` + q + `\b` +
		`|\bcatch\s*\(\s*` + q + `\b` +
		`|\bfor\s*(?:await\s*)?\(\s*(?:(?:const|let|var)\s+)?` + q + `\b`)
}

// reviewIsBindingMatch reports whether a rebind match is the
// function/catch/for binding form, not an assignment to a
// name that merely starts with one of those words (format).
func reviewIsBindingMatch(match string) bool {
	for _, kw := range []string{"function", "catch", "for"} {
		if len(match) > len(kw) && match[:len(kw)] == kw &&
			!isIdentByte(match[len(kw)]) {
			return true
		}
	}
	return false
}
