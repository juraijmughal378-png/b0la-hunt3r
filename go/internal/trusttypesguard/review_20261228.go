package trusttypesguard

import "strings"

// Review 2026-12-28: CSP directives tokenise on ASCII
// whitespace only (space, tab, LF, FF, CR). strings.Fields
// also splits on NBSP, vertical tab and other unicode
// spaces, inventing a directive a browser reads as one
// unknown token.
func reviewPolicyFields(part string) []string {
	return strings.FieldsFunc(part, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' ||
			r == '\f' || r == '\r'
	})
}
