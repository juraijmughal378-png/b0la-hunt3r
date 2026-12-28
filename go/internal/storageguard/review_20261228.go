package storageguard

import "regexp"

// Review 2026-12-28: delete / Reflect.deleteProperty on
// a storage object removes the named key through the Web
// Storage named-property deleter, exactly like
// removeItem, but neither spelling was inventoried: a
// body whose only storage operation was a delete
// produced no entry at all. Bracket-literal keys are
// normalised to dot form by the lexer when they are
// identifier-shaped; the bracket forms below cover the
// rest (refresh-token, dynamic names).

var (
	deletePropRe = regexp.MustCompile(
		`\bdelete\s*\(?\s*(` + pathPat + `)`)
	deleteBracketRe = regexp.MustCompile(
		`\bdelete\s*\(?\s*(` + pathPat + `)\s*\[\s*` +
			"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)" +
			`\s*\]`)
	deleteDynamicRe = regexp.MustCompile(
		`\bdelete\s*\(?\s*(` + pathPat + `)\s*\[[^\]]*\]`)
)
