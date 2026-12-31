package locationguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"strings"
)

// Review 2026-12-30 (Lane O wave2): .apply, Reflect.apply
// and a const bound alias navigate exactly like the
// direct assign/replace call; .call was folded on
// 2026-12-29 but these spellings were missed. They are
// folded to the direct form after the 2026-12-29 passes
// (so alias chains already read location.assign). A
// declared Reflect shadows the global, a reassigned
// alias is left alone, and a foreign foo.location keeps
// its prefix so the member check still skips it.

const loc30 = `(?:(?:window|globalThis|self|top|parent)\s*\.\s*)?location`
const args30 = `\[((?:[^\]"'` + "`" + `]|` + quoted29b + `)*)\]`

var (
	assignApplyRe30 = regexp.MustCompile(
		`(` + loc30 + `\s*\.\s*(?:assign|replace))\s*\.\s*apply\s*\(\s*` +
			loc30 + `\s*,\s*` + args30 + `\s*\)`)
	reflectApplyRe30 = regexp.MustCompile(
		`(?:(?:window|globalThis|self)\s*\.\s*)?Reflect\s*\.\s*apply\s*\(\s*(` +
			loc30 + `\s*\.\s*(?:assign|replace))\s*,\s*` + loc30 +
			`\s*,\s*` + args30 + `\s*\)`)
	boundAliasRe30 = regexp.MustCompile(
		`\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + loc30 +
			`\s*\.\s*(assign|replace)\s*\.\s*bind\s*\(\s*` + loc30 + `\s*\)`)
)

func normalize20261230(body string) string {
	if !strings.Contains(body, "apply") && !strings.Contains(body, "bind") {
		return body
	}
	body = assignApplyRe30.ReplaceAllString(body, "$1($2)")
	if !declared29b(body, "Reflect") {
		body = reflectApplyRe30.ReplaceAllString(body, "$1($2)")
	}
	for _, m := range boundAliasRe30.FindAllStringSubmatchIndex(body, -1) {
		name := body[m[2]:m[3]]
		kind := body[m[4]:m[5]]
		if name == "location" || name == "assign" || name == "replace" {
			continue
		}
		// A reassignment anywhere after the declaration
		// means later calls may not navigate; leave the
		// alias alone rather than guess which calls do.
		rest := body[m[1]:]
		if regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
			`\s*=(?:[^=>]|$)`).MatchString(rest) {
			continue
		}
		callRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) + `\s*\(`)
		body = body[:m[1]] + callRe.ReplaceAllStringFunc(rest,
			func(call string) string {
				return "location." + kind + "("
			})
	}
	return body
}
