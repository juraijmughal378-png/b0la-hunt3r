package vibrateguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
)

// Review 2026-12-28: a window/globalThis/self qualifier
// bound locally (declaration, assignment, for-of/in) is
// not the global object, so calls qualified by it are
// lookalikes and stay quiet — parity with usbguard's
// shadowed-qualifier rule. A parameter of that name (the
// IIFE-passed global) stays live.
var qualifierShadowRes = func() map[string][]*regexp.Regexp {
	out := map[string][]*regexp.Regexp{}
	for _, name := range []string{"window", "globalThis", "self"} {
		for _, p := range []string{
			`\b(?:const|let|var|function|class)\s*\*?\s*` + name + `\b`,
			`(?:^|[;,{])\s*` + name + `\s*=(?:[^=>]|$)`,
			`\bfor\s*\(\s*` + name + `\s+(?:of|in)\b`,
		} {
			out[name] = append(out[name], regexcache.MustCompile(p))
		}
	}
	return out
}()

func shadowedQualifiers(code string) map[string]bool {
	shadowed := map[string]bool{}
	for name, res := range qualifierShadowRes {
		for _, re := range res {
			if re.MatchString(code) {
				shadowed[name] = true
			}
		}
	}
	return shadowed
}
