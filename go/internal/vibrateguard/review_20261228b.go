package vibrateguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
)

// Review 2026-12-28b: frame qualifiers reach the same
// navigator as window/globalThis/self — frames, frames[0],
// opener, top and parent (and chains such as window.top or
// top[0][1]) on a same-origin frame — so a vibrate call
// through one is the same use, parity with serviceworker's
// frame-qualifier rule. The lexed code is normalised by
// rewriting such a chain before .navigator to the window
// spelling the existing patterns judge, which also covers
// aliases and destructuring taken from a frame. A chain
// whose head name is bound locally is not the frame and is
// left untouched, so it stays quiet; a member of another
// object (foo.frames[0].navigator) is likewise untouched.

const review28bGlobalName = `(?:window|globalThis|self|top|parent|frames|opener)`

var review28bFrameChainRe = regexp.MustCompile(
	`\b(` + review28bGlobalName + `)(?:\s*\[\s*[0-9]+\s*\])*` +
		`(?:\s*\.\s*` + review28bGlobalName +
		`(?:\s*\[\s*[0-9]+\s*\])*)*\s*\.\s*navigator\b`)

// Shadow patterns for the frame names, in the same shape
// as qualifierShadowRes (review 2026-12-28): a declaration,
// plain assignment or for-of/in binding is not the frame;
// a parameter of that name stays live.
var review28bFrameShadowRes = func() map[string][]*regexp.Regexp {
	out := map[string][]*regexp.Regexp{}
	for _, name := range []string{"top", "parent", "frames", "opener"} {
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

func review28bHeadShadowed(code, name string) bool {
	for _, re := range qualifierShadowRes[name] {
		if re.MatchString(code) {
			return true
		}
	}
	for _, re := range review28bFrameShadowRes[name] {
		if re.MatchString(code) {
			return true
		}
	}
	return false
}

func review28bFrameQualifiers(code string) string {
	matches := review28bFrameChainRe.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	out := make([]byte, 0, len(code))
	last := 0
	for _, m := range matches {
		head := code[m[2]:m[3]]
		if !boundaryBefore(code, m[0]) ||
			review28bHeadShadowed(code, head) {
			continue
		}
		out = append(out, code[last:m[0]]...)
		out = append(out, "window.navigator"...)
		last = m[1]
	}
	out = append(out, code[last:]...)
	return string(out)
}
