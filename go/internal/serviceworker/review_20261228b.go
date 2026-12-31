package serviceworker

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"net/url"
	"regexp"
	"strings"
)

// Review 2026-12-28b: a recorded page URL spelled the
// way a browser reads it must be judged as that page.
// The WHATWG URL parser strips tab/LF/CR anywhere in
// the input (so "htt\tps://…" is https) and trims
// leading/trailing C0 controls and space; for a special
// scheme the authority is implied even without slashes
// ("https:app.example.test/x" and "https:/app…/x" are
// https://app.example.test/x), and backslashes read as
// slashes. Go's parser drops or misreads all of these,
// so the page was skipped entirely. Frame qualifiers
// are widened in the main patterns.

func review28bParsePage(raw string) (*url.URL, error) {
	cleaned := strings.NewReplacer("\t", "", "\r", "", "\n", "").
		Replace(strings.TrimFunc(raw, func(r rune) bool { return r <= ' ' }))
	if i := strings.Index(cleaned, ":"); i > 0 {
		scheme := strings.ToLower(cleaned[:i])
		if scheme == "http" || scheme == "https" {
			rest := strings.ReplaceAll(cleaned[i+1:], "\\", "/")
			cleaned = scheme + "://" + strings.TrimLeft(rest, "/")
		}
	}
	return url.Parse(decodePercentHost(cleaned))
}

// Second pass: a qualifier bound locally (declaration,
// plain assignment, for-of/in) is not the global or frame
// object, so a register() qualified by it — direct or
// through an alias taken from it — is a lookalike and
// stays quiet, the same shadowed-qualifier rule
// vibrateguard applies. Only the head of a qualifier
// chain is a variable reference (window.top reads the
// top property, whatever a local top holds); a parameter
// of that name (the IIFE-passed global) stays live.
var review28bQualifierShadowRes = func() map[string][]*regexp.Regexp {
	out := map[string][]*regexp.Regexp{}
	for _, name := range []string{
		"window", "globalThis", "self", "top", "parent",
		"frames", "opener",
	} {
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

func review28bShadowedQualifiers(body string) map[string]bool {
	shadowed := map[string]bool{}
	for name, res := range review28bQualifierShadowRes {
		for _, re := range res {
			if re.MatchString(body) {
				shadowed[name] = true
			}
		}
	}
	return shadowed
}

var review28bHeadRe = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*`)

// review28bMatchShadowed reports whether a registerRe
// match is headed by a locally bound qualifier name.
func review28bMatchShadowed(match string, shadowed map[string]bool) bool {
	head := review28bHeadRe.FindString(match)
	return head != "" && head != "navigator" && shadowed[head]
}

var review28bAliasHeadRe = regexp.MustCompile(
	`=\s*(window|globalThis|self|top|parent|frames|opener)\b`)

// review28bAliasShadowed reports whether an alias
// declaration takes its value from a locally bound
// qualifier (const sw = opener.navigator.serviceWorker
// with a local opener).
func review28bAliasShadowed(decl string, shadowed map[string]bool) bool {
	m := review28bAliasHeadRe.FindStringSubmatch(decl)
	return m != nil && shadowed[m[1]]
}
