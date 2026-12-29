package eventsourceguard

import (
	"net/url"
	"strings"
)

// Review 2026-12-28: new URL(<literal>, <options>) as the
// first argument hides the literal target (and, for
// Request, the init options) inside a constructor call.
// unwrapConstructorArg reads that shape at pos (just past
// the outer call's opening parenthesis) and returns the
// literal plus the constructor's own options.
func unwrapConstructorArg(code string, pos int,
	literals []jsLiteral, name string) (string, map[string]optValue, bool) {
	i := skipSpace(code, pos)
	for i < len(code) && code[i] == '(' {
		i = skipSpace(code, i+1)
	}
	if !strings.HasPrefix(code[i:], "new") {
		return "", nil, false
	}
	i += len("new")
	if i < len(code) && isIdentByte(code[i]) {
		return "", nil, false
	}
	i = skipSpace(code, i)
	// Review 2026-12-29: a parenthesised constructor
	// name, new (URL)(...) / new (window.URL)(...).
	parens := 0
	for i < len(code) && code[i] == '(' {
		parens++
		i = skipSpace(code, i+1)
	}
	for _, qualifier := range []string{"window", "globalThis", "self"} {
		if strings.HasPrefix(code[i:], qualifier) {
			j := skipSpace(code, i+len(qualifier))
			if j < len(code) && code[j] == '.' {
				i = skipSpace(code, j+1)
			}
			break
		}
	}
	if !strings.HasPrefix(code[i:], name) {
		return "", nil, false
	}
	i += len(name)
	if i < len(code) && isIdentByte(code[i]) {
		return "", nil, false
	}
	i = skipSpace(code, i)
	for parens > 0 && i < len(code) && code[i] == ')' {
		parens--
		i = skipSpace(code, i+1)
	}
	if parens != 0 {
		return "", nil, false
	}
	if i >= len(code) || code[i] != '(' {
		return "", nil, false
	}
	window := callWindow(code, i)
	literal, ok := literalArg(window, 0, literals)
	if !ok && name == "URL" {
		// Review 2026-12-29: a nested URL object as
		// the input, new URL(new URL(<literal>)),
		// coerces to its href.
		literal, _, ok = unwrapConstructorArg(window, 0, literals, "URL")
	}
	if !ok {
		return "", nil, false
	}
	if name == "URL" {
		// Review 2026-12-28b: new URL(relative, base)
		// resolves against the base argument, not the
		// page. A literal base resolves here; an
		// absolute literal ignores any base; a relative
		// literal with a non-literal or hostless base
		// has no literal target (or throws), so it is
		// not inventoried as a page-relative target.
		args := splitTopLevel(window, ',')
		if len(args) < 2 {
			return literal, nil, true
		}
		if ref, err := url.Parse(literal); err == nil && ref.IsAbs() {
			return literal, nil, true
		}
		base, ok := literalArg(args[1], 0, literals)
		if !ok {
			// Review 2026-12-29: the base may itself
			// be a URL object, new URL("/s",
			// new URL("https://host")).
			base, _, ok = unwrapConstructorArg(args[1], 0, literals, "URL")
		}
		if !ok {
			return "", nil, false
		}
		baseURL, err := url.Parse(base)
		if err != nil || baseURL.Host == "" {
			return "", nil, false
		}
		ref, err := url.Parse(literal)
		if err != nil {
			return "", nil, false
		}
		return baseURL.ResolveReference(ref).String(), nil, true
	}
	return literal, parseOptions(window, literals), true
}
