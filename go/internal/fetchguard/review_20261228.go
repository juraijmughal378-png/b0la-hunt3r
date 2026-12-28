package fetchguard

import "strings"

// Review 2026-12-28: new Request(<literal>, <options>) as the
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
	if i >= len(code) || code[i] != '(' {
		return "", nil, false
	}
	window := callWindow(code, i)
	literal, ok := literalArg(window, 0, literals)
	if !ok {
		return "", nil, false
	}
	return literal, parseOptions(window, literals), true
}
