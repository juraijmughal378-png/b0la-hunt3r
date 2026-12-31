package eventhandler

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"strings"
)

// Lane BP wave9 (2026-12-30): alias / Reflect /
// string-eval normalisation, applied to lexed code
// before sink matching. A simple const/let/var alias of
// eval/Function/a timer (or of window/document), a
// destructured alias, Reflect.apply/get/construct
// reaching those names, and a function literal's
// .constructor all reach the same sink as the plain
// spelling, so they are rewritten to it. An alias that
// is reassigned, redeclared or shadowed by a parameter
// is left alone: the rewrite must never invent a sink
// for a name that may hold something else.

const bpQualifier = `(?:(?:window|globalThis|self|top|parent|opener|frames)\s*\.\s*)*`

var (
	bpReflectGetRe = regexp.MustCompile(bpQualifier +
		`Reflect\s*\.\s*get\s*\(\s*(?:window|globalThis|self|top|parent|opener|frames)\s*,\s*` +
		"\x01([0-9]+)\x02((?:\\s*\\+\\s*\x01[0-9]+\x02)*)\\s*\\)")
	bpReflectApplyRe = regexp.MustCompile(bpQualifier +
		`Reflect\s*\.\s*apply\s*\(\s*` + bpQualifier +
		`(eval|Function)\s*,`)
	bpReflectTimerRe = regexp.MustCompile(bpQualifier +
		`Reflect\s*\.\s*apply\s*\(\s*` + bpQualifier +
		`(setTimeout|setInterval)\s*,\s*[^,\[\]]*,\s*\[\s*` +
		"(\x01[0-9]+\x02)")
	bpReflectConstructRe = regexp.MustCompile(bpQualifier +
		`Reflect\s*\.\s*construct\s*\(\s*` + bpQualifier +
		`Function\s*,\s*\[`)
	bpCtorNameRe = regexp.MustCompile(
		`\b(eval|Function|setTimeout|setInterval)\s*\.\s*constructor\s*\(`)
	bpArrowCtorRe = regexp.MustCompile(
		`\(\s*(?:\([^()]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>\s*(?:\{[^{}]*\}|[^()]*)\)\s*\.\s*constructor\s*\(`)
	bpFuncCtorRe = regexp.MustCompile(
		`\(\s*(?:async\s+)?function\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^()]*\)\s*\{[^{}]*\}\s*\)\s*\.\s*constructor\s*\(`)
	bpAliasDeclRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` +
			bpQualifier +
			`(eval|Function|setTimeout|setInterval|window|globalThis|self|top|parent|opener|frames|document)([^\w$]|$)`)
	bpAliasDocWriteRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` +
			bpQualifier +
			`document\s*\.\s*(write|writeln)([^\w$]|$)`)
	bpAliasDestructureRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\{\s*(eval|Function|setTimeout|setInterval|document)\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\}\s*=\s*` +
			`(?:window|globalThis|self|top|parent|opener|frames)([^\w$]|$)`)
	bpAliasChainRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)([^\w$]|$)`)
	bpLiteralIndexRe = regexp.MustCompile("\x01([0-9]+)\x02")
)

// bpBoundaryOK reports whether a match at start is not
// glued to a preceding identifier, $ or dot (foo.Reflect
// is foo's, not the global Reflect).
func bpBoundaryOK(code string, start int) bool {
	if start == 0 {
		return true
	}
	c := code[start-1]
	return !(c == '.' || c == '$' || c == '_' ||
		c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c >= 0x80)
}

// bpReplace rewrites matches of re for which fn returns
// ok, checking the boundary before each match.
func bpReplace(code string, re *regexp.Regexp,
	fn func(code string, loc []int) (string, bool)) string {
	var b strings.Builder
	last := 0
	for _, loc := range re.FindAllStringSubmatchIndex(code, -1) {
		if loc[0] < last || !bpBoundaryOK(code, loc[0]) {
			continue
		}
		repl, ok := fn(code, loc)
		if !ok {
			continue
		}
		b.WriteString(code[last:loc[0]])
		b.WriteString(repl)
		last = loc[1]
	}
	b.WriteString(code[last:])
	return b.String()
}

func bpGroup(code string, loc []int, group int) string {
	if loc[2*group] < 0 {
		return ""
	}
	return code[loc[2*group]:loc[2*group+1]]
}

// bpReceiverOK reports whether the name at start is bare
// or qualified only by global receivers (window.eval),
// not a member of an ordinary object (foo.eval).
func bpReceiverOK(code string, start int) bool {
	j := start - 1
	for j >= 0 && (code[j] == ' ' || code[j] == '\t' ||
		code[j] == '\n' || code[j] == '\r') {
		j--
	}
	if j < 0 || code[j] != '.' {
		return bpBoundaryOK(code, start)
	}
	for j > 0 {
		k := j
		for k > 0 && (code[k-1] >= 'a' && code[k-1] <= 'z' ||
			code[k-1] >= 'A' && code[k-1] <= 'Z' ||
			code[k-1] >= '0' && code[k-1] <= '9' ||
			code[k-1] == '$' || code[k-1] == '_') {
			k--
		}
		switch code[k:j] {
		case "window", "globalThis", "self", "top",
			"parent", "opener", "frames":
		default:
			return false
		}
		m := k - 1
		for m >= 0 && (code[m] == ' ' || code[m] == '\t' ||
			code[m] == '\n' || code[m] == '\r') {
			m--
		}
		if m < 0 || code[m] != '.' {
			return true
		}
		j = m
	}
	return true
}

func normalizeAliasReflect(code string, literals []string) string {
	// Reflect.get(window, "ev"+"al") is window.eval.
	code = bpReplace(code, bpReflectGetRe,
		func(code string, loc []int) (string, bool) {
			name := literalValue(literals, bpGroup(code, loc, 1))
			for _, sub := range bpLiteralIndexRe.FindAllStringSubmatch(
				bpGroup(code, loc, 2), -1) {
				name += literalValue(literals, sub[1])
			}
			switch name {
			case "eval", "Function", "setTimeout",
				"setInterval", "document", "location":
				return name, true
			}
			return "", false
		})
	// Reflect.apply(eval, ...) / construct(Function, [...])
	// / apply(setTimeout, window, ["go()"]).
	code = bpReplace(code, bpReflectApplyRe,
		func(code string, loc []int) (string, bool) {
			return bpGroup(code, loc, 1) + "(", true
		})
	code = bpReplace(code, bpReflectTimerRe,
		func(code string, loc []int) (string, bool) {
			return bpGroup(code, loc, 1) + "(" +
				bpGroup(code, loc, 2), true
		})
	code = bpReplace(code, bpReflectConstructRe,
		func(code string, loc []int) (string, bool) {
			return "Function(", true
		})
	// A function's .constructor is Function itself:
	// eval.constructor, (()=>{}).constructor,
	// (function(){}).constructor.
	var b strings.Builder
	last := 0
	for _, loc := range bpCtorNameRe.FindAllStringSubmatchIndex(code, -1) {
		if loc[0] < last || !bpReceiverOK(code, loc[0]) {
			continue
		}
		b.WriteString(code[last:loc[0]])
		b.WriteString("Function(")
		last = loc[1]
	}
	b.WriteString(code[last:])
	code = b.String()
	code = bpReplace(code, bpArrowCtorRe,
		func(code string, loc []int) (string, bool) {
			return "Function(", true
		})
	code = bpReplace(code, bpFuncCtorRe,
		func(code string, loc []int) (string, bool) {
			return "Function(", true
		})
	return bpRewriteAliases(code)
}

// bpAliasUsable reports whether name is never reassigned,
// redeclared or shadowed in code, so an alias rewrite
// cannot invent a sink.
// bpNamePat is the name fragment for the counting
// patterns below. A plain word name keeps the original
// \b spelling; a name carrying $ (a legal JS identifier
// character the alias capture accepts) needs QuoteMeta
// plus an explicit boundary class, because an unquoted
// $ in the pattern is an end anchor and \b beside a $
// never fires — $-aliases were silently never judged
// (wave3 lane D).
func bpNamePat(name string) (before, after string) {
	q := regexp.QuoteMeta(name)
	if strings.Contains(name, "$") {
		return `(?:^|[^\w$.])` + q, `(?:[^\w$]|$)`
	}
	return `\b` + q, `\b`
}

func bpAliasUsable(code, name string) bool {
	before, after := bpNamePat(name)
	assign := regexcache.MustCompile(before + `\s*=`)
	if len(assign.FindAllStringIndex(code, -1)) > 1 {
		return false
	}
	for _, pat := range []string{
		before + `\s*(?:\+\+|--)`,
		`(?:const|let|var|function|class)\s+` + regexp.QuoteMeta(name) + after,
		`function[^(]*\([^)]*` + before + after,
		`\([^)]*` + before + after + `[^)]*\)\s*=>`,
		before + `\s*=>`,
		`catch\s*\(\s*` + regexp.QuoteMeta(name) + after,
	} {
		n := len(regexcache.MustCompile(pat).FindAllStringIndex(code, -1))
		if strings.Contains(pat, "const|let") {
			if n > 1 {
				return false
			}
			continue
		}
		if n > 0 {
			return false
		}
	}
	return true
}

func bpRewriteAliases(code string) string {
	aliases := map[string]string{}
	terminatorOK := func(term string) bool {
		return term == "" || strings.ContainsRune(";,)] \t\n\r", rune(term[0]))
	}
	collect := func() bool {
		added := false
		add := func(name, target string) {
			if name == "" || name == target {
				return
			}
			if _, dup := aliases[name]; dup {
				return
			}
			aliases[name] = target
			added = true
		}
		for _, loc := range bpAliasDeclRe.FindAllStringSubmatchIndex(code, -1) {
			if !bpBoundaryOK(code, loc[0]) ||
				!terminatorOK(bpGroup(code, loc, 3)) {
				continue
			}
			target := bpGroup(code, loc, 2)
			switch target {
			case "globalThis", "self", "top", "parent",
				"opener", "frames":
				target = "window"
			}
			add(bpGroup(code, loc, 1), target)
		}
		for _, loc := range bpAliasDocWriteRe.FindAllStringSubmatchIndex(code, -1) {
			if bpBoundaryOK(code, loc[0]) &&
				terminatorOK(bpGroup(code, loc, 3)) {
				add(bpGroup(code, loc, 1),
					"document."+bpGroup(code, loc, 2))
			}
		}
		for _, loc := range bpAliasDestructureRe.FindAllStringSubmatchIndex(code, -1) {
			if bpBoundaryOK(code, loc[0]) &&
				terminatorOK(bpGroup(code, loc, 3)) {
				add(bpGroup(code, loc, 2), bpGroup(code, loc, 1))
			}
		}
		for _, loc := range bpAliasChainRe.FindAllStringSubmatchIndex(code, -1) {
			if !bpBoundaryOK(code, loc[0]) ||
				!terminatorOK(bpGroup(code, loc, 3)) {
				continue
			}
			if target, ok := aliases[bpGroup(code, loc, 2)]; ok {
				add(bpGroup(code, loc, 1), target)
			}
		}
		return added
	}
	for collect() {
	}
	for name, target := range aliases {
		if !bpAliasUsable(code, name) {
			continue
		}
		code = bpRewriteAliasUse(code, name, target)
	}
	return code
}

// bpRewriteAliasUse rewrites call/member uses of one
// alias to its target name. Receiver aliases (window /
// document) rewrite only before a known member; callable
// aliases only at a call, .call/.apply or tagged
// template, never at the declaration itself.
func bpRewriteAliasUse(code, name, target string) string {
	// No \b anchors: they never fire beside a $ in the
	// name (see bpNamePat). The boundary before is
	// bpBoundaryOK below; the boundary after is the
	// identifier-continuation check in the loop.
	re := regexcache.MustCompile(regexp.QuoteMeta(name))
	var b strings.Builder
	last := 0
	for _, loc := range re.FindAllStringIndex(code, -1) {
		if loc[0] < last || !bpBoundaryOK(code, loc[0]) {
			continue
		}
		if loc[1] < len(code) {
			c := code[loc[1]]
			if c == '$' || c == '_' || c >= 0x80 ||
				c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' {
				continue // glued to a longer identifier
			}
		}
		rest := strings.TrimLeft(code[loc[1]:], " \t\n\r")
		use := false
		switch target {
		case "window":
			use = strings.HasPrefix(rest, ".")
		case "document":
			for _, member := range []string{
				".write", ".writeln", ".cookie", ".URL",
				".referrer", ".documentURI", ".location",
			} {
				if strings.HasPrefix(rest, member) {
					use = true
				}
			}
		default:
			use = strings.HasPrefix(rest, "(") ||
				strings.HasPrefix(rest, "\x01") ||
				strings.HasPrefix(rest, ".call") ||
				strings.HasPrefix(rest, ".apply") ||
				strings.HasPrefix(rest, ".constructor")
		}
		if !use {
			continue
		}
		b.WriteString(code[last:loc[0]])
		b.WriteString(target)
		last = loc[1]
	}
	b.WriteString(code[last:])
	return b.String()
}
