package mediarecorderguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// 2026-12-29 second-pass normalisation: spellings a
// browser executes identically to the direct shapes are
// folded before matching -- a named/indexed frame or
// window proxy (frames.foo, frames[0], parent, top,
// opener) to window, transitive alias chains
// (const a = navigator; const b = a; b...., method and
// constructor aliases included) to the aliased path, a
// computed member through a literal alias key
// (const k = 'keyboard'; navigator[k]) to dot form, and
// Reflect.get (nested, through an alias chain, or with
// an alias key) to obj.prop. An alias counts only after
// its single definition and before any reassignment; a
// declared frames/parent/top/opener/Reflect shadows the
// global and is left alone, as is a foreign foo.frames
// or foo.parent member.

var (
	frameProxyRe29b = regexp.MustCompile(
		`(?:window|globalThis|self)\s*\.\s*(?:frames\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*[0-9]+\s*\])|parent|top|opener)\b`)
	framesRe29b = regexp.MustCompile(
		`frames\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*[0-9]+\s*\])`)
	reflectGetRe29b = regexp.MustCompile(
		`Reflect\s*\.\s*get\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*,\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)(?:\s*,[^()]*)?\)`)
	bracketConcat29b = regexp.MustCompile(
		`\[\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)\s*\]`)
	placeholderRe29b = regexp.MustCompile("\x01([0-9]+)\x02")
	identRe29b       = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	aliasDefRe29b    = regexp.MustCompile(
		`(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*\)?\s*(?:[;,)\]}]|$)`)
	stringDefRe29b = regexp.MustCompile(
		`(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(\x01[0-9]+\x02(?:\s*\+\s*\x01[0-9]+\x02)*)\s*(?:[;,)\]}]|$)`)
	requestCallRe29b = regexp.MustCompile(
		`(\.\s*requestPermission)\s*\.\s*(?:call|apply)\s*\(\s*(?:(?:window|globalThis|self)\s*\.\s*)?(?:Notification|DeviceMotionEvent|DeviceOrientationEvent)\s*(,|\))`)
)

var canonicalNames29b = map[string]bool{
	"window": true, "globalThis": true, "self": true,
	"navigator": true, "document": true, "location": true,
	"Reflect": true, "frames": true, "parent": true,
	"top": true, "opener": true,
}

// declaredReCache29b caches the per-name declaration
// regexp: compiling it on every call dominated the
// signals stress profile (2026-12-30). Names are JS
// identifiers from the scanned code; the cache is
// capped so hostile input cannot grow it without bound.
var declaredReCache29b sync.Map // string -> *regexp.Regexp

var declaredReCacheSize29b atomic.Int64

func declared29b(code, name string) bool {
	if v, ok := declaredReCache29b.Load(name); ok {
		return v.(*regexp.Regexp).MatchString(code)
	}
	re := regexcache.MustCompile(
		`\b(?:const|let|var|function|class)\s+` + name + `\b`)
	if declaredReCacheSize29b.Add(1) <= 512 {
		declaredReCache29b.Store(name, re)
	} else {
		declaredReCacheSize29b.Add(-1)
	}
	return re.MatchString(code)
}

func rewrite29b(code string, re *regexp.Regexp,
	repl func(sub []string) string) string {
	matches := re.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	var out strings.Builder
	last := 0
	for _, m := range matches {
		if m[0] < last {
			continue
		}
		if m[0] > 0 {
			prev := code[m[0]-1]
			if prev == '.' || prev == '$' || prev == '_' ||
				prev >= '0' && prev <= '9' ||
				prev >= 'a' && prev <= 'z' ||
				prev >= 'A' && prev <= 'Z' || prev >= 0x80 {
				continue
			}
		}
		sub := make([]string, len(m)/2)
		for i := range sub {
			if m[2*i] >= 0 {
				sub[i] = code[m[2*i]:m[2*i+1]]
			}
		}
		out.WriteString(code[last:m[0]])
		out.WriteString(repl(sub))
		last = m[1]
	}
	out.WriteString(code[last:])
	return out.String()
}

func literalConcatValue29b(expr string, literals []string) (string, bool) {
	name := ""
	for _, p := range placeholderRe29b.FindAllStringSubmatch(expr, -1) {
		n, err := strconv.Atoi(p[1])
		if err != nil || n < 0 || n >= len(literals) {
			return "", false
		}
		name += literals[n]
	}
	return name, identRe29b.MatchString(name)
}

func useValid29b(code, name string, defEnd, useStart int) bool {
	if useStart < defEnd {
		return false
	}
	segment := code[defEnd:useStart]
	re := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
		`\s*(?:\+=|-=|\*=|/=|%=|=(?:[^=>]|$)|[+][+]|--)`)
	for _, m := range re.FindAllStringIndex(segment, -1) {
		if m[0] > 0 && segment[m[0]-1] == '.' {
			continue
		}
		return false
	}
	return !regexcache.MustCompile(`(?:[+][+]|--)\s*` +
		regexp.QuoteMeta(name) + `\b`).MatchString(segment)
}

type aliasDef29b struct {
	namePos int
	defEnd  int
	path    string // resolved dotted path, or literal value
	expr    string // placeholder expr for string aliases
	isStr   bool
}

func collectAliases29b(code string, literals []string) map[string]aliasDef29b {
	counts := map[string]int{}
	raw := map[string]aliasDef29b{}
	for _, m := range aliasDefRe29b.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		path := strings.Map(func(r rune) rune {
			if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
				return -1
			}
			return r
		}, code[m[4]:m[5]])
		counts[name]++
		raw[name] = aliasDef29b{namePos: m[2], defEnd: m[1], path: path}
	}
	for _, m := range stringDefRe29b.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		expr := code[m[4]:m[5]]
		value, ok := literalConcatValue29b(expr, literals)
		if !ok {
			continue
		}
		counts[name]++
		raw[name] = aliasDef29b{namePos: m[2], defEnd: m[1],
			path: value, expr: expr, isStr: true}
	}
	out := map[string]aliasDef29b{}
	for name, def := range raw {
		if counts[name] != 1 || canonicalNames29b[name] {
			continue
		}
		if def.isStr {
			out[name] = def
			continue
		}
		// Resolve a chain through other single aliases:
		// const a = navigator; const b = a  =>  b is
		// navigator. A string alias copied the same way
		// keeps its literal value and placeholder expr.
		path := def.path
		seen := map[string]bool{name: true}
		copyPos := def.namePos
		for {
			root, rest := path, ""
			if i := strings.Index(path, "."); i >= 0 {
				root, rest = path[:i], path[i:]
			}
			next, ok := raw[root]
			if !ok || counts[root] != 1 || canonicalNames29b[root] ||
				seen[root] ||
				!useValid29b(code, root, next.defEnd, copyPos) {
				break
			}
			seen[root] = true
			copyPos = next.namePos
			if next.isStr {
				if rest != "" {
					break
				}
				def.isStr = true
				def.path = next.path
				def.expr = next.expr
				path = ""
				break
			}
			path = next.path + rest
		}
		if path != "" {
			def.path = path
		}
		if def.path != name {
			out[name] = def
		}
	}
	return out
}

func substituteAliases29b(code string, literals []string) string {
	aliases := collectAliases29b(code, literals)
	if len(aliases) == 0 {
		return code
	}
	type edit struct {
		start, end int
		text       string
	}
	var edits []edit
	for name, def := range aliases {
		useRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
		for _, m := range useRe.FindAllStringIndex(code, -1) {
			if m[0] == def.namePos || !useValid29b(code, name, def.defEnd, m[0]) {
				continue
			}
			if m[0] > 0 {
				prev := code[m[0]-1]
				if prev == '.' || prev == '$' || prev == '_' ||
					prev >= '0' && prev <= '9' ||
					prev >= 'a' && prev <= 'z' ||
					prev >= 'A' && prev <= 'Z' || prev >= 0x80 {
					continue
				}
			}
			before := strings.TrimSpace(code[:m[0]])
			after := strings.TrimSpace(code[m[1]:])
			if def.isStr {
				switch {
				case strings.HasSuffix(before, "[") &&
					strings.HasPrefix(after, "]"):
					// [k] -> .value: replace the whole
					// bracket member.
					start := strings.LastIndex(code[:m[0]], "[")
					end := m[1] + strings.Index(code[m[1]:], "]") + 1
					edits = append(edits, edit{start, end, "." + def.path})
				case regexcache.MustCompile(
					`Reflect\.get\([^()]*,$`).MatchString(before):
					edits = append(edits, edit{m[0], m[1], def.expr})
				}
				continue
			}
			switch {
			case strings.HasPrefix(after, ".") ||
				strings.HasPrefix(after, "(") ||
				strings.HasSuffix(before, "new") ||
				strings.HasSuffix(before, "Reflect.get(") ||
				strings.HasSuffix(before, "Reflect.construct("):
				edits = append(edits, edit{m[0], m[1], def.path})
			}
		}
	}
	if len(edits) == 0 {
		return code
	}
	sort.Slice(edits, func(i, j int) bool { return edits[i].start < edits[j].start })
	var out strings.Builder
	last := 0
	for _, e := range edits {
		if e.start < last {
			continue
		}
		out.WriteString(code[last:e.start])
		out.WriteString(e.text)
		last = e.end
	}
	out.WriteString(code[last:])
	return out.String()
}

func normalize20261229b(code string, literals []string) string {
	code = normalize20261229c(code, literals)
	for pass := 0; pass < 3; pass++ {
		before := code
		code = rewrite29b(code, frameProxyRe29b,
			func(sub []string) string { return "window" })
		if !declared29b(code, "frames") {
			code = rewrite29b(code, framesRe29b,
				func(sub []string) string { return "window" })
		}
		for _, proxy := range []string{"parent", "top", "opener"} {
			if !declared29b(code, proxy) {
				code = rewrite29b(code,
					regexcache.MustCompile(proxy+`(\s*\.)`),
					func(sub []string) string { return "window" + sub[1] })
			}
		}
		code = substituteAliases29b(code, literals)
		if !declared29b(code, "Reflect") {
			for i := 0; i < 8; i++ {
				next := rewrite29b(code, reflectGetRe29b,
					func(sub []string) string {
						name, ok := literalConcatValue29b(sub[2], literals)
						if !ok {
							return sub[0]
						}
						return sub[1] + "." + name
					})
				if next == code {
					break
				}
				code = next
			}
		}
		code = bracketConcat29b.ReplaceAllStringFunc(code, func(m string) string {
			sub := bracketConcat29b.FindStringSubmatch(m)
			name, ok := literalConcatValue29b(sub[1], literals)
			if !ok {
				return m
			}
			return "." + name
		})
		if code == before {
			break
		}
	}
	code = requestCallRe29b.ReplaceAllStringFunc(code, func(m string) string {
		sub := requestCallRe29b.FindStringSubmatch(m)
		if sub[2] == "," {
			return sub[1] + "("
		}
		return sub[1] + "()"
	})
	return code
}
