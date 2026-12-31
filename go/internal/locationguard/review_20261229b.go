package locationguard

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
// window proxy (frames.foo, frames['foo'], frames[0],
// opener) to window, transitive alias chains
// (const a = location; const b = a; b...., method and
// constructor aliases included) to the aliased path, a
// computed member through a literal alias key
// (const k = 'assign'; location[k]) to dot form, and
// Reflect.get (nested, through an alias chain, or with
// an alias key) to obj.prop. An alias counts only after
// its single definition and before any reassignment; a
// declared frames/opener/Reflect shadows the global and
// is left alone, as is a foreign foo.frames member.

const quoted29b = `(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|` +
	"`(?:[^`\\\\]|\\\\.)*`)"

var (
	frameProxyRe29b = regexp.MustCompile(
		`(?:window|globalThis|self)\s*\.\s*(?:frames\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*(?:[0-9]+|` + quoted29b + `)\s*\])|parent|top|opener)\b`)
	framesRe29b = regexp.MustCompile(
		`frames\s*(?:\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\[\s*(?:[0-9]+|` + quoted29b + `)\s*\])`)
	reflectGetRe29b = regexp.MustCompile(
		`Reflect\s*\.\s*get\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*,\s*(` + quoted29b + `(?:\s*\+\s*` + quoted29b + `)*)(?:\s*,[^()]*)?\)`)
	identRe29b    = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	aliasDefRe29b = regexp.MustCompile(
		`(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*\)?\s*(?:[;,)\]}]|$)`)
	stringDefRe29b = regexp.MustCompile(
		`(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(` + quoted29b +
			`(?:\s*\+\s*` + quoted29b + `)*)\s*(?:[;,)\]}]|$)`)
	quotedPartRe29b = regexp.MustCompile(quoted29b)
	// location.assign.call(location, target) navigates
	// exactly like location.assign(target); a foreign
	// receiver throws and is left alone.
	assignCallRe29b = regexp.MustCompile(
		`((?:(?:window|globalThis|self|top|parent)\s*\.\s*)?location\s*\.\s*(?:assign|replace))\s*\.\s*call\s*\(\s*(?:(?:window|globalThis|self|top|parent)\s*\.\s*)?location\s*,`)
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

// quotedConcatValue29b decodes a literal or literal
// concatenation ('loca'+'tion') to its identifier value.
func quotedConcatValue29b(expr string) (string, bool) {
	name := ""
	for _, part := range quotedPartRe29b.FindAllString(expr, -1) {
		if len(part) < 2 {
			return "", false
		}
		inner := part[1 : len(part)-1]
		var b strings.Builder
		for i := 0; i < len(inner); i++ {
			if inner[i] != '\\' || i+1 >= len(inner) {
				b.WriteByte(inner[i])
				continue
			}
			i++
			switch inner[i] {
			case 'x':
				if i+2 < len(inner) {
					if v, err := strconv.ParseInt(inner[i+1:i+3], 16, 32); err == nil {
						b.WriteRune(rune(v))
						i += 2
						continue
					}
				}
				return "", false
			case 'u':
				if i+4 < len(inner) {
					if v, err := strconv.ParseInt(inner[i+1:i+5], 16, 32); err == nil {
						b.WriteRune(rune(v))
						i += 4
						continue
					}
				}
				return "", false
			default:
				b.WriteByte(inner[i])
			}
		}
		name += b.String()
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
	path    string
	isStr   bool
}

func collectAliases29b(code string) map[string]aliasDef29b {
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
		value, ok := quotedConcatValue29b(code[m[4]:m[5]])
		if !ok {
			continue
		}
		counts[name]++
		raw[name] = aliasDef29b{namePos: m[2], defEnd: m[1],
			path: value, isStr: true}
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

func substituteAliases29b(code string) string {
	aliases := collectAliases29b(code)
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
					start := strings.LastIndex(code[:m[0]], "[")
					end := m[1] + strings.Index(code[m[1]:], "]") + 1
					edits = append(edits, edit{start, end, "." + def.path})
				case regexcache.MustCompile(
					`Reflect\.get\([^()]*,$`).MatchString(before):
					edits = append(edits, edit{m[0], m[1],
						"'" + def.path + "'"})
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

func normalize20261229b(code string) string {
	code = normalize20261229c(code)
	for pass := 0; pass < 3; pass++ {
		before := code
		code = rewrite29b(code, frameProxyRe29b,
			func(sub []string) string { return "window" })
		if !declared29b(code, "frames") {
			code = rewrite29b(code, framesRe29b,
				func(sub []string) string { return "window" })
		}
		if !declared29b(code, "opener") {
			code = rewrite29b(code,
				regexcache.MustCompile(`opener(\s*\.)`),
				func(sub []string) string { return "window" + sub[1] })
		}
		code = substituteAliases29b(code)
		if !declared29b(code, "Reflect") {
			for i := 0; i < 8; i++ {
				next := rewrite29b(code, reflectGetRe29b,
					func(sub []string) string {
						name, ok := quotedConcatValue29b(sub[2])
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
		if code == before {
			break
		}
	}
	code = assignCallRe29b.ReplaceAllString(code, "$1(")
	return code
}
