package opfsguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"sort"
	"strings"
)

// Hardening 2026-12-29: frame windows (top / parent /
// frames / opener, indexed frame windows, chains) and
// document.defaultView are Window objects, so their
// navigator is the origin's navigator; such receivers
// fold to a global-qualified spelling before matching.
// A navigator alias (const n = navigator) or
// destructured navigator reaches the same
// storage.getDirectory shape, tracked in source order.
// A locally shadowed navigator/window/frame name is
// not the global object, while a qualified spelling
// past a bare-name shadow stays live.

const h29WindowName = `(?:window|globalThis|self|top|parent|frames|opener)`

var (
	// Groups: 1 plain-path head, 2 document-qualifier
	// head, 3 document.
	h29FrameNavigatorRe = regexp.MustCompile(
		`(?:((?:frames\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)|` + h29WindowName + `)` +
			`(?:\s*\[\s*[0-9]+\s*\]|\s*\.\s*frames\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\s*\.\s*` + h29WindowName +
			`(?:\s*\[\s*[0-9]+\s*\])*)*` +
			`|(?:(` + h29WindowName + `)` +
			`(?:\s*\[\s*[0-9]+\s*\]|\s*\.\s*frames\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\s*\.\s*` + h29WindowName +
			`(?:\s*\[\s*[0-9]+\s*\])*)*\s*\.\s*)?` +
			`(document)\s*\.\s*defaultView)` +
			`\s*\.\s*navigator\b`)
	// Destructuring source } = top / } = frames[0] /
	// } = document.defaultView at a statement end.
	// Groups: 1 prefix, 2 plain-path head, 3 document,
	// 4 terminator (re-emitted unchanged).
	h29FrameSourceRe = regexp.MustCompile(
		`(\}\s*=\s*)(?:((?:frames\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)|` + h29WindowName + `)` +
			`(?:\s*\[\s*[0-9]+\s*\]|\s*\.\s*frames\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\s*\.\s*` + h29WindowName +
			`(?:\s*\[\s*[0-9]+\s*\])*)*` +
			`|(document)\s*\.\s*defaultView)` +
			`(\s*(?:[;,)\]]|$))`)
	h29IdentRe = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*`)
)

func h29Qualifier(shadowed map[string]bool) string {
	for _, q := range []string{"window", "globalThis", "self"} {
		if !shadowed[q] {
			return q
		}
	}
	return ""
}

func h29NormalizeFrameNavigator(code string, shadowed map[string]bool) string {
	qual := h29Qualifier(shadowed)
	if qual == "" {
		return code
	}
	code = h29Rewrite(code, h29FrameNavigatorRe, true,
		func(sub []string) (string, bool) {
			head := sub[1]
			if head == "" {
				head = sub[2]
			}
			if head == "" {
				head = sub[3]
			}
			if shadowed[h29IdentRe.FindString(head)] {
				return "", false
			}
			return qual + ".navigator", true
		})
	return h29Rewrite(code, h29FrameSourceRe, false,
		func(sub []string) (string, bool) {
			head := sub[2]
			if head == "" {
				head = sub[3]
			}
			if shadowed[h29IdentRe.FindString(head)] {
				return "", false
			}
			return sub[1] + qual + sub[4], true
		})
}

// h29Rewrite applies re only where the match starts at
// a boundary (when boundary is set), so foo.top.navigator
// stays inert.
func h29Rewrite(code string, re *regexp.Regexp, boundary bool,
	repl func(sub []string) (string, bool)) string {
	matches := re.FindAllStringSubmatchIndex(code, -1)
	if len(matches) == 0 {
		return code
	}
	out := make([]byte, 0, len(code))
	last := 0
	for _, m := range matches {
		if boundary && m[0] > 0 {
			prev := code[m[0]-1]
			if prev == '.' || prev == ']' || prev == '_' ||
				prev == '$' || prev >= '0' && prev <= '9' ||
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
		text, ok := repl(sub)
		if !ok {
			continue
		}
		out = append(out, code[last:m[0]]...)
		out = append(out, text...)
		last = m[1]
	}
	out = append(out, code[last:]...)
	return string(out)
}

// h29Shadowed reports whether name is locally bound in
// the snippet (declaration, parameter, catch binding,
// import or destructuring from a non-global source), so
// a bare use is the local value, not the browser
// global. A declaration initialised from the real
// global (const navigator = window.navigator, const
// top = window.top) is not a shadow. Snippet-level, matching
// indexeddbguard: preferring a missed quiet signal
// over a loud false positive.
func h29Shadowed(code, name string) bool {
	if !strings.Contains(code, name) {
		return false
	}
	if h29ImportBinds(code, name) {
		return true
	}
	q := regexp.QuoteMeta(name)
	if regexcache.MustCompile(`\b(?:class|function)\s+` + q + `\b`).MatchString(code) {
		return true
	}
	if regexcache.MustCompile(`\bcatch\s*\(\s*` + q + `\b`).MatchString(code) {
		return true
	}
	if regexcache.MustCompile(`(?:^|[^\w$.])` + q + `\s*=>`).MatchString(code) {
		return true
	}
	paramRe := regexcache.MustCompile(
		`\bfunction\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^()]*\b` + q + `\b[^()]*\)` +
			`|\([^()]*\b` + q + `\b[^()]*\)\s*=>`)
	if paramRe.MatchString(code) {
		return true
	}
	real := regexcache.MustCompile(`^(?:var|let|const)\s+` + q +
		`\s*=\s*` + h29WindowName +
		`(?:\s*\.\s*` + q + `)?\b`)
	declRe := regexcache.MustCompile(`\b(?:var|let|const)\s+` + q + `\b`)
	for _, m := range declRe.FindAllStringIndex(code, -1) {
		if loc := real.FindStringIndex(code[m[0]:]); loc != nil && loc[0] == 0 {
			rest := strings.TrimSpace(code[m[0]+loc[1]:])
			if !strings.HasPrefix(rest, ".") {
				continue
			}
		}
		return true
	}
	destRe := regexcache.MustCompile(
		`\{\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*:\s*)?` + q +
			`\s*(?:[,}=])[^}]*\}\s*=`)
	exactRe := regexcache.MustCompile(`^\{\s*` + q + `\s*[,}]`)
	globalRe := regexcache.MustCompile(`^` + h29WindowName + `\b`)
	for _, m := range destRe.FindAllStringIndex(code, -1) {
		rest := strings.TrimSpace(code[m[1]:])
		if exactRe.MatchString(code[m[0]:]) {
			if loc := globalRe.FindStringIndex(rest); loc != nil &&
				!strings.HasPrefix(strings.TrimSpace(rest[loc[1]:]), ".") {
				continue
			}
		}
		return true
	}
	return false
}

// h29ImportBinds reports whether a static import binds
// name locally. The module specifier is a literal
// placeholder in lexed code.
func h29ImportBinds(code, name string) bool {
	clauseRe := regexcache.MustCompile(
		`\bimport\s+(?:type\s+)?([^\x01;]*?)\s+from\s*\x01`)
	for _, m := range clauseRe.FindAllStringSubmatch(code, -1) {
		clause := strings.TrimSpace(m[1])
		if i := strings.Index(clause, "{"); i >= 0 {
			head := strings.TrimSpace(
				strings.TrimSuffix(strings.TrimSpace(clause[:i]), ","))
			if head == name {
				return true
			}
			end := strings.LastIndex(clause, "}")
			if end < i {
				continue
			}
			for _, entry := range strings.Split(clause[i+1:end], ",") {
				fields := strings.Fields(entry)
				if len(fields) > 1 && fields[0] == "type" &&
					fields[1] != "as" {
					fields = fields[1:]
				}
				binding := ""
				if len(fields) == 1 {
					binding = fields[0]
				} else if len(fields) == 3 && fields[1] == "as" {
					binding = fields[2]
				}
				if binding == name {
					return true
				}
			}
			continue
		}
		fields := strings.Fields(clause)
		if len(fields) == 1 && fields[0] == name {
			return true
		}
		if len(fields) == 3 && fields[0] == "*" &&
			fields[1] == "as" && fields[2] == name {
			return true
		}
		if len(fields) > 0 &&
			strings.TrimSuffix(fields[0], ",") == name {
			return true
		}
	}
	return false
}

var (
	h29AssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(\?\?|\|\||&&)?=`)
	h29CompoundRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\+=|-=|\*=|/=|%=|\+\+|--)`)
	h29NavRHSRe = regexp.MustCompile(
		`^\s*\(?\s*(?:(window|globalThis|self)\s*\.\s*)?navigator\s*\)?\s*(?:[;,\])|&?:]|$)`)
	h29CopyRHSRe = regexp.MustCompile(
		`^\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)?\s*(?:[;,\])|&?:]|$)`)
	h29NavDestructureRe = regexp.MustCompile(
		`\{\s*([^{}]*)\}\s*=\s*\(?\s*(window|globalThis|self)\s*\)?` +
			`\s*(?:[;,\])|&?:]|$)`)
	h29NavEntryRe = regexp.MustCompile(
		`^navigator(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?$`)
	h29NavUseRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*storage\s*\.\s*getDirectory\s*` +
			`(?:\.\s*(?:call|apply)\s*|\.\s*bind\s*\([^()]*\)\s*)?\(`)
)

// h29ScanNavigatorAliases counts storage.getDirectory
// calls on variables holding the navigator object, in
// source order. The name navigator itself is left to
// the direct pattern so it is never double-counted.
func h29ScanNavigatorAliases(code string, shadowed map[string]bool,
	emit func(verdict, shape string)) {
	type event struct {
		at     int
		assign bool
		name   string
		rhs    string
		logic  bool
		forced bool // destructured navigator: definitely real
	}
	var events []event
	for _, m := range h29AssignRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') {
			continue
		}
		if m[0] > 0 && strings.ContainsRune("=!<>\u002b-*/%",
			rune(code[m[0]-1])) {
			continue
		}
		events = append(events, event{
			at: m[0], assign: true, name: code[m[2]:m[3]],
			rhs: code[m[1]:], logic: m[4] >= 0,
		})
	}
	for _, m := range h29CompoundRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			events = append(events, event{
				at: m[0], assign: true, name: code[m[2]:m[3]],
				rhs: " 0;",
			})
		}
	}
	for _, m := range h29NavDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if shadowed[code[m[4]:m[5]]] {
			continue
		}
		for _, entry := range strings.Split(code[m[2]:m[3]], ",") {
			em := h29NavEntryRe.FindStringSubmatch(strings.TrimSpace(entry))
			if em == nil {
				continue
			}
			name := em[1]
			if name == "" {
				name = "navigator"
			}
			events = append(events, event{
				at: m[0], assign: true, name: name, forced: true,
			})
		}
	}
	for _, m := range h29NavUseRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			events = append(events, event{
				at: m[0], name: code[m[2]:m[3]],
			})
		}
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		return events[i].assign && !events[j].assign
	})
	tracked := map[string]bool{}
	for _, e := range events {
		if !e.assign {
			if e.name != "navigator" && tracked[e.name] {
				emit(VerdictGetDirectory, "storage.getDirectory")
			}
			continue
		}
		isNavigator := e.forced
		if !isNavigator {
			if m := h29NavRHSRe.FindStringSubmatch(e.rhs); m != nil {
				if m[1] != "" {
					isNavigator = !shadowed[m[1]]
				} else {
					isNavigator = !shadowed["navigator"]
				}
			}
		}
		switch {
		case isNavigator:
			tracked[e.name] = true
		case h29CopyRHSRe.MatchString(e.rhs):
			src := h29CopyRHSRe.FindStringSubmatch(e.rhs)[1]
			if tracked[src] {
				tracked[e.name] = true
			} else if !e.logic {
				delete(tracked, e.name)
			}
		case !e.logic:
			delete(tracked, e.name)
		}
	}
}
