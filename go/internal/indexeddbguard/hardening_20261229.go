package indexeddbguard

import "regexp"

// Hardening 2026-12-29: frame windows (top / parent /
// frames / opener, indexed frame windows such as
// frames[0], and chains such as window.top or
// frames[0].top) and document.defaultView are Window
// objects, so the indexedDB reached through them is
// the origin's factory. Such a receiver is folded to
// a plain global-qualified spelling before matching,
// so the direct, alias, destructuring and bound-method
// shapes all see it. A head name that is locally
// shadowed (let top = {...}) is not folded, and a
// member lookalike (foo.top.indexedDB) never matches:
// the fold requires a boundary before the head name.

const h29WindowName = `(?:window|globalThis|self|top|parent|frames|opener)`

var h29IdentRe = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*`)

var (
	// Groups: 1 plain-path head, 2 document-qualifier
	// head, 3 document, 4 the factory name.
	h29FrameFactoryRe = regexp.MustCompile(
		`(?:((?:frames\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)|` + h29WindowName + `)` +
			`(?:\s*\[\s*[0-9]+\s*\]|\s*\.\s*frames\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\s*\.\s*` + h29WindowName +
			`(?:\s*\[\s*[0-9]+\s*\])*)*` +
			`|(?:(` + h29WindowName + `)` +
			`(?:\s*\[\s*[0-9]+\s*\]|\s*\.\s*frames\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\s*\.\s*` + h29WindowName +
			`(?:\s*\[\s*[0-9]+\s*\])*)*\s*\.\s*)?` +
			`(document)\s*\.\s*defaultView)` +
			`\s*\.\s*(indexedDB|webkitIndexedDB|mozIndexedDB)\b`)
	// Destructuring source: } = top / } = frames[0] /
	// } = document.defaultView, at a statement end.
	// Groups: 1 prefix, 2 plain-path head, 3 document,
	// 4 the terminator (re-emitted unchanged).
	h29FrameSourceRe = regexp.MustCompile(
		`(\}\s*=\s*)(?:((?:frames\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)|` + h29WindowName + `)` +
			`(?:\s*\[\s*[0-9]+\s*\]|\s*\.\s*frames\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*|\s*\.\s*` + h29WindowName +
			`(?:\s*\[\s*[0-9]+\s*\])*)*` +
			`|(document)\s*\.\s*defaultView)` +
			`(\s*(?:[;,)\]]|$))`)
)

// h29Qualifier picks a global qualifier spelling that
// is not itself shadowed, so folding a frame receiver
// cannot hide it behind a shadowed window/globalThis/
// self. "" means every qualifier is shadowed.
func h29Qualifier(shadowed map[string]bool) string {
	for _, q := range []string{"window", "globalThis", "self"} {
		if !shadowed[q] {
			return q
		}
	}
	return ""
}

func h29NormalizeFrameFactory(code string, shadowed map[string]bool) string {
	qual := h29Qualifier(shadowed)
	code = h29Rewrite(code, h29FrameFactoryRe, true,
		func(sub []string) (string, bool) {
			head := sub[1]
			if head == "" {
				head = sub[2]
			}
			if head == "" {
				head = sub[3] // document
			}
			if shadowed[h29IdentRe.FindString(head)] {
				return "", false
			}
			if qual != "" {
				return qual + "." + sub[4], true
			}
			if !shadowed[sub[4]] {
				return sub[4], true
			}
			return "", false
		})
	if qual == "" {
		return code
	}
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
// a boundary (not glued to a preceding identifier,
// dot or index), so foo.top and foo[0].top stay inert.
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
