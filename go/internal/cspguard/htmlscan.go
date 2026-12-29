package cspguard

import (
	"crypto/sha256"
	"encoding/hex"
	"html"
	"strings"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// HTML surface (hardening wave 40, shared in shape with
// the sibling HTML guards): only real elements are
// scanned. Comments, template and foreign (svg/math)
// content and the raw/RCDATA content of script, style,
// textarea, title, noscript and friends are inert — a
// meta policy spelled there enforces nothing and must
// not suppress a missing-policy verdict or invent an
// unsafe shape. Attribute names match exactly (data-*
// lookalikes never pose as the real attribute), quoted
// values are consumed whole and entity-decoded, the
// first duplicate attribute wins, and a ">" inside a
// quoted value does not truncate the tag.

type htmlTag struct {
	name  string
	attrs map[string]string
}

var rawTextElements = map[string]bool{
	"script": true, "style": true, "textarea": true,
	"title": true, "xmp": true, "iframe": true,
	"noembed": true, "noframes": true, "noscript": true,
}

// scanTags calls fn for every start tag outside comments,
// template and foreign content, in document order.
func scanTags(body string, fn func(htmlTag)) {
	if !strings.Contains(body, "<") {
		return
	}
	lower := asciiLower(body)
	// Inert contexts nest on a stack, not counters: a
	// misnested close (</template> around an open <svg>,
	// </svg> around an open <math>) pops everything up
	// to its match, as the tree builder does; counters
	// left the inner context open and swallowed the
	// real meta after it (wave15).
	var inert []string
	// "In select" / "in frameset" insertion modes
	// (2026-12-29b): most start tags there are ignored
	// tokens — no element is created — so a meta
	// spelled inside delivers nothing. Script and
	// template are still processed in select;
	// script/noframes/frame in frameset.
	inSelect := false
	framesetDepth := 0
	framesetDone := false
	// foreign reports the current context is foreign
	// content: the nearest context frame decides, so an
	// integration point (foreignObject, desc, title,
	// annotation-xml, MathML text points) inside svg/math
	// is HTML content again (2026-12-29).
	foreign := func() bool {
		for d := len(inert) - 1; d >= 0; d-- {
			switch {
			case strings.HasPrefix(inert[d], "integration:"):
				return false
			case inert[d] == "svg" || inert[d] == "math":
				return true
			}
		}
		return false
	}
	inertContext := func() bool {
		for d := len(inert) - 1; d >= 0; d-- {
			if strings.HasPrefix(inert[d], "integration:") {
				return false
			}
			return true
		}
		return false
	}
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			return
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			rest := body[i+4:]
			if strings.HasPrefix(rest, ">") {
				i += 5 // abrupt closing <!-->
				continue
			}
			if strings.HasPrefix(rest, "->") {
				i += 6 // abrupt closing <!--->
				continue
			}
			end := strings.Index(rest, "-->")
			if bang := strings.Index(rest, "--!>"); bang >= 0 &&
				(end < 0 || bang < end) {
				i += 4 + bang + 4 // incorrectly closed comment
				continue
			}
			if end < 0 {
				return // unterminated comment: rest is inert
			}
			i += 4 + end + 3
			continue
		}
		k := i + 1
		closing := false
		if k < len(body) && body[k] == '/' {
			closing = true
			k++
		}
		start := k
		for k < len(body) && (isASCIIAlnum(body[k]) || body[k] == '-') {
			k++
		}
		if start == k {
			// <!doctype, <?pi, stray "<": bogus comment to ">".
			if gt := strings.IndexByte(body[i:], '>'); gt >= 0 {
				i += gt + 1
			} else {
				return
			}
			continue
		}
		name := lower[start:k]
		attrs, end, selfClosing := parseTagAttrs(body, k)
		if end < 0 {
			return // unterminated tag
		}
		i = end
		if closing {
			if !inertContext() {
				switch name {
				case "select":
					inSelect = false
				case "frameset":
					if framesetDepth > 0 {
						framesetDepth--
						if framesetDepth == 0 {
							framesetDone = true
						}
					}
				}
			}
			switch name {
			case "template", "svg", "math",
				"foreignobject", "desc", "title",
				"annotation-xml", "mi", "mo", "mn", "ms", "mtext":
				for d := len(inert) - 1; d >= 0; d-- {
					if inert[d] == name ||
						inert[d] == "integration:"+name {
						inert = inert[:d]
						break
					}
				}
			}
			continue
		}
		if name == "plaintext" && !foreign() {
			if inSelect || framesetDepth > 0 || framesetDone {
				continue // ignored token there
			}
			return
		}
		// In select/frameset only script (and textarea,
		// which pops the select; noframes in frameset)
		// opens raw text; other raw-text spellings are
		// ignored tokens whose content stays in the
		// select/frameset context.
		if (inSelect || framesetDepth > 0 || framesetDone) &&
			!inertContext() && rawTextElements[name] &&
			name != "script" && !(inSelect && name == "textarea") &&
			!(framesetDepth > 0 && name == "noframes") {
			continue
		}
		if inSelect && name == "textarea" && !inertContext() {
			inSelect = false // textarea pops the select
		}
		// Script content is script-data even in foreign
		// content (unless self-closed there, where the
		// solidus is honoured): a "</svg>" spelled inside
		// an SVG script is text, not a close that frees
		// the meta after it (wave15). Other raw/RCDATA
		// elements are HTML-only spellings.
		if name == "script" && !(foreign() && selfClosing) ||
			rawTextElements[name] && !foreign() {
			close := rawTextClose(lower, name, i)
			if close < 0 {
				return // rest is raw text
			}
			gt := strings.IndexByte(body[close:], '>')
			if gt < 0 {
				return
			}
			i = close + gt + 1
			continue
		}
		if foreign() {
			switch {
			case isBreakoutElement(name, attrs):
				// A breakout element pops foreign
				// content (2026-12-29): it and what
				// follows are HTML again, unless a
				// template below still holds them.
				for d := len(inert) - 1; d >= 0; d-- {
					if inert[d] == "svg" || inert[d] == "math" {
						inert = inert[:d]
						break
					}
				}
			case isIntegrationPoint(name, attrs, inert):
				if !selfClosing {
					inert = append(inert, "integration:"+name)
				}
				continue
			default:
				if (name == "svg" || name == "math") && !selfClosing {
					inert = append(inert, name)
				}
				continue
			}
		}
		if inertContext() {
			switch name {
			case "template":
				// A template in foreign content is a
				// foreign element, not a template
				// context; the foreign context alone
				// keeps its content inert.
				if !foreign() {
					inert = append(inert, name)
				}
			case "svg", "math":
				if !selfClosing {
					inert = append(inert, name)
				}
			}
			continue
		}
		if inSelect {
			switch name {
			case "template":
				inert = append(inert, name)
			case "select":
				inSelect = false // nested select is an end tag
			case "input", "keygen", "table":
				inSelect = false // these pop the select (2026-12-29c)
			}
			continue
		}
		if framesetDepth > 0 || framesetDone {
			if name == "frameset" && framesetDepth > 0 {
				framesetDepth++
			}
			if name == "template" && framesetDone {
				inert = append(inert, name)
			}
			continue
		}
		switch name {
		case "template":
			inert = append(inert, name)
			continue
		case "svg", "math":
			if !selfClosing {
				inert = append(inert, name)
			}
			continue
		case "select":
			inSelect = true
		case "frameset":
			framesetDepth = 1
		}
		fn(htmlTag{name: name, attrs: attrs})
	}
}

// breakoutElements pop foreign content in the HTML tree
// builder; <font> only with a color/face/size attribute.
// Meta is deliberately not listed: a meta directly in
// foreign content stays inert here (wave 40), while one
// after a breakout element is a real HTML meta.
var breakoutElements = map[string]bool{
	"b": true, "big": true, "blockquote": true, "body": true,
	"br": true, "center": true, "code": true, "dd": true,
	"div": true, "dl": true, "dt": true, "em": true,
	"embed": true, "h1": true, "h2": true, "h3": true,
	"h4": true, "h5": true, "h6": true, "head": true,
	"hr": true, "i": true, "img": true, "li": true,
	"listing": true, "menu": true, "nobr": true,
	"ol": true, "p": true, "pre": true, "ruby": true,
	"s": true, "small": true, "span": true, "strong": true,
	"strike": true, "sub": true, "sup": true, "table": true,
	"tt": true, "u": true, "ul": true, "var": true,
}

func isBreakoutElement(name string, attrs map[string]string) bool {
	if name == "font" {
		_, color := attrs["color"]
		_, face := attrs["face"]
		_, size := attrs["size"]
		return color || face || size
	}
	return breakoutElements[name]
}

// isIntegrationPoint reports name opens HTML content
// inside the nearest foreign root on the inert stack.
func isIntegrationPoint(name string, attrs map[string]string, inert []string) bool {
	root := ""
	for d := len(inert) - 1; d >= 0; d-- {
		if inert[d] == "svg" || inert[d] == "math" {
			root = inert[d]
			break
		}
	}
	switch root {
	case "svg":
		return name == "foreignobject" || name == "desc" || name == "title"
	case "math":
		switch name {
		case "mi", "mo", "mn", "ms", "mtext":
			return true
		case "annotation-xml":
			enc := strings.ToLower(strings.TrimSpace(attrs["encoding"]))
			return enc == "text/html" || enc == "application/xhtml+xml"
		}
	}
	return false
}

// rawTextClose finds a real </name close tag (name
// followed by whitespace, / or >) at or after from.
func rawTextClose(lower, name string, from int) int {
	needle := "</" + name
	for {
		i := strings.Index(lower[from:], needle)
		if i < 0 {
			return -1
		}
		i += from
		after := i + len(needle)
		if after >= len(lower) ||
			strings.ContainsRune(" \t\n\f\r/>", rune(lower[after])) {
			return i
		}
		from = after
	}
}

// parseTagAttrs parses attributes from just after a tag
// name to the closing ">", returning the attribute map
// (lower-cased exact names, first duplicate wins, values
// entity-decoded), the index just past ">", and whether
// the tag spelled a self-closing "/>" — or end -1 if the
// tag never closes.
func parseTagAttrs(s string, i int) (map[string]string, int, bool) {
	attrs := map[string]string{}
	selfClosing := false
	for i < len(s) {
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			return nil, -1, false
		}
		if s[i] == '>' {
			return attrs, i + 1, selfClosing
		}
		if s[i] == '/' {
			// A solidus before an attribute name is a
			// parse error browsers recover from by
			// continuing with the attribute; only "/>"
			// is the self-closing spelling.
			j := i + 1
			for j < len(s) && isHTMLSpace(s[j]) {
				j++
			}
			if j < len(s) && s[j] == '>' {
				return attrs, j + 1, true
			}
			i++
			continue
		}
		start := i
		for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '=' &&
			s[i] != '/' && s[i] != '>' {
			i++
		}
		name := asciiLower(s[start:i])
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		value := ""
		if i < len(s) && s[i] == '=' {
			i++
			for i < len(s) && isHTMLSpace(s[i]) {
				i++
			}
			if i < len(s) && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				i++
				vstart := i
				for i < len(s) && s[i] != q {
					i++
				}
				value = s[vstart:i]
				if i < len(s) {
					i++
				}
			} else {
				vstart := i
				for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '>' {
					i++
				}
				value = s[vstart:i]
			}
		}
		if name != "" {
			if _, dup := attrs[name]; !dup {
				attrs[name] = html.UnescapeString(value)
			}
		}
	}
	return nil, -1, false
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

func isASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9'
}

// asciiLower lower-cases ASCII letters only, preserving
// byte length so indices into the original stay valid on
// unicode input.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// foldLookalikes folds fullwidth ASCII and Cyrillic/Greek
// homoglyph letters to the Latin letter they imitate and
// drops format/bidi/variation characters, so lookalike
// spellings aggregate with the plain spelling instead of
// splitting one identity/method/route into twins
// (hardening 2026-12-19, sibling-module sweep). A
// legitimately non-Latin name partially folds — the same
// deliberate tradeoff as shadow/tenantid.
func foldLookalikes(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case isFormatRune(r):
			// dropped
		case r >= '\uff01' && r <= '\uff5e':
			b.WriteRune(r - 0xfee0)
		case r == '\u3000':
			b.WriteByte(' ')
		default:
			if folded, ok := homoglyphs[r]; ok {
				b.WriteRune(folded)
			} else if folded, ok := foldMathCircled(r); ok {
				b.WriteRune(folded)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// foldMathCircled folds mathematical alphanumeric and
// circled/parenthesised letters to the ASCII letter they
// imitate (2026-12-25, cookieprefix wave-41 parity): a
// math-bold identity twin fabricated a multi-identity
// verdict, a math-bold credential label printed readable,
// and a math-bold method/header evaded judgement.
func foldMathCircled(r rune) (rune, bool) {
	if folded, ok := foldExtraDisguise(r); ok {
		return folded, true
	}
	for _, base := range []rune{
		0x1d400, 0x1d434, 0x1d468, 0x1d49c, 0x1d4d0,
		0x1d504, 0x1d538, 0x1d56c, 0x1d5a0, 0x1d5d4,
		0x1d608, 0x1d63c, 0x1d670,
	} {
		if r >= base && r < base+26 {
			return 'A' + r - base, true
		}
		if r >= base+26 && r < base+52 {
			return 'a' + r - base - 26, true
		}
	}
	switch {
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6, true
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0, true
	case r >= 0x249c && r <= 0x24b5:
		return 'a' + r - 0x249c, true
	}
	return r, false
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o',
	'ρ': 'p', 'τ': 't', 'χ': 'x', 'ω': 'w',
}

func isFormatRune(r rune) bool {
	switch {
	case r == 0x00ad || r == 0x061c || r == 0x180e || r == 0xfeff:
		return true
	case r >= 0x200b && r <= 0x200f:
		return true
	case r >= 0x202a && r <= 0x202e:
		return true
	case r >= 0x2060 && r <= 0x2064:
		return true
	case r >= 0x2066 && r <= 0x206f:
		return true
	case r >= 0xfe00 && r <= 0xfe0f:
		return true
	}
	return false
}

// containsSecretShape reports whether s carries a
// credential shape anywhere: a known provider prefix
// glued into other text, or a token-shaped field.
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-live-", "sk-proj-", "ghp_", "gho_", "ghu_", "ghs_",
		"ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-",
		"xoxa-", "xoxr-", "xoxs-", "-----begin",
		"sk-", "sk_live_", "rk_live_", "whsec_", "npm_",
		"hf_", "pypi-", "xoxe-", "ghp-", "gho-",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '/' || r == ':' ||
			r == '|' || r == ',' || r == ';'
	}) {
		if len(field) >= 16 &&
			(strings.HasPrefix(field, "AKIA") ||
				strings.HasPrefix(field, "ASIA") ||
				strings.HasPrefix(field, "AIza")) {
			return true
		}
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func isEmailShaped(s string) bool {
	// No dot required after the @: alice@intranet is
	// still address-shaped (2026-12-26), in any field.
	for _, field := range strings.Fields(s) {
		if at := strings.LastIndex(field, "@"); at > 0 && at < len(field)-1 {
			return true
		}
	}
	return false
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// cleanIdentity normalises an identity label for
// aggregation and Detail: lookalikes fold, case folds,
// whitespace collapses, so padding or a bidi twin cannot
// split one identity or inject a fake detail line.
// Secret/email-shaped labels render {redacted}~hash so
// distinct labels stay distinct without printing the
// credential; over-long labels cap with a hash suffix.
// An empty result is not an identity.
func cleanIdentity(label string) string {
	// Commas/semicolons cannot forge a multi-identity
	// list in Detail (2026-12-26).
	label = strings.NewReplacer(",", " ", ";", " ").Replace(label)
	folded := strings.ToLower(strings.Join(
		strings.Fields(foldLookalikes(label)), " "))
	if folded == "" {
		return ""
	}
	credentialPrefixed := false
	for _, field := range strings.Fields(folded) {
		if credentialPrefixedValue(field) {
			credentialPrefixed = true
		}
	}
	if containsSecretShape(folded) || isEmailShaped(folded) || credentialPrefixed ||
		credentialNameValue(folded) {
		return "{redacted}~" + shortHash(folded)
	}
	if utf8.RuneCountInString(folded) > 128 {
		return string([]rune(folded)[:128]) + "~" + shortHash(folded)
	}
	return folded
}

// cleanMethod normalises a recorded method: lookalikes
// fold, control bytes vanish (a NUL inside PO\x00ST is
// recording noise, not a different method), upper case.
// A credential recorded as the method, an over-long
// method, or one carrying non-method characters renders
// {redacted} instead of leaking.
func cleanMethod(method string) string {
	method = foldLookalikes(method)
	method = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	method = strings.ToUpper(strings.Join(strings.Fields(method), " "))
	if method == "" {
		return ""
	}
	if containsSecretShape(method) ||
		utf8.RuneCountInString(method) > 16 ||
		strings.ContainsFunc(method, func(r rune) bool {
			return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
		}) {
		return "{redacted}"
	}
	return method
}

// cleanSegment percent-encodes control bytes in a path
// segment so a decoded %0A cannot inject a detail line.
func cleanSegment(seg string) string {
	if !strings.ContainsAny(seg, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x7f") {
		return seg
	}
	var b strings.Builder
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if c < 0x20 || c == 0x7f {
			const hexDigits = "0123456789ABCDEF"
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0xf])
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// isUserPasswordSegment reports whether a segment is a
// user:password-shaped colon pair whose password half
// must not print merely because the user half is not a
// known credential name (alice:huntersecret). Short
// route pairs (en:us) and digit-led pairs (42:cancel)
// stay route structure (2026-12-28).
func isUserPasswordSegment(seg string) bool {
	left, right, ok := strings.Cut(seg, ":")
	if !ok || left == "" || right == "" ||
		strings.ContainsAny(right, "-_") {
		return false
	}
	leftDigits := true
	for _, r := range left {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
		if r < '0' || r > '9' {
			leftDigits = false
		}
	}
	if leftDigits {
		return false
	}
	alnum, digit := 0, false
	for _, r := range right {
		switch {
		case r >= '0' && r <= '9':
			alnum, digit = alnum+1, true
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			alnum++
		default:
			return false
		}
	}
	return alnum >= 8 || alnum >= 6 && digit
}
