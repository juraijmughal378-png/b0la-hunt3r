// Package webcodecsguard inventories WebCodecs shapes in recorded
// HTML/JS bodies: VideoEncoder/VideoDecoder/AudioEncoder/AudioDecoder.
//
// Why it matters: Raw codec access fingerprints hardware encoder paths and
// can process captured media locally; inventoried beside
// media shapes.
//
// Verdicts:
//   - webcodecsguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - webcodecsguard_video_encoder (quiet): new VideoEncoder shape.
//   - webcodecsguard_video_decoder (quiet): new VideoDecoder shape.
//   - webcodecsguard_audio_encoder (quiet): new AudioEncoder shape.
//   - webcodecsguard_audio_decoder (quiet): new AudioDecoder shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package webcodecsguard

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
)

const (
	VerdictInsecureContext = "webcodecsguard_insecure_context"
	VerdictVideoEncoder    = "webcodecsguard_video_encoder"
	VerdictVideoDecoder    = "webcodecsguard_video_decoder"
	VerdictAudioEncoder    = "webcodecsguard_audio_encoder"
	VerdictAudioDecoder    = "webcodecsguard_audio_decoder"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated webcodecsguard signal. Shapes carries
// category shapes only — never values or URLs.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Shapes     []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses WebCodecs (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses WebCodecs (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories WebCodecs shapes in served responses,
// loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		page, err := parsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		add := func(verdict string, loud bool, shape string) {
			method := normalizeMethod(ex.Method)
			key := strings.Join([]string{method, template, verdict}, "\x00")
			g, ok := groups[key]
			if !ok {
				g = &agg{
					entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
					identities: map[string]bool{},
					statuses:   map[int]bool{},
					shapes:     map[string]bool{},
				}
				groups[key] = g
			}
			g.entry.Hits++
			g.identities[normalizeLabel(ex.IdentityLabel)] = true
			g.statuses[ex.Status] = true
			if shape != "" {
				g.shapes[shape] = true
			}
		}
		scan(body, page, add)
	}
	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		out = append(out, g.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

// ctorPatterns are construction shapes for the listed
// constructors: a bare or global-qualified `new` (with
// or without parentheses) and Reflect.construct.
// Matches glued to an identifier or a dot on either
// side are lookalikes, not the global constructor.
var ctorPatterns = []struct {
	re      *regexp.Regexp
	name    string
	verdict string
	shape   string
}{
	{regexp.MustCompile(`new\s*(?:\(\s*)*` + globalQualifier + `VideoEncoder`), "VideoEncoder", VerdictVideoEncoder, "new VideoEncoder"},
	{regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*` + globalQualifier + `VideoEncoder`), "VideoEncoder", VerdictVideoEncoder, "new VideoEncoder"},
	{regexp.MustCompile(`new\s*(?:\(\s*)*` + globalQualifier + `VideoDecoder`), "VideoDecoder", VerdictVideoDecoder, "new VideoDecoder"},
	{regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*` + globalQualifier + `VideoDecoder`), "VideoDecoder", VerdictVideoDecoder, "new VideoDecoder"},
	{regexp.MustCompile(`new\s*(?:\(\s*)*` + globalQualifier + `AudioEncoder`), "AudioEncoder", VerdictAudioEncoder, "new AudioEncoder"},
	{regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*` + globalQualifier + `AudioEncoder`), "AudioEncoder", VerdictAudioEncoder, "new AudioEncoder"},
	{regexp.MustCompile(`new\s*(?:\(\s*)*` + globalQualifier + `AudioDecoder`), "AudioDecoder", VerdictAudioDecoder, "new AudioDecoder"},
	{regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*` + globalQualifier + `AudioDecoder`), "AudioDecoder", VerdictAudioDecoder, "new AudioDecoder"},
}

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	insecure := strings.EqualFold(page.Scheme, "http") &&
		!isLoopbackHost(page.Hostname())
	emit := func(verdict, shape string) {
		if insecure {
			add(VerdictInsecureContext, true, shape)
		} else {
			add(verdict, false, shape)
		}
	}
	for _, snippet := range extractJS(body) {
		code, _ := lexJS(snippet)
		code = review29bNormalize(code)
		shadowed := map[string]bool{}
		for _, p := range ctorPatterns {
			if _, done := shadowed[p.name]; !done {
				shadowed[p.name] = shadowedGlobal(code, p.name)
			}
			for _, m := range p.re.FindAllStringIndex(code, -1) {
				if !boundaryBefore(code, m[0]) || !boundaryAfter(code, m[1]) {
					continue
				}
				// A locally shadowed bare name is not the
				// WebCodecs global; the qualified spelling
				// (window.VideoEncoder) still is.
				if shadowed[p.name] && !ctorQualified(code[m[0]:m[1]], p.name) {
					continue
				}
				emit(p.verdict, p.shape)
			}
		}
		scanCtorAliases(code, shadowed, emit)
	}
}

// ctorQualified reports whether a constructor match ends
// in a global-object-qualified name (window.VideoEncoder),
// which names the global even under a shadowed bare name.
func ctorQualified(match, name string) bool {
	return regexcache.MustCompile(
		`(?:window|globalThis|self)\s*\.\s*` + regexp.QuoteMeta(name) + `$`).
		MatchString(match)
}

// shadowedGlobal reports whether the snippet declares a
// local binding with the global's name (class/function/
// var/parameter/import/destructure from a non-global), so
// bare uses of the name are the local, not the API. A
// binding taken from the global object itself
// (const X = window.X, const {X} = window) is not a
// shadow. Snippet-wide and scope-blind by design: the
// FP-killer stance prefers quiet over guessing scopes.
func shadowedGlobal(code, name string) bool {
	// Every declaration shape below names the global, so
	// a snippet that never spells the name cannot shadow
	// it. The gate keeps non-JS bodies (the common case
	// in a recording) out of the declaration scans
	// entirely (wave3 lane D profile: this function was
	// the top cumulative cost in the signals roll-up).
	if !strings.Contains(code, name) {
		return false
	}
	q := regexp.QuoteMeta(name)
	decls := []string{
		`\b(?:class|function)\s*\*?\s*` + q + `\b`,
		`\bimport\s+(?:\{\s*` + q + `\s*(?:,|\})|` + q + `\b)`,
		`\bimport\b[^;\n]*\bas\s+` + q + `\b`,
		`\bcatch\s*\(\s*` + q + `\b`,
		`\bcatch\s*\(\s*[\{\[][^}\]]*\b` + q + `\s*(?:[,}\]=])`,
		`\bfunction\s*\*?\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\b` + q + `\b[^)]*\)`,
		`\([^)]*\b` + q + `\b[^)]*\)\s*=>`,
		`\b` + q + `\s*=>`,
		`\b(?:let|var)\s+` + q + `\s*(?:;|,|\)|\bin\b|\bof\b|$)`,
		`\b(?:let|var)\s+[^;=]*,\s*` + q + `\s*(?:;|,|\)|$)`,
		`\bfor\s*\(\s*(?:const|let|var)\b[^)]*\b` + q + `\b[^)]*\b(?:of|in)\b`,
	}
	for _, pat := range decls {
		if regexcache.MustCompile(pat).MatchString(code) {
			return true
		}
	}
	// Method parameters: class/object m(X) { ... }; control
	// heads (if (X) { ... }) use the global.
	methodRe := regexcache.MustCompile(
		`(?:^|[{\s,;])(?:async\s+)?\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\b` + q + `\b[^)]*\)\s*\{`)
	for _, m := range methodRe.FindAllStringSubmatch(code, -1) {
		switch m[1] {
		case "if", "while", "for", "switch", "with", "catch", "function":
		default:
			return true
		}
	}
	assignRe := regexcache.MustCompile(`\b(?:const|let|var)\s+` + q + `\s*=`)
	selfRe := regexcache.MustCompile(`^\s*\(?\s*(?:window|globalThis|self)\s*\.\s*` + q + `\b`)
	for _, m := range assignRe.FindAllStringIndex(code, -1) {
		if !selfRe.MatchString(code[m[1]:]) {
			return true
		}
	}
	destructureRe := regexcache.MustCompile(
		`\{[^{}]*\b` + q + `\s*(?:=[^,}]*)?(?:,|\})\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	for _, m := range destructureRe.FindAllStringSubmatch(code, -1) {
		if m[1] != "window" && m[1] != "globalThis" && m[1] != "self" {
			return true
		}
	}
	return false
}

// globalQualifier is an optional global-object qualifier
// (window., globalThis. or self.); bracket access is
// normalised to dot form by lexJS before matching.
const globalQualifier = `(?:(?:window|globalThis|self)\s*\.\s*)?`

// boundaryBefore reports whether a match at i is not glued
// to a preceding identifier character or dot, so lookalike
// identifiers and member expressions (foo.Name) stay inert.
func boundaryBefore(code string, i int) bool {
	if i == 0 {
		return true
	}
	c := code[i-1]
	return !isIdentByte(c) && c != '.' && c < 0x80
}

// boundaryAfter reports whether a match ending at i is not
// glued to a following identifier character or dot, so
// Name2 and Name.member stay inert while a bare
// construction without parentheses still counts.
func boundaryAfter(code string, i int) bool {
	if i >= len(code) {
		return true
	}
	c := code[i]
	return !isIdentByte(c) && c != '.' && c < 0x80
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' ||
		c >= '0' && c <= '9' ||
		c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z'
}

// parsePage parses a recorded page URL. Browsers
// percent-decode the host before resolving it; Go's
// parser rejects escapes there, so a host that only
// parses after decoding is decoded and re-parsed
// (the decoded host must be plain host characters).
func parsePage(raw string) (*url.URL, error) {
	// Browsers strip tab/CR/LF anywhere in a URL and
	// trim leading/trailing C0 controls and space
	// before parsing (WHATWG URL), so a recorded
	// "ht\ttp://…" is still an http page.
	raw = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, raw)
	raw = strings.TrimFunc(raw, func(r rune) bool { return r <= 0x20 })
	page, err := url.Parse(raw)
	if err == nil {
		return page, nil
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		return page, err
	}
	rest := raw[i+3:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, derr := url.PathUnescape(hostport)
	if derr != nil || decoded == hostport {
		return page, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return page, err
		}
	}
	return url.Parse(raw[:i+3] + userinfo + decoded + suffix)
}

// normalizeLabel trims an identity label and drops
// control characters, so padded spellings of one
// identity aggregate together and a label cannot
// inject lines into a rendered detail.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if r < 0x20 || r == 0x7f || isFormatRune(r) {
			return -1
		}
		return r
	}, label)
	return strings.Join(strings.Fields(label), " ")
}

// isFormatRune reports zero-width / bidi format
// characters that pad a label or method invisibly.
func isFormatRune(r rune) bool {
	return r >= 0x200b && r <= 0x200f || r == 0x2060 ||
		r == 0xfeff || r == 0x00ad ||
		r >= 0x202a && r <= 0x202e
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f ||
			isFormatRune(r) {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

// isLoopbackHost reports whether the host is one
// browsers treat as a secure context even over http:
// localhost and *.localhost (trailing dot included),
// any loopback IP (the whole 127/8 range, ::1 in any
// spelling), and inet_aton spellings of 127/8
// (127.1, 0x7f000001, 2130706433) with browser
// bounds on each part. A public name that merely
// resolves to loopback is not loopback here.
func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return isAtonLoopback(host)
}

func isAtonLoopback(host string) bool {
	parsePart := func(s string) (uint64, bool) {
		base := 10
		if strings.HasPrefix(s, "0x") {
			base, s = 16, s[2:]
		} else if len(s) > 1 && s[0] == '0' {
			base = 8
		}
		if s == "" {
			return 0, false
		}
		n, err := strconv.ParseUint(s, base, 64)
		return n, err == nil
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		n, ok := parsePart(part)
		if !ok {
			return false
		}
		// Non-final parts are single bytes; the final
		// part fills the remaining bytes.
		limit := uint64(256)
		if i == len(parts)-1 {
			limit = 1 << (8 * (5 - len(parts)))
		}
		if n >= limit {
			return false
		}
		values[i] = n
	}
	if len(parts) == 1 {
		return values[0]>>24 == 127
	}
	return values[0] == 127
}

func templateOf(raw string) string {
	u, err := parsePage(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" {
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, models.FoldPathSegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func isIDShaped(seg string) bool {
	if isAllDigits(seg) {
		return true
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' &&
		seg[18] == '-' && seg[23] == '-' {
		return true
	}
	if len(seg) == 24 {
		for _, r := range seg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
