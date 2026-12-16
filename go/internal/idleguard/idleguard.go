// Package idleguard inventories Idle Detection shapes in recorded
// HTML/JS bodies: IdleDetector construction, permission and start.
//
// Why it matters: Idle detection reports whether the user is present and
// whether the screen is locked — presence surveillance that
// can time attacks for when the user walks away; browsers
// gate it behind secure contexts and permission.
//
// Verdicts:
//   - idleguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - idleguard_detector (quiet): IdleDetector construction
//     or feature-test shape.
//   - idleguard_permission (quiet): IdleDetector.requestPermission shape.
//   - idleguard_start (quiet): start() on a tracked
//     IdleDetector instance.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package idleguard

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictInsecureContext = "idleguard_insecure_context"
	VerdictDetector        = "idleguard_detector"
	VerdictPermission      = "idleguard_permission"
	VerdictStart           = "idleguard_start"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated idleguard signal. Shapes carries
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
		return fmt.Sprintf("%s %s uses Idle Detection (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses Idle Detection (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories Vibration shapes in served responses,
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

var (
	idleCtorRe = regexp.MustCompile(
		`new\s*(?:\(\s*)*` + globalQualifier + `IdleDetector`)
	idleReflectRe = regexp.MustCompile(
		globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*` + globalQualifier + `IdleDetector`)
	idlePermRe = regexp.MustCompile(
		globalQualifier + `IdleDetector\s*\.\s*requestPermission\s*\(`)
	idleFeatureRe = regexp.MustCompile(
		"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)\\s+in\\s+(?:window|globalThis|self)\\b")
	idleTypeofRe = regexp.MustCompile(
		`typeof\s*(?:\(\s*)?` + globalQualifier + `IdleDetector`)
	// idleAliasRe tracks `const D = window.IdleDetector`
	// so a later `new D()` still inventories.
	idleAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + globalQualifier + `IdleDetector\b`)
	// idleInstanceRe tracks variables holding a detector,
	// so their start() counts while a generic .start()
	// stays inert.
	idleInstanceRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:await\s*)?new\s*(?:\(\s*)*` + globalQualifier + `IdleDetector\b`)
	idleStartChainRe = regexp.MustCompile(
		`new\s*(?:\(\s*)*` + globalQualifier + `IdleDetector\s*(?:\(\s*\))?\s*\)?\s*\.\s*start\s*\(`)
	placeholderRe = regexp.MustCompile("\x01([0-9]+)\x02")
)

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
		code, literals := lexJS(snippet)
		for _, re := range []*regexp.Regexp{idleCtorRe, idleReflectRe} {
			for _, m := range re.FindAllStringIndex(code, -1) {
				if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) {
					emit(VerdictDetector, "new IdleDetector")
				}
			}
		}
		for _, m := range idleAliasRe.FindAllStringSubmatchIndex(code, -1) {
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
				continue
			}
			aliasRe := regexp.MustCompile(`new\s*(?:\(\s*)*` + regexp.QuoteMeta(code[m[2]:m[3]]) + `\b`)
			for _, am := range aliasRe.FindAllStringIndex(code, -1) {
				if boundaryBefore(code, am[0]) && boundaryAfter(code, am[1]) {
					emit(VerdictDetector, "new IdleDetector")
				}
			}
		}
		for _, m := range idlePermRe.FindAllStringIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emit(VerdictPermission, "IdleDetector.requestPermission")
			}
		}
		for _, m := range idleFeatureRe.FindAllStringSubmatchIndex(code, -1) {
			name := ""
			for _, p := range placeholderRe.FindAllStringSubmatch(code[m[2]:m[3]], -1) {
				name += literalValue(literals, p[1])
			}
			if name == "IdleDetector" {
				emit(VerdictDetector, "IdleDetector")
			}
		}
		for _, m := range idleTypeofRe.FindAllStringIndex(code, -1) {
			if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) {
				emit(VerdictDetector, "IdleDetector")
			}
		}
		for _, m := range idleInstanceRe.FindAllStringSubmatch(code, -1) {
			startRe := regexp.MustCompile(regexp.QuoteMeta(m[1]) + `\s*\.\s*start\s*\(`)
			for _, sm := range startRe.FindAllStringIndex(code, -1) {
				if boundaryBefore(code, sm[0]) {
					emit(VerdictStart, "IdleDetector.start")
				}
			}
		}
		for _, m := range idleStartChainRe.FindAllStringIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emit(VerdictStart, "IdleDetector.start")
			}
		}
	}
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
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, label)
	return strings.TrimSpace(label)
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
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
