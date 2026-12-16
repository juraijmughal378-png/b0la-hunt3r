// Package hidguard inventories WebHID shapes in recorded
// HTML/JS bodies: navigator.hid device access.
//
// Why it matters: HID devices are keyboards, gamepads and security keys; a
// page that can request one sits beside credential hardware,
// so the shape is inventoried and browsers gate it behind
// secure contexts.
//
// Verdicts:
//   - hidguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - hidguard_request_device (quiet): hid.requestDevice shape.
//   - hidguard_get_devices (quiet): hid.getDevices shape.
//   - hidguard_device_event (quiet): hid connect/disconnect
//     listener or handler shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package hidguard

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
	VerdictInsecureContext = "hidguard_insecure_context"
	VerdictRequestDevice   = "hidguard_request_device"
	VerdictGetDevices      = "hidguard_get_devices"
	VerdictDeviceEvent     = "hidguard_device_event"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated hidguard signal. Shapes carries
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
		return fmt.Sprintf("%s %s uses WebHID (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses WebHID (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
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
	hidCallRe = regexp.MustCompile(globalQualifier +
		`navigator\s*\.\s*hid\s*\.\s*(requestDevice|getDevices)\s*\(`)
	hidEventRe = regexp.MustCompile(globalQualifier +
		`navigator\s*\.\s*hid\s*\.\s*addEventListener\s*\(\s*` +
		"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)")
	hidHandlerRe = regexp.MustCompile(globalQualifier +
		`navigator\s*\.\s*hid\s*\.\s*on(connect|disconnect)\s*=`)
	// hidAssignRe / hidDestructureRe track variables bound
	// to navigator.hid, so h.requestDevice() counts while
	// an untracked hid.requestDevice() stays inert.
	hidAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + globalQualifier +
			`navigator\s*\.\s*hid\b`)
	hidDestructureRe = regexp.MustCompile(
		`\{\s*hid(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*\}\s*=\s*` +
			globalQualifier + `navigator\b`)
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
	emitCall := func(method string) {
		if method == "requestDevice" {
			emit(VerdictRequestDevice, "hid.requestDevice")
		} else {
			emit(VerdictGetDevices, "hid.getDevices")
		}
	}
	emitEvent := func(name string) {
		if name == "connect" || name == "disconnect" {
			emit(VerdictDeviceEvent, "hid."+name)
		}
	}
	for _, snippet := range extractJS(body) {
		code, literals := lexJS(snippet)
		tracked := map[string]bool{}
		for _, m := range hidAssignRe.FindAllStringSubmatchIndex(code, -1) {
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
				continue
			}
			tracked[code[m[2]:m[3]]] = true
		}
		for _, m := range hidDestructureRe.FindAllStringSubmatch(code, -1) {
			name := m[1]
			if name == "" {
				name = "hid"
			}
			tracked[name] = true
		}
		for _, m := range hidCallRe.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emitCall(code[m[2]:m[3]])
			}
		}
		for _, m := range hidEventRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, "+") {
				continue
			}
			name := ""
			for _, p := range placeholderRe.FindAllStringSubmatch(code[m[2]:m[3]], -1) {
				name += literalValue(literals, p[1])
			}
			emitEvent(name)
		}
		for _, m := range hidHandlerRe.FindAllStringSubmatchIndex(code, -1) {
			if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') {
				continue
			}
			if boundaryBefore(code, m[0]) {
				emitEvent(code[m[2]:m[3]])
			}
		}
		for name := range tracked {
			callRe := regexp.MustCompile(regexp.QuoteMeta(name) +
				`\s*\.\s*(requestDevice|getDevices)\s*\(`)
			for _, m := range callRe.FindAllStringSubmatchIndex(code, -1) {
				if boundaryBefore(code, m[0]) {
					emitCall(code[m[2]:m[3]])
				}
			}
			eventRe := regexp.MustCompile(regexp.QuoteMeta(name) +
				`\s*\.\s*addEventListener\s*\(\s*` +
				"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)")
			for _, m := range eventRe.FindAllStringSubmatchIndex(code, -1) {
				if !boundaryBefore(code, m[0]) {
					continue
				}
				if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, "+") {
					continue
				}
				ev := ""
				for _, p := range placeholderRe.FindAllStringSubmatch(code[m[2]:m[3]], -1) {
					ev += literalValue(literals, p[1])
				}
				emitEvent(ev)
			}
			handlerRe := regexp.MustCompile(regexp.QuoteMeta(name) +
				`\s*\.\s*on(connect|disconnect)\s*=`)
			for _, m := range handlerRe.FindAllStringSubmatchIndex(code, -1) {
				if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') {
					continue
				}
				if boundaryBefore(code, m[0]) {
					emitEvent(code[m[2]:m[3]])
				}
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
