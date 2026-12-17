// Package deviceguard inventories powerful-device API
// shapes in recorded HTML/JS bodies: Web Bluetooth,
// WebUSB, Web Serial and WebHID device requests,
// geolocation position reads, and camera/microphone
// capture via getUserMedia.
//
// Why it matters: these APIs hand a page physical-world
// access — nearby Bluetooth/USB/serial/HID devices, the
// user's precise location, their camera and microphone.
// Browsers gate them behind secure contexts and user
// permission, so on an https page the shape is an
// inventory item a reviewer should consciously approve.
// The same call served over plain http is the loud
// shape: the code expects a powerful capability in a
// context where the page itself can be rewritten in
// transit, and any deployment that makes it work there
// (flags, wrappers, kiosk shells) inherits that risk.
//
// Verdicts:
//   - deviceguard_insecure_context_api (loud): a listed
//     API used by a page served over http:// (loopback
//     hosts excluded — browsers treat them as secure).
//   - deviceguard_powerful_api (quiet): a listed API
//     used by an https (or loopback) page.
//
// API category shapes are recorded; device names,
// positions and stream data never are (none are in the
// recorded body). Signals, not findings: the call may
// sit behind a user gesture and a permission prompt,
// exactly as designed — a human confirms the need.
package deviceguard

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
	VerdictInsecureContextAPI = "deviceguard_insecure_context_api"
	VerdictPowerfulAPI        = "deviceguard_powerful_api"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated deviceguard signal. Shapes carries
// category shapes only — never values, hosts or URLs.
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

// singleLine folds line-breaking and control characters
// to spaces so no field can inject a line into Detail.
func singleLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 ||
			r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, s)
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := singleLine(strings.Join(e.Identities, ", "))
	shapes := singleLine(strings.Join(e.Shapes, ", "))
	method := singleLine(e.Method)
	template := singleLine(e.Template)
	switch e.Verdict {
	case VerdictInsecureContextAPI:
		return fmt.Sprintf("%s %s uses a powerful device API (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run inherits that risk; signal only: browsers normally block these APIs outside secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s uses a powerful device API (%s) — physical-world access (devices, location, camera/microphone) a reviewer should consciously approve; signal only: permission prompts may gate it as designed; %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories powerful-device API shapes in served HTML/JS responses, loud first, then
// method, template and verdict.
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

// apiPatterns maps each powerful-API call shape to its
// category shape. Serial's entry point is requestPort;
// the others request a device. Patterns require a real
// global reference (optional window/globalThis/self
// qualifier, no
// identifier character or dot before it); bracket access
// and optional chaining are normalised by lexJS.
const globalPrefix = `(?:^|[^\w$.])(?:(?:window|globalThis|self)\s*\.\s*)?navigator\s*\.\s*`

var apiPatterns = []struct {
	re    *regexp.Regexp
	shape string
}{
	{regexp.MustCompile(globalPrefix + `bluetooth\s*\.\s*requestDevice\s*\(`), "bluetooth:requestDevice"},
	{regexp.MustCompile(globalPrefix + `usb\s*\.\s*requestDevice\s*\(`), "usb:requestDevice"},
	{regexp.MustCompile(globalPrefix + `hid\s*\.\s*requestDevice\s*\(`), "hid:requestDevice"},
	{regexp.MustCompile(globalPrefix + `serial\s*\.\s*requestPort\s*\(`), "serial:requestPort"},
	{regexp.MustCompile(globalPrefix + `serial\s*\.\s*requestDevice\s*\(`), "serial:requestDevice"},
	{regexp.MustCompile(globalPrefix + `geolocation\s*\.\s*getCurrentPosition\s*\(`), "geolocation:getCurrentPosition"},
	{regexp.MustCompile(globalPrefix + `geolocation\s*\.\s*watchPosition\s*\(`), "geolocation:watchPosition"},
	{regexp.MustCompile(globalPrefix + `mediaDevices\s*\.\s*getUserMedia\s*\(`), "mediaDevices:getUserMedia"},
	{regexp.MustCompile(globalPrefix + `getUserMedia\s*\(`), "mediaDevices:getUserMedia"},
}

// scan inventories one body: executable snippets only,
// lexed so quoted/commented code is inert.
// scanNeedles is the cheap prefilter: every matchable
// shape carries a needle (navigator itself, a global
// qualifier for a bracket-concatenated name, a \u escape
// spelling one, or an HTML entity in a handler); bodies
// without any cannot match, so skip the lex entirely.
var scanNeedles = []string{
	"navigator", "window", "globalthis", "self", `\u`, "&",
}

func mayContain(body string) bool {
	lower := strings.ToLower(body)
	for _, needle := range scanNeedles {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	if !mayContain(body) {
		return
	}
	insecure := strings.EqualFold(page.Scheme, "http") &&
		!isLoopbackHost(page.Hostname())
	for _, snippet := range extractJS(body) {
		code, _ := lexJS(snippet)
		for _, pattern := range apiPatterns {
			for range pattern.re.FindAllString(code, -1) {
				if insecure {
					add(VerdictInsecureContextAPI, true, pattern.shape)
				} else {
					add(VerdictPowerfulAPI, false, pattern.shape)
				}
			}
		}
	}
}

// isLoopbackHost reports whether the host is one
// browsers treat as a secure context even over http:
// localhost and *.localhost (trailing dot included) and
// any loopback IP (the whole 127/8 range, ::1 in any
// spelling) and inet_aton spellings of 127/8.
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

// isAtonLoopback reports whether host is an inet_aton
// spelling of a 127/8 address (127.1, 0x7f000001,
// 0177.0.0.1, 2130706433), which browsers normalise to
// dotted decimal and treat as a secure context. Part
// bounds follow the browser IPv4 parser: non-final
// parts are single bytes and the final part fills the
// remaining bytes, so an overflowing spelling is a
// (loud) domain name, not loopback.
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

// normalizeLabel folds identity padding: control and
// zero-width characters drop and whitespace runs
// collapse, so padded spellings of one identity
// aggregate together and a label cannot inject lines
// into a rendered detail.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f ||
			r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return ' '
		}
		return r
	}, label)
	return strings.Join(strings.Fields(label), " ")
}

// normalizeMethod upper-cases a method and drops
// whitespace, control and zero-width characters in it,
// so padded spellings aggregate with the clean one.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f ||
			r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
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
		// A percent-encoded control character in a
		// segment must not inject a Detail line.
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f {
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
