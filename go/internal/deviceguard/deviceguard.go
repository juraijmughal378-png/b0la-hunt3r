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

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictInsecureContextAPI:
		return fmt.Sprintf("%s %s uses a powerful device API (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run inherits that risk; signal only: browsers normally block these APIs outside secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s uses a powerful device API (%s) — physical-world access (devices, location, camera/microphone) a reviewer should consciously approve; signal only: permission prompts may gate it as designed; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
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
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		add := func(verdict string, loud bool, shape string) {
			method := strings.ToUpper(strings.TrimSpace(ex.Method))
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
			g.identities[ex.IdentityLabel] = true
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
// global reference (optional window. qualifier, no
// identifier character or dot before it); bracket access
// and optional chaining are normalised by lexJS.
const globalPrefix = `(?:^|[^\w$.])(?:window\s*\.\s*)?navigator\s*\.\s*`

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
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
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
// spelling).
func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(raw)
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
