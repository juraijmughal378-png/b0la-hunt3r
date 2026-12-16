// Package notificationguard inventories Web
// Notification API shapes in recorded HTML/JS bodies:
// Notification.requestPermission calls, new Notification
// constructions, and service-worker showNotification
// calls.
//
// Why it matters: notifications escape the page — they
// surface on the lock screen and in the OS tray, where
// a title or body carrying account detail is visible to
// anyone holding the device, and a permission prompt
// fired without a user gesture is the classic
// notification-spam pattern. Browsers gate the API
// behind secure contexts and a permission prompt, so on
// an https page the shape is an inventory item a
// reviewer should consciously approve. The same call
// served over plain http is the loud shape: the code
// expects a powerful capability in a context where the
// page itself can be rewritten in transit, and any
// deployment that makes it work there (flags, wrappers,
// kiosk shells) inherits that risk.
//
// Verdicts:
//   - notificationguard_insecure_context (loud): a
//     listed call on a page served over http://
//     (loopback hosts excluded — browsers treat them as
//     secure contexts).
//   - notificationguard_request_permission (quiet):
//     Notification.requestPermission on an https (or
//     loopback) page.
//   - notificationguard_show (quiet): new Notification
//     or a showNotification call on an https (or
//     loopback) page.
//
// Call category shapes are recorded; notification
// titles, bodies, icons and tags never are. Signals,
// not findings: the prompt may sit behind a user
// gesture exactly as designed — a human confirms.
package notificationguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictInsecureContext   = "notificationguard_insecure_context"
	VerdictRequestPermission = "notificationguard_request_permission"
	VerdictShow              = "notificationguard_show"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated notificationguard signal.
// Shapes carries category shapes only — never titles,
// bodies or other values.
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
	case VerdictInsecureContext:
		return fmt.Sprintf("%s %s uses the Notification API (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run inherits that risk; signal only: browsers normally block notifications outside secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictRequestPermission:
		return fmt.Sprintf("%s %s asks for notification permission (%s) — a prompt fired without a user gesture is the notification-spam pattern; signal only: it may sit behind a click exactly as designed; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s shows a notification (%s) — titles and bodies surface on the lock screen, so a reviewer confirms nothing sensitive is carried there; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories Notification API shapes in served
// HTML/JS responses, loud first, then method, template
// and verdict.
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

// apiPatterns maps each Notification call shape to its
// quiet verdict and category shape. Identifiers are
// case-sensitive; the Notification object may be bare or on
// a global object (window/self/globalThis/top/parent), in
// dot, bracket or optional-chain notation. A bare
// Notification.permission read is not a prompt or a show
// and is not inventoried. Matches preceded by a member dot
// or $ (foo.Notification, $Notification) are other objects
// and are filtered in scan.
const globalObject = `(?:window|self|globalThis|top|parent)`

func memberOf(name string) string {
	return `(?:\s*(?:\?\.|\.)\s*` + name +
		`|\s*(?:\?\.)?\s*\[\s*["']` + name + `["']\s*\])`
}

var apiPatterns = []struct {
	re      *regexp.Regexp
	verdict string
	shape   string
	// anyReceiver: showNotification's receiver is whatever
	// registration object the page holds, so the member
	// filter does not apply to it.
	anyReceiver bool
}{
	{regexp.MustCompile(`(?:\b` + globalObject + memberOf("Notification") +
		`|\bNotification)` + memberOf("requestPermission") +
		`\s*(?:\?\.\s*)?\(`),
		VerdictRequestPermission, "Notification:requestPermission", false},
	{regexp.MustCompile(`\bnew\s+(?:` + globalObject + memberOf("Notification") +
		`|\bNotification)\s*\(`),
		VerdictShow, "Notification:construct", false},
	{regexp.MustCompile(memberOf("showNotification") + `\s*(?:\?\.\s*)?\(`),
		VerdictShow, "service-worker:showNotification", true},
}

// scan inventories one body. add records one hit. On an
// insecure page every shape is loud instead of quiet —
// one judgement per call, shape preserved.
func scan(rawBody string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	body := codeView(rawBody)
	insecure := strings.EqualFold(page.Scheme, "http") &&
		!isLoopbackHost(page.Hostname())
	for _, pattern := range apiPatterns {
		for _, m := range pattern.re.FindAllStringIndex(body, -1) {
			if !pattern.anyReceiver && precededByMember(body, m[0]) {
				continue
			}
			if insecure {
				add(VerdictInsecureContext, true, pattern.shape)
			} else {
				add(pattern.verdict, false, pattern.shape)
			}
		}
	}
}

// isLoopbackHost reports whether the host is one
// browsers treat as a secure context even over http:
// localhost and subdomains, the whole 127/8 range in any
// WHATWG spelling, and ::1.
func isLoopbackHost(host string) bool {
	return isLoopbackCanonical(host)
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
