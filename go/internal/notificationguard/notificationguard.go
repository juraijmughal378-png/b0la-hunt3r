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
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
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
	e = reviewCleanEntry(e)
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictInsecureContext:
		return fmt.Sprintf("%s %s uses the Notification API (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run inherits that risk; signal only: browsers normally block notifications outside secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictRequestPermission:
		return fmt.Sprintf("%s %s asks for notification permission (%s) — a prompt fired without a user gesture is the notification-spam pattern; signal only: it may sit behind a click exactly as designed; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictShow:
		return fmt.Sprintf("%s %s shows a notification (%s) — titles and bodies surface on the lock screen, so a reviewer confirms nothing sensitive is carried there; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s notification shape could not be judged from the recording; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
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
		page, err := parsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		add := func(verdict string, loud bool, shape string) {
			method := reviewMethod(ex.Method)
			key := strings.Join([]string{reviewOriginKey(ex.URL), method, template, verdict}, "\x00")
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
			if label := reviewLabel(ex.IdentityLabel); label != "" {
				g.identities[label] = true
			}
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
		if out[i].Verdict != out[j].Verdict {
			return out[i].Verdict < out[j].Verdict
		}
		return fmt.Sprintf("%v/%d/%v", out[i].Identities, out[i].Hits, out[i].Shapes) <
			fmt.Sprintf("%v/%d/%v", out[j].Identities, out[j].Hits, out[j].Shapes)
	})
	return out
}

// Call shapes on lexed code (bracket/optional-chain
// spellings already normalised to dot form, literals as
// placeholders): the Notification object bare or on a
// global object, aliases and destructured
// requestPermission, and any receiver's
// showNotification. A bare Notification.permission read
// is not a prompt or a show and is not inventoried.
var (
	requestRe = regexp.MustCompile(
		`(?:\b(window|self|globalThis|top|parent)\s*\.\s*Notification|\bNotification)` +
			`\s*\.\s*requestPermission\s*\(`)
	constructRe = regexp.MustCompile(
		`\bnew\s+(?:(window|self|globalThis|top|parent)\s*\.\s*Notification|\bNotification)\s*\(`)
	showRe   = regexp.MustCompile(`\.\s*showNotification\s*\(`)
	shadowRe = regexp.MustCompile(
		`\b(?:const|let|var|function|class)\s+Notification\b` +
			`|\bimport\s+Notification\b|[(,]\s*Notification\s*[,)=]`)
	aliasRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*` +
			`(?:(?:window|self|globalThis|top|parent)\s*\.\s*)?Notification\b`)
	destructureRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\{[^}]*\brequestPermission\s*(?::\s*([A-Za-z_$][\w$]*))?[^}]*\}\s*=\s*` +
			`(?:(?:window|self|globalThis|top|parent)\s*\.\s*)?Notification\b`)
)

// scan inventories one body: only executable JS counts
// (comments/strings/prose/template content inert). On an
// insecure page every shape is loud instead of quiet —
// one judgement per call, shape preserved.
func scan(rawBody string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	insecure := strings.EqualFold(page.Scheme, "http") &&
		!isLoopbackHost(page.Hostname())
	emit := func(verdict, shape string) {
		if insecure {
			add(VerdictInsecureContext, true, shape)
		} else {
			add(verdict, false, shape)
		}
	}
	for _, snippet := range extractJS(rawBody) {
		lower := strings.ToLower(snippet)
		if !(strings.Contains(lower, "noti") ||
			strings.Contains(lower, `\u`) || strings.Contains(lower, "eval") ||
			strings.Contains(lower, "function") ||
			strings.Contains(lower, "settimeout") ||
			strings.Contains(lower, "setinterval")) {
			continue
		}
		code, literals := lexJSStringEvalC(snippet)
		code = normalize20261229b(code, literals)
		scanCode(code, emit)
	}
}

func scanCode(code string, emit func(verdict, shape string)) {
	shadowed := shadowRe.MatchString(code)
	for _, m := range requestRe.FindAllStringSubmatchIndex(code, -1) {
		if precededByMember(code, m[0]) || (shadowed && m[2] < 0) {
			continue
		}
		emit(VerdictRequestPermission, "Notification:requestPermission")
	}
	for _, m := range constructRe.FindAllStringSubmatchIndex(code, -1) {
		if shadowed && m[2] < 0 {
			continue
		}
		emit(VerdictShow, "Notification:construct")
	}
	for range showRe.FindAllStringIndex(code, -1) {
		emit(VerdictShow, "service-worker:showNotification")
	}
	// Aliases: const N = Notification; N.requestPermission()
	// / new N(...) — only until any reassignment.
	for _, am := range aliasRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[am[2]:am[3]]
		if name == "Notification" {
			continue
		}
		end := reassignmentAt(code, name, am[1])
		useRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
			`\s*\.\s*requestPermission\s*\(`)
		for _, m := range useRe.FindAllStringIndex(code, -1) {
			if m[0] >= am[1] && m[0] < end &&
				!precededByMember(code, m[0]) {
				emit(VerdictRequestPermission, "Notification:requestPermission")
			}
		}
		newRe := regexcache.MustCompile(`\bnew\s+` + regexp.QuoteMeta(name) + `\s*\(`)
		for _, m := range newRe.FindAllStringIndex(code, -1) {
			if m[0] >= am[1] && m[0] < end {
				emit(VerdictShow, "Notification:construct")
			}
		}
	}
	// Destructured requestPermission.
	for _, dm := range destructureRe.FindAllStringSubmatchIndex(code, -1) {
		name := "requestPermission"
		if dm[2] >= 0 {
			name = code[dm[2]:dm[3]]
		}
		end := reassignmentAt(code, name, dm[1])
		useRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) + `\s*\(`)
		for _, m := range useRe.FindAllStringIndex(code, -1) {
			if m[0] >= dm[1] && m[0] < end &&
				!precededByMember(code, m[0]) {
				emit(VerdictRequestPermission, "Notification:requestPermission")
			}
		}
	}
}

func reassignmentAt(code, name string, from int) int {
	re := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) + `\s*=(?:[^=>]|$)`)
	if loc := re.FindStringIndex(code[from:]); loc != nil {
		return from + loc[0]
	}
	return len(code)
}

// parsePage parses a page URL, decoding a percent-encoded
// host the way browsers do instead of dropping the page.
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

// normalizeLabel folds an identity label for aggregation.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if r >= 0x200b && r <= 0x200f || r == 0xfeff ||
			r >= 0x202a && r <= 0x202e {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// normalizeMethod upper-cases a method and drops all
// whitespace/control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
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
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		parts = append(parts, reviewSegment(seg))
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
