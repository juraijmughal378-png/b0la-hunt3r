// Package clipboardguard inventories clipboard API
// shapes in recorded HTML/JS bodies: clipboard reads,
// clipboard writes, the legacy execCommand copy path,
// and — the loud shape — a writeText whose argument is
// sourced directly from document.cookie or the page
// location.
//
// Why it matters: the clipboard is a cross-application
// channel users paste into terminals, chats and other
// sites without inspecting. A page that silently writes
// its own cookie string or full location (query string
// and fragment often carry tokens) into the clipboard
// turns the user's next paste into a leak. Clipboard
// reads are the mirror risk: whatever the user copied
// elsewhere — a password, a key — becomes readable by
// the page. Both shapes are visible in the recorded
// body, so they can be inventoried offline.
//
// Verdicts:
//   - clipboardguard_write_sensitive_source (loud):
//     clipboard.writeText with document.cookie or a
//     location source in the same call argument.
//   - clipboardguard_read (quiet): clipboard.read or
//     clipboard.readText.
//   - clipboardguard_write (quiet): clipboard.write or
//     writeText with no sensitive source in the call.
//   - clipboardguard_exec_command_copy (quiet): the
//     legacy document.execCommand("copy") path.
//
// Source categories are recorded; clipboard contents,
// cookie values and URLs never are. Signals, not
// findings: the sensitive source may flow through a
// variable this scan does not trace, and a direct write
// may be a user-clicked "copy session link" button — a
// human confirms.
package clipboardguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictWriteSensitiveSource = "clipboardguard_write_sensitive_source"
	VerdictRead                 = "clipboardguard_read"
	VerdictWrite                = "clipboardguard_write"
	VerdictExecCommandCopy      = "clipboardguard_exec_command_copy"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated clipboardguard signal. Shapes carries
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
	case VerdictWriteSensitiveSource:
		return fmt.Sprintf("%s %s writes a cookie/location-sourced value to the clipboard (%s) — the user's next paste anywhere can leak it; signal only: it may be a user-clicked copy button; fix if confirmed: never place cookie strings or token-bearing URLs on the clipboard; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictRead:
		return fmt.Sprintf("%s %s reads the clipboard (%s) — whatever the user copied elsewhere becomes visible to the page; signal only: a paste button may be the legitimate reason; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictWrite:
		return fmt.Sprintf("%s %s writes to the clipboard (%s) with no cookie/location source in the same call — inventoried beside the sensitive-source shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s uses the legacy execCommand copy path (%s) — inventoried beside the async clipboard shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories clipboard API shapes in served HTML/JS responses, loud first, then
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

// Member patterns require a real global reference: an
// optional window. qualifier, and no identifier character
// or dot before it, so $navigator, x.navigator and
// mydocument lookalikes stay inert. Bracket access and
// optional chaining are normalised by lexJS before this.
const globalPrefix = `(?:^|[^\w$.])(?:window\s*\.\s*)?`

var (
	clipboardReadRe  = regexp.MustCompile(globalPrefix + `navigator\s*\.\s*clipboard\s*\.\s*(readText|read)\s*\(`)
	clipboardWriteRe = regexp.MustCompile(globalPrefix + `navigator\s*\.\s*clipboard\s*\.\s*write\s*\(`)
	writeTextRe      = regexp.MustCompile(globalPrefix + `navigator\s*\.\s*clipboard\s*\.\s*writeText\s*\(`)
	execCopyRe       = regexp.MustCompile(globalPrefix + `document\s*\.\s*execCommand\s*\(\s*` + "\x01([0-9]+)\x02")
	cookieSourceRe   = regexp.MustCompile(globalPrefix + `document\s*\.\s*cookie(?:[^\w$]|$)`)
	locationSourceRe = regexp.MustCompile(globalPrefix + `(?:document\s*\.\s*location(?:[^\w$]|$)|location\s*\.\s*(?:href|origin|search|hash|pathname)(?:[^\w$]|$)|location(?:[^\w$]|$))`)
)

// scan inventories one body: executable snippets only,
// lexed so quoted/commented code is inert.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	for _, snippet := range extractJS(body) {
		code, literals := lexJS(snippet)
		scanCode(code, literals, add)
	}
}

func scanCode(code string, literals []string, add func(verdict string, loud bool, shape string)) {
	for _, m := range clipboardReadRe.FindAllStringSubmatch(code, -1) {
		add(VerdictRead, false, "clipboard:"+m[1])
	}
	for range clipboardWriteRe.FindAllString(code, -1) {
		add(VerdictWrite, false, "clipboard:write")
	}
	for _, m := range writeTextRe.FindAllStringIndex(code, -1) {
		// Inspect exactly this call's argument list,
		// balanced over nesting (literals are
		// placeholders, so a semicolon or paren inside
		// a string cannot truncate it), so a cookie
		// read in the next statement is not blamed on
		// this write and a long argument cannot hide
		// the source.
		args := callArgText(code, m[1]-1)
		switch {
		case cookieSourceRe.MatchString(args):
			add(VerdictWriteSensitiveSource, true,
				"clipboard:writeText:cookie-source")
		case locationSourceRe.MatchString(args):
			// Copy-link buttons write location.href by
			// design (audit 2026-12-14): quiet inventory,
			// cookie source stays loud.
			add(VerdictWrite, false,
				"clipboard:writeText:location-source")
		default:
			add(VerdictWrite, false, "clipboard:writeText")
		}
	}
	for _, m := range execCopyRe.FindAllStringSubmatch(code, -1) {
		// execCommand command names are ASCII
		// case-insensitive; the argument must be the
		// literal itself, in any quote form.
		if strings.EqualFold(literalValue(literals, m[1]), "copy") {
			add(VerdictExecCommandCopy, false, "execCommand:copy")
		}
	}
}

// callArgText returns the argument text of the call whose
// '(' is at code[open]; unterminated calls run to the end.
func callArgText(code string, open int) string {
	depth := 0
	for i := open; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return code[open+1 : i]
			}
		}
	}
	return code[open+1:]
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
