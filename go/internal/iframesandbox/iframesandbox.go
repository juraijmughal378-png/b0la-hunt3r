// Package iframesandbox inventories iframe sandbox
// shapes in recorded HTML: who the page frames, with
// what sandbox tokens, plus srcdoc frames. It
// complements frameguard with token-level shapes and
// srcdoc inventory.
//
// Why it matters: an unsandboxed cross-origin iframe
// keeps script/form/popup/top-navigation capabilities;
// a sandbox with both allow-scripts and
// allow-same-origin is self-defeating — the framed
// document can reach its own sandbox attribute and
// remove it.
//
// Verdicts:
//   - iframesandbox_cross_origin_unsandboxed (loud):
//     cross-origin iframe, no sandbox attribute.
//   - iframesandbox_escape_combo (loud): sandbox with
//     allow-scripts + allow-same-origin together.
//   - iframesandbox_opaque_unsandboxed (loud):
//     unsandboxed data:/blob: iframe.
//   - iframesandbox_sandboxed (quiet): restrictive
//     sandbox present — the good shape.
//   - iframesandbox_srcdoc (quiet): srcdoc frame
//     inventoried (shape notes its sandbox state).
//   - iframesandbox_same_origin_unsandboxed (quiet):
//     same-origin iframe without sandbox — inventory.
//
// Shapes carry origin:sandbox-token-class only; src
// URLs, hosts, query strings and srcdoc content are
// never recorded. Signals, not findings: payment and
// embed widgets may be deliberate unsandboxed frames.
package iframesandbox

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictCrossOriginUnsandboxed = "iframesandbox_cross_origin_unsandboxed"
	VerdictEscapeCombo            = "iframesandbox_escape_combo"
	VerdictOpaqueUnsandboxed      = "iframesandbox_opaque_unsandboxed"
	VerdictSandboxed              = "iframesandbox_sandboxed"
	VerdictSrcdoc                 = "iframesandbox_srcdoc"
	VerdictSameOriginUnsandboxed  = "iframesandbox_same_origin_unsandboxed"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var (
	iframeRe  = regexp.MustCompile(`(?is)<iframe\b(?:[^>\"']|\"[^\"]*\"|'[^']*')*>`)
	sandboxRe = regexp.MustCompile(`(?is)(?:^|\s)sandbox(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+)))?`)
)

// Entry is one aggregated iframesandbox signal. Shapes
// carries "origin:sandbox-class" only — never src URLs.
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
	case VerdictCrossOriginUnsandboxed:
		return fmt.Sprintf("%s %s frames cross-origin content without a sandbox (%s) — framed origin keeps script/form/popup/top-navigation capabilities; %d hit(s), identities %s, statuses %v — signal only: payment/embed widgets may be deliberate; fix if not: sandbox with the minimum allow-* tokens",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictEscapeCombo:
		return fmt.Sprintf("%s %s frames content with allow-scripts + allow-same-origin (%s) — the self-defeating sandbox combination; %d hit(s), identities %s, statuses %v — signal only: confirm the framed content is fully trusted; fix if not: drop one of the two tokens",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictOpaqueUnsandboxed:
		return fmt.Sprintf("%s %s frames an unsandboxed data:/blob: document (%s) — opaque-origin treatment varies by browser; %d hit(s), identities %s, statuses %v — signal only; fix if not first-party: sandbox it",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSrcdoc:
		return fmt.Sprintf("%s %s carries srcdoc iframes (%s) — inline framed content inventoried; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameOriginUnsandboxed:
		return fmt.Sprintf("%s %s frames same-origin content without a sandbox (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s frames content with a restrictive sandbox (%s) — the good shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories iframe sandbox shapes in served
// HTML, loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {

	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shape string) {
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

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !strings.Contains(strings.ToLower(body), "<iframe") {
			continue
		}
		template := templateOf(ex.URL)
		for _, tag := range iframeRe.FindAllString(body, -1) {
			tokens, hasSandbox := sandboxTokens(tag)
			escape := hasSandbox && tokens["allow-scripts"] &&
				tokens["allow-same-origin"]
			sandboxClass := sandboxClassOf(tokens, hasSandbox)
			if _, hasSrcdoc := attrValue(tag, "srcdoc"); hasSrcdoc {
				shape := "srcdoc:" + sandboxClass
				if escape {
					add(ex, template, VerdictEscapeCombo, true, shape)
				} else {
					add(ex, template, VerdictSrcdoc, false, shape)
				}
				continue
			}
			src, ok := attrValue(tag, "src")
			if !ok || strings.TrimSpace(src) == "" {
				continue // about:blank-equivalent, no origin
			}
			src = strings.TrimSpace(src)
			ref, err := url.Parse(src)
			if err != nil {
				continue
			}
			scheme := strings.ToLower(ref.Scheme)
			if scheme == "about" {
				continue
			}
			if scheme == "data" || scheme == "blob" {
				shape := scheme + ":" + sandboxClass
				if escape {
					add(ex, template, VerdictEscapeCombo, true, shape)
				} else if !hasSandbox {
					add(ex, template, VerdictOpaqueUnsandboxed, true, shape)
				} else {
					add(ex, template, VerdictSandboxed, false, shape)
				}
				continue
			}
			if scheme != "" && scheme != "http" && scheme != "https" {
				continue
			}
			relation := "same-origin"
			if ref.Host != "" {
				effective := *ref
				if effective.Scheme == "" {
					effective.Scheme = page.Scheme
				}
				relation = originRelation(page, &effective)
			}
			shape := relation + ":" + sandboxClass
			switch {
			case escape:
				add(ex, template, VerdictEscapeCombo, true, shape)
			case hasSandbox:
				add(ex, template, VerdictSandboxed, false, shape)
			case relation == "cross-origin":
				add(ex, template, VerdictCrossOriginUnsandboxed, true, shape)
			default:
				add(ex, template, VerdictSameOriginUnsandboxed, false, shape)
			}
		}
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

func sandboxTokens(tag string) (map[string]bool, bool) {
	m := sandboxRe.FindStringSubmatch(tag)
	if m == nil {
		return nil, false
	}
	value := ""
	for _, g := range m[1:] {
		if g != "" {
			value = g
			break
		}
	}
	tokens := map[string]bool{}
	for _, tok := range strings.Fields(strings.ToLower(value)) {
		tokens[tok] = true
	}
	return tokens, true
}

func sandboxClassOf(tokens map[string]bool, hasSandbox bool) string {
	if !hasSandbox {
		return "no-sandbox"
	}
	if len(tokens) == 0 {
		return "sandbox:empty"
	}
	names := make([]string, 0, len(tokens))
	for tok := range tokens {
		// Only allow-* token names are recorded; any
		// other token is counted, not echoed.
		if strings.HasPrefix(tok, "allow-") {
			names = append(names, tok)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return "sandbox:other-tokens"
	}
	return "sandbox:" + strings.Join(names, "+")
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

// attrValue returns a quoted or unquoted attribute value.
func attrValue(tag, name string) (string, bool) {
	re := regexp.MustCompile(`(?is)(?:^|\s)` + name + `\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
	m := re.FindStringSubmatch(tag)
	if m == nil {
		return "", false
	}
	for _, g := range m[1:] {
		if g != "" {
			return g, true
		}
	}
	return "", true
}

// originRelation classifies ref against page: same-origin,
// cross-origin, or "" when unparseable/opaque.
func originRelation(page, ref *url.URL) string {
	if ref.Host == "" {
		return "same-origin"
	}
	if strings.EqualFold(page.Scheme, ref.Scheme) &&
		strings.EqualFold(page.Host, ref.Host) {
		return "same-origin"
	}
	// Default-port equivalence: https://h == https://h:443.
	if strings.EqualFold(page.Scheme, ref.Scheme) &&
		strings.EqualFold(page.Hostname(), ref.Hostname()) &&
		effectivePort(page) == effectivePort(ref) {
		return "same-origin"
	}
	return "cross-origin"
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}
