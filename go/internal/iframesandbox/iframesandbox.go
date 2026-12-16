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
	"html"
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
	iframeRe = regexp.MustCompile(`(?is)<iframe\b(?:[^>\"']|\"[^\"]*\"|'[^']*')*>`)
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
		body = stripHTMLComments(body)
		if !strings.Contains(strings.ToLower(body), "<iframe") {
			continue
		}
		template := templateOf(ex.URL)
		for _, tag := range iframeRe.FindAllString(body, -1) {
			tokens, hasSandbox := sandboxTokens(tag)
			escape := hasSandbox && tokens["allow-scripts"] &&
				tokens["allow-same-origin"]
			sandboxClass := sandboxClassOf(tokens, hasSandbox)
			if _, hasSrcdoc := parseAttrs(tag)["srcdoc"]; hasSrcdoc {
				shape := "srcdoc:" + sandboxClass
				if escape {
					add(ex, template, VerdictEscapeCombo, true, shape)
				} else {
					add(ex, template, VerdictSrcdoc, false, shape)
				}
				continue
			}
			src, ok := parseAttrs(tag)["src"]
			if !ok || strings.TrimSpace(src) == "" {
				continue // about:blank-equivalent, no origin
			}
			ref, err := url.Parse(normalizeRef(src))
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
	value, ok := parseAttrs(tag)["sandbox"]
	if !ok {
		return nil, false
	}
	tokens := map[string]bool{}
	// ASCII whitespace only: NBSP does not separate tokens.
	for _, tok := range asciiFields(strings.ToLower(value)) {
		tokens[tok] = true
	}
	return tokens, true
}

var knownSandboxTokens = map[string]bool{
	"allow-downloads": true, "allow-forms": true,
	"allow-modals": true, "allow-orientation-lock": true,
	"allow-pointer-lock": true, "allow-popups": true,
	"allow-popups-to-escape-sandbox": true,
	"allow-presentation":             true, "allow-same-origin": true,
	"allow-scripts": true,
	"allow-storage-access-by-user-activation":  true,
	"allow-top-navigation":                     true,
	"allow-top-navigation-by-user-activation":  true,
	"allow-top-navigation-to-custom-protocols": true,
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
		// Only known sandbox token names are recorded; an
		// invented allow-* token is counted, not echoed, so
		// a planted value cannot ride out in the shape.
		if knownSandboxTokens[tok] {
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
// Parsing is exact-name, first-duplicate-wins,
// entity-decoded (see parseAttrs), so data-src never
// matches src and title lookalikes are inert.
func attrValue(tag, name string) (string, bool) {
	v, ok := parseAttrs(tag)[name]
	return v, ok
}

// attrRe matches one attribute: exact name, then a
// double-quoted, single-quoted or unquoted value, or no
// value at all. Anchoring to start/whitespace/solidus and
// consuming quoted values whole keeps attribute lookalikes
// inside a quoted title inert (hardening 2026-12-16).
var attrRe = regexp.MustCompile(`(?is)(?:^|[\s/])([a-zA-Z][a-zA-Z0-9:_-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?`)

// parseAttrs returns a tag's attributes, first occurrence
// winning as in HTML parsing, values entity-decoded as
// browsers decode them before use. Presence of a bare
// attribute is recorded with an empty value.
func parseAttrs(tag string) map[string]string {
	attrs := map[string]string{}
	for _, m := range attrRe.FindAllStringSubmatch(tag, -1) {
		name := strings.ToLower(m[1])
		if _, dup := attrs[name]; dup {
			continue
		}
		value := m[2]
		if value == "" {
			value = m[3]
		}
		if value == "" {
			value = m[4]
		}
		attrs[name] = html.UnescapeString(value)
	}
	return attrs
}

// stripHTMLComments removes <!-- ... --> spans (an
// unterminated comment swallows the rest, as in a browser)
// so commented-out markup is not inventoried as served.
func stripHTMLComments(body string) string {
	for {
		start := strings.Index(body, "<!--")
		if start < 0 {
			return body
		}
		end := strings.Index(body[start+4:], "-->")
		if end < 0 {
			return body[:start]
		}
		body = body[:start] + body[start+4+end+3:]
	}
}

// asciiFields splits on HTML ASCII whitespace only; NBSP
// and other unicode spaces do not separate tokens.
func asciiFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\f' || r == '\r'
	})
}

// normalizeRef applies the URL cleanups browsers perform
// before parsing: tab/LF/CR removed everywhere, leading
// and trailing C0 controls/space trimmed, and backslashes
// read as slashes in special-scheme and protocol-relative
// references (https:\\host, \\host).
func normalizeRef(ref string) string {
	ref = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(ref)
	ref = strings.Trim(ref, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	lower := strings.ToLower(ref)
	special := strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:")
	if len(ref) >= 2 && (ref[0] == '/' || ref[0] == '\\') && (ref[1] == '/' || ref[1] == '\\') {
		special = true
		ref = "//" + ref[2:]
	}
	if special {
		head, tail := ref, ""
		if i := strings.IndexAny(ref, "?#"); i >= 0 {
			head, tail = ref[:i], ref[i:]
		}
		ref = strings.ReplaceAll(head, "\\", "/") + tail
	}
	return ref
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
		// Leading zeros fold: :0443 is port 443.
		if trimmed := strings.TrimLeft(p, "0"); trimmed != "" {
			return trimmed
		}
		return "0"
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}
