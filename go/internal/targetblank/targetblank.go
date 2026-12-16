// Package targetblank inventories target="_blank" link
// shapes in recorded HTML and whether rel carries
// noopener/noreferrer.
//
// Why it matters: a _blank link without noopener
// historically gave the opened page a window.opener
// handle back to this page (reverse tabnabbing): the
// new page could navigate the original tab to a
// phishing clone. Modern browsers imply noopener for
// _blank, so this is defence-in-depth and
// older-browser exposure, inventoried as a signal.
//
// Verdicts:
//   - targetblank_cross_origin_no_rel (loud): _blank
//     cross-origin link without noopener/noreferrer.
//   - targetblank_same_origin_no_rel (quiet): _blank
//     same-origin link without noopener/noreferrer.
//   - targetblank_protected (quiet): _blank link with
//     noopener or noreferrer — the good shape.
//
// Shapes carry origin-relation:rel-class only; hrefs,
// hosts and query strings are never recorded. Signals,
// not findings: modern browsers imply noopener.
package targetblank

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
	VerdictCrossOriginNoRel = "targetblank_cross_origin_no_rel"
	VerdictSameOriginNoRel  = "targetblank_same_origin_no_rel"
	VerdictProtected        = "targetblank_protected"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var anchorRe = regexp.MustCompile(`(?is)<(?:a|area)\b(?:[^>\"']|\"[^\"]*\"|'[^']*')*>`)

// Entry is one aggregated targetblank signal. Shapes
// carries "origin:rel-class" only — never hrefs/hosts.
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
	case VerdictCrossOriginNoRel:
		return fmt.Sprintf("%s %s opens cross-origin links with target=\"_blank\" and no noopener/noreferrer (%s) — reverse-tabnabbing shape on older browsers; %d hit(s), identities %s, statuses %v — signal only: modern browsers imply noopener; fix if confirmed: add rel=\"noopener noreferrer\"",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameOriginNoRel:
		return fmt.Sprintf("%s %s opens same-origin links with target=\"_blank\" and no noopener/noreferrer (%s); %d hit(s), identities %s, statuses %v — signal only; fix: add rel=\"noopener\"",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s opens _blank links with noopener/noreferrer (%s) — the good shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories _blank link shapes in served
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
		if !strings.Contains(strings.ToLower(body), "<a") {
			continue
		}
		template := templateOf(ex.URL)
		for _, tag := range anchorRe.FindAllString(body, -1) {
			target, ok := attrValue(tag, "target")
			if !ok || !strings.EqualFold(strings.TrimSpace(target), "_blank") {
				continue
			}
			href, ok := attrValue(tag, "href")
			if !ok {
				continue
			}
			href = normalizeRef(href)
			if href == "" {
				continue
			}
			ref, err := url.Parse(href)
			if err != nil {
				continue
			}
			scheme := strings.ToLower(ref.Scheme)
			if scheme != "" && scheme != "http" && scheme != "https" {
				continue // mailto:, tel:, javascript: etc.
			}
			relation := "same-origin"
			if ref.Host != "" {
				effective := *ref
				if effective.Scheme == "" {
					effective.Scheme = page.Scheme
				}
				relation = originRelation(page, &effective)
			}
			rel, _ := attrValue(tag, "rel")
			relClass := relClassOf(rel)
			shape := relation + ":" + relClass
			switch {
			case relClass != "no-rel":
				add(ex, template, VerdictProtected, false, shape)
			case relation == "cross-origin":
				add(ex, template, VerdictCrossOriginNoRel, true, shape)
			default:
				add(ex, template, VerdictSameOriginNoRel, false, shape)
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

func relClassOf(rel string) string {
	hasNoopener, hasNoreferrer := false, false
	for _, tok := range strings.FieldsFunc(strings.ToLower(rel), func(r rune) bool {
		// HTML space characters only: NBSP does not
		// separate rel tokens in a browser.
		return r == ' ' || r == '\t' || r == '\n' || r == '\f' || r == '\r'
	}) {
		switch tok {
		case "noopener":
			hasNoopener = true
		case "noreferrer":
			hasNoreferrer = true
		}
	}
	switch {
	case hasNoopener && hasNoreferrer:
		return "rel=noopener+noreferrer"
	case hasNoopener:
		return "rel=noopener"
	case hasNoreferrer:
		return "rel=noreferrer"
	}
	return "no-rel"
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

// attrValue returns a tag attribute's value and presence:
// exact name, first occurrence wins, entity-decoded.
func attrValue(tag, name string) (string, bool) {
	value, ok := parseAttrs(tag)[name]
	return value, ok
}

// attrRe matches one attribute: exact name (data-href and
// friends never pose as href), then a double-quoted,
// single-quoted or unquoted value, or no value at all.
// Anchoring to start/whitespace/solidus and consuming
// quoted values whole keeps attribute lookalikes inside a
// quoted title inert (hardening 2026-12-16).
var attrRe = regexp.MustCompile(`(?is)(?:^|[\s/])([a-zA-Z][a-zA-Z0-9:_-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?`)

// parseAttrs returns a tag's attributes, first occurrence
// winning as in HTML parsing, values entity-decoded as
// browsers decode them before use.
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
