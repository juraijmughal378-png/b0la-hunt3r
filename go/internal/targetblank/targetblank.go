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

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		page, err := parsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !strings.Contains(strings.ToLower(body), "<a") &&
			!strings.Contains(strings.ToLower(body), "<area") {
			continue
		}
		template := templateOf(ex.URL)
		tags := scanTags(body)
		// The first <base href> in the document decides
		// what relative hrefs resolve against.
		base := page
		for _, tag := range tags {
			if tag.name != "base" {
				continue
			}
			href, ok := tag.attrs["href"]
			if !ok {
				continue
			}
			if ref, err := url.Parse(normalizeRef(href)); err == nil &&
				(ref.Scheme == "" || strings.EqualFold(ref.Scheme, "http") ||
					strings.EqualFold(ref.Scheme, "https")) {
				base = page.ResolveReference(ref)
			}
			break
		}
		for _, tag := range tags {
			if tag.name != "a" && tag.name != "area" {
				continue
			}
			target, ok := tag.attrs["target"]
			if !ok || !strings.EqualFold(strings.TrimSpace(target), "_blank") {
				continue
			}
			href, ok := tag.attrs["href"]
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
			switch {
			case ref.Host != "":
				effective := *ref
				if effective.Scheme == "" {
					effective.Scheme = base.Scheme
				}
				relation = originRelation(page, &effective)
			case scheme == "":
				relation = originRelation(page, base.ResolveReference(ref))
			}
			relClass := relClassOf(tag.attrs["rel"])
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

// attrValue returns a tag attribute's value and presence:
// exact name, first occurrence wins, entity-decoded.
func attrValue(tag, name string) (string, bool) {
	value, ok := parseAttrs(tag)[name]
	return value, ok
}

// parseAttrs tokenises a tag's attributes: exact names
// (lower-cased, first duplicate wins), quoted values
// consumed whole and entity-decoded. An attribute glued
// to the previous quoted value with no separating space
// is recovered the way browsers recover it.
func parseAttrs(tag string) map[string]string {
	attrs := map[string]string{}
	i := 0
	if i < len(tag) && tag[i] == '<' {
		i++
		if i < len(tag) && tag[i] == '/' {
			i++
		}
		for i < len(tag) && (isASCIIAlnum(tag[i]) || tag[i] == '-') {
			i++
		}
	}
	for i < len(tag) {
		for i < len(tag) && (isHTMLSpace(tag[i]) || tag[i] == '/') {
			i++
		}
		if i >= len(tag) || tag[i] == '>' {
			break
		}
		start := i
		for i < len(tag) && !isHTMLSpace(tag[i]) && tag[i] != '=' &&
			tag[i] != '/' && tag[i] != '>' {
			i++
		}
		name := strings.ToLower(tag[start:i])
		for i < len(tag) && isHTMLSpace(tag[i]) {
			i++
		}
		value := ""
		if i < len(tag) && tag[i] == '=' {
			i++
			for i < len(tag) && isHTMLSpace(tag[i]) {
				i++
			}
			if i < len(tag) && (tag[i] == '"' || tag[i] == '\'') {
				q := tag[i]
				i++
				vstart := i
				for i < len(tag) && tag[i] != q {
					i++
				}
				value = tag[vstart:i]
				if i < len(tag) {
					i++
				}
			} else {
				vstart := i
				for i < len(tag) && !isHTMLSpace(tag[i]) && tag[i] != '>' {
					i++
				}
				value = tag[vstart:i]
			}
		}
		if name != "" {
			if _, dup := attrs[name]; !dup {
				attrs[name] = html.UnescapeString(value)
			}
		}
	}
	return attrs
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

func isASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

type htmlTag struct {
	name  string
	attrs map[string]string
}

// rawTextElements carry text, not markup: an anchor
// quoted inside one is not a link. Template content is
// inert until cloned, and noscript content is text when
// scripting is enabled.
var rawTextElements = map[string]bool{
	"script": true, "style": true, "textarea": true,
	"title": true, "xmp": true, "noscript": true,
	"template": true, "iframe": true, "noembed": true,
	"noframes": true,
}

// scanTags returns the opening tags in a body in order,
// skipping comments and raw-text element content, with
// quoted attribute values consumed whole so markup
// quoted inside an attribute is never a tag.
func scanTags(body string) []htmlTag {
	lower := asciiLower(body)
	var out []htmlTag
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			break
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			end := strings.Index(body[i+4:], "-->")
			if end < 0 {
				break
			}
			i += 4 + end + 3
			continue
		}
		k := i + 1
		closing := false
		if k < len(body) && body[k] == '/' {
			closing = true
			k++
		}
		start := k
		for k < len(body) && (isASCIIAlnum(body[k]) || body[k] == '-') {
			k++
		}
		if start == k {
			i++
			continue
		}
		name := lower[start:k]
		end := k
		var quote byte
		for end < len(body) {
			c := body[end]
			if quote != 0 {
				if c == quote {
					quote = 0
				}
			} else if c == '"' || c == '\'' {
				quote = c
			} else if c == '>' {
				break
			}
			end++
		}
		if end >= len(body) {
			break
		}
		if closing {
			i = end + 1
			continue
		}
		if name == "plaintext" {
			break
		}
		out = append(out, htmlTag{name: name, attrs: parseAttrs(body[i : end+1])})
		i = end + 1
		if rawTextElements[name] {
			i = skipRawText(lower, i, name)
		}
	}
	return out
}

// skipRawText returns the index just past the matching
// close tag for a raw-text element whose content starts
// at from, honouring nested template elements.
func skipRawText(lower string, from int, name string) int {
	depth := 1
	for from < len(lower) {
		close := strings.Index(lower[from:], "</"+name)
		if close < 0 {
			return len(lower)
		}
		close += from
		after := close + 2 + len(name)
		if after < len(lower) &&
			!strings.ContainsRune(" \t\n\f\r/>", rune(lower[after])) {
			from = after
			continue
		}
		if name == "template" {
			depth += strings.Count(lower[from:close], "<template")
			depth--
			if depth > 0 {
				gt := strings.IndexByte(lower[close:], '>')
				if gt < 0 {
					return len(lower)
				}
				from = close + gt + 1
				continue
			}
		}
		gt := strings.IndexByte(lower[close:], '>')
		if gt < 0 {
			return len(lower)
		}
		return close + gt + 1
	}
	return len(lower)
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
	for _, scheme := range []string{"https:", "http:"} {
		if strings.HasPrefix(lower, scheme) {
			// Browsers forgive missing/extra slashes after
			// a special scheme: https:host, https:/host and
			// https:///host all name host.
			rest := strings.TrimLeft(ref[len(scheme):], "/\\")
			if rest != "" && !strings.HasPrefix(rest, "?") &&
				!strings.HasPrefix(rest, "#") {
				ref = scheme + "//" + rest
			}
			head, tail := ref, ""
			if i := strings.IndexAny(ref, "?#"); i >= 0 {
				head, tail = ref[:i], ref[i:]
			}
			return strings.ReplaceAll(head, "\\", "/") + tail
		}
	}
	if len(ref) >= 2 && (ref[0] == '/' || ref[0] == '\\') &&
		(ref[1] == '/' || ref[1] == '\\') {
		// Protocol-relative, extra slashes ignored.
		rest := strings.TrimLeft(ref, "/\\")
		head, tail := rest, ""
		if i := strings.IndexAny(rest, "?#"); i >= 0 {
			head, tail = rest[:i], rest[i:]
		}
		return "//" + strings.ReplaceAll(head, "\\", "/") + tail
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

// normalizeLabel trims an identity label and drops
// control and zero-width characters, so padded
// spellings of one identity aggregate together and a
// label cannot inject lines into a rendered detail.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		if r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
	}
	return ""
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

// parsePage parses a recorded page URL, percent-decoding
// a host Go's parser rejects the way browsers do.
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

// asciiLower lower-cases ASCII letters only, preserving
// byte offsets in bodies with invalid UTF-8.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
