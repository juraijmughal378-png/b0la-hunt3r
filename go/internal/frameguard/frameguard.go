// Package frameguard inventories iframe framing shapes
// in recorded HTML responses: who the page frames, and
// with what sandbox.
//
// Why it matters: an unsandboxed cross-origin iframe
// can run scripts, submit forms, open popups and
// navigate the top page — a compromised or malicious
// framed origin gets real capabilities in the victim's
// browsing context. A sandbox carrying both
// allow-scripts and allow-same-origin on a cross-origin
// frame is the classic self-defeating combination: the
// framed document can reach its own sandbox attribute
// through the parent when same-origin treatment is
// granted. Header-policy modules judge who may frame
// us; this module judges who we frame.
//
// Verdicts:
//   - frameguard_cross_origin_unsandboxed (loud):
//     cross-origin iframe with no sandbox attribute.
//   - frameguard_sandbox_escape_combo (loud): sandbox
//     with allow-scripts + allow-same-origin on a
//     cross-origin frame.
//   - frameguard_http_frame (loud): https page framing
//     an http origin (mixed framing).
//   - frameguard_opaque_src (loud): unsandboxed iframe
//     with a data:/blob: src — opaque-origin documents
//     whose treatment varies by browser (panel review
//     2026-12-12).
//   - frameguard_sandboxed (quiet): cross-origin iframe
//     with a restrictive sandbox — the good shape.
//   - frameguard_same_origin (quiet): same-origin
//     iframes inventoried.
//
// Framed hosts are recorded; full URLs are not. Signals,
// not findings: payment and embed widgets are often
// deliberate unsandboxed frames.
package frameguard

import (
	"fmt"
	"html"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictCrossOriginUnsandboxed = "frameguard_cross_origin_unsandboxed"
	VerdictSandboxEscapeCombo     = "frameguard_sandbox_escape_combo"
	VerdictHTTPFrame              = "frameguard_http_frame"
	VerdictOpaqueSrc              = "frameguard_opaque_src"
	VerdictSandboxed              = "frameguard_sandboxed"
	VerdictSameOrigin             = "frameguard_same_origin"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var (
	// Quote-aware tag span: a '>' inside a quoted value
	// does not end the tag (hardening 2026-12-16).
	iframeTagRe = regexp.MustCompile(`(?is)<iframe\b(?:[^>"']|"[^"]*"|'[^']*')*>`)
)

// Entry is one aggregated frameguard signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Hosts      []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	hosts := strings.Join(e.Hosts, ", ")
	switch e.Verdict {
	case VerdictCrossOriginUnsandboxed:
		return fmt.Sprintf("%s %s frames cross-origin content without a sandbox (%s) — framed origin keeps script/form/popup/top-navigation capabilities; %d hit(s), identities %s, statuses %v — signal only: payment/embed widgets may be deliberate; fix if not: sandbox with the minimum allow-* tokens",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictSandboxEscapeCombo:
		return fmt.Sprintf("%s %s frames cross-origin content with allow-scripts + allow-same-origin (%s) — the self-defeating sandbox combination; %d hit(s), identities %s, statuses %v — signal only: confirm the framed origin is fully trusted; fix if not: drop one of the two tokens",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictHTTPFrame:
		return fmt.Sprintf("%s %s is https but frames an http origin (%s) — mixed framing downgrade; %d hit(s), identities %s, statuses %v — signal only: confirm production scheme; fix if confirmed: frame over https only",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictOpaqueSrc:
		return fmt.Sprintf("%s %s frames an unsandboxed data:/blob: document — opaque-origin treatment varies by browser; %d hit(s), identities %s, statuses %v — signal only: confirm the content is first-party; fix if not: sandbox it or serve it from a real origin",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictSandboxed:
		return fmt.Sprintf("%s %s frames cross-origin content with a restrictive sandbox (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s frames same-origin content (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories iframe framing shapes in served
// HTML responses, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		hosts      map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, host string) {
		method := normalizeMethod(ex.Method)
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				hosts:      map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[normalizeLabel(ex.IdentityLabel)] = true
		g.statuses[ex.Status] = true
		if host != "" {
			g.hosts[host] = true
		}
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !strings.Contains(strings.ToLower(body), "<iframe") {
			continue
		}
		body = maskInertMarkup(body)
		page, err := parsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		httpsPage := strings.EqualFold(page.Scheme, "https")

		for _, tag := range iframeTagRe.FindAllString(body, -1) {
			attrs := parseAttrs(tag)
			if _, hasSrcdoc := attrs["srcdoc"]; hasSrcdoc {
				continue // srcdoc takes precedence over src
			}
			src, ok := attrs["src"]
			if !ok || strings.TrimSpace(src) == "" {
				continue // about:blank-equivalent: no framed origin
			}
			normalized := normalizeRef(src, page.Scheme)
			lowerSrc := strings.ToLower(normalized)
			sandboxValue, hasSandbox := attrs["sandbox"]
			if strings.HasPrefix(lowerSrc, "data:") ||
				strings.HasPrefix(lowerSrc, "blob:") {
				if !hasSandbox {
					add(ex, template, VerdictOpaqueSrc, true, "")
				}
				continue
			}
			resolved := resolve(page, normalized)
			if resolved == nil || resolved.Host == "" {
				continue
			}
			if scheme := strings.ToLower(resolved.Scheme); scheme != "http" && scheme != "https" {
				continue
			}
			host := canonicalHost(resolved.Hostname())
			crossOrigin := !sameOrigin(page, resolved)
			// Loopback http is a secure context: framing it
			// from https is not mixed content.
			if httpsPage && strings.EqualFold(resolved.Scheme, "http") &&
				!isLoopbackHost(host) {
				add(ex, template, VerdictHTTPFrame, true, host)
			}
			if !crossOrigin {
				add(ex, template, VerdictSameOrigin, false, host)
				continue
			}
			if !hasSandbox {
				add(ex, template, VerdictCrossOriginUnsandboxed, true, host)
				continue
			}
			tokens := map[string]bool{}
			// ASCII whitespace only: NBSP does not separate
			// sandbox tokens in a browser.
			for _, tok := range asciiFields(strings.ToLower(sandboxValue)) {
				tokens[tok] = true
			}
			if tokens["allow-scripts"] && tokens["allow-same-origin"] {
				add(ex, template, VerdictSandboxEscapeCombo, true, host)
			} else {
				add(ex, template, VerdictSandboxed, false, host)
			}
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Hosts = sortedKeys(g.hosts)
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

// resolve parses an iframe src against the page URL.
func resolve(page *url.URL, src string) *url.URL {
	ref, err := parseRef(src)
	if err != nil {
		return nil
	}
	return page.ResolveReference(ref)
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

// attrRe matches one attribute: exact name, then a
// double-quoted, single-quoted or unquoted value, or no
// value. Anchoring to start/whitespace/solidus and
// consuming quoted values whole keeps lookalikes inside a
// quoted title (and data-src / data-sandbox) inert.
var attrRe = regexp.MustCompile(`(?is)(?:^|[\s/])([a-zA-Z][a-zA-Z0-9:_-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?`)

// parseAttrs returns a tag's attributes, first occurrence
// winning as in HTML parsing, values entity-decoded.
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

// maskInertMarkup blanks markup a browser would not turn
// into a framed document: comments (abrupt closings
// included), raw-text/RCDATA element content (script,
// style, textarea, title, xmp, noembed, noframes),
// noscript content (scripting on), template content
// (inert until cloned), iframe fallback content,
// plaintext tail, svg/math content outside HTML
// integration points, and every non-iframe tag itself —
// so an iframe quoted in an attribute value or a script
// string never counts. Iframe opening tags are kept.
func maskInertMarkup(body string) string {
	buf := []byte(body)
	maskRange(buf, body, strings.ToLower(body), 0, len(body), 0)
	return string(buf)
}

func blankRange(buf []byte, from, to int) {
	for i := from; i < to && i < len(buf); i++ {
		if buf[i] != '\n' {
			buf[i] = ' '
		}
	}
}

func maskRange(buf []byte, orig, lower string, from, to, depth int) {
	for i := from; i < to; {
		j := strings.IndexByte(lower[i:to], '<')
		if j < 0 {
			return
		}
		i += j
		if strings.HasPrefix(lower[i:to], "<!--") {
			end := commentEnd(lower, i, to)
			blankRange(buf, i, end)
			i = end
			continue
		}
		name, closing, tagEnd, ok := scanTag(lower, i, to)
		if !ok {
			i++
			continue
		}
		if tagEnd < 0 {
			blankRange(buf, i, to)
			return
		}
		if closing {
			blankRange(buf, i, tagEnd)
			i = tagEnd
			continue
		}
		switch name {
		case "iframe":
			end := skipRawText(lower, tagEnd, to, "iframe")
			blankRange(buf, tagEnd, end)
			i = end
		case "plaintext":
			blankRange(buf, i, to)
			return
		case "template":
			end := skipTemplate(lower, tagEnd, to)
			blankRange(buf, i, end)
			i = end
		case "script", "style", "textarea", "title", "xmp",
			"noembed", "noframes", "noscript":
			end := skipRawText(lower, tagEnd, to, name)
			blankRange(buf, i, end)
			i = end
		case "svg", "math":
			end := skipElement(lower, tagEnd, to, name)
			blankRange(buf, i, end)
			if depth < 16 {
				// HTML integration points inside foreign
				// content frame for real: restore and rescan.
				for _, span := range integrationSpans(lower, tagEnd, end) {
					copy(buf[span[0]:span[1]], orig[span[0]:span[1]])
					maskRange(buf, orig, lower, span[0], span[1], depth+1)
				}
			}
			i = end
		default:
			blankRange(buf, i, tagEnd)
			i = tagEnd
		}
	}
}

// scanTag parses a tag at lower[i] ('<'): name, closing
// flag, index just past '>' (-1 if unterminated), and
// whether a tag name was present at all.
func scanTag(lower string, i, to int) (string, bool, int, bool) {
	k := i + 1
	closing := k < to && lower[k] == '/'
	if closing {
		k++
	}
	start := k
	for k < to && (lower[k] >= 'a' && lower[k] <= 'z' ||
		lower[k] >= '0' && lower[k] <= '9' || lower[k] == '-') {
		k++
	}
	if start == k {
		return "", false, 0, false
	}
	var quote byte
	for end := k; end < to; end++ {
		c := lower[end]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
		} else if c == '"' || c == '\'' {
			quote = c
		} else if c == '>' {
			return lower[start:k], closing, end + 1, true
		}
	}
	return lower[start:k], closing, -1, true
}

// commentEnd returns the index just past an HTML comment
// starting at i, honouring abrupt closings (<!-->, <!--->)
// and the --!> form; an unterminated comment runs to to.
func commentEnd(lower string, i, to int) int {
	rest := lower[i:to]
	if strings.HasPrefix(rest, "<!-->") {
		return i + len("<!-->")
	}
	if strings.HasPrefix(rest, "<!--->") {
		return i + len("<!--->")
	}
	best := -1
	for _, closer := range []string{"-->", "--!>"} {
		if j := strings.Index(rest[4:], closer); j >= 0 {
			if end := i + 4 + j + len(closer); best < 0 || end < best {
				best = end
			}
		}
	}
	if best < 0 {
		return to
	}
	return best
}

func tagBoundary(lower string, i, to int) bool {
	return i >= to || strings.ContainsRune(" \t\n\f\r/>", rune(lower[i]))
}

// skipRawText returns the index just past </name>, or to.
func skipRawText(lower string, from, to int, name string) int {
	needle := "</" + name
	for from < to {
		i := strings.Index(lower[from:to], needle)
		if i < 0 {
			return to
		}
		i += from
		if tagBoundary(lower, i+len(needle), to) {
			gt := strings.IndexByte(lower[i:to], '>')
			if gt < 0 {
				return to
			}
			return i + gt + 1
		}
		from = i + len(needle)
	}
	return to
}

// skipTemplate returns the index just past the </template>
// matching the template whose content starts at from.
func skipTemplate(lower string, from, to int) int {
	depth := 1
	for i := from; i < to; {
		j := strings.IndexByte(lower[i:to], '<')
		if j < 0 {
			return to
		}
		i += j
		if strings.HasPrefix(lower[i:to], "<!--") {
			i = commentEnd(lower, i, to)
			continue
		}
		name, closing, tagEnd, ok := scanTag(lower, i, to)
		if !ok {
			i++
			continue
		}
		if tagEnd < 0 {
			return to
		}
		i = tagEnd
		switch {
		case name == "template" && !closing:
			depth++
		case name == "template" && closing:
			depth--
			if depth == 0 {
				return i
			}
		case !closing && isRawTextName(name):
			i = skipRawText(lower, i, to, name)
		}
	}
	return to
}

// skipElement returns the index just past the close tag
// matching an svg/math element whose content starts at
// from, honouring same-name nesting.
func skipElement(lower string, from, to int, name string) int {
	depth := 1
	for i := from; i < to; {
		j := strings.IndexByte(lower[i:to], '<')
		if j < 0 {
			return to
		}
		i += j
		if strings.HasPrefix(lower[i:to], "<!--") {
			i = commentEnd(lower, i, to)
			continue
		}
		tag, closing, tagEnd, ok := scanTag(lower, i, to)
		if !ok {
			i++
			continue
		}
		if tagEnd < 0 {
			return to
		}
		i = tagEnd
		switch {
		case tag == name && !closing:
			depth++
		case tag == name && closing:
			depth--
			if depth == 0 {
				return i
			}
		case tag == "template" && !closing:
			i = skipTemplate(lower, i, to)
		case !closing && isRawTextName(tag):
			i = skipRawText(lower, i, to, tag)
		}
	}
	return to
}

// integrationSpans returns content spans of HTML
// integration points (foreignObject, annotation-xml)
// inside foreign content, skipping template/raw content.
func integrationSpans(lower string, from, to int) [][2]int {
	var spans [][2]int
	for i := from; i < to; {
		j := strings.IndexByte(lower[i:to], '<')
		if j < 0 {
			break
		}
		i += j
		if strings.HasPrefix(lower[i:to], "<!--") {
			i = commentEnd(lower, i, to)
			continue
		}
		name, closing, tagEnd, ok := scanTag(lower, i, to)
		if !ok {
			i++
			continue
		}
		if tagEnd < 0 {
			break
		}
		i = tagEnd
		if closing {
			continue
		}
		switch name {
		case "foreignobject", "annotation-xml":
			end := skipElement(lower, i, to, name)
			contentEnd := end
			if close := strings.LastIndex(lower[i:end], "</"+name); close >= 0 {
				contentEnd = i + close
			}
			spans = append(spans, [2]int{i, contentEnd})
			i = end
		case "template":
			i = skipTemplate(lower, i, to)
		default:
			if isRawTextName(name) {
				i = skipRawText(lower, i, to, name)
			}
		}
	}
	return spans
}

func isRawTextName(name string) bool {
	switch name {
	case "script", "style", "textarea", "title", "xmp",
		"iframe", "noembed", "noframes", "noscript":
		return true
	}
	return false
}

// asciiFields splits on HTML ASCII whitespace only.
func asciiFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\f' || r == '\r'
	})
}

// normalizeRef applies browser URL cleanup: tab/LF/CR
// removed, leading/trailing C0/space trimmed, backslashes
// read as slashes in special-scheme / protocol-relative
// references. A special-scheme reference without slashes
// names a host only when its scheme differs from the
// page's; with the same scheme it is a relative path.
func normalizeRef(ref, pageScheme string) string {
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
	if i := strings.Index(ref, ":"); i > 0 {
		scheme := strings.ToLower(ref[:i])
		if scheme == "http" || scheme == "https" {
			rest := ref[i+1:]
			switch {
			case strings.HasPrefix(rest, "//"):
				// Extra slashes before the host are ignored.
				ref = scheme + "://" + strings.TrimLeft(rest, "/")
			case strings.EqualFold(scheme, pageScheme):
				ref = rest // relative path on the page origin
			default:
				ref = scheme + "://" + strings.TrimLeft(rest, "/")
			}
		}
	}
	return ref
}

// sameOrigin compares scheme, canonical host and
// effective port (default ports, leading zeros folded).
func sameOrigin(page, ref *url.URL) bool {
	return strings.EqualFold(page.Scheme, ref.Scheme) &&
		canonicalHost(page.Hostname()) == canonicalHost(ref.Hostname()) &&
		effectivePort(page) == effectivePort(ref)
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

// parsePage parses a recorded page URL; parseRef an
// iframe src. Browsers percent-decode the host before
// resolving it; Go's parser rejects escapes there, so a
// host that only parses after decoding is decoded and
// re-parsed (the decoded host must be plain host
// characters).
func parsePage(raw string) (*url.URL, error) { return parseLoose(raw) }
func parseRef(raw string) (*url.URL, error)  { return parseLoose(raw) }

func parseLoose(raw string) (*url.URL, error) {
	page, err := url.Parse(raw)
	if err == nil {
		return page, nil
	}
	if decoded, ok := decodeAuthorityHost(raw); ok {
		return url.Parse(decoded)
	}
	return page, err
}

func decodeAuthorityHost(raw string) (string, bool) {
	start := -1
	if i := strings.Index(raw, "://"); i >= 0 {
		start = i + 3
	} else if strings.HasPrefix(raw, "//") {
		start = 2
	} else {
		return "", false
	}
	rest := raw[start:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, err := url.PathUnescape(hostport)
	if err != nil || decoded == hostport {
		return "", false
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return "", false
		}
	}
	return raw[:start] + userinfo + decoded + suffix, true
}

// canonicalHost folds a host the way a browser URL parser
// does before origin comparison: case, trailing dot and
// percent-escapes folded, IP literals in canonical form,
// inet_aton IPv4 spellings (127.1, 0x7f000001) expanded
// to dotted quad. A public name is left as-is.
func canonicalHost(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if decoded, err := url.PathUnescape(host); err == nil {
		host = strings.TrimSuffix(strings.ToLower(decoded), ".")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String()
		}
		return ip.String()
	}
	if quad, ok := atonQuad(host); ok {
		return quad
	}
	return host
}

// atonValues parses inet_aton IPv4 parts with browser
// bounds on each part.
func atonValues(host string) ([]uint64, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil, false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		base, digits := 10, part
		if strings.HasPrefix(digits, "0x") {
			base, digits = 16, digits[2:]
		} else if len(digits) > 1 && digits[0] == '0' {
			base = 8
		}
		if digits == "" {
			return nil, false
		}
		n, err := strconv.ParseUint(digits, base, 64)
		if err != nil {
			return nil, false
		}
		limit := uint64(256)
		if i == len(parts)-1 {
			limit = 1 << (8 * (5 - len(parts)))
		}
		if n >= limit {
			return nil, false
		}
		values[i] = n
	}
	return values, true
}

func atonQuad(host string) (string, bool) {
	values, ok := atonValues(host)
	if !ok {
		return "", false
	}
	var addr uint32
	for i, v := range values {
		if i == len(values)-1 {
			addr |= uint32(v)
		} else {
			addr |= uint32(v) << (8 * (3 - i))
		}
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16),
		byte(addr>>8), byte(addr)).String(), true
}

// isLoopbackHost reports whether the canonical host is
// one browsers treat as a secure context: localhost and
// *.localhost, and any loopback IP.
func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}
