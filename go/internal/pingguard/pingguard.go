// Package pingguard inventories hyperlink auditing
// (<a ping="…"> / <area ping="…">) shapes in recorded
// HTML.
//
// Why it matters: a ping attribute makes the browser
// POST to the listed URLs when the link is clicked —
// invisible to the user, not shown in the status bar,
// and not covered by the link's visible destination.
// Cross-origin pings are a tracking shape; an http ping
// target from an https page leaks the click (and the
// Ping-From / Ping-To headers) in cleartext and is
// mixed content; a non-http(s) ping scheme is never
// legitimate auditing. A same-origin https ping is the
// inventoried, expected shape.
//
// Verdicts:
//   - pingguard_ping_downgrade (loud): https page, http
//     ping target.
//   - pingguard_ping_bad_scheme (loud): ping target with
//     a scheme other than http/https (javascript:, data:,
//     file:, …).
//   - pingguard_cross_origin_ping (quiet): ping target
//     on another origin — tracking shape, inventoried.
//   - pingguard_multi_target_ping (quiet): one link
//     pings two or more distinct origins.
//   - pingguard_same_origin_ping (quiet): same-origin
//     (or relative) ping target — the expected shape.
//
// Only target relation classes are recorded — never ping
// URLs or hosts. Signals, not findings: first-party
// analytics may ping cross-origin deliberately.
package pingguard

import (
	"fmt"
	"html"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

const (
	VerdictPingDowngrade   = "pingguard_ping_downgrade"
	VerdictPingBadScheme   = "pingguard_ping_bad_scheme"
	VerdictCrossOriginPing = "pingguard_cross_origin_ping"
	VerdictMultiTargetPing = "pingguard_multi_target_ping"
	VerdictSameOriginPing  = "pingguard_same_origin_ping"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated pingguard signal. Shapes
// carries target relation classes only — never URLs.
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
	case VerdictPingDowngrade:
		return fmt.Sprintf("%s %s carries a link whose ping target downgrades https to http (%s) — the click leaks in cleartext; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: ping https targets only, or drop the attribute",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictPingBadScheme:
		return fmt.Sprintf("%s %s carries a link with a non-http(s) ping target (%s) — never legitimate hyperlink auditing; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: remove the ping attribute",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginPing:
		return fmt.Sprintf("%s %s carries a link that pings a cross-origin target on click (%s) — invisible tracking shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictMultiTargetPing:
		return fmt.Sprintf("%s %s carries a link that pings multiple distinct origins on click (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries a same-origin ping target (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories ping attribute shapes in served
// HTML responses, loud first, then method, template and
// verdict. Hits counts ping targets (multi-target counts
// links).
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
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !strings.Contains(lowerASCII(body), "ping") {
			continue
		}
		page, err := parsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		links, baseHref, hasBase := linkAttrs(body)
		base := documentBase(page, baseHref, hasBase)
		for _, attrs := range links {
			ping, ok := attrs["ping"]
			if !ok {
				continue
			}
			targets := asciiFields(ping)
			origins := map[string]bool{}
			for _, raw := range targets {
				verdict, loud, shape, origin := classifyTargetWithBase(page, base, raw)
				if origin != "" {
					origins[origin] = true
				}
				if verdict != "" {
					add(ex, template, verdict, loud, shape)
				}
			}
			if len(origins) >= 2 {
				add(ex, template, VerdictMultiTargetPing, false,
					fmt.Sprintf("origins=%d", len(origins)))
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

// classifyTarget judges one ping target against the page
// origin. origin is the target's scheme://host for
// multi-target counting (never recorded); "" for bad
// schemes and unparseable targets.
func classifyTarget(page *url.URL, raw string) (verdict string, loud bool, shape, origin string) {
	return classifyTargetWithBase(page, page, raw)
}

// documentBase is the document base URL a browser
// resolves relative ping targets against: the first
// <base href> in tree order, itself resolved against the
// page URL. A missing, unparseable, data: or javascript:
// base falls back to the page URL (2026-12-29).
func documentBase(page *url.URL, href string, present bool) *url.URL {
	if !present {
		return page
	}
	ref, err := parsePage(normalizeRef(href))
	if err != nil || strings.EqualFold(ref.Scheme, "data") ||
		strings.EqualFold(ref.Scheme, "javascript") {
		return page
	}
	return page.ResolveReference(ref)
}

func classifyTargetWithBase(page, base *url.URL, raw string) (verdict string, loud bool, shape, origin string) {
	ref, err := parsePage(normalizeRef(raw))
	if err != nil {
		return VerdictPingBadScheme, true, "target:unparseable", ""
	}
	if ref.Scheme != "" && ref.Scheme != "http" && ref.Scheme != "https" {
		return VerdictPingBadScheme, true, "target:bad-scheme", ""
	}
	resolved := base.ResolveReference(ref)
	if resolved.Scheme != "" && resolved.Scheme != "http" &&
		resolved.Scheme != "https" {
		// A relative or protocol-relative target inherits
		// a non-http(s) base scheme (ftp:, file:, …).
		return VerdictPingBadScheme, true, "target:bad-scheme", ""
	}
	// Normalised origin for multi-target counting: host
	// case and default ports do not make a new origin.
	origin = strings.ToLower(resolved.Scheme) + "://" +
		canonicalHost(resolved.Hostname())
	if port := normalizedPort(resolved); port != "" {
		origin += ":" + port
	}
	sameOrigin := sameOriginURL(page, resolved)
	switch {
	case strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http") &&
		!isLoopbackHost(resolved.Hostname()):
		// An http ping to a loopback target stays on the
		// machine (potentially trustworthy), so it is
		// cross-origin inventory, not a cleartext leak.
		return VerdictPingDowngrade, true, "target:http-downgrade", origin
	case sameOrigin:
		return VerdictSameOriginPing, false, "target:same-origin", origin
	default:
		return VerdictCrossOriginPing, false, "target:cross-origin", origin
	}
}

// asciiFields splits on HTML ASCII whitespace only; NBSP
// and other unicode spaces do not separate ping targets.
func asciiFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\f' || r == '\r'
	})
}

// parseAttrs tokenises a tag's attribute text: exact
// names (lower-cased, first duplicate wins), quoted
// values consumed whole so a lookalike inside a title
// value is inert, and an attribute glued to the
// previous quoted value (href="/x"ping="…") still
// parsed, as browsers parse it (lane AP 2026-12-29;
// the old regex required whitespace before a name).
// Presence of a bare attribute is recorded with an
// empty value.
func parseAttrs(tag string) map[string]string {
	attrs := map[string]string{}
	for i := 0; i < len(tag); {
		for i < len(tag) && (isHTMLSpace(tag[i]) || tag[i] == '/') {
			i++
		}
		if i >= len(tag) || tag[i] == '>' {
			break
		}
		start := i
		for i < len(tag) && !isHTMLSpace(tag[i]) &&
			tag[i] != '=' && tag[i] != '/' && tag[i] != '>' {
			i++
		}
		name := lowerASCII(tag[start:i])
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
				attrs[name] = decodeAttrValue(value)
			}
		}
	}
	return attrs
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

// decodeAttrValue entity-decodes an attribute value as
// browsers do: numeric references decode with or
// without a semicolon, but a legacy named reference
// without a semicolon followed by = or an alphanumeric
// is literal text in an attribute (the historical
// exception), so &copy=2 and &notit; keep their
// spelling while &copy; decodes. html.UnescapeString
// has no attribute context, so literal spellings are
// protected before it runs (lane AP 2026-12-29).
func decodeAttrValue(v string) string {
	if !strings.Contains(v, "&") {
		return v
	}
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); {
		if v[i] != '&' {
			b.WriteByte(v[i])
			i++
			continue
		}
		j := i + 1
		for j < len(v) && isASCIIAlnum(v[j]) {
			j++
		}
		run := v[i+1 : j]
		protect := false
		if run != "" && !(j < len(v) && v[j] == ';' && knownEntity(run)) {
			for p := min(len(run), 10); p >= 2; p-- {
				if !legacyEntity(run[:p]) {
					continue
				}
				protect = p < len(run) || j < len(v) && v[j] == '='
				break
			}
		}
		if protect {
			b.WriteString("&amp;")
			b.WriteString(run)
			i = j
			continue
		}
		b.WriteByte('&')
		i++
	}
	return html.UnescapeString(b.String())
}

// knownEntity reports whether &name; is a named
// character reference; legacyEntity whether &name
// decodes without a semicolon.
func knownEntity(name string) bool {
	s := "&" + name + ";"
	out := html.UnescapeString(s)
	return out != s && len([]rune(out)) == 1
}

func legacyEntity(name string) bool {
	// Exactness matters: &copyx! decodes its copy
	// prefix, but copyx is not itself a legacy name.
	s := "&" + name + "!"
	out := html.UnescapeString(s)
	return out != s && len([]rune(out)) == 2
}

// linkAttrs returns the attribute maps of live <a> and
// <area> opening tags, plus the href of the first live
// <base> element that carries one (the document base).
// Markup quoted inside comments,
// script/style/textarea/title/template/noscript and
// other raw-text or inert containers, or inside another
// tag's quoted attribute value, is not a served link and
// never inventories.
func linkAttrs(body string) (out []map[string]string, baseHref string, hasBase bool) {
	lower := lowerASCII(body)
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			break
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			rest := body[i+4:]
			// Abrupt comment closes (<!--> and <!--->)
			// and the incorrect --!> close end the
			// comment where browsers end it; markup
			// after one is live (2026-12-29).
			switch {
			case strings.HasPrefix(rest, ">"):
				i += 5
				continue
			case strings.HasPrefix(rest, "->"):
				i += 6
				continue
			}
			end, closeLen := -1, 0
			if j := strings.Index(rest, "-->"); j >= 0 {
				end, closeLen = j, 3
			}
			if j := strings.Index(rest, "--!>"); j >= 0 &&
				(end < 0 || j < end) {
				end, closeLen = j, 4
			}
			if end < 0 {
				break
			}
			i += 4 + end + closeLen
			continue
		}
		// Bogus comments (<! …>, <? …>, <![CDATA[ … ]]>
		// in HTML content, </ followed by a non-letter)
		// end at the first >; a link spelled inside one
		// is comment text (lane AP 2026-12-29).
		if i+1 < len(body) && (body[i+1] == '!' || body[i+1] == '?' ||
			body[i+1] == '/' && i+2 < len(body) &&
				!isASCIIAlpha(body[i+2]) && body[i+2] != '>') {
			end := strings.IndexByte(body[i:], '>')
			if end < 0 {
				break
			}
			i += end + 1
			continue
		}
		k := i + 1
		isClose := false
		if k < len(body) && body[k] == '/' {
			isClose = true
			k++
		}
		start := k
		if k >= len(body) || !isASCIIAlpha(body[k]) {
			i++ // tag open needs an ASCII letter
			continue
		}
		k = scanTagName(body, k)
		name := lower[start:k]
		end := tagEnd(body, k)
		if end >= len(body) {
			break
		}
		attrs := parseAttrs(body[k:end])
		i = end + 1
		if isClose {
			continue
		}
		if name == "a" || name == "area" {
			out = append(out, attrs)
			continue
		}
		if name == "base" && !hasBase {
			if href, ok := attrs["href"]; ok {
				baseHref, hasBase = href, true
			}
			continue
		}
		if name == "plaintext" {
			break
		}
		if inertContainers[name] || name == "script" {
			i = skipInertContent(body, lower, i, name)
		}
	}
	return out, baseHref, hasBase
}

var inertContainers = map[string]bool{
	"textarea": true, "title": true, "style": true,
	"template": true, "noscript": true, "xmp": true,
	"iframe": true, "noembed": true, "noframes": true,
}

// skipInertContent returns the index just past the close
// tag matching the container opened before from, counting
// nested templates and skipping nested raw-text elements
// whole so a quoted close tag cannot end it early.
func skipInertContent(body, lower string, from int, name string) int {
	if name != "template" {
		close := elementClose(lower, from, name)
		if name == "script" {
			close = scriptClose(lower, from)
		}
		if close < 0 {
			return len(body)
		}
		gt := strings.IndexByte(body[close:], '>')
		if gt < 0 {
			return len(body)
		}
		return close + gt + 1
	}
	depth := 1
	for i := from; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			return len(body)
		}
		i += j
		k := i + 1
		closing := false
		if k < len(body) && body[k] == '/' {
			closing = true
			k++
		}
		start := k
		if k >= len(body) || !isASCIIAlpha(body[k]) {
			i++ // tag open needs an ASCII letter
			continue
		}
		k = scanTagName(body, k)
		tag := lower[start:k]
		end := tagEnd(body, k)
		if end >= len(body) {
			return len(body)
		}
		i = end + 1
		switch {
		case tag == "template" && !closing:
			depth++
		case tag == "template" && closing:
			depth--
			if depth == 0 {
				return i
			}
		case !closing && (inertContainers[tag] || tag == "script"):
			i = skipInertContent(body, lower, i, tag)
		}
	}
	return len(body)
}

// scriptClose finds the index of the real </script
// close tag at or after from, honouring the script-data
// escaped states: <!-- enters the escaped state, a
// nested <script> the double-escaped state where
// </script> only exits the double escape, and -->
// returns to plain script data (lane AP 2026-12-29).
func scriptClose(lower string, from int) int {
	const (
		plain = iota
		escaped
		doubleEscaped
	)
	state := plain
	for i := from; i < len(lower); {
		next, needle := -1, ""
		for _, n := range []string{"<!--", "<script", "</script", "-->"} {
			if j := strings.Index(lower[i:], n); j >= 0 &&
				(next < 0 || i+j < next) {
				next, needle = i+j, n
			}
		}
		if next < 0 {
			return -1
		}
		after := next + len(needle)
		delimited := after >= len(lower) ||
			strings.ContainsRune(" \t\n\f\r/>", rune(lower[after]))
		switch needle {
		case "<!--":
			if state == plain {
				state = escaped
			}
		case "<script":
			if state == escaped && delimited {
				state = doubleEscaped
			}
		case "</script":
			if delimited {
				if state == doubleEscaped {
					state = escaped
				} else {
					return next
				}
			}
		case "-->":
			state = plain
		}
		i = after
	}
	return -1
}

func elementClose(lower string, from int, name string) int {
	needle := "</" + name
	for {
		i := strings.Index(lower[from:], needle)
		if i < 0 {
			return -1
		}
		i += from
		after := i + len(needle)
		if after >= len(lower) || strings.ContainsRune(" \t\n\f\r/>", rune(lower[after])) {
			return i
		}
		from = after
	}
}

func isASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// normalizeRef applies the URL cleanups browsers perform
// before parsing: tab/LF/CR removed everywhere, leading
// and trailing C0 controls/space trimmed, and backslashes
// read as slashes in special-scheme and protocol-relative
// references (https:\\host, \\host).
func normalizeRef(ref string) string {
	ref = wsStripReplacer.Replace(ref)
	ref = strings.Trim(ref, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	lower := strings.ToLower(ref)
	special := false
	for _, scheme := range []string{"https", "http", "wss", "ws", "ftp", "file"} {
		if !strings.HasPrefix(lower, scheme+":") {
			continue
		}
		special = true
		if scheme != "file" {
			// Browsers read a special-scheme URL with
			// missing or extra slashes as scheme://host:
			// https:host/path, https:/host/path and
			// https:///host/path are one URL (2026-12-29).
			rest := strings.TrimLeft(ref[len(scheme)+1:], "/\\")
			if rest != "" && rest[0] != '?' && rest[0] != '#' {
				ref = ref[:len(scheme)+1] + "//" + rest
			}
		}
		break
	}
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

// sameOriginURL reports whether two URLs share scheme and
// host once default ports (https :443, http :80, leading
// zeros included) are folded away.
func sameOriginURL(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		canonicalHost(a.Hostname()) == canonicalHost(b.Hostname()) &&
		normalizedPort(a) == normalizedPort(b)
}

func normalizedPort(u *url.URL) string {
	port := strings.TrimLeft(u.Port(), "0")
	if u.Port() != "" && port == "" {
		port = "0"
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if port == "" || port == "443" {
			return ""
		}
	case "http":
		if port == "" || port == "80" {
			return ""
		}
	}
	return port
}

// parsePage parses a recorded URL. Browsers percent-decode
// the host before resolving it; Go's parser rejects escapes
// there, so a host that only parses after decoding is
// decoded and re-parsed (plain host characters only).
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

// foldHost maps fullwidth ASCII and ideographic /
// fullwidth dots to ASCII, as browser host parsing
// (UTS-46) does before resolving.
func foldHost(host string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '\uff01' && r <= '\uff5e':
			return r - 0xfee0
		case r == '\u3002' || r == '\uff61':
			return '.'
		}
		return r
	}, host)
}

// canonicalHost folds a hostname to the form browsers
// compare origins by: case and fullwidth/ideographic
// spellings fold, and IP literals (including inet_aton
// spellings like 2130706433 or 127.1) canonicalise to
// dotted / compressed form.
func canonicalHost(host string) string {
	host = strings.ToLower(foldHost(host))
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if ip, ok := atonIP(host); ok {
		return ip.String()
	}
	return host
}

// atonIP parses inet_aton IPv4 spellings with browser
// bounds on each part.
func atonIP(host string) (net.IP, bool) {
	parts := strings.Split(host, ".")
	// WHATWG IPv4 parsing drops a single trailing empty
	// part: 127.0.0.1. is 127.0.0.1 (lane BX 2026-12-30).
	if len(parts) > 1 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) > 4 {
		return nil, false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		base := 10
		text := part
		if strings.HasPrefix(text, "0x") {
			base, text = 16, text[2:]
		} else if len(text) > 1 && text[0] == '0' {
			base = 8
		}
		if text == "" {
			return nil, false
		}
		n, err := strconv.ParseUint(text, base, 64)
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
	var addr uint32
	if len(parts) == 1 {
		addr = uint32(values[0])
	} else {
		addr = uint32(values[0]) << 24
		for i := 1; i < len(parts)-1; i++ {
			addr |= uint32(values[i]) << (8 * (3 - i))
		}
		addr |= uint32(values[len(parts)-1])
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr)), true
}

// isLoopbackHost reports whether the host is potentially
// trustworthy loopback: localhost and *.localhost
// (trailing dot included), any loopback IP, and
// inet_aton spellings of 127/8.
func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(foldHost(host)), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	ip, ok := atonIP(host)
	return ok && ip.IsLoopback()
}

// normalizeLabel folds an identity label so padded or
// unicode-spaced spellings aggregate together and a
// label cannot inject lines into a rendered detail.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, label)
	return strings.Join(strings.Fields(label), " ")
}

// normalizeMethod upper-cases a method and drops every
// whitespace/control/format character inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) ||
			unicode.Is(unicode.Cf, r) {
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

// tagEnd returns the index of the > ending a tag whose
// attribute text starts at k, following the HTML
// attribute states: only a quote in before-value
// position opens a quoted value, so a quote inside an
// unquoted value (title=it's) or an attribute name is
// data and cannot swallow the rest of the tag (lane BH
// 2026-12-29).
func tagEnd(body string, k int) int {
	for i := k; i < len(body); {
		// Before attribute name.
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		if i >= len(body) {
			break
		}
		if body[i] == '>' {
			return i
		}
		if body[i] == '/' {
			if i+1 < len(body) && body[i+1] == '>' {
				return i + 1
			}
			i++ // stray slash: reconsume before a name
			continue
		}
		// Attribute name; a leading = is part of it.
		if body[i] == '=' {
			i++
		}
		for i < len(body) && !isHTMLSpace(body[i]) &&
			body[i] != '/' && body[i] != '>' && body[i] != '=' {
			i++
		}
		// After attribute name.
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		if i >= len(body) || body[i] != '=' {
			continue
		}
		i++
		// Before attribute value.
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		if i >= len(body) {
			break
		}
		if body[i] == '>' {
			return i // missing value
		}
		if body[i] == '"' || body[i] == '\'' {
			q := body[i]
			i++
			for i < len(body) && body[i] != q {
				i++
			}
			if i < len(body) {
				i++
			}
			continue
		}
		// Unquoted value: quotes, = and / are data.
		for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '>' {
			i++
		}
	}
	return len(body)
}

// lowerASCII folds A-Z only, preserving byte length:
// HTML tag/attribute names fold ASCII case only, and
// strings.ToLower would rewrite a Kelvin sign (3 bytes)
// to k (1 byte) or invalid UTF-8 to U+FFFD, shifting
// every later index into the lowered copy (lane BH
// 2026-12-29).
func lowerASCII(s string) string {
	b := []byte(s)
	changed := false
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
			changed = true
		}
	}
	if !changed {
		return s
	}
	return string(b)
}

func isASCIIAlpha(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// scanTagName consumes a tag name at k: the caller has
// checked an ASCII letter first, and the name then runs
// until HTML whitespace, / or > — script.foo and a_foo
// are unknown elements, not script/a (lane BH).
func scanTagName(body string, k int) int {
	for k < len(body) && !isHTMLSpace(body[k]) &&
		body[k] != '/' && body[k] != '>' {
		k++
	}
	return k
}
