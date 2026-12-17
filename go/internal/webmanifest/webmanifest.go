// Package webmanifest inventories web app manifest shapes
// in recorded traffic: <link rel="manifest"> tags in HTML,
// and manifest JSON bodies (start_url / scope) served with
// a manifest or JSON content type.
//
// Why it matters: the manifest decides where an installed
// app launches and which URLs it claims as its own scope.
// A cross-origin start_url launches the installed app —
// with its trusted name and icon — on another origin; a
// cross-origin scope claims another origin's URLs for it;
// and an http manifest link, start_url or scope downgrades
// that trust decision to a network-writable channel, where
// anyone on path can rewrite where the app opens.
//
// Verdicts:
//   - webmanifest_http_link (loud): https page linking its
//     manifest over http.
//   - webmanifest_cross_origin_start_url (loud): manifest
//     start_url resolving to a different host.
//   - webmanifest_cross_origin_scope (loud): manifest scope
//     resolving to a different host.
//   - webmanifest_http_start_url (loud): https manifest
//     whose start_url is http.
//   - webmanifest_http_scope (loud): https manifest whose
//     scope is http.
//   - webmanifest_same_origin (quiet): same-host manifest
//     link, start_url or scope — the ordinary shape. A
//     cross-origin https manifest link is also quiet
//     inventory (shape link:cross-origin): fetching a
//     manifest cross-origin is legitimate with CORS, unlike
//     launching into one.
//
// Link/start_url/scope category shapes are recorded;
// manifest URLs, hosts, app names and icon URLs never are.
// Manifest JSON is only read when the recorded content
// type says manifest/JSON — an arbitrary JSON body with
// no start_url/scope fields records nothing. An http
// target on a loopback host is a browser secure context,
// not a downgrade. Only the first manifest link counts,
// resolved against the first <base href> when present.
// Signals, not findings: a cross-origin start_url may be a
// deliberate multi-origin app the recording cannot judge.
package webmanifest

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictHTTPLink            = "webmanifest_http_link"
	VerdictCrossOriginStartURL = "webmanifest_cross_origin_start_url"
	VerdictCrossOriginScope    = "webmanifest_cross_origin_scope"
	VerdictHTTPStartURL        = "webmanifest_http_start_url"
	VerdictHTTPScope           = "webmanifest_http_scope"
	VerdictSameOrigin          = "webmanifest_same_origin"
)

// maxBodyScan bounds the HTML/JSON scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated webmanifest signal. Shapes
// carries "start_url:cross-origin" style shapes only —
// never manifest URLs, hosts or app names.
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

// cleanLabel collapses whitespace/control/format runs so
// a label cannot inject fake Detail lines.
func cleanLabel(s string) string {
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return r <= ' ' || r == 0x7f || unicode.Is(unicode.Cf, r)
	}), " ")
}

// normalizeLabel folds an identity label to its first
// field, dropping format characters and blanking
// controls, so padded spellings aggregate together.
func normalizeLabel(label string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, label)
	if fields := strings.Fields(cleaned); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// normalizeMethod upper-cases a method and drops
// whitespace/controls anywhere in it; digits and hyphens
// survive so GET2 never merges into GET.
func normalizeMethod(method string) string {
	var b strings.Builder
	for _, r := range method {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r - ('a' - 'A'))
		case r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-':
			b.WriteRune(r)
		}
	}
	return b.String()
}

// cleanSegment strips control/format characters from a
// decoded path segment so %0A-style spellings cannot
// inject template or Detail lines.
func cleanSegment(seg string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, seg)
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	e.Template = cleanLabel(e.Template)
	e.Method = cleanLabel(e.Method)
	ids := make([]string, len(e.Identities))
	for i, id := range e.Identities {
		ids[i] = cleanLabel(id)
	}
	shapes := make([]string, len(e.Shapes))
	for i, shape := range e.Shapes {
		shapes[i] = cleanLabel(shape)
	}
	idsJoined := strings.Join(ids, ", ")
	shapesJoined := strings.Join(shapes, ", ")
	switch e.Verdict {
	case VerdictHTTPLink:
		return fmt.Sprintf("%s %s is https but links its web app manifest (%s) over http — the launch/scope trust decision travels a network-writable channel; %d hit(s), identities %s, statuses %v — signal only: confirm the manifest URL is intended; fix if confirmed: link the manifest over https same-origin",
			e.Method, e.Template, shapesJoined, e.Hits, idsJoined, e.Statuses)
	case VerdictCrossOriginStartURL:
		return fmt.Sprintf("%s %s serves a manifest (%s) whose start_url is cross-origin — the installed app launches, under its trusted name/icon, on another origin; %d hit(s), identities %s, statuses %v — signal only: it may be a deliberate multi-origin app; fix if not: keep start_url same-origin https",
			e.Method, e.Template, shapesJoined, e.Hits, idsJoined, e.Statuses)
	case VerdictCrossOriginScope:
		return fmt.Sprintf("%s %s serves a manifest (%s) whose scope is cross-origin — the installed app claims another origin's URLs as its own; %d hit(s), identities %s, statuses %v — signal only: it may be a deliberate multi-origin app; fix if not: keep scope same-origin https",
			e.Method, e.Template, shapesJoined, e.Hits, idsJoined, e.Statuses)
	case VerdictHTTPStartURL:
		return fmt.Sprintf("%s %s serves an https manifest (%s) whose start_url is http — the installed app launches over a network-writable channel; %d hit(s), identities %s, statuses %v — signal only: confirm the start_url is intended; fix if confirmed: use the https start_url",
			e.Method, e.Template, shapesJoined, e.Hits, idsJoined, e.Statuses)
	case VerdictHTTPScope:
		return fmt.Sprintf("%s %s serves an https manifest (%s) whose scope is http — claimed app URLs downgrade to a network-writable channel; %d hit(s), identities %s, statuses %v — signal only: confirm the scope is intended; fix if confirmed: use the https scope",
			e.Method, e.Template, shapesJoined, e.Hits, idsJoined, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries a same-origin web app manifest shape (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapesJoined, e.Hits, idsJoined, e.Statuses)
	}
}

// Analyze inventories manifest link and manifest JSON
// shapes in served responses, loud first, then method,
// template and verdict.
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
		if label := normalizeLabel(ex.IdentityLabel); label != "" {
			g.identities[label] = true
		}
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
		page, err := url.Parse(decodePercentHost(ex.URL))
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOfURL(page)

		// A JSON body is data, not markup: a link spelled
		// inside it is inert. Otherwise the first <base
		// href> retargets relative references and browsers
		// use the first manifest link only; later manifest
		// links are inert (wave 61).
		if !hasJSONContentType(ex) &&
			strings.Contains(asciiLower(body), "<link") {
			var tags []htmlTag
			scanTags(body, func(tag htmlTag) {
				tags = append(tags, tag)
			})
			base := page
			for _, tag := range tags {
				if tag.name != "base" {
					continue
				}
				if href, present := tag.attrs["href"]; present {
					if resolved, ok := resolveRef(page, href); ok {
						base = resolved
					}
					break // first base with href wins
				}
			}
			for _, tag := range tags {
				if tag.name != "link" ||
					!relHasManifest(tag.attrs["rel"]) {
					continue
				}
				href, present := tag.attrs["href"]
				if !present {
					continue
				}
				if strings.TrimSpace(href) != "" {
					_, cross, downgrade, ok :=
						classifyBase(page, base, href)
					if ok {
						kind := "same-origin"
						if cross {
							kind = "cross-origin"
						}
						if downgrade {
							kind = "http"
						}
						shape := "link:" + kind
						if downgrade {
							add(ex, template, VerdictHTTPLink, true, shape)
						} else {
							add(ex, template, VerdictSameOrigin, false, shape)
						}
					}
				}
				break // first manifest link wins, even unusable
			}
		}

		if hasJSONContentType(ex) {
			var fields map[string]json.RawMessage
			trimmed := strings.TrimPrefix(body, "\ufeff")
			if json.Unmarshal([]byte(trimmed), &fields) == nil {
				for _, field := range []struct {
					name         string
					crossVerdict string
					httpVerdict  string
				}{
					{"start_url", VerdictCrossOriginStartURL, VerdictHTTPStartURL},
					{"scope", VerdictCrossOriginScope, VerdictHTTPScope},
				} {
					raw, present := fields[field.name]
					if !present {
						continue
					}
					var value string
					if json.Unmarshal(raw, &value) != nil ||
						strings.TrimSpace(value) == "" {
						continue // one bad field must not blind the other
					}
					_, cross, downgrade, ok := classify(page, value)
					if !ok {
						continue
					}
					kind := "same-origin"
					if cross {
						kind = "cross-origin"
					}
					if downgrade {
						kind = "http"
					}
					shape := field.name + ":" + kind
					loud := false
					if cross {
						add(ex, template, field.crossVerdict, true, shape)
						loud = true
					}
					if downgrade {
						add(ex, template, field.httpVerdict, true, shape)
						loud = true
					}
					if !loud {
						add(ex, template, VerdictSameOrigin, false, shape)
					}
				}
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

// relHasManifest reports whether a rel attribute's token
// list contains "manifest". Tokens split on HTML ASCII
// whitespace only: an NBSP joins tokens instead of
// separating them.
func relHasManifest(rel string) bool {
	for _, tok := range strings.FieldsFunc(rel, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\f' || r == '\r'
	}) {
		if asciiLower(tok) == "manifest" {
			return true
		}
	}
	return false
}

// hasJSONContentType gates manifest-body parsing: the
// recorded content type must say manifest or JSON. Field
// presence is judged after parsing (exact keys, so a
// case-variant "Start_URL" invents nothing and a fully
// escaped key still counts), never by substring.
func hasJSONContentType(ex models.Exchange) bool {
	ct, ok := models.HeaderValue(ex.ResponseHeaders, "Content-Type")
	if !ok {
		return false
	}
	media := strings.TrimSpace(asciiLower(strings.SplitN(ct, ";", 2)[0]))
	return media == "application/manifest+json" ||
		strings.HasSuffix(media, "/json") ||
		strings.HasSuffix(media, "+json")
}

func classify(page *url.URL, ref string) (resolved *url.URL, cross, downgrade, ok bool) {
	return classifyBase(page, page, ref)
}

// classifyBase resolves ref against base (the document
// base URL for links, the manifest URL for start_url /
// scope) and judges it against page. An http target on a
// loopback host is a secure context in browsers, not a
// downgrade; a public http target still is.
func classifyBase(page, base *url.URL, ref string) (resolved *url.URL, cross, downgrade, ok bool) {
	resolved, ok = resolveRef(base, ref)
	if !ok {
		return nil, false, false, false
	}
	cross = !sameHostPort(page, resolved)
	downgrade = strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http") &&
		!isLoopbackHost(resolved.Hostname())
	return resolved, cross, downgrade, true
}

// resolveRef resolves a reference the WHATWG way against
// an http(s) base: a same-scheme spelling without an
// authority (https:host, https:/host on an https base) is
// a path on the base origin, a different special scheme
// (http:host on an https base) names that host, and any
// run of slashes before an authority (https:///host,
// ///host) is ignored.
func resolveRef(base *url.URL, ref string) (*url.URL, bool) {
	ref = cleanURLRef(ref)
	if scheme := urlSchemeOf(ref); scheme != "" {
		if scheme != "http" && scheme != "https" {
			return nil, false
		}
		rest := ref[len(scheme)+1:]
		slashes := len(rest) - len(strings.TrimLeft(rest, "/"))
		if slashes < 2 && strings.EqualFold(scheme, base.Scheme) {
			u, err := url.Parse(rest)
			if err != nil {
				return nil, false
			}
			return validResolved(base.ResolveReference(u))
		}
		return parseAuthorityURL(scheme, strings.TrimLeft(rest, "/"))
	}
	if strings.HasPrefix(ref, "//") {
		scheme := asciiLower(base.Scheme)
		if scheme != "http" && scheme != "https" {
			return nil, false
		}
		return parseAuthorityURL(scheme, strings.TrimLeft(ref, "/"))
	}
	u, err := url.Parse(ref)
	if err != nil {
		return nil, false
	}
	return validResolved(base.ResolveReference(u))
}

func parseAuthorityURL(scheme, rest string) (*url.URL, bool) {
	if rest == "" {
		return nil, false
	}
	u, err := url.Parse(decodePercentHost(scheme + "://" + rest))
	if err != nil {
		return nil, false
	}
	return validResolved(u)
}

func validResolved(u *url.URL) (*url.URL, bool) {
	scheme := asciiLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, false
	}
	if u.Hostname() == "" {
		return nil, false
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n > 65535 {
			return nil, false
		}
	}
	u.Scheme = scheme
	return u, true
}

// cleanURLRef applies WHATWG URL cleanup: leading and
// trailing C0 controls/space strip, tab/LF/CR vanish
// anywhere, and backslashes read as slashes in the
// scheme/authority/path part for special schemes.
func cleanURLRef(ref string) string {
	ref = strings.Trim(ref, "\x00\x01\x02\x03\x04\x05\x06\x07\x08"+
		"\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17"+
		"\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	ref = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(ref)
	if scheme := urlSchemeOf(ref); scheme != "" &&
		scheme != "http" && scheme != "https" {
		return ref // opaque scheme: backslashes are data
	}
	cut := len(ref)
	if i := strings.IndexAny(ref, "?#"); i >= 0 {
		cut = i
	}
	return strings.ReplaceAll(ref[:cut], `\`, "/") + ref[cut:]
}

// urlSchemeOf returns the lower-cased scheme of ref, or
// "" for a relative reference.
func urlSchemeOf(ref string) string {
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		if c == ':' && i > 0 {
			return asciiLower(ref[:i])
		}
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.')) {
			return ""
		}
	}
	return ""
}

// decodePercentHost percent-decodes the authority host
// of an absolute or protocol-relative reference the way
// browsers do; Go's parser rejects escapes there and
// would drop the reference entirely.
func decodePercentHost(raw string) string {
	i := strings.Index(raw, "//")
	if i < 0 {
		return raw
	}
	rest := raw[i+2:]
	end := len(rest)
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		end = j
	}
	authority := rest[:end]
	hostport := authority
	prefix := ""
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		prefix, hostport = authority[:at+1], authority[at+1:]
	}
	host, port := hostport, ""
	if !strings.HasPrefix(hostport, "[") {
		if c := strings.LastIndex(hostport, ":"); c >= 0 {
			host, port = hostport[:c], hostport[c:]
		}
	}
	decoded, err := url.PathUnescape(host)
	if err != nil || decoded == host {
		return raw
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return raw
		}
	}
	return raw[:i+2] + prefix + decoded + port + rest[end:]
}

// sameHostPort compares canonical hostnames and effective
// ports: a default port spelled out (leading zeros
// included) is the same origin, a non-default port is
// cross-origin, http:80 vs https:443 on one host is a
// downgrade rather than a different host, and loopback
// spellings (localhost, 127.1, [::1]) name the same local
// machine. A different port still separates them.
func sameHostPort(a, b *url.URL) bool {
	if normalizedPort(a) != normalizedPort(b) {
		return false
	}
	if isLoopbackHost(a.Hostname()) && isLoopbackHost(b.Hostname()) {
		return true
	}
	return canonicalHost(a.Hostname()) == canonicalHost(b.Hostname())
}

func normalizedPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		return ""
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return port
	}
	scheme := asciiLower(u.Scheme)
	if scheme == "https" && n == 443 || scheme == "http" && n == 80 {
		return ""
	}
	return strconv.Itoa(n)
}

// canonicalHost folds host spellings browsers treat as
// one host: case, one trailing dot, percent-encoding,
// IPv6 spelling and WHATWG IPv4 forms (127.1,
// 0x7f000001, 0177.0.0.1, 2130706433).
func canonicalHost(host string) string {
	host = asciiLower(strings.TrimSuffix(host, "."))
	if decoded, err := url.PathUnescape(host); err == nil {
		host = asciiLower(strings.TrimSuffix(decoded, "."))
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if v4, ok := parseWHATWGIPv4(host); ok {
		return v4
	}
	return host
}

// isLoopbackHost reports whether host is a loopback name
// or address (a secure context in browsers): localhost
// and its subdomains, 127/8 in any WHATWG spelling, ::1
// and IPv4-mapped loopback. Lookalikes such as
// 127.0.0.1.evil.example are not loopback.
func isLoopbackHost(host string) bool {
	host = canonicalHost(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func parseWHATWGIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 || len(parts) > 4 {
		return "", false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		n, ok := parseIPv4Part(part)
		if !ok {
			return "", false
		}
		nums[i] = n
	}
	for i := 0; i < len(nums)-1; i++ {
		if nums[i] > 255 {
			return "", false
		}
	}
	last := nums[len(nums)-1]
	if last >= uint64(1)<<(8*(5-len(nums))) {
		return "", false
	}
	var addr uint32
	for i := 0; i < len(nums)-1; i++ {
		addr |= uint32(nums[i]) << (8 * (3 - i))
	}
	addr |= uint32(last)
	return strconv.Itoa(int(addr>>24)) + "." +
		strconv.Itoa(int(addr>>16&0xff)) + "." +
		strconv.Itoa(int(addr>>8&0xff)) + "." +
		strconv.Itoa(int(addr&0xff)), true
}

func parseIPv4Part(part string) (uint64, bool) {
	base := 10
	digits := part
	switch {
	case len(part) >= 2 && (part[:2] == "0x" || part[:2] == "0X"):
		base, digits = 16, part[2:]
	case len(part) > 1 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	if digits == "" {
		return 0, true // "0x" / "0" spell zero in WHATWG parsing
	}
	n, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func attrValue(tag, name string) string {
	value := ""
	scanTags(tag, func(t htmlTag) {
		if v, ok := t.attrs[asciiLower(name)]; ok && value == "" {
			value = v
		}
	})
	return value
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(decodePercentHost(raw))
	if err != nil {
		return "/"
	}
	return templateOfURL(u)
}

func templateOfURL(u *url.URL) string {
	if u.Path == "" {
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
		seg = cleanSegment(seg)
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
