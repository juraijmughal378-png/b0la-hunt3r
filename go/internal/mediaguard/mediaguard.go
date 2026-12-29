// Package mediaguard inventories video/audio element
// shapes in recorded HTML: autoplay with sound, media
// sources loaded over plain http on an https page,
// cross-origin media sources, and subtitle/caption
// tracks loaded over http.
//
// Why it matters: an http media source on an https page
// is mixed content a network attacker can swap, track
// or fingerprint from; a caption track over http can be
// rewritten in transit and is rendered as trusted text
// inside the player; cross-origin media hands a third
// party the viewer's address and viewing pattern; and
// autoplay without muted is the shape browsers block
// and users experience as a hostile page. All four are
// visible in the recorded markup, no browser needed.
//
// Verdicts:
//   - mediaguard_http_media_source (loud): https page
//     whose video/audio/source src is http://.
//   - mediaguard_http_track (loud): track src is
//     http:// on any page — captions are trusted text.
//   - mediaguard_autoplay_with_sound (quiet): video or
//     audio with autoplay and no muted attribute.
//   - mediaguard_cross_origin_media (quiet): absolute
//     or protocol-relative media src on another host.
//
// Element kind and shape categories are recorded; src
// values and hosts never are. Signals, not findings:
// the http source may redirect to https, and the
// cross-origin host may be the site's own CDN.
package mediaguard

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictHTTPMediaSource   = "mediaguard_http_media_source"
	VerdictHTTPTrack         = "mediaguard_http_track"
	VerdictAutoplayWithSound = "mediaguard_autoplay_with_sound"
	VerdictCrossOriginMedia  = "mediaguard_cross_origin_media"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated mediaguard signal. Shapes carries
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
	e = reviewCleanEntry(e)
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictHTTPMediaSource:
		return fmt.Sprintf("%s %s loads a media source over plain http on an https page (%s) — mixed content a network attacker can swap or track; signal only: the source may redirect to https; fix if confirmed: serve media over https and add upgrade-insecure-requests; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictHTTPTrack:
		return fmt.Sprintf("%s %s loads a caption/subtitle track over plain http (%s) — track text is rendered as trusted content and can be rewritten in transit; signal only: the track may redirect to https; fix if confirmed: serve tracks over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictAutoplayWithSound:
		return fmt.Sprintf("%s %s carries a media element (%s) with autoplay and no muted attribute — autoplay with sound is blocked by browsers and hostile to users; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginMedia:
		return fmt.Sprintf("%s %s loads media from a cross-origin host (%s) — the third party sees viewer addresses and viewing patterns; signal only: it may be the site's own CDN; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries an unjudged mediaguard verdict (%s) — no media shape is claimed for it; signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories media element shapes in served HTML responses, loud first, then
// method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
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
		lower := strings.ToLower(body)
		if !(strings.Contains(lower, "<video") || strings.Contains(lower, "<audio") ||
			strings.Contains(lower, "<source") || strings.Contains(lower, "<track") ||
			strings.Contains(lower, "srcdoc")) {
			continue
		}
		page, err := reviewParsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		add := func(verdict string, loud bool, shape string) {
			method := normalizeMethod(ex.Method)
			key := strings.Join([]string{reviewOriginKey(ex.URL), method, template, verdict}, "\x00")
			g, ok := groups[key]
			if !ok {
				g = &agg{
					entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
					origin:     reviewOriginKey(ex.URL),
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
		scan(body, page, add)
	}

	type ranked struct {
		entry  Entry
		origin string
	}
	rankedOut := make([]ranked, 0, len(groups))
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		rankedOut = append(rankedOut, ranked{g.entry, g.origin})
	}
	sort.Slice(rankedOut, func(i, j int) bool {
		a, b := rankedOut[i], rankedOut[j]
		if a.entry.Loud != b.entry.Loud {
			return a.entry.Loud
		}
		if a.entry.Method != b.entry.Method {
			return a.entry.Method < b.entry.Method
		}
		if a.entry.Template != b.entry.Template {
			return a.entry.Template < b.entry.Template
		}
		if a.entry.Verdict != b.entry.Verdict {
			return a.entry.Verdict < b.entry.Verdict
		}
		return a.origin < b.origin
	})
	out := make([]Entry, 0, len(rankedOut))
	for _, r := range rankedOut {
		out = append(out, r.entry)
	}
	return out
}

// scan inventories one body. add records one hit. Only
// real elements count: commented/template/noscript/
// quoted media and data-src/title lookalikes are inert,
// duplicate attributes keep the first value. The first
// <base href> re-targets relative and protocol-relative
// sources after it, as a browser resolves them.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	scanDepth(body, page, add, 0)
}

// scanDepth inventories one document; an iframe srcdoc
// is a nested document whose media loads like top-level
// media (2026-12-29 second pass, named frames), so it
// is scanned recursively to a bounded depth. Template,
// comment and foreign-content srcdoc never reaches the
// tag callback, and an external iframe src is a separate
// recording, not this body.
func scanDepth(body string, page *url.URL, add func(verdict string, loud bool, shape string), depth int) {
	base := page
	baseSet := false
	scanTags(body, func(tag htmlTag) {
		if tag.name == "iframe" && depth < 16 {
			if srcdoc, ok := tag.attrs["srcdoc"]; ok && srcdoc != "" {
				scanDepth(srcdoc, page, add, depth+1)
			}
			return
		}
		if tag.name == "base" {
			if href, ok := tag.attrs["href"]; ok && !baseSet {
				baseSet = true
				if resolved := resolveBaseHref(href, page); resolved != nil {
					base = resolved
				}
			}
			return
		}
		kind := tag.name
		if kind != "video" && kind != "audio" &&
			kind != "source" && kind != "track" {
			return
		}
		// Resource selection: a media element with a src
		// attribute never consults its source children.
		if kind == "source" && tag.mediaHasSrc {
			return
		}
		_, autoplay := tag.attrs["autoplay"]
		_, muted := tag.attrs["muted"]
		if (kind == "video" || kind == "audio") && autoplay && !muted {
			add(VerdictAutoplayWithSound, false, kind+":autoplay-unmuted")
		}
		src, ok := tag.attrs["src"]
		if !ok || strings.TrimSpace(src) == "" {
			return
		}
		src = cleanURLRef(src)
		// WHATWG special-scheme spellings (http:host,
		// http:/host, http:///host) name that host over
		// http; a same-scheme spelling on the page is a
		// relative path. Loopback http is a secure
		// context, not mixed content.
		effScheme, effHost := effectiveSchemeHost(src, base, page)
		isHTTP := effScheme == "http" && effHost != "" &&
			!isLoopbackHost(effHost)
		if kind == "track" {
			if isHTTP {
				add(VerdictHTTPTrack, true, "track:http-source")
			}
			return
		}
		if isHTTP && strings.EqualFold(page.Scheme, "https") {
			add(VerdictHTTPMediaSource, true, kind+":http-source")
		}
		if host := effHost; host != "" &&
			canonicalHostname(host) != canonicalHostname(page.Hostname()) {
			add(VerdictCrossOriginMedia, false, kind+":cross-origin")
		}
	})
}

// resolveBaseHref resolves a <base href> against the
// page for scheme/host classification: an absolute or
// protocol-relative http(s) href names its scheme/host,
// a relative href keeps the page's, and any other scheme
// is not a usable base (nil: keep the page).
func resolveBaseHref(href string, page *url.URL) *url.URL {
	href = cleanURLRef(href)
	if scheme := urlSchemeOf(href); scheme != "" &&
		scheme != "http" && scheme != "https" {
		return nil
	}
	scheme, host := effectiveSchemeHost(href, page, page)
	if host == "" {
		return page
	}
	return &url.URL{Scheme: scheme, Host: host}
}

// effectiveSchemeHost resolves a src reference the way
// a browser does against the document base (the page,
// or a <base href> that re-targeted it): absolute and
// protocol-relative forms name their host (the latter
// inheriting the base scheme); a special scheme spelled
// without slashes names its host only when it differs
// from the base scheme (same scheme is a relative path);
// a plain relative reference names the base scheme/host
// only when the base differs from the page, so an
// ordinary same-origin relative src stays unflagged.
// Host is canonicalised; a percent-encoded host is the
// host a browser resolves after decoding.
func effectiveSchemeHost(src string, base, page *url.URL) (string, string) {
	relative := func() (string, string) {
		if strings.HasPrefix(src, "#") || strings.HasPrefix(src, "?") {
			return "", ""
		}
		if strings.EqualFold(base.Scheme, page.Scheme) &&
			canonicalHostname(base.Hostname()) ==
				canonicalHostname(page.Hostname()) {
			return "", ""
		}
		return strings.ToLower(base.Scheme),
			canonicalHostname(base.Hostname())
	}
	scheme := urlSchemeOf(src)
	if scheme == "" {
		if strings.HasPrefix(src, "//") {
			if u, err := parseHostURL(
				strings.ToLower(base.Scheme) + ":" + src); err == nil {
				return strings.ToLower(base.Scheme),
					canonicalHostname(u.Hostname())
			}
			return strings.ToLower(base.Scheme), ""
		}
		return relative()
	}
	rest := src[len(scheme)+1:]
	if scheme != "http" && scheme != "https" {
		return scheme, ""
	}
	if strings.HasPrefix(rest, "///") {
		// Excess authority slashes collapse (WHATWG).
		rest = "//" + strings.TrimLeft(rest, "/")
	} else if !strings.HasPrefix(rest, "//") {
		if strings.EqualFold(scheme, base.Scheme) {
			if effScheme, effHost := relative(); effHost != "" {
				return effScheme, effHost
			}
			return scheme, ""
		}
		rest = "//" + strings.TrimLeft(rest, "/")
	}
	u, err := parseHostURL(scheme + ":" + rest)
	if err != nil {
		return scheme, ""
	}
	return scheme, canonicalHostname(u.Hostname())
}

// parseHostURL parses a src URL, falling back to the
// percent-decoded host a browser resolves when Go's
// parser rejects escapes in the host.
func parseHostURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err == nil {
		return u, nil
	}
	return reviewParsePage(raw)
}

// isLoopbackHost reports whether a canonical host is a
// loopback secure context: localhost and subdomains,
// 127/8 in any WHATWG spelling, ::1.
func isLoopbackHost(host string) bool {
	host = canonicalHostname(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// normalizeLabel folds an identity label for aggregation.
func normalizeLabel(label string) string {
	return reviewLabel(label)
}

// normalizeMethod upper-cases a method and drops all
// whitespace/control characters inside it.
func normalizeMethod(method string) string {
	return reviewMethod(method)
}

// srcValue returns the src attribute value (double,
// single or unquoted) and whether it was present. The
// value is used for classification only, never recorded.
func srcValue(attrs string) (string, bool) {
	v, ok := tagAttrs(attrs)["src"]
	return v, ok
}

// tagAttrs parses a bare attribute list (or a whole tag)
// into the exact attribute map: first duplicate wins,
// values entity-decoded, lookalikes inside quoted values
// inert.
func tagAttrs(tag string) map[string]string {
	i := 0
	if strings.HasPrefix(tag, "<") {
		i = 1
		for i < len(tag) && (isASCIIAlnum(tag[i]) || tag[i] == '-') {
			i++
		}
	}
	attrs, _ := parseTagAttrs(tag+">", i)
	if attrs == nil {
		return map[string]string{}
	}
	return attrs
}

// srcHost returns the canonical host of an absolute or
// protocol-relative src, or "" for relative, data: and
// blob: sources. Classification only, never recorded.
func srcHost(src string) string {
	src = cleanURLRef(src)
	if strings.HasPrefix(src, "//") {
		src = "https:" + src
	}
	u, err := parseHostURL(src)
	if err != nil {
		return ""
	}
	return canonicalHostname(u.Hostname())
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := reviewParsePage(raw)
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
			parts = append(parts, reviewSegment(seg))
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
