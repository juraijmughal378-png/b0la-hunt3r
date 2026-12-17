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
	"unicode"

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
	default:
		return fmt.Sprintf("%s %s loads media from a cross-origin host (%s) — the third party sees viewer addresses and viewing patterns; signal only: it may be the site's own CDN; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories media element shapes in served HTML responses, loud first, then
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
		lower := strings.ToLower(body)
		if !(strings.Contains(lower, "<video") || strings.Contains(lower, "<audio") ||
			strings.Contains(lower, "<source") || strings.Contains(lower, "<track")) {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		add := func(verdict string, loud bool, shape string) {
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

// scan inventories one body. add records one hit. Only
// real elements count: commented/template/quoted media
// and data-src/title lookalikes are inert, duplicate
// attributes keep the first value.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	scanTags(body, func(tag htmlTag) {
		kind := tag.name
		if kind != "video" && kind != "audio" &&
			kind != "source" && kind != "track" {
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
		effScheme, effHost := effectiveSchemeHost(src, page)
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

// effectiveSchemeHost resolves a src reference the way
// a browser does against the page: absolute and
// protocol-relative forms name their host; a special
// scheme spelled without slashes names its host only
// when it differs from the page scheme (same scheme is
// a relative path). Host is canonicalised.
func effectiveSchemeHost(src string, page *url.URL) (string, string) {
	scheme := urlSchemeOf(src)
	if scheme == "" {
		if strings.HasPrefix(src, "//") {
			if u, err := url.Parse(src); err == nil {
				return strings.ToLower(page.Scheme),
					canonicalHostname(u.Hostname())
			}
		}
		return "", ""
	}
	rest := src[len(scheme)+1:]
	if scheme != "http" && scheme != "https" {
		return scheme, ""
	}
	if strings.HasPrefix(rest, "///") {
		// Excess authority slashes collapse (WHATWG).
		rest = "//" + strings.TrimLeft(rest, "/")
	} else if !strings.HasPrefix(rest, "//") {
		if strings.EqualFold(scheme, page.Scheme) {
			return scheme, ""
		}
		rest = "//" + strings.TrimLeft(rest, "/")
	}
	u, err := url.Parse(scheme + ":" + rest)
	if err != nil {
		return scheme, ""
	}
	return scheme, canonicalHostname(u.Hostname())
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
	u, err := url.Parse(cleanURLRef(src))
	if err != nil {
		return ""
	}
	return canonicalHostname(u.Hostname())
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
