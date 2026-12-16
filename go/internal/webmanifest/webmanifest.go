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
// type says manifest/JSON and the body carries start_url
// or scope — an arbitrary JSON body is not a manifest.
// Signals, not findings: a cross-origin start_url may be a
// deliberate multi-origin app the recording cannot judge.
package webmanifest

import (
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"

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

// Detail renders the human sentence for the entry.
func foldControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func (e Entry) Detail() string {
	e.Template = foldControls(e.Template)
	e.Method = foldControls(e.Method)
	for i := range e.Identities {
		e.Identities[i] = foldControls(e.Identities[i])
	}
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictHTTPLink:
		return fmt.Sprintf("%s %s is https but links its web app manifest (%s) over http — the launch/scope trust decision travels a network-writable channel; %d hit(s), identities %s, statuses %v — signal only: confirm the manifest URL is intended; fix if confirmed: link the manifest over https same-origin",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginStartURL:
		return fmt.Sprintf("%s %s serves a manifest (%s) whose start_url is cross-origin — the installed app launches, under its trusted name/icon, on another origin; %d hit(s), identities %s, statuses %v — signal only: it may be a deliberate multi-origin app; fix if not: keep start_url same-origin https",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginScope:
		return fmt.Sprintf("%s %s serves a manifest (%s) whose scope is cross-origin — the installed app claims another origin's URLs as its own; %d hit(s), identities %s, statuses %v — signal only: it may be a deliberate multi-origin app; fix if not: keep scope same-origin https",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictHTTPStartURL:
		return fmt.Sprintf("%s %s serves an https manifest (%s) whose start_url is http — the installed app launches over a network-writable channel; %d hit(s), identities %s, statuses %v — signal only: confirm the start_url is intended; fix if confirmed: use the https start_url",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictHTTPScope:
		return fmt.Sprintf("%s %s serves an https manifest (%s) whose scope is http — claimed app URLs downgrade to a network-writable channel; %d hit(s), identities %s, statuses %v — signal only: confirm the scope is intended; fix if confirmed: use the https scope",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries a same-origin web app manifest shape (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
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
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		if strings.Contains(strings.ToLower(body), "<link") {
			scanTags(body, func(tag htmlTag) {
				if tag.name != "link" || !relHasManifest(tag.attrs["rel"]) {
					return
				}
				href := strings.TrimSpace(tag.attrs["href"])
				if href == "" {
					return
				}
				_, cross, downgrade, ok := classify(page, href)
				if !ok {
					return
				}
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
			})
		}

		if isManifestJSON(ex, body) {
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
// list contains "manifest".
func relHasManifest(rel string) bool {
	for _, tok := range strings.Fields(strings.ToLower(rel)) {
		if tok == "manifest" {
			return true
		}
	}
	return false
}

// isManifestJSON gates manifest-body parsing: the recorded
// content type must say manifest or JSON, and the body
// must actually carry a start_url or scope key.
func isManifestJSON(ex models.Exchange, body string) bool {
	ct, ok := models.HeaderValue(ex.ResponseHeaders, "Content-Type")
	if !ok {
		return false
	}
	media := strings.TrimSpace(strings.ToLower(strings.SplitN(ct, ";", 2)[0]))
	if media != "application/manifest+json" &&
		!strings.HasSuffix(media, "/json") &&
		!strings.HasSuffix(media, "+json") {
		return false
	}
	// Key presence is judged after parsing, so an escaped
	// "start\u005furl" key still counts.
	return strings.Contains(body, "start") || strings.Contains(body, "scope")
}

func classify(page *url.URL, ref string) (resolved *url.URL, cross, downgrade, ok bool) {
	// Browser URL cleanup: tab/LF/CR vanish; backslashes are
	// slashes against a special-scheme base (\\evil, https:\\evil).
	ref = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(strings.TrimSpace(ref))
	ref = strings.ReplaceAll(ref, "\\", "/")
	u, err := url.Parse(ref)
	if err != nil {
		return nil, false, false, false
	}
	resolved = page.ResolveReference(u)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return nil, false, false, false
	}
	if resolved.Host == "" {
		return nil, false, false, false
	}
	cross = !sameHostPort(page, resolved)
	downgrade = strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http")
	return resolved, cross, downgrade, true
}

// sameHostPort compares canonical hostnames (case, trailing
// dot) and effective ports: a default port spelled out is
// the same origin, a non-default port is cross-origin, and
// http:80 vs https:443 on one host is a downgrade, not a
// different host.
func sameHostPort(a, b *url.URL) bool {
	ha := strings.TrimRight(strings.ToLower(a.Hostname()), ".")
	hb := strings.TrimRight(strings.ToLower(b.Hostname()), ".")
	if ha != hb {
		return false
	}
	pa, pb := effectivePort(a), effectivePort(b)
	if pa == pb {
		return true
	}
	return isDefaultPort(a) && isDefaultPort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func isDefaultPort(u *url.URL) bool {
	p := u.Port()
	return p == "" || p == effectivePort(&url.URL{Scheme: u.Scheme})
}

func attrValue(tag, name string) string {
	re := regexp.MustCompile(`(?is)(?:^|\s)` + regexp.QuoteMeta(name) +
		`\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	m := re.FindStringSubmatch(tag)
	if m == nil {
		return ""
	}
	for _, v := range m[1:] {
		if v != "" {
			return html.UnescapeString(v)
		}
	}
	return ""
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
