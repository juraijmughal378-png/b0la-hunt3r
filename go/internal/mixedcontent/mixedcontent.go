// Package mixedcontent inventories mixed-content shapes
// in recorded HTML: an https page loading subresources
// over plain http, classified by element kind. It
// complements the sri module (integrity hashes) by
// covering every subresource element including form
// actions, with tag/scheme/origin shapes.
//
// Why it matters: active mixed content (script, iframe,
// stylesheet, form action) is script injection or
// credential downgrade for any network attacker and is
// blocked by modern browsers, breaking the page;
// passive mixed content (images, media) leaks the
// request and can be swapped in transit.
//
// Verdicts:
//   - mixedcontent_active_http (loud): https page,
//     http script/iframe/form/link-stylesheet/object/
//     embed subresource.
//   - mixedcontent_passive_http (quiet): https page,
//     http img/media/link-other subresource.
//   - mixedcontent_https_subresource (quiet): absolute
//     https or protocol-relative subresource on an
//     https page — the good shape.
//
// Shapes carry tag:scheme:origin-relation only; hosts,
// URLs and query strings are never recorded. Signals,
// not findings: upgrade-insecure-requests or a CSP may
// rewrite these at runtime, which the recording may
// not show.
package mixedcontent

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictActiveHTTP       = "mixedcontent_active_http"
	VerdictPassiveHTTP      = "mixedcontent_passive_http"
	VerdictHTTPSSubresource = "mixedcontent_https_subresource"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var tagRe = regexp.MustCompile(`(?is)<(script|link|img|iframe|form|video|audio|source|track|object|embed|input)\b(?:[^>\"']|\"[^\"]*\"|'[^']*')*>`)

// Entry is one aggregated mixedcontent signal. Shapes
// carries "tag:scheme:origin" only — never hosts/URLs.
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
	case VerdictActiveHTTP:
		return fmt.Sprintf("%s %s is https but loads active subresources over http (%s) — network attacker can inject script or downgrade a form; %d hit(s), identities %s, statuses %v — signal only: upgrade-insecure-requests may rewrite these; fix if confirmed: serve every subresource over https",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictPassiveHTTP:
		return fmt.Sprintf("%s %s is https but loads passive subresources over http (%s) — request leaks and content can be swapped in transit; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: serve media over https",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s loads subresources over https (%s) — the good shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories mixed-content shapes in served
// https HTML, loud first, then method, template, verdict.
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
		if err != nil || page.Host == "" ||
			!strings.EqualFold(page.Scheme, "https") {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !strings.Contains(body, "<") {
			continue
		}
		template := templateOf(ex.URL)
		for _, m := range tagRe.FindAllStringSubmatch(body, -1) {
			tag := strings.ToLower(m[1])
			full := m[0]
			attr := "src"
			switch tag {
			case "link":
				attr = "href"
			case "form":
				attr = "action"
			case "object":
				attr = "data"
			}
			raw, ok := attrValue(full, attr)
			if !ok {
				continue
			}
			raw = strings.TrimSpace(raw)
			if raw == "" || strings.HasPrefix(raw, "#") {
				continue
			}
			if tag == "input" {
				t, _ := attrValue(full, "type")
				if !strings.EqualFold(strings.TrimSpace(t), "image") {
					continue
				}
			}
			ref, err := url.Parse(raw)
			if err != nil {
				continue
			}
			scheme := strings.ToLower(ref.Scheme)
			if scheme != "" && scheme != "http" && scheme != "https" {
				continue // data:, blob:, javascript: etc.
			}
			active := isActive(tag, full)
			relation := originRelation(page, ref)
			switch {
			case scheme == "http" && active:
				add(ex, template, VerdictActiveHTTP, true,
					tag+":http:"+relation)
			case scheme == "http":
				add(ex, template, VerdictPassiveHTTP, false,
					tag+":http:"+relation)
			case scheme == "https":
				add(ex, template, VerdictHTTPSSubresource, false,
					tag+":https:"+relation)
			case ref.Host != "":
				// Protocol-relative inherits https.
				add(ex, template, VerdictHTTPSSubresource, false,
					tag+":protocol-relative:"+relation)
			}
			// Relative refs inherit https and are not
			// inventoried (would flood every page).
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

func isActive(tag, full string) bool {
	switch tag {
	case "script", "iframe", "form", "object", "embed":
		return true
	case "link":
		rel, _ := attrValue(full, "rel")
		for _, tok := range strings.Fields(strings.ToLower(rel)) {
			if tok == "stylesheet" || tok == "preload" ||
				tok == "modulepreload" || tok == "import" {
				return true
			}
		}
		return false
	}
	return false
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
