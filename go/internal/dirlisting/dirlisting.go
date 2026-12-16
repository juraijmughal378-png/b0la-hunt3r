// Package dirlisting inventories directory-listing
// bodies served in recorded responses.
//
// Why it matters: an auto-generated index (Apache
// mod_autoindex, nginx autoindex) publishes the file
// names, sizes and timestamps of a directory to anyone —
// backup archives, config copies and unlinked uploads
// become enumerable, and the listing itself confirms the
// server layout. It is rarely intended on a production
// path, and the recorded body proves it was served
// without any extra probing.
//
// Verdicts (both loud; there is deliberately no quiet
// verdict — a normal index page is indistinguishable
// from any other page, so inventing a quiet shape would
// inventory noise, not signal):
//   - dirlisting_served (loud): a strong autoindex
//     marker — an "Index of /" title or heading, or an
//     "Index of" body with an Apache footer /
//     Last-modified table, or the nginx autoindex shape
//     (../ link plus Last modified).
//   - dirlisting_parent_link (loud, weaker): a
//     "Parent Directory" link alongside a file-listing
//     link shape, without a strong marker — some
//     custom/themed listings look like this.
//
// Marker names are recorded; file names from the listing
// are not. Signals, not findings: a public download
// directory may list deliberately — a human confirms.
package dirlisting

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
	VerdictServed     = "dirlisting_served"
	VerdictParentLink = "dirlisting_parent_link"
	VerdictBlocked    = "dirlisting_blocked_but_enabled"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

var (
	indexOfRe      = regexp.MustCompile(`(?i)\bIndex of /`)
	apacheFooterRe = regexp.MustCompile(`(?i)Apache Server at`)
	lastModifiedRe = regexp.MustCompile(`(?i)Last modified`)
	tagStripRe     = regexp.MustCompile(`(?s)<[^>]*>`)
)

// innerText renders element content as text: nested tags
// stripped, entities decoded, whitespace (incl. NBSP)
// collapsed.
func innerText(content string) string {
	text := html.UnescapeString(tagStripRe.ReplaceAllString(content, " "))
	return strings.Join(strings.Fields(text), " ")
}

// listingTitle reports whether title/h1 text is a known
// autoindex heading: Apache/nginx "Index of /…", Python
// http.server / Tomcat "Directory listing for /…".
func listingTitle(text string) bool {
	lower := strings.ToLower(text)
	return strings.HasPrefix(lower, "index of /") ||
		strings.HasPrefix(lower, "directory listing for /")
}

type anchor struct{ href, text string }

// pageShape is the structural view of one body.
type pageShape struct {
	titleMarkers []string // title/h1 autoindex headings
	anchors      []anchor
	visible      string // text outside inert elements
}

func shapeOf(body string) pageShape {
	var shape pageShape
	scanTags(body, func(tag htmlTag) {
		switch tag.name {
		case "title":
			if listingTitle(innerText(tag.content)) {
				shape.titleMarkers = append(shape.titleMarkers, "title-index-of")
			}
		case "h1":
			if listingTitle(innerText(tag.content)) {
				shape.titleMarkers = append(shape.titleMarkers, "h1-index-of")
			}
		case "a":
			if href, ok := tag.attrs["href"]; ok {
				shape.anchors = append(shape.anchors,
					anchor{href: strings.TrimSpace(href), text: innerText(tag.content)})
			}
		}
	})
	shape.visible = visibleText(body)
	return shape
}

// visibleText collects text nodes outside comments,
// template content and raw-text elements (script, style,
// textarea, title, …), entity-decoded.
func visibleText(body string) string {
	lower := strings.ToLower(body)
	var out strings.Builder
	templateDepth := 0
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			if templateDepth == 0 {
				out.WriteString(body[i:])
			}
			break
		}
		if templateDepth == 0 {
			out.WriteString(body[i : i+j])
			out.WriteByte(' ')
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
			if gt := strings.IndexByte(body[i:], '>'); gt >= 0 {
				i += gt + 1
			} else {
				break
			}
			continue
		}
		name := lower[start:k]
		_, end := parseTagAttrs(body, k)
		if end < 0 {
			break
		}
		i = end
		if closing {
			if name == "template" && templateDepth > 0 {
				templateDepth--
			}
			continue
		}
		if name == "plaintext" {
			break
		}
		if rawTextElements[name] {
			close := rawTextClose(lower, name, i)
			if close < 0 {
				i = len(body)
			} else {
				gt := strings.IndexByte(body[close:], '>')
				if gt < 0 {
					i = len(body)
				} else {
					i = close + gt + 1
				}
			}
			continue
		}
		if name == "template" {
			templateDepth++
		}
	}
	return html.UnescapeString(out.String())
}

// Entry is one aggregated dirlisting signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Markers    []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	markers := strings.Join(e.Markers, ", ")
	switch e.Verdict {
	case VerdictBlocked:
		return fmt.Sprintf("%s %s refused the request but the body still carries directory-listing markers (%s) — autoindex is enabled behind the refusal and may answer on another path or vhost; %d hit(s), identities %s, statuses %v — signal only: confirm no sibling path serves the listing; fix: disable autoindex (Options -Indexes / autoindex off) rather than only blocking this path",
			e.Method, e.Template, markers, e.Hits, ids, e.Statuses)
	case VerdictServed:
		return fmt.Sprintf("%s %s serves a directory listing (%s) — file names, sizes and timestamps are enumerable; %d hit(s), identities %s, statuses %v — signal only: a public download directory may list deliberately; fix if not: disable autoindex (Options -Indexes / autoindex off) and remove backup or config files from the web root",
			e.Method, e.Template, markers, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s serves a Parent Directory link with a file-listing shape (%s) — probable themed directory listing; %d hit(s), identities %s, statuses %v — signal only: confirm it is a listing and not navigation; fix if confirmed: disable autoindex (Options -Indexes / autoindex off)",
			e.Method, e.Template, markers, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories directory-listing bodies, loud
// first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		markers    map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, markers []string) {
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: true},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				markers:    map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[ex.IdentityLabel] = true
		g.statuses[ex.Status] = true
		for _, m := range markers {
			g.markers[m] = true
		}
	}

	for _, ex := range exchanges {
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if ex.Status == 403 {
			// Panel 2026-12-13: a refusal whose body
			// still carries listing markers proves
			// autoindex is enabled behind the block.
			// Narrow: title/h1 headings only.
			if len(shapeOf(body).titleMarkers) > 0 {
				add(ex, templateOf(ex.URL), VerdictBlocked,
					[]string{"index-of-in-403-body"})
			}
			continue
		}
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		template := templateOf(ex.URL)
		shape := shapeOf(body)

		strong := append([]string{}, shape.titleMarkers...)
		if indexOfRe.MatchString(shape.visible) && apacheFooterRe.MatchString(shape.visible) {
			strong = append(strong, "apache-footer")
		}
		if indexOfRe.MatchString(shape.visible) && lastModifiedRe.MatchString(shape.visible) {
			strong = append(strong, "last-modified-table")
		}
		nginxParent := false
		parentLink := false
		for _, a := range shape.anchors {
			if a.href == "../" && a.text == "../" {
				nginxParent = true
			}
			if (a.href == "../" || a.href == ".." || a.href == "./" || a.href == ".") &&
				strings.EqualFold(a.text, "Parent Directory") {
				parentLink = true
			}
		}
		if nginxParent && lastModifiedRe.MatchString(shape.visible) {
			strong = append(strong, "nginx-autoindex")
		}
		if len(strong) > 0 {
			add(ex, template, VerdictServed, strong)
			continue
		}
		// Weaker shape: Parent Directory link plus at
		// least two further links (the listed files).
		if parentLink && len(shape.anchors) >= 3 {
			add(ex, template, VerdictParentLink,
				[]string{"parent-directory-link", "file-listing-links"})
		}
	}
	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Markers = sortedKeys(g.markers)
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
