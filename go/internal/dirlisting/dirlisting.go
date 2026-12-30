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
	"crypto/sha256"
	"encoding/hex"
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
	indexOfRe      = regexp.MustCompile(`(?i)\bIndex\s+of\s+/`)
	apacheFooterRe = regexp.MustCompile(`(?i)Apache\s+Server\s+at`)
	lastModifiedRe = regexp.MustCompile(`(?i)Last\s+modified`)
)

// innerText renders heading/link content as the text a
// browser shows: inert nested content (script, style,
// textarea, template, comments, svg/math) contributes
// nothing — "<h1><script>Index of /x</script></h1>" is
// not a listing heading (lane AF) — entities decoded,
// whitespace collapsed.
func innerText(content string) string {
	return strings.Join(strings.Fields(visibleText(content)), " ")
}

// titleText renders <title> RCDATA content: tags inside
// are literal text, not markup, so "<title><b>Index of
// /x</title>" does not start with the heading.
func titleText(content string) string {
	text := html.UnescapeString(content)
	return strings.Join(strings.Fields(stripFormatChars(text)), " ")
}

// stripFormatChars turns zero-width/format characters
// into word breaks so "Index\u200bof" reads as the
// heading it renders as (wave 36).
func stripFormatChars(text string) string {
	text = foldDisguiseRunes(text)
	return strings.Map(func(r rune) rune {
		if r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e ||
			r == 0xfeff || r == 0x00ad {
			return ' '
		}
		if folded, ok := homoglyphLetters[r]; ok {
			return folded
		}
		return r
	}, text)
}

// listingTitle reports whether title/h1 text is a known
// autoindex heading: Apache/nginx "Index of /…", Python
// http.server / Tomcat "Directory listing for /…".
func listingTitle(text string) bool {
	lower := strings.ToLower(text)
	if strings.HasPrefix(lower, "index of /") ||
		strings.HasPrefix(lower, "directory listing for /") ||
		strings.HasPrefix(lower, "directory: /") ||
		strings.HasPrefix(lower, "listing directory /") {
		return true
	}
	// A format character inside a word ("In\u200bdex
	// of /") splits it above; the compact spelling is
	// the same heading (wave 36).
	compact := strings.ReplaceAll(lower, " ", "")
	return strings.HasPrefix(compact, "indexof/") ||
		strings.HasPrefix(compact, "directorylistingfor/") ||
		strings.HasPrefix(compact, "listingdirectory/")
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
			if listingTitle(titleText(tag.content)) {
				shape.titleMarkers = append(shape.titleMarkers, "title-index-of")
			}
		case "h1":
			if !elementHidden(tag.attrs) &&
				listingTitle(innerText(tag.content)) {
				shape.titleMarkers = append(shape.titleMarkers, "h1-index-of")
			}
		case "h2":
			// Themed listings demote the autoindex
			// heading to h2 (wave 36).
			if !elementHidden(tag.attrs) &&
				listingTitle(innerText(tag.content)) {
				shape.titleMarkers = append(shape.titleMarkers, "h2-index-of")
			}
		case "h3":
			// …or to h3 (2026-12-28 wave-J).
			if !elementHidden(tag.attrs) &&
				listingTitle(innerText(tag.content)) {
				shape.titleMarkers = append(shape.titleMarkers, "h3-index-of")
			}
		case "h4":
			// …or to h4 (2026-12-28 wave-AK).
			if !elementHidden(tag.attrs) &&
				listingTitle(innerText(tag.content)) {
				shape.titleMarkers = append(shape.titleMarkers, "h4-index-of")
			}
		case "h5", "h6":
			// …or all the way to h5/h6 (2026-12-29
			// second pass): the heading level is theme
			// dressing, the listing text is the signal.
			if !elementHidden(tag.attrs) &&
				listingTitle(innerText(tag.content)) {
				shape.titleMarkers = append(shape.titleMarkers, tag.name+"-index-of")
			}
		case "caption":
			// A themed listing can carry the autoindex
			// heading as its table caption instead of a
			// heading element (2026-12-29 third pass).
			if !elementHidden(tag.attrs) &&
				listingTitle(innerText(tag.content)) {
				shape.titleMarkers = append(shape.titleMarkers, "caption-index-of")
			}
		case "a":
			if href, ok := tag.attrs["href"]; ok &&
				!elementHidden(tag.attrs) {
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
	lower := asciiLower(body)
	var out strings.Builder
	templateDepth := 0
	foreignDepth := 0 // inside svg/math: title text is a tooltip
	var hiddenStack []string
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			if templateDepth == 0 && len(hiddenStack) == 0 {
				out.WriteString(body[i:])
			}
			break
		}
		if templateDepth == 0 && foreignDepth == 0 &&
			len(hiddenStack) == 0 {
			out.WriteString(body[i : i+j])
			out.WriteByte(' ')
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			end := commentEnd(body, i)
			if end < 0 {
				break
			}
			i = end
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
		attrs, end := parseTagAttrs(body, k)
		if end < 0 {
			break
		}
		selfClosing := end >= 2 && body[end-2] == '/'
		i = end
		if closing {
			if name == "template" && templateDepth > 0 {
				templateDepth--
			}
			if (name == "svg" || name == "math") && foreignDepth > 0 {
				foreignDepth--
			}
			for n := len(hiddenStack) - 1; n >= 0; n-- {
				if hiddenStack[n] == name {
					hiddenStack = hiddenStack[:n]
					break
				}
			}
			continue
		}
		// Hidden elements contribute no visible text
		// (2026-12-28 wave-AK).
		if !selfClosing && !rawTextElements[name] &&
			!voidElements[name] &&
			(len(hiddenStack) > 0 || elementHidden(attrs)) {
			hiddenStack = append(hiddenStack, name)
		}
		if (name == "svg" || name == "math") && !selfClosing {
			foreignDepth++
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
	text := stripFormatChars(html.UnescapeString(out.String()))
	// NBSP and friends are word separators in a rendered
	// listing ("Index\u00a0of", "Last\u00a0modified").
	return strings.Map(func(r rune) rune {
		if r == '\u00a0' || r == '\u2007' || r == '\u202f' {
			return ' '
		}
		return r
	}, text)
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
// Method, template, markers, identities and counts are
// re-scrubbed so a hand-built entry cannot leak a
// secret, duplicate an identity, inflate counts or
// fabricate a verdict claim (2026-12-26 wave-7).
func (e Entry) Detail() string {
	ids := []string{}
	for _, id := range e.Identities {
		if id = normalizeLabel(id); id != "" && !containsString(ids, id) {
			ids = append(ids, id)
		}
	}
	knownMarkers := map[string]bool{
		"title-index-of": true, "h1-index-of": true,
		"h2-index-of": true, "h3-index-of": true,
		"h4-index-of": true,
		"h5-index-of": true, "h6-index-of": true,
		"caption-index-of":    true,
		"apache-footer":       true,
		"last-modified-table": true, "nginx-autoindex": true,
		"parent-directory-link": true, "file-listing-links": true,
		"index-of-in-403-body": true,
	}
	markers := []string{}
	for _, m := range e.Markers {
		if knownMarkers[m] && !containsString(markers, m) {
			markers = append(markers, m)
		}
	}
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	statuses := []int{}
	for _, s := range e.Statuses {
		if s >= 100 && s <= 599 && !containsInt(statuses, s) {
			statuses = append(statuses, s)
		}
	}
	method := normalizeMethod(e.Method)
	if secretShapedLabel(method) {
		method = "{redacted}"
	}
	template := scrubTemplate(e.Template)
	idText := strings.Join(ids, ", ")
	markerText := strings.Join(markers, ", ")
	// Evidence guards (wave5): a verdict its own hits,
	// statuses or markers refute must not assert the
	// listing claim, mirroring debugpath/bizflow.
	has2xx, has403 := false, false
	for _, s := range statuses {
		has2xx = has2xx || s >= 200 && s < 300
		has403 = has403 || s == 403
	}
	supported := false
	switch e.Verdict {
	case VerdictServed:
		supported = hits > 0 && has2xx && len(markers) > 0
	case VerdictBlocked:
		supported = hits > 0 && has403 &&
			containsString(markers, "index-of-in-403-body")
	case VerdictParentLink:
		supported = hits > 0 && has2xx &&
			containsString(markers, "parent-directory-link") &&
			containsString(markers, "file-listing-links")
	}
	if !supported && (e.Verdict == VerdictServed ||
		e.Verdict == VerdictBlocked || e.Verdict == VerdictParentLink) {
		return fmt.Sprintf("%s %s carries a directory-listing verdict its recorded evidence does not support — not judged here; %d hit(s), identities %s, statuses %v",
			method, template, hits, idText, statuses)
	}
	switch e.Verdict {
	case VerdictBlocked:
		return fmt.Sprintf("%s %s refused the request but the body still carries directory-listing markers (%s) — autoindex is enabled behind the refusal and may answer on another path or vhost; %d hit(s), identities %s, statuses %v — signal only: confirm no sibling path serves the listing; fix: disable autoindex (Options -Indexes / autoindex off) rather than only blocking this path",
			method, template, markerText, hits, idText, statuses)
	case VerdictServed:
		return fmt.Sprintf("%s %s serves a directory listing (%s) — file names, sizes and timestamps are enumerable; %d hit(s), identities %s, statuses %v — signal only: a public download directory may list deliberately; fix if not: disable autoindex (Options -Indexes / autoindex off) and remove backup or config files from the web root",
			method, template, markerText, hits, idText, statuses)
	case VerdictParentLink:
		return fmt.Sprintf("%s %s serves a Parent Directory link with a file-listing shape (%s) — probable themed directory listing; %d hit(s), identities %s, statuses %v — signal only: confirm it is a listing and not navigation; fix if confirmed: disable autoindex (Options -Indexes / autoindex off)",
			method, template, markerText, hits, idText, statuses)
	default:
		return fmt.Sprintf("%s %s carries an unrecognised directory-listing verdict — not judged here; %d hit(s), identities %s, statuses %v",
			method, template, hits, idText, statuses)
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
		method := normalizeMethod(ex.Method)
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
		if label := normalizeLabel(ex.IdentityLabel); label != "" {
			g.identities[label] = true
		}
		g.statuses[ex.Status] = true
		for _, m := range markers {
			g.markers[m] = true
		}
	}

	for _, ex := range exchanges {
		if normalizeMethod(ex.Method) == "" {
			continue
		}
		if isNonHTMLBody(ex) {
			// A JSON/plain/JS payload quoting listing
			// markup is data, not a served listing.
			continue
		}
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
		selfPath := template
		if parsed, err := parseBrowserURL(ex.URL); err == nil {
			selfPath = "/" + strings.Join(canonicalSegments(parsed), "/")
		}

		strong := append([]string{}, shape.titleMarkers...)
		if indexOfRe.MatchString(shape.visible) && apacheFooterRe.MatchString(shape.visible) {
			strong = append(strong, "apache-footer")
		}
		if indexOfRe.MatchString(shape.visible) && lastModifiedRe.MatchString(shape.visible) {
			strong = append(strong, "last-modified-table")
		}
		nginxParent := false
		parentLink := false
		fileLinks := map[string]bool{}
		for _, a := range shape.anchors {
			href := canonicalHref(a.href)
			if href == "../" && a.text == "../" {
				nginxParent = true
			}
			// Apache names the parent by absolute path
			// and IIS brackets the label; the exact
			// label plus a path-like href (never a
			// scheme or fragment) is the shape (wave 8).
			if isParentLabel(a.text) && isPathHref(href) {
				parentLink = true
				continue
			}
			// Only distinct path hrefs count as listed
			// files: fragment/javascript links and
			// repeats of the parent href are navigation,
			// not a listing shape (lane AF).
			if isPathHref(href) {
				if key := fileLinkKey(href); key != "" &&
					!isSelfHref(key, selfPath) {
					fileLinks[key] = true
				}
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
		// least two distinct further path links (the
		// listed files).
		if parentLink && len(fileLinks) >= 2 {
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
// page groups together; matrix parameters are dropped and
// segment spellings canonicalise (percent-decoding,
// backslash separators, dot segments).
func templateOf(raw string) string {
	u, err := parseBrowserURL(raw)
	if err != nil {
		return "/"
	}
	parts := []string{}
	for _, seg := range canonicalSegments(u) {
		parts = append(parts, displayTemplateSegment(seg))
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

// canonicalSegments splits a URL path the way servers
// resolve it: percent-decoded, backslash as separator,
// matrix parameters dropped, dot segments resolved.
func canonicalSegments(parsed *url.URL) []string {
	out := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		seg = strings.ReplaceAll(seg, "\\", "/")
		for _, part := range strings.Split(seg, "/") {
			if i := strings.Index(part, ";"); i >= 0 {
				part = part[:i]
			}
			part = strings.TrimSpace(strings.Map(func(r rune) rune {
				if r < 0x20 || r == 0x7f || r == 0xfeff ||
					r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e {
					return -1
				}
				return r
			}, part))
			if part == "" || part == "." {
				continue
			}
			if part == ".." {
				if len(out) > 0 {
					out = out[:len(out)-1]
				}
				continue
			}
			out = append(out, part)
		}
	}
	return out
}

// canonicalHref percent-decodes an anchor href and folds
// backslash separators, so ..%2f names the parent
// directory it navigates to.
func isParentLabel(text string) bool {
	// Themed listings decorate the label with arrows
	// or brackets (wave 36).
	text = foldDisguiseRunes(text)
	text = strings.Trim(text, " \t[]()<>\u2190\u2191\u2192\u21a9\u00ab\u00bb")
	return strings.EqualFold(text, "Parent Directory") ||
		strings.EqualFold(text, "To Parent Directory")
}

func isPathHref(href string) bool {
	if href == "" || strings.HasPrefix(href, "#") {
		return false
	}
	// Themed listings link parent/files by absolute
	// http(s) URL (2026-12-28 wave-AK); other schemes
	// (javascript:, mailto:) stay navigation.
	if lower := strings.ToLower(href); strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "https://") {
		return true
	}
	if colon := strings.Index(href, ":"); colon >= 0 {
		if cut := strings.IndexAny(href, "/?#"); cut < 0 || colon < cut {
			return false // scheme href (javascript:, mailto:, …)
		}
	}
	return true
}

func canonicalHref(href string) string {
	href = foldDisguiseRunes(href)
	href = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, strings.TrimSpace(href))
	if decoded, err := url.PathUnescape(href); err == nil {
		href = decoded
	}
	return strings.ReplaceAll(href, "\\", "/")
}

// isNonHTMLBody reports whether a response is data
// rather than an HTML page: an explicit non-HTML content
// type (JSON, plain text, JavaScript, CSV, XML, SVG, … —
// a payload quoting listing markup is not a served
// listing; real autoindex serves text/html), or (with no
// content type recorded) a body that opens as a JSON
// object/array (wave 36).
func isNonHTMLBody(ex models.Exchange) bool {
	if ct, ok := contentTypeValue(ex.ResponseHeaders); ok {
		essence := strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
		if strings.Contains(essence, "html") {
			return false
		}
		if strings.Contains(essence, "/") {
			return true
		}
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ex.ResponseBody), "\ufeff"))
	return strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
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

// normalizeLabel folds an identity label to its first
// field, dropping zero-width/format characters and turning
// controls into field breaks, so padded spellings of one
// identity aggregate and a label cannot inject lines into
// a rendered detail (wave-34 sibling pattern).
func normalizeLabel(label string) string {
	label = foldDisguiseRunes(label)
	label = strings.Map(func(r rune) rune {
		if folded, ok := homoglyphLetters[r]; ok {
			return folded
		}
		return r
	}, label)
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 ||
			r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if r == 0xad || r == 0x61c || r == 0x180e ||
			r >= 0x200b && r <= 0x200f ||
			r >= 0x202a && r <= 0x202e ||
			r >= 0x2060 && r <= 0x2064 ||
			r >= 0xfe00 && r <= 0xfe0f || r == 0xfeff ||
			r >= 0xe0000 && r <= 0xe007f {
			return -1
		}
		return r
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	// Case twins of one identity aggregate (wave-J).
	label = strings.ToLower(fields[0])
	// A secret- or email-shaped label is not an identity
	// worth printing (redirect lane pattern); the hash
	// suffix keeps distinct labels distinct.
	if secretShapedLabel(label) {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	if runes := []rune(label); len(runes) > 128 {
		sum := sha256.Sum256([]byte(label))
		return string(runes[:128]) + "~" + hex.EncodeToString(sum[:4])
	}
	return label
}

func secretShapedLabel(label string) bool {
	lower := strings.ToLower(stripFormatRunes(label))
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "whsec_", "ghp_", "gho_",
		"ghu_", "ghs_", "ghr_", "github_pat_",
		"glpat-", "glrt-", "akia", "asia", "aiza", "xoxb-", "xoxp-",
		"xapp-", "npm_", "pypi-", "dop_v1_", "shpat_", "shpca_",
		"shppa_", "shpss_", "gsk_", "sg.", "gocspx-",
		"hf_", "bearer", "basic", "xai-", "ya29.", "r8_", "pplx-",
		"sq0atp-", "sq0csp-", "hvs.", "hvb.", "doo_v1_", "dor_v1_",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	if at := strings.LastIndex(label, "@"); at > 0 && at < len(label)-1 {
		return true
	}
	if piiSegment(label) {
		return true
	}
	return models.IsTokenPathSegment(label)
}

// normalizeMethod takes the leading token run of the
// first field of a method, upper-cased. Digits stay:
// GET2 is a different method from GET, not a padded
// spelling of it; joining across punctuation would forge
// one ("GET,POST" becoming GETPOST) (wave 36).
func normalizeMethod(method string) string {
	fields := strings.Fields(foldDisguiseRunes(method))
	if len(fields) == 0 {
		return ""
	}
	if fields[0] == "{redacted}" {
		return "{redacted}"
	}
	// Credential material recorded as a method must not
	// print in the entry or Detail (lane L, 2026-12-29;
	// sensitivefile parity).
	if secretShapedLabel(fields[0]) {
		return "{redacted}"
	}
	var b strings.Builder
	for _, r := range fields[0] {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r - ('a' - 'A'))
		case r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-':
			b.WriteRune(r)
		default:
			return b.String()
		}
	}
	return b.String()
}

// parseBrowserURL parses a recorded URL the way a browser
// resolves it for the host: tab/newline bytes are stripped,
// backslashes are slashes for http(s), and percent-encoded
// host characters decode before resolution (Go's parser
// rejects escapes in the host). The decoded host must be
// plain host characters.
func parseBrowserURL(raw string) (*url.URL, error) {
	clean := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	if i := strings.Index(clean, ":"); i > 0 {
		scheme := strings.ToLower(clean[:i])
		if scheme == "http" || scheme == "https" {
			clean = scheme + strings.ReplaceAll(clean[i:], "\\", "/")
		}
	}
	parsed, err := url.Parse(clean)
	if err == nil {
		return parsed, nil
	}
	i := strings.Index(clean, "://")
	if i < 0 {
		return nil, err
	}
	rest := clean[i+3:]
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
		return nil, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return nil, err
		}
	}
	return url.Parse(clean[:i+3] + userinfo + decoded + suffix)
}
