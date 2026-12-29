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
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

const (
	VerdictActiveHTTP       = "mixedcontent_active_http"
	VerdictPassiveHTTP      = "mixedcontent_passive_http"
	VerdictHTTPSSubresource = "mixedcontent_https_subresource"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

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
	// Scrub every rendered field (2026-12-25 guard
	// sample 4): a hand-built entry must not leak a
	// secret-shaped method, template, identity or shape,
	// nor mint an unbounded/negative Detail line.
	e.Method = normalizeMethod(e.Method)
	e.Template = scrubTemplateDetail(e.Template)
	if e.Hits < 0 {
		e.Hits = 0
	}
	e.Statuses = cleanStatuses(e.Statuses)
	seen := map[string]bool{}
	cleanIDs := []string{}
	for _, id := range e.Identities {
		if cleaned := normalizeLabel(id); cleaned != "" && !seen[cleaned] {
			seen[cleaned] = true
			cleanIDs = append(cleanIDs, cleaned)
			if len(cleanIDs) == 64 {
				break
			}
		}
	}
	cleanShapes := []string{}
	for _, shape := range e.Shapes {
		cleanShapes = append(cleanShapes, scrubShape(shape))
		if len(cleanShapes) == 64 {
			break
		}
	}
	ids := strings.Join(cleanIDs, ", ")
	shapes := strings.Join(cleanShapes, ", ")
	switch e.Verdict {
	case VerdictActiveHTTP:
		return signalOnlyDetail(fmt.Sprintf("%s %s is https but loads active subresources over http (%s) — network attacker can inject script or downgrade a form; %d hit(s), identities %s, statuses %v — signal only: upgrade-insecure-requests may rewrite these; fix if confirmed: serve every subresource over https",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	case VerdictPassiveHTTP:
		return signalOnlyDetail(fmt.Sprintf("%s %s is https but loads passive subresources over http (%s) — request leaks and content can be swapped in transit; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: serve media over https",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	case VerdictHTTPSSubresource:
		return signalOnlyDetail(fmt.Sprintf("%s %s loads subresources over https (%s) — the good shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	default:
		return signalOnlyDetail(fmt.Sprintf("%s %s mixed-content inventory entry (%s); %d hit(s), identities %s, statuses %v — verdict unrecognised, no claim made",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	}
}

// cleanStatuses dedupes, drops out-of-range statuses and
// bounds the list (wave-10 review).
func cleanStatuses(statuses []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, st := range statuses {
		if st >= 100 && st <= 599 && !seen[st] {
			seen[st] = true
			out = append(out, st)
			if len(out) == 64 {
				break
			}
		}
	}
	return out
}

// prefixedIDSegment recognises usr_41 / doc-9 / 42.json /
// -42 object-ID segments (wave-10 review).
func prefixedIDSegment(seg string) bool {
	if strings.HasPrefix(seg, "-") && isAllDigits(seg[1:]) {
		return true
	}
	if i := strings.LastIndex(seg, "."); i > 0 && isAllDigits(seg[:i]) {
		return true
	}
	for _, sep := range []string{"_", "-"} {
		i := strings.LastIndex(seg, sep)
		if i <= 0 || !isAllDigits(seg[i+1:]) {
			continue
		}
		head := seg[:i]
		if !(head[0] >= 'a' && head[0] <= 'z' ||
			head[0] >= 'A' && head[0] <= 'Z') {
			continue
		}
		if strings.EqualFold(head, "page") ||
			strings.EqualFold(head, "pagination") {
			continue
		}
		if strings.IndexFunc(head, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				r >= '0' && r <= '9' || r == '-' || r == '_')
		}) < 0 {
			return true
		}
	}
	return false
}

// Analyze inventories mixed-content shapes in served
// https HTML, loud first, then method, template, verdict.
func Analyze(exchanges []models.Exchange) []Entry {

	type agg struct {
		entry      Entry
		origin     string
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shape string) {
		method := normalizeMethod(ex.Method)
		// Origin scopes grouping (2026-12-25 guard sample
		// 4): the template is path-only, so the same path
		// on different origins must not pool hits or
		// identities. The key is never rendered.
		origin := originKey(ex.URL)
		key := strings.Join([]string{origin, method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				origin:     origin,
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
		page, err := parsePage(ex.URL)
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
		scannedTags := scanTags(body)
		base := documentBase(scannedTags, page)
		for _, scanned := range scannedTags {
			tag := scanned.name
			attrs := scanned.attrs
			type candidate struct {
				shapeTag string
				raw      string
				active   bool
			}
			var candidates []candidate
			// Primary subresource attribute per element.
			attr := ""
			switch tag {
			case "script", "img", "image", "iframe", "video", "audio",
				"source", "track", "embed", "input":
				attr = "src"
			case "link":
				attr = "href"
			case "form":
				attr = "action"
			case "object":
				attr = "data"
			}
			inputType := strings.ToLower(strings.TrimSpace(attrs["type"]))
			if attr != "" && !(tag == "input" && inputType != "image") {
				if raw, ok := attrs[attr]; ok {
					// In HTML content <image> is renamed to
					// <img> by the parser, so its src loads
					// like an img src (review 2026-12-29c).
					shapeTag := tag
					if tag == "image" {
						shapeTag = "img"
					}
					candidates = append(candidates, candidate{shapeTag, raw, isActive(tag, attrs)})
				}
			}
			// formaction overrides the form action on submit
			// controls: an http formaction downgrades the
			// submission exactly like an http form action.
			if raw, ok := attrs["formaction"]; ok {
				switch {
				case tag == "button" && inputType != "button" && inputType != "reset":
					candidates = append(candidates, candidate{tag + "-formaction", raw, true})
				case tag == "input" && (inputType == "submit" || inputType == "image"):
					candidates = append(candidates, candidate{tag + "-formaction", raw, true})
				}
			}
			// Passive loads beyond src: video poster and
			// srcset/imagesrcset candidate lists.
			if tag == "video" {
				if raw, ok := attrs["poster"]; ok {
					candidates = append(candidates, candidate{"video-poster", raw, false})
				}
			}
			if tag == "img" || tag == "image" || tag == "source" {
				for _, raw := range srcsetURLs(attrs["srcset"]) {
					shapeTag := tag
					if tag == "image" {
						shapeTag = "img"
					}
					candidates = append(candidates, candidate{shapeTag + "-srcset", raw, false})
				}
			}
			if tag == "link" && relHasToken(attrs["rel"], "preload") {
				for _, raw := range srcsetURLs(attrs["imagesrcset"]) {
					candidates = append(candidates, candidate{"link-imagesrcset", raw, false})
				}
			}
			// Secondary loads (wave-AU review): an
			// <a>/<area> ping beacon list and the
			// obsolete background attribute fetch over
			// the network exactly like an img src;
			// SVG href/xlink:href loads script
			// (active) and image/use/feImage (passive).
			// Plain navigation/citation hrefs load
			// nothing and stay uninventoried.
			if tag == "a" || tag == "area" {
				for _, raw := range strings.Fields(attrs["ping"]) {
					candidates = append(candidates,
						candidate{tag + "-ping", raw, false})
				}
			}
			switch tag {
			case "body", "table", "thead", "tbody", "tfoot",
				"tr", "td", "th":
				if raw, ok := attrs["background"]; ok {
					candidates = append(candidates,
						candidate{tag + "-background", raw, false})
				}
			case "image", "use", "feimage":
				raw, ok := attrs["href"]
				if !ok {
					raw, ok = attrs["xlink:href"]
				}
				if ok {
					candidates = append(candidates,
						candidate{tag + "-href", raw, false})
				}
			case "script":
				if _, hasSrc := attrs["src"]; !hasSrc {
					raw, ok := attrs["href"]
					if !ok {
						raw, ok = attrs["xlink:href"]
					}
					if ok {
						candidates = append(candidates,
							candidate{"script-href", raw, true})
					}
				}
			}
			// CSS loads (wave-O review): @import in a
			// style element is active, url() anywhere
			// in CSS is passive. A non-CSS style type
			// is inert data.
			if tag == "style" {
				styleType := strings.ToLower(strings.TrimSpace(
					strings.Split(attrs["type"], ";")[0]))
				if styleType == "" || styleType == "text/css" {
					for _, c := range cssCandidates(scanned.content, true) {
						shape := "style-url"
						if c.active {
							shape = "style-import"
						}
						candidates = append(candidates,
							candidate{shape, c.raw, c.active})
					}
				}
			}
			if styleAttr, ok := attrs["style"]; ok {
				for _, c := range cssCandidates(styleAttr, false) {
					candidates = append(candidates,
						candidate{"style-attr-url", c.raw, false})
				}
			}
			for _, cand := range candidates {
				raw := normalizeRef(cand.raw)
				if raw == "" || strings.HasPrefix(raw, "#") {
					continue
				}
				ref, err := parsePage(raw)
				if err != nil {
					continue
				}
				scheme := strings.ToLower(ref.Scheme)
				if scheme != "" && scheme != "http" && scheme != "https" {
					continue // data:, blob:, javascript: etc.
				}
				// Resolve the browser way (special-scheme
				// spellings without slashes included); a
				// relative ref inherits https and is not
				// inventoried, protocol-relative keeps its
				// own shape label.
				resolved, err := resolveRef(base, cand.raw)
				if err != nil {
					continue
				}
				relation := originRelation(page, resolved)
				if scheme == "" &&
					strings.EqualFold(resolved.Scheme, "http") {
					// Relative or protocol-relative ref
					// under an http <base>: downgraded
					// exactly like an absolute http URL.
					scheme = "http"
				}
				if scheme == "http" && isLoopbackHost(resolved.Hostname()) {
					// Loopback http is a secure context, not
					// mixed content: never loud, inventoried
					// with the https shapes.
					add(ex, template, VerdictHTTPSSubresource, false,
						cand.shapeTag+":http-loopback:"+relation)
					continue
				}
				if scheme == "https" {
					scheme = strings.ToLower(resolved.Scheme)
					if strings.EqualFold(base.Scheme, "https") &&
						canonicalHost(resolved.Hostname()) ==
							canonicalHost(page.Hostname()) &&
						!strings.Contains(raw, "//") {
						// https:host/path on an https page is a
						// relative path, judged same-origin.
						relation = "same-origin"
					}
				}
				switch {
				case scheme == "http" && cand.active:
					add(ex, template, VerdictActiveHTTP, true,
						cand.shapeTag+":http:"+relation)
				case scheme == "http":
					add(ex, template, VerdictPassiveHTTP, false,
						cand.shapeTag+":http:"+relation)
				case scheme == "https":
					add(ex, template, VerdictHTTPSSubresource, false,
						cand.shapeTag+":https:"+relation)
				case ref.Host != "":
					// Protocol-relative inherits https.
					add(ex, template, VerdictHTTPSSubresource, false,
						cand.shapeTag+":protocol-relative:"+relation)
				}
				// Relative refs inherit https and are not
				// inventoried (would flood every page).
			}
		}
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

func isActive(tag string, attrs map[string]string) bool {
	switch tag {
	case "script", "iframe", "form", "object", "embed":
		return true
	case "link":
		rel := attrs["rel"]
		return relHasToken(rel, "stylesheet") || relHasToken(rel, "preload") ||
			relHasToken(rel, "modulepreload") || relHasToken(rel, "import")
	}
	return false
}

// srcsetURLs extracts candidate URLs from a srcset list.
// Splitting on commas is safe for judging: a comma inside
// an http(s) URL leaves the scheme-bearing head as the
// first fragment, and data: fragments carry no http
// scheme to flag.
func srcsetURLs(srcset string) []string {
	var out []string
	for _, part := range strings.Split(srcset, ",") {
		fields := strings.Fields(strings.TrimSpace(part))
		if len(fields) > 0 {
			out = append(out, fields[0])
		}
	}
	return out
}

func relHasToken(rel, want string) bool {
	// HTML space characters only: NBSP does not separate
	// rel tokens in a browser.
	for _, tok := range strings.FieldsFunc(strings.ToLower(rel), func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\f' || r == '\r'
	}) {
		if tok == want {
			return true
		}
	}
	return false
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
			return foldLabelRune(r)
		}, seg)
		if seg == "" {
			continue
		}
		if containsSecretShape(seg) {
			parts = append(parts, "{redacted}")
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
	if isAllDigits(seg) || prefixedIDSegment(seg) {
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

// attrRe matches one attribute: exact name (data-href and
// friends never pose as href), then a double-quoted,
// single-quoted or unquoted value, or no value at all.
// Anchoring to start/whitespace/solidus and consuming
// quoted values whole keeps attribute lookalikes inside a
// quoted title inert (hardening 2026-12-16).
var attrRe = regexp.MustCompile(`(?is)(?:^|[\s/])([a-zA-Z][a-zA-Z0-9:_-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?`)

// parseAttrs returns a tag's attributes, first occurrence
// winning as in HTML parsing, values entity-decoded as
// browsers decode them before use.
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

// normalizeRef applies the URL cleanups browsers perform
// before parsing: tab/LF/CR removed everywhere, leading
// and trailing C0 controls/space trimmed, and backslashes
// read as slashes in special-scheme and protocol-relative
// references (https:\\host, \\host).
func normalizeRef(ref string) string {
	ref = wsStripReplacer.Replace(ref)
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
	return ref
}

// originRelation classifies ref against page: same-origin,
// cross-origin, or "" when unparseable/opaque.
func originRelation(page, ref *url.URL) string {
	if ref.Host == "" {
		return "same-origin"
	}
	if strings.EqualFold(page.Scheme, ref.Scheme) &&
		canonicalHost(page.Hostname()) == canonicalHost(ref.Hostname()) &&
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
