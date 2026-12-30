// Package targetblank inventories target="_blank" link
// shapes in recorded HTML and whether rel carries
// noopener/noreferrer.
//
// Why it matters: a _blank link without noopener
// historically gave the opened page a window.opener
// handle back to this page (reverse tabnabbing): the
// new page could navigate the original tab to a
// phishing clone. Modern browsers imply noopener for
// _blank, so this is defence-in-depth and
// older-browser exposure, inventoried as a signal.
//
// Verdicts:
//   - targetblank_cross_origin_no_rel (loud): _blank
//     cross-origin link without noopener/noreferrer.
//   - targetblank_same_origin_no_rel (quiet): _blank
//     same-origin link without noopener/noreferrer.
//   - targetblank_protected (quiet): _blank link with
//     noopener or noreferrer — the good shape.
//
// Shapes carry origin-relation:rel-class only; hrefs,
// hosts and query strings are never recorded. Signals,
// not findings: modern browsers imply noopener.
package targetblank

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
	VerdictCrossOriginNoRel = "targetblank_cross_origin_no_rel"
	VerdictSameOriginNoRel  = "targetblank_same_origin_no_rel"
	VerdictProtected        = "targetblank_protected"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated targetblank signal. Shapes
// carries "origin:rel-class" only — never hrefs/hosts.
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
	// Hand-built entries get the same hygiene Analyze
	// applies (2026-12-26).
	idItems := make([]string, 0, len(e.Identities))
	for _, id := range e.Identities {
		idItems = append(idItems, reviewDisplayLabel(id))
	}
	ids := strings.Join(dedupeReviewStrings(idItems), ", ")
	shapeItems := make([]string, 0, len(e.Shapes))
	for _, shape := range e.Shapes {
		shapeItems = append(shapeItems, scrubReviewField(shape))
	}
	shapes := strings.Join(dedupeReviewStrings(shapeItems), ", ")
	e.Method = scrubReviewField(e.Method)
	e.Template = scrubReviewField(e.Template)
	e.Hits = clampReviewHits(e.Hits)
	e.Statuses = cleanReviewStatuses(e.Statuses)
	switch e.Verdict {
	case VerdictCrossOriginNoRel:
		return fmt.Sprintf("%s %s opens cross-origin links with target=\"_blank\" and no noopener/noreferrer (%s) — reverse-tabnabbing shape on older browsers; %d hit(s), identities %s, statuses %v — signal only: modern browsers imply noopener; fix if confirmed: add rel=\"noopener noreferrer\"",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameOriginNoRel:
		return fmt.Sprintf("%s %s opens same-origin links with target=\"_blank\" and no noopener/noreferrer (%s); %d hit(s), identities %s, statuses %v — signal only; fix: add rel=\"noopener\"",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictProtected:
		return fmt.Sprintf("%s %s opens _blank links with noopener/noreferrer (%s) — the good shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s inventoried _blank link shape (%s) — unrecognised verdict, no claim made; signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories _blank link shapes in served
// HTML, loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {

	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shape string) {
		method := reviewDisplayMethod(ex.Method)
		key := strings.Join([]string{method, template, verdict,
			reviewOriginKey(ex.URL)}, "\x00")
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
		if label := reviewDisplayLabel(ex.IdentityLabel); label != "" {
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
		if err != nil || page.Host == "" || !validPort(page) {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !strings.Contains(strings.ToLower(body), "<a") &&
			!strings.Contains(strings.ToLower(body), "<area") &&
			!strings.Contains(strings.ToLower(body), "<form") {
			continue
		}
		template := templateOf(ex.URL)
		tags := scanTags(body)
		// The first <base href> in the document decides
		// what relative hrefs resolve against, and the
		// first <base target> is the default target for
		// links that carry none of their own.
		base := page
		baseTarget := ""
		seenBaseHref, seenBaseTarget := false, false
		for _, tag := range tags {
			if tag.name != "base" {
				continue
			}
			if href, ok := tag.attrs["href"]; ok && !seenBaseHref {
				seenBaseHref = true
				if ref, err := url.Parse(normalizeRef(href, page.Scheme)); err == nil &&
					validPort(ref) &&
					(ref.Scheme == "" || ref.Host != "" &&
						(strings.EqualFold(ref.Scheme, "http") ||
							strings.EqualFold(ref.Scheme, "https"))) {
					base = page.ResolveReference(ref)
				}
			}
			if target, ok := tag.attrs["target"]; ok && !seenBaseTarget {
				seenBaseTarget = true
				baseTarget = target
			}
		}
		for _, tag := range append(tags, submitterTags(tags)...) {
			if tag.name != "a" && tag.name != "area" && tag.name != "form" {
				continue
			}
			target, ok := tag.attrs["target"]
			if !ok || strings.TrimSpace(target) == "" {
				target = baseTarget
			}
			if !strings.EqualFold(strings.TrimSpace(target), "_blank") {
				continue
			}
			href, ok := tag.attrs["href"]
			if tag.name == "form" {
				// A _blank form submission opens the same
				// new context as a _blank link (review
				// 2026-12-29b); its action is the target URL.
				href, ok = tag.attrs["action"]
			}
			if !ok {
				continue
			}
			href = normalizeRef(href, base.Scheme)
			if href == "" {
				continue
			}
			ref, err := url.Parse(href)
			if err != nil || !validPort(ref) {
				continue
			}
			scheme := strings.ToLower(ref.Scheme)
			if scheme != "" && scheme != "http" && scheme != "https" {
				continue // mailto:, tel:, javascript: etc.
			}
			if scheme != "" && ref.Host == "" ||
				strings.HasPrefix(href, "//") && ref.Host == "" {
				continue // authority-less https://, //?q: invalid
			}
			relation := "same-origin"
			switch {
			case ref.Host != "":
				effective := *ref
				if effective.Scheme == "" {
					effective.Scheme = base.Scheme
				}
				relation = originRelation(page, &effective)
			case scheme == "":
				relation = originRelation(page, base.ResolveReference(ref))
			}
			if _, download := tag.attrs["download"]; download &&
				relation == "same-origin" {
				// A same-origin download is honoured as a
				// download: target is ignored and no new
				// tab/opener is created (review
				// 2026-12-29). Cross-origin, the download
				// attribute is ignored and the _blank
				// navigation still happens.
				continue
			}
			relClass := relClassOf(tag.attrs["rel"])
			shape := relation + ":" + relClass
			switch {
			case relClass != "no-rel":
				add(ex, template, VerdictProtected, false, shape)
			case relation == "cross-origin":
				add(ex, template, VerdictCrossOriginNoRel, true, shape)
			default:
				add(ex, template, VerdictSameOriginNoRel, false, shape)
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
		if out[i].Verdict != out[j].Verdict {
			return out[i].Verdict < out[j].Verdict
		}
		return reviewEntryTieKey(out[i]) < reviewEntryTieKey(out[j])
	})
	return out
}

func relClassOf(rel string) string {
	hasNoopener, hasNoreferrer := false, false
	for _, tok := range strings.FieldsFunc(strings.ToLower(rel), func(r rune) bool {
		// HTML space characters only: NBSP does not
		// separate rel tokens in a browser.
		return r == ' ' || r == '\t' || r == '\n' || r == '\f' || r == '\r'
	}) {
		switch tok {
		case "noopener":
			hasNoopener = true
		case "noreferrer":
			hasNoreferrer = true
		}
	}
	switch {
	case hasNoopener && hasNoreferrer:
		return "rel=noopener+noreferrer"
	case hasNoopener:
		return "rel=noopener"
	case hasNoreferrer:
		return "rel=noreferrer"
	}
	return "no-rel"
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
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		if folded, ok := reviewTemplateSegment(seg); ok {
			parts = append(parts, folded)
		} else if isIDShaped(seg) {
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

// attrValue returns a tag attribute's value and presence:
// exact name, first occurrence wins, entity-decoded.
func attrValue(tag, name string) (string, bool) {
	value, ok := parseAttrs(tag)[name]
	return value, ok
}

// parseAttrs tokenises a tag's attributes: exact names
// (lower-cased, first duplicate wins), quoted values
// consumed whole and entity-decoded. An attribute glued
// to the previous quoted value with no separating space
// is recovered the way browsers recover it.
func parseAttrs(tag string) map[string]string {
	i := 0
	if i < len(tag) && tag[i] == '<' {
		i++
		if i < len(tag) && tag[i] == '/' {
			i++
		}
		for i < len(tag) && (isASCIIAlnum(tag[i]) || tag[i] == '-') {
			i++
		}
	}
	attrs, _ := parseAttrsAt(tag, i)
	return attrs
}

// parseAttrsAt parses attributes from just after a tag
// name to the closing ">", returning the map and the
// index just past ">", or -1 if the tag never closes.
// Quoted values are consumed whole; a quote inside an
// unquoted value (title=don't) is data, not a delimiter.
func parseAttrsAt(tag string, i int) (map[string]string, int) {
	attrs := map[string]string{}
	for i < len(tag) {
		for i < len(tag) && (isHTMLSpace(tag[i]) || tag[i] == '/') {
			i++
		}
		if i >= len(tag) {
			return attrs, -1
		}
		if tag[i] == '>' {
			return attrs, i + 1
		}
		start := i
		for i < len(tag) && !isHTMLSpace(tag[i]) && tag[i] != '=' &&
			tag[i] != '/' && tag[i] != '>' {
			i++
		}
		name := strings.ToLower(tag[start:i])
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
				attrs[name] = html.UnescapeString(value)
			}
		}
	}
	return attrs, -1
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

func isASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

type htmlTag struct {
	name  string
	attrs map[string]string
	// formIdx is the index in scanTags' output of the
	// ancestor form element, or -1 (review 2026-12-29c).
	formIdx int
}

// rawTextElements carry text, not markup: an anchor
// quoted inside one is not a link. Template content is
// inert until cloned, and noscript content is text when
// scripting is enabled.
var rawTextElements = map[string]bool{
	"script": true, "style": true, "textarea": true,
	"title": true, "xmp": true, "noscript": true,
	"iframe": true, "noembed": true, "noframes": true,
}

// scanTags returns the opening tags in a body in order,
// skipping comments and raw-text element content, with
// quoted attribute values consumed whole so markup
// quoted inside an attribute is never a tag.
func scanTags(body string) []htmlTag {
	lower := asciiLower(body)
	var out []htmlTag
	templateDepth := 0
	currentForm := -1
	var stack []foreignCtx
	inSelect := false
	framesetDepth := 0
	framesetDone := false
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			break
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			// Abruptly closed empty comments <!--> and
			// <!---> end at once; --!> also closes.
			if strings.HasPrefix(body[i:], "<!-->") {
				i += 5
				continue
			}
			if strings.HasPrefix(body[i:], "<!--->") {
				i += 6
				continue
			}
			end, term := commentEnd(body[i+4:])
			if end < 0 {
				break
			}
			i += 4 + end + term
			continue
		}
		if foreignRootOf(stack) != "" &&
			strings.HasPrefix(body[i:], "<![CDATA[") {
			end := strings.Index(body[i+9:], "]]>")
			if end < 0 {
				break
			}
			i += 9 + end + 3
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
			if i+1 < len(body) && (body[i+1] == '!' ||
				body[i+1] == '?' || body[i+1] == '/') {
				// <!doctype, <?pi, </>, <![CDATA[: bogus
				// comment to ">", so markup quoted inside
				// it stays inert.
				if gt := strings.IndexByte(body[i:], '>'); gt >= 0 {
					i += gt + 1
				} else {
					break
				}
			} else {
				i++ // stray "<" is text, not a comment
			}
			continue
		}
		name := lower[start:k]
		if k < len(body) && !isHTMLSpace(body[k]) &&
			body[k] != '/' && body[k] != '>' {
			// The tag name continues past the ASCII
			// run (<a:foo>, <a.foo>): an unknown
			// element, not the element it prefixes.
			_, end := parseAttrsAt(body, k)
			if end < 0 {
				break
			}
			i = end
			continue
		}
		attrs, end := parseAttrsAt(body, k)
		if end < 0 {
			break // unterminated tag
		}
		selfClosing := end >= 2 && body[end-2] == '/'
		if closing {
			if name == "template" && templateDepth > 0 {
				templateDepth--
			}
			if name == "form" && templateDepth == 0 &&
				foreignRootOf(stack) == "" {
				currentForm = -1
			}
			if templateDepth == 0 && foreignRootOf(stack) == "" {
				if name == "select" {
					inSelect = false
				}
				if name == "frameset" && framesetDepth > 0 {
					framesetDepth--
					if framesetDepth == 0 {
						framesetDone = true
					}
				}
			}
			stack = popForeign(stack, name)
			i = end
			continue
		}
		i = end
		if root := foreignRootOf(stack); root != "" {
			switch {
			case isBreakout(name, attrs):
				stack = nil // HTML again; fall through
			case name == "svg" || name == "math":
				if !selfClosing {
					stack = append(stack, foreignCtx{name: name})
				}
				continue
			case isIntegrationPoint(name, attrs):
				if !selfClosing {
					stack = append(stack,
						foreignCtx{name: name, integration: true})
				}
				continue
			case name == "template":
				templateDepth++
				continue
			case root == "svg" && name == "a":
				// SVG <a> is a real link; fall through.
			default:
				if rawTextElements[name] && !selfClosing {
					i = skipRawText(lower, i, name)
				}
				continue
			}
		}
		if name == "plaintext" && templateDepth == 0 &&
			!inSelect && framesetDepth == 0 && !framesetDone {
			break
		}
		if rawTextElements[name] {
			i = skipRawText(lower, i, name)
		}
		if templateDepth == 0 {
			if inSelect && (name == "input" || name == "keygen" ||
				name == "textarea" || name == "table") {
				inSelect = false
			}
			switch {
			case name == "select" && framesetDepth == 0 && !framesetDone:
				inSelect = !inSelect
				continue
			case name == "frameset" && !inSelect && !framesetDone:
				framesetDepth++
				continue
			case inSelect || framesetDepth > 0 || framesetDone:
				continue // a/area/form/base tokens ignored here
			}
		}
		if templateDepth > 0 {
			if name == "template" {
				templateDepth++
			}
			continue
		}
		if name == "template" {
			templateDepth = 1
			continue
		}
		if (name == "svg" || name == "math") && !selfClosing {
			stack = append(stack, foreignCtx{name: name})
		}
		out = append(out, htmlTag{name: name, attrs: attrs, formIdx: currentForm})
		if name == "form" && currentForm < 0 {
			// A nested <form> start tag is ignored while
			// a form is open; the first form owns the
			// submitters inside it.
			currentForm = len(out) - 1
		}
	}
	return out
}

// commentEnd returns the offset and length of the
// earliest comment terminator ("-->" or "--!>") in s.
func commentEnd(s string) (int, int) {
	end, term := strings.Index(s, "-->"), 3
	if bang := strings.Index(s, "--!>"); bang >= 0 &&
		(end < 0 || bang < end) {
		end, term = bang, 4
	}
	return end, term
}

// skipRawText returns the index just past the matching
// close tag for a raw-text element whose content starts
// at from.
func skipRawText(lower string, from int, name string) int {
	if name == "script" {
		close := scriptClose(lower, from)
		if close < 0 {
			return len(lower)
		}
		gt := strings.IndexByte(lower[close:], '>')
		if gt < 0 {
			return len(lower)
		}
		return close + gt + 1
	}
	for from < len(lower) {
		close := strings.Index(lower[from:], "</"+name)
		if close < 0 {
			return len(lower)
		}
		close += from
		after := close + 2 + len(name)
		if after < len(lower) &&
			!strings.ContainsRune(" \t\n\f\r/>", rune(lower[after])) {
			from = after
			continue
		}
		gt := strings.IndexByte(lower[close:], '>')
		if gt < 0 {
			return len(lower)
		}
		return close + gt + 1
	}
	return len(lower)
}

// scriptClose finds the </script> that really ends a
// script element, honouring the script-data escaped and
// double-escaped states: inside <!-- <script> ... the
// first </script> only exits double-escape, so markup
// quoted after it is still script text.
func scriptClose(lower string, from int) int {
	escaped, double := false, false
	for i := from; i < len(lower); i++ {
		switch {
		case strings.HasPrefix(lower[i:], "<!-->"):
			// Abrupt comment close exits escape at once.
			if escaped && !double {
				escaped = false
			}
			i += 4
		case strings.HasPrefix(lower[i:], "<!--->"):
			if escaped && !double {
				escaped = false
			}
			i += 5
		case strings.HasPrefix(lower[i:], "<!--"):
			if !double {
				escaped = true
			}
			i += 3
		case strings.HasPrefix(lower[i:], "-->"):
			if escaped && !double {
				escaped = false
			}
			i += 2
		case strings.HasPrefix(lower[i:], "</script") &&
			tagNameBoundary(lower, i+8):
			if double {
				double = false
				i += 7
				continue
			}
			return i
		case strings.HasPrefix(lower[i:], "<script") &&
			tagNameBoundary(lower, i+7):
			if escaped && !double {
				double = true
			}
			i += 6
		}
	}
	return -1
}

// tagNameBoundary reports whether the byte at i ends a
// tag name the way the HTML tokenizer ends it.
func tagNameBoundary(s string, i int) bool {
	return i >= len(s) || s[i] == ' ' || s[i] == '\t' ||
		s[i] == '\n' || s[i] == '\f' || s[i] == '\r' ||
		s[i] == '/' || s[i] == '>'
}

// normalizeRef applies the URL cleanups browsers perform
// before parsing: tab/LF/CR removed everywhere, leading
// and trailing C0 controls/space trimmed, and backslashes
// read as slashes in special-scheme and protocol-relative
// references (https:\\host, \\host). Special-scheme slash
// recovery is scheme-aware against the base scheme: two
// or more slashes name an authority, zero or one slash
// is a relative path when the scheme matches the base
// (https:evil.example/x stays on the base origin) and
// names an authority when it differs.
func normalizeRef(ref, baseScheme string) string {
	ref = wsStripReplacer.Replace(ref)
	ref = strings.Trim(ref, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	lower := strings.ToLower(ref)
	for _, scheme := range []string{"https:", "http:"} {
		if strings.HasPrefix(lower, scheme) {
			rest := ref[len(scheme):]
			slashes := 0
			for slashes < len(rest) &&
				(rest[slashes] == '/' || rest[slashes] == '\\') {
				slashes++
			}
			rest = rest[slashes:]
			switch {
			case slashes >= 2:
				ref = scheme + "//" + rest
			case strings.EqualFold(scheme[:len(scheme)-1], baseScheme):
				ref = rest
				if slashes == 1 {
					ref = "/" + rest
				}
				head, tail := ref, ""
				if i := strings.IndexAny(ref, "?#"); i >= 0 {
					head, tail = ref[:i], ref[i:]
				}
				return strings.ReplaceAll(head, "\\", "/") + tail
			default:
				// Differing scheme: an authority, or
				// invalid when there is none (http:?q
				// parses host-less and the caller
				// drops it).
				ref = scheme + "//" + rest
			}
			head, tail := ref, ""
			if i := strings.IndexAny(ref, "?#"); i >= 0 {
				head, tail = ref[:i], ref[i:]
			}
			return decodePercentHost(strings.ReplaceAll(head, "\\", "/") + tail)
		}
	}
	if len(ref) >= 2 && (ref[0] == '/' || ref[0] == '\\') &&
		(ref[1] == '/' || ref[1] == '\\') {
		// Protocol-relative, extra slashes ignored.
		rest := strings.TrimLeft(ref, "/\\")
		head, tail := rest, ""
		if i := strings.IndexAny(rest, "?#"); i >= 0 {
			head, tail = rest[:i], rest[i:]
		}
		return decodePercentHost("//" + strings.ReplaceAll(head, "\\", "/") + tail)
	}
	return ref
}

// decodePercentHost percent-decodes the authority host
// of an absolute or protocol-relative reference the way
// browsers do; Go's parser rejects escapes there and
// would drop the link entirely.
func decodePercentHost(raw string) string {
	i := strings.Index(raw, "//")
	if i < 0 || i > len("https:") {
		return raw // only an anchored authority counts
	}
	rest := raw[i+2:]
	end := len(rest)
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		end = j
	}
	authority := rest[:end]
	hostport, prefix := authority, ""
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

// validPort reports whether u's port, if any, is one a
// browser accepts: digits naming at most 65535. Go's
// parser accepts 99999, which browsers reject outright.
func validPort(u *url.URL) bool {
	p := u.Port()
	if p == "" {
		return true
	}
	n, err := strconv.Atoi(p)
	return err == nil && n <= 65535
}

// originRelation classifies ref against page: same-origin,
// cross-origin, or "" when unparseable/opaque.
func originRelation(page, ref *url.URL) string {
	if ref.Host == "" {
		return "same-origin"
	}
	// Default-port equivalence: https://h == https://h:443,
	// and hostname spellings fold the way browsers fold
	// them (trailing dot, 127.1, expanded IPv6).
	if strings.EqualFold(page.Scheme, ref.Scheme) &&
		canonicalHostname(page.Hostname()) == canonicalHostname(ref.Hostname()) &&
		effectivePort(page) == effectivePort(ref) {
		return "same-origin"
	}
	return "cross-origin"
}

// canonicalHostname folds a hostname the way WHATWG URL
// parsing does for origin comparison: lower case, one
// trailing dot dropped, IPv4 spellings (127.1,
// 0x7f000001, 0177.0.0.1) in dotted decimal, and IPv6
// spellings compressed (an IPv4-mapped address stays
// distinct from the plain IPv4 origin).
func canonicalHostname(host string) string {
	host = foldHostIDNA(strings.ToLower(host))
	if strings.HasSuffix(host, "..") {
		// A double trailing dot is a distinct domain,
		// not the IPv4 or single-dot origin.
		return host
	}
	host = strings.TrimSuffix(host, ".")
	if ip, ok := parseWHATWGIPv4(host); ok {
		return ip
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil && strings.Contains(host, ":") {
			return "::ffff:" + v4.String()
		}
		return ip.String()
	}
	return host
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

// normalizeLabel folds an identity label to its first
// field, dropping format characters and blanking
// controls, so padded spellings aggregate and a label
// cannot inject Detail lines.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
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

// parsePage parses a recorded page URL, percent-decoding
// a host Go's parser rejects the way browsers do.
func parsePage(raw string) (*url.URL, error) {
	raw = review28bCleanPageURL(raw)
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

// asciiLower lower-cases ASCII letters only, preserving
// byte offsets in bodies with invalid UTF-8.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// Foreign-content (svg/math) handling, wave9 BQ,
// mirroring basetag: elements inside svg/math are not
// HTML elements (an SVG <script src> / <link> / MathML
// <a> loads nothing), while integration-point and
// breakout descendants are HTML again. An SVG <a> is a
// real link and an SVG <script> loads via href.
type foreignCtx struct {
	name        string
	integration bool
}

func foreignRootOf(stack []foreignCtx) string {
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i].integration {
			return ""
		}
		if stack[i].name == "svg" || stack[i].name == "math" {
			return stack[i].name
		}
	}
	return ""
}

var breakoutElements = map[string]bool{
	"b": true, "big": true, "blockquote": true, "body": true,
	"br": true, "center": true, "code": true, "dd": true,
	"div": true, "dl": true, "dt": true, "em": true,
	"embed": true, "h1": true, "h2": true, "h3": true,
	"h4": true, "h5": true, "h6": true, "head": true,
	"hr": true, "i": true, "img": true, "li": true,
	"listing": true, "menu": true, "meta": true, "nobr": true,
	"ol": true, "p": true, "pre": true, "ruby": true,
	"s": true, "small": true, "span": true, "strong": true,
	"strike": true, "sub": true, "sup": true, "table": true,
	"tt": true, "u": true, "ul": true, "var": true,
}

func isIntegrationPoint(name string, attrs map[string]string) bool {
	switch name {
	case "foreignobject", "desc", "title",
		"mi", "mo", "mn", "ms", "mtext":
		return true
	case "annotation-xml":
		enc := strings.ToLower(strings.Trim(attrs["encoding"], " \t\n\f\r"))
		return enc == "text/html" || enc == "application/xhtml+xml"
	}
	return false
}

func isBreakout(name string, attrs map[string]string) bool {
	if breakoutElements[name] {
		return true
	}
	if name == "font" {
		_, color := attrs["color"]
		_, face := attrs["face"]
		_, size := attrs["size"]
		return color || face || size
	}
	return false
}

func popForeign(stack []foreignCtx, name string) []foreignCtx {
	for k := len(stack) - 1; k >= 0; k-- {
		if stack[k].name == name {
			return stack[:k]
		}
	}
	return stack
}
