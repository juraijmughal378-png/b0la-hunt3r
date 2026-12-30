// Package frameguard inventories iframe framing shapes
// in recorded HTML responses: who the page frames, and
// with what sandbox.
//
// Why it matters: an unsandboxed cross-origin iframe
// can run scripts, submit forms, open popups and
// navigate the top page — a compromised or malicious
// framed origin gets real capabilities in the victim's
// browsing context. A sandbox carrying both
// allow-scripts and allow-same-origin on a cross-origin
// frame is the classic self-defeating combination: the
// framed document can reach its own sandbox attribute
// through the parent when same-origin treatment is
// granted. Header-policy modules judge who may frame
// us; this module judges who we frame.
//
// Verdicts:
//   - frameguard_cross_origin_unsandboxed (loud):
//     cross-origin iframe with no sandbox attribute.
//   - frameguard_sandbox_escape_combo (loud): sandbox
//     with allow-scripts + allow-same-origin on a
//     cross-origin frame.
//   - frameguard_http_frame (loud): https page framing
//     an http origin (mixed framing).
//   - frameguard_opaque_src (loud): unsandboxed iframe
//     with a data:/blob: src — opaque-origin documents
//     whose treatment varies by browser (panel review
//     2026-12-12).
//   - frameguard_sandboxed (quiet): cross-origin iframe
//     with a restrictive sandbox — the good shape.
//   - frameguard_same_origin (quiet): same-origin
//     iframes inventoried.
//
// Framed hosts are recorded; full URLs are not. Signals,
// not findings: payment and embed widgets are often
// deliberate unsandboxed frames.
package frameguard

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

const (
	VerdictCrossOriginUnsandboxed = "frameguard_cross_origin_unsandboxed"
	VerdictSandboxEscapeCombo     = "frameguard_sandbox_escape_combo"
	VerdictHTTPFrame              = "frameguard_http_frame"
	VerdictOpaqueSrc              = "frameguard_opaque_src"
	VerdictSandboxed              = "frameguard_sandboxed"
	VerdictSameOrigin             = "frameguard_same_origin"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var (
	// Quote-aware tag span: a '>' inside a quoted value
	// does not end the tag (hardening 2026-12-16).
	frameTagRe = regexp.MustCompile(`(?is)<(?:iframe|base)(?:[\t\n\f\r /](?:[^>"']|"[^"]*"|'[^']*')*)?>`)
)

// Entry is one aggregated frameguard signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Hosts      []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	// Scrub every rendered field so a hand-built entry
	// cannot leak a secret-shaped method, template,
	// identity or host (2026-12-19).
	e.Method = normalizeMethod(e.Method)
	e.Template = scrubTemplate(e.Template)
	ids := make([]string, 0, len(e.Identities))
	seen := map[string]bool{}
	for _, id := range e.Identities {
		if id = displayLabel(normalizeLabel(id)); id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
			if len(ids) == 64 {
				break
			}
		}
	}
	hosts := make([]string, 0, len(e.Hosts))
	seen = map[string]bool{}
	for _, host := range e.Hosts {
		if host = displayHost(host); host != "" && !seen[host] {
			seen[host] = true
			hosts = append(hosts, host)
			if len(hosts) == 64 {
				break
			}
		}
	}
	if e.Hits < 0 {
		e.Hits = 0
	}
	// Dedupe and drop impossible statuses so a hand-built
	// Detail cannot inflate its line (2026-12-28b).
	statuses := make([]int, 0, len(e.Statuses))
	seenStatus := map[int]bool{}
	for _, status := range e.Statuses {
		if status < 100 || status > 599 || seenStatus[status] {
			continue
		}
		seenStatus[status] = true
		statuses = append(statuses, status)
		if len(statuses) == 64 {
			break
		}
	}
	e.Statuses = statuses
	idsJoined := strings.Join(ids, ", ")
	hostsJoined := strings.Join(hosts, ", ")
	switch e.Verdict {
	case VerdictCrossOriginUnsandboxed:
		return signalOnlyDetail(fmt.Sprintf("%s %s frames cross-origin content without a sandbox (%s) — framed origin keeps script/form/popup/top-navigation capabilities; %d hit(s), identities %s, statuses %v — signal only: payment/embed widgets may be deliberate; fix if not: sandbox with the minimum allow-* tokens",
			e.Method, e.Template, hostsJoined, e.Hits, idsJoined, e.Statuses))
	case VerdictSandboxEscapeCombo:
		return signalOnlyDetail(fmt.Sprintf("%s %s frames cross-origin content with allow-scripts + allow-same-origin (%s) — the self-defeating sandbox combination; %d hit(s), identities %s, statuses %v — signal only: confirm the framed origin is fully trusted; fix if not: drop one of the two tokens",
			e.Method, e.Template, hostsJoined, e.Hits, idsJoined, e.Statuses))
	case VerdictHTTPFrame:
		return signalOnlyDetail(fmt.Sprintf("%s %s is https but frames an http origin (%s) — mixed framing downgrade; %d hit(s), identities %s, statuses %v — signal only: confirm production scheme; fix if confirmed: frame over https only",
			e.Method, e.Template, hostsJoined, e.Hits, idsJoined, e.Statuses))
	case VerdictOpaqueSrc:
		return signalOnlyDetail(fmt.Sprintf("%s %s frames an unsandboxed data:/blob: document — opaque-origin treatment varies by browser; %d hit(s), identities %s, statuses %v — signal only: confirm the content is first-party; fix if not: sandbox it or serve it from a real origin",
			e.Method, e.Template, e.Hits, idsJoined, e.Statuses))
	case VerdictSandboxed:
		return signalOnlyDetail(fmt.Sprintf("%s %s frames cross-origin content with a restrictive sandbox (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, hostsJoined, e.Hits, idsJoined, e.Statuses))
	case VerdictSameOrigin:
		return signalOnlyDetail(fmt.Sprintf("%s %s frames same-origin content (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, hostsJoined, e.Hits, idsJoined, e.Statuses))
	default:
		// An unknown verdict is unjudged, never the
		// same-origin claim (2026-12-28b).
		return signalOnlyDetail(fmt.Sprintf("%s %s has an unjudged verdict, no claim made (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, hostsJoined, e.Hits, idsJoined, e.Statuses))
	}
}

// Analyze inventories iframe framing shapes in served
// HTML responses, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
		identities map[string]bool
		statuses   map[int]bool
		hosts      map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, host string) {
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
				hosts:      map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if id := displayLabel(normalizeLabel(ex.IdentityLabel)); id != "" {
			g.identities[id] = true
		}
		g.statuses[ex.Status] = true
		if host != "" {
			g.hosts[host] = true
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
		if !strings.Contains(strings.ToLower(body), "<iframe") {
			continue
		}
		body = maskInertMarkup(body)
		page, err := parsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		httpsPage := strings.EqualFold(page.Scheme, "https")
		// A browser resolves relative frame srcs against
		// the document base URL: the first <base href>
		// before the iframe retargets it (2026-12-19).
		base := page
		baseSet := false

		for _, loc := range frameTagRe.FindAllStringIndex(body, -1) {
			tag := body[loc[0]:loc[1]]
			attrs := parseAttrs(tag)
			if isBaseTag(tag) {
				if !baseSet {
					if href, ok := attrs["href"]; ok {
						// The first base WITH an href sets the
						// document base URL, even when empty
						// (resolves to the page) or unusable:
						// a later base never retargets
						// (2026-12-28b).
						baseSet = true
						if strings.TrimSpace(href) != "" {
							if resolved := resolve(page,
								normalizeRef(href, page.Scheme)); resolved != nil &&
								resolved.Host != "" &&
								(strings.EqualFold(resolved.Scheme, "http") ||
									strings.EqualFold(resolved.Scheme, "https")) {
								base = resolved
							}
						}
					}
				}
				continue
			}
			if _, hasSrcdoc := attrs["srcdoc"]; hasSrcdoc {
				// srcdoc takes precedence over src, and the
				// srcdoc document inherits the page origin:
				// allow-scripts + allow-same-origin there is
				// the self-defeating combo (the framed script
				// can remove its own sandbox), so it is loud
				// even though a plain srcdoc frame frames no
				// foreign origin (review 2026-12-29).
				if sandboxValue, ok := attrs["sandbox"]; ok {
					tokens := map[string]bool{}
					for _, tok := range asciiFields(strings.ToLower(sandboxValue)) {
						tokens[tok] = true
					}
					if tokens["allow-scripts"] && tokens["allow-same-origin"] {
						add(ex, template, VerdictSandboxEscapeCombo, true,
							displayHost(canonicalHost(page.Hostname())))
					}
				}
				continue
			}
			src, ok := attrs["src"]
			if !ok || strings.TrimSpace(src) == "" {
				continue // about:blank-equivalent: no framed origin
			}
			normalized := normalizeRef(src, base.Scheme)
			lowerSrc := strings.ToLower(normalized)
			sandboxValue, hasSandbox := attrs["sandbox"]
			if strings.HasPrefix(lowerSrc, "data:") ||
				strings.HasPrefix(lowerSrc, "blob:") {
				if !hasSandbox {
					add(ex, template, VerdictOpaqueSrc, true, "")
				}
				continue
			}
			resolved := resolve(base, normalized)
			if resolved == nil || resolved.Host == "" {
				continue
			}
			if scheme := strings.ToLower(resolved.Scheme); scheme != "http" && scheme != "https" {
				continue
			}
			host := canonicalHost(resolved.Hostname())
			recordedHost := displayHost(host)
			crossOrigin := !sameOrigin(page, resolved)
			// Loopback http is a secure context: framing it
			// from https is not mixed content.
			if httpsPage && strings.EqualFold(resolved.Scheme, "http") &&
				!isLoopbackHost(host) {
				add(ex, template, VerdictHTTPFrame, true, recordedHost)
			}
			if !crossOrigin {
				add(ex, template, VerdictSameOrigin, false, recordedHost)
				continue
			}
			if !hasSandbox {
				add(ex, template, VerdictCrossOriginUnsandboxed, true, recordedHost)
				continue
			}
			tokens := map[string]bool{}
			// ASCII whitespace only: NBSP does not separate
			// sandbox tokens in a browser.
			for _, tok := range asciiFields(strings.ToLower(sandboxValue)) {
				tokens[tok] = true
			}
			if tokens["allow-scripts"] && tokens["allow-same-origin"] {
				add(ex, template, VerdictSandboxEscapeCombo, true, recordedHost)
			} else {
				add(ex, template, VerdictSandboxed, false, recordedHost)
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
		g.entry.Hosts = sortedKeys(g.hosts)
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

// resolve parses an iframe src against the page URL.
func resolve(page *url.URL, src string) *url.URL {
	ref, err := parseRef(src)
	if err != nil {
		return nil
	}
	return page.ResolveReference(ref)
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
		seg = cleanSegment(seg)
		if seg == "" {
			continue
		}
		if containsSecretShape(seg) || isEmailShaped(seg) ||
			credentialPrefixedValue(seg) {
			parts = append(parts, "{redacted}")
			continue
		}
		if utf8.RuneCountInString(seg) > 128 {
			parts = append(parts, "{redacted}")
		} else if folded, ok := foldIDSegment(seg); ok {
			parts = append(parts, folded)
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

// foldIDSegment folds identifier spellings the bare
// numeric/UUID/ObjectId rule misses: signed numbers,
// prefixed sequential IDs (usr_41, doc-9) and an ID
// with a file extension (42.json), cspguard parity
// (2026-12-26: these printed the ID verbatim).
func foldIDSegment(seg string) (string, bool) {
	if isIDShaped(seg) {
		return "{id}", true
	}
	if len(seg) > 1 && (seg[0] == '-' || seg[0] == '+') &&
		isAllDigits(seg[1:]) {
		return "{id}", true
	}
	if i := strings.LastIndex(seg, "."); i > 0 &&
		isAllDigits(seg[:i]) && isAllLetters(seg[i+1:]) {
		return "{id}." + seg[i+1:], true
	}
	if i := strings.LastIndexAny(seg, "-_"); i > 0 &&
		isAllDigits(seg[i+1:]) && hasLetter(seg[:i]) {
		return seg[:i+1] + "{id}", true
	}
	return "", false
}

func isAllLetters(s string) bool {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return s != ""
}

func hasLetter(s string) bool {
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return true
		}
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

// parseAttrs returns a tag's attributes, first occurrence
// winning as in HTML parsing, values entity-decoded.
// It is a scanner, not a regex anchored on whitespace:
// browsers recover from a missing-whitespace-between-
// attributes parse error, so an attribute glued to the
// previous quoted value (title="t"src=…, src="…"sandbox=…)
// is a real attribute (2026-12-28). Quoted values are
// consumed whole, so lookalikes inside a quoted title
// (and data-src / data-sandbox) stay inert.
func parseAttrs(tag string) map[string]string {
	attrs := map[string]string{}
	i := 0
	// Skip "<name" (or "</name").
	for i < len(tag) && tag[i] != ' ' && tag[i] != '\t' &&
		tag[i] != '\n' && tag[i] != '\f' && tag[i] != '\r' &&
		tag[i] != '/' && tag[i] != '>' {
		i++
	}
	isSpace := func(c byte) bool {
		return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
	}
	for i < len(tag) {
		for i < len(tag) && (isSpace(tag[i]) || tag[i] == '/') {
			i++
		}
		if i >= len(tag) || tag[i] == '>' {
			break
		}
		start := i
		for i < len(tag) && !isSpace(tag[i]) && tag[i] != '=' &&
			tag[i] != '/' && tag[i] != '>' {
			i++
		}
		name := strings.ToLower(tag[start:i])
		for i < len(tag) && isSpace(tag[i]) {
			i++
		}
		value := ""
		if i < len(tag) && tag[i] == '=' {
			i++
			for i < len(tag) && isSpace(tag[i]) {
				i++
			}
			if i < len(tag) && (tag[i] == '"' || tag[i] == '\'') {
				quote := tag[i]
				i++
				vstart := i
				for i < len(tag) && tag[i] != quote {
					i++
				}
				value = tag[vstart:i]
				if i < len(tag) {
					i++
				}
			} else {
				vstart := i
				for i < len(tag) && !isSpace(tag[i]) && tag[i] != '>' {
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
	return attrs
}

// maskInertMarkup blanks markup a browser would not turn
// into a framed document: comments (abrupt closings
// included), raw-text/RCDATA element content (script,
// style, textarea, title, xmp, noembed, noframes),
// noscript content (scripting on), template content
// (inert until cloned), iframe fallback content,
// plaintext tail, svg/math content outside HTML
// integration points, and every non-iframe tag itself —
// so an iframe quoted in an attribute value or a script
// string never counts. Iframe opening tags are kept.
func maskInertMarkup(body string) string {
	buf := []byte(body)
	maskRange(buf, body, strings.ToLower(body), 0, len(body), 0)
	return string(buf)
}

func blankRange(buf []byte, from, to int) {
	for i := from; i < to && i < len(buf); i++ {
		if buf[i] != '\n' {
			buf[i] = ' '
		}
	}
}

func maskRange(buf []byte, orig, lower string, from, to, depth int) {
	for i := from; i < to; {
		j := strings.IndexByte(lower[i:to], '<')
		if j < 0 {
			return
		}
		i += j
		if strings.HasPrefix(lower[i:to], "<!--") {
			end := commentEnd(lower, i, to)
			blankRange(buf, i, end)
			i = end
			continue
		}
		if end, bogus := bogusCommentEnd(lower, i, to); bogus {
			blankRange(buf, i, end)
			i = end
			continue
		}
		name, closing, tagEnd, ok := scanTag(lower, i, to)
		if !ok {
			i++
			continue
		}
		if tagEnd < 0 {
			blankRange(buf, i, to)
			return
		}
		if closing {
			blankRange(buf, i, tagEnd)
			i = tagEnd
			continue
		}
		switch name {
		case "base":
			// Kept: Analyze reads the first href as the
			// document base URL. Base is void; content
			// after it is ordinary markup.
			i = tagEnd
		case "iframe":
			end := skipRawText(lower, tagEnd, to, "iframe")
			blankRange(buf, tagEnd, end)
			i = end
		case "plaintext":
			blankRange(buf, i, to)
			return
		case "template":
			end := skipTemplate(lower, tagEnd, to)
			blankRange(buf, i, end)
			i = end
		case "script", "style", "textarea", "title", "xmp",
			"noembed", "noframes", "noscript":
			end := skipRawText(lower, tagEnd, to, name)
			blankRange(buf, i, end)
			i = end
		case "svg", "math":
			end := skipElement(lower, tagEnd, to, name)
			blankRange(buf, i, end)
			if depth < 16 {
				// HTML integration points inside foreign
				// content frame for real: restore and rescan.
				for _, span := range integrationSpans(lower, tagEnd, end) {
					copy(buf[span[0]:span[1]], orig[span[0]:span[1]])
					maskRange(buf, orig, lower, span[0], span[1], depth+1)
				}
			}
			i = end
		default:
			blankRange(buf, i, tagEnd)
			i = tagEnd
		}
	}
}

// scanTag parses a tag at lower[i] ('<'): name, closing
// flag, index just past '>' (-1 if unterminated), and
// whether a tag name was present at all.
func scanTag(lower string, i, to int) (string, bool, int, bool) {
	k := i + 1
	closing := k < to && lower[k] == '/'
	if closing {
		k++
	}
	start := k
	for k < to && (lower[k] >= 'a' && lower[k] <= 'z' ||
		lower[k] >= '0' && lower[k] <= '9' || lower[k] == '-') {
		k++
	}
	// The tag name runs to whitespace, "/" or ">":
	// <iframe:foo> is an unknown element, not a frame
	// (review 2026-12-29c).
	if start < k {
		for k < to && !tagBoundary(lower, k, to) && lower[k] != 0 {
			k++
		}
	}
	if start == k {
		return "", false, 0, false
	}
	var quote byte
	for end := k; end < to; end++ {
		c := lower[end]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
		} else if c == '"' || c == '\'' {
			quote = c
		} else if c == '>' {
			return lower[start:k], closing, end + 1, true
		}
	}
	return lower[start:k], closing, -1, true
}

// commentEnd returns the index just past an HTML comment
// starting at i, honouring abrupt closings (<!-->, <!--->)
// and the --!> form; an unterminated comment runs to to.
func commentEnd(lower string, i, to int) int {
	rest := lower[i:to]
	if strings.HasPrefix(rest, "<!-->") {
		return i + len("<!-->")
	}
	if strings.HasPrefix(rest, "<!--->") {
		return i + len("<!--->")
	}
	best := -1
	for _, closer := range []string{"-->", "--!>"} {
		if j := strings.Index(rest[4:], closer); j >= 0 {
			if end := i + 4 + j + len(closer); best < 0 || end < best {
				best = end
			}
		}
	}
	if best < 0 {
		return to
	}
	return best
}

// bogusCommentEnd reports a bogus comment at i — <?…>,
// <![CDATA[…]]> or <!…> in HTML content, and </ followed
// by a non-letter — which a browser consumes up to the
// first '>' without creating elements (2026-12-28b).
// Real comments (<!--) are handled by commentEnd.
func bogusCommentEnd(lower string, i, to int) (int, bool) {
	rest := lower[i:to]
	bogus := strings.HasPrefix(rest, "<?") ||
		(strings.HasPrefix(rest, "<!") && !strings.HasPrefix(rest, "<!--")) ||
		(strings.HasPrefix(rest, "</") &&
			(len(rest) == 2 || !(rest[2] >= 'a' && rest[2] <= 'z')))
	if !bogus {
		return i, false
	}
	if gt := strings.IndexByte(rest, '>'); gt >= 0 {
		return i + gt + 1, true
	}
	return to, true
}

func tagBoundary(lower string, i, to int) bool {
	return i >= to || strings.ContainsRune(" \t\n\f\r/>", rune(lower[i]))
}

// skipRawText returns the index just past </name>, or to.
func skipRawText(lower string, from, to int, name string) int {
	needle := "</" + name
	for from < to {
		i := strings.Index(lower[from:to], needle)
		if i < 0 {
			return to
		}
		i += from
		if tagBoundary(lower, i+len(needle), to) {
			gt := strings.IndexByte(lower[i:to], '>')
			if gt < 0 {
				return to
			}
			return i + gt + 1
		}
		from = i + len(needle)
	}
	return to
}

// skipTemplate returns the index just past the </template>
// matching the template whose content starts at from.
func skipTemplate(lower string, from, to int) int {
	depth := 1
	for i := from; i < to; {
		j := strings.IndexByte(lower[i:to], '<')
		if j < 0 {
			return to
		}
		i += j
		if strings.HasPrefix(lower[i:to], "<!--") {
			i = commentEnd(lower, i, to)
			continue
		}
		if end, bogus := bogusCommentEnd(lower, i, to); bogus {
			i = end
			continue
		}
		name, closing, tagEnd, ok := scanTag(lower, i, to)
		if !ok {
			i++
			continue
		}
		if tagEnd < 0 {
			return to
		}
		i = tagEnd
		switch {
		case name == "template" && !closing:
			depth++
		case name == "template" && closing:
			depth--
			if depth == 0 {
				return i
			}
		case !closing && isRawTextName(name):
			i = skipRawText(lower, i, to, name)
		}
	}
	return to
}

// skipElement returns the index just past the close tag
// matching an svg/math element whose content starts at
// from, honouring same-name nesting.
func skipElement(lower string, from, to int, name string) int {
	depth := 1
	for i := from; i < to; {
		j := strings.IndexByte(lower[i:to], '<')
		if j < 0 {
			return to
		}
		i += j
		if strings.HasPrefix(lower[i:to], "<!--") {
			i = commentEnd(lower, i, to)
			continue
		}
		if end, bogus := bogusCommentEnd(lower, i, to); bogus {
			i = end
			continue
		}
		tag, closing, tagEnd, ok := scanTag(lower, i, to)
		if !ok {
			i++
			continue
		}
		if tagEnd < 0 {
			return to
		}
		i = tagEnd
		switch {
		case tag == name && !closing:
			depth++
		case tag == name && closing:
			depth--
			if depth == 0 {
				return i
			}
		case tag == "template" && !closing:
			i = skipTemplate(lower, i, to)
		case !closing && isRawTextName(tag):
			i = skipRawText(lower, i, to, tag)
		}
	}
	return to
}

// integrationSpans returns content spans of HTML
// integration points (foreignObject, annotation-xml)
// inside foreign content, skipping template/raw content.
func integrationSpans(lower string, from, to int) [][2]int {
	var spans [][2]int
	for i := from; i < to; {
		j := strings.IndexByte(lower[i:to], '<')
		if j < 0 {
			break
		}
		i += j
		if strings.HasPrefix(lower[i:to], "<!--") {
			i = commentEnd(lower, i, to)
			continue
		}
		if end, bogus := bogusCommentEnd(lower, i, to); bogus {
			i = end
			continue
		}
		name, closing, tagEnd, ok := scanTag(lower, i, to)
		if !ok {
			i++
			continue
		}
		if tagEnd < 0 {
			break
		}
		tagStart := i
		i = tagEnd
		if closing {
			continue
		}
		if isBreakoutTag(name, lower[tagStart:tagEnd]) {
			// A breakout start tag inside foreign content
			// pops back to HTML: everything from here is
			// ordinary markup (2026-12-19).
			spans = append(spans, [2]int{tagStart, to})
			break
		}
		switch name {
		case "foreignobject", "desc", "title",
			"mi", "mo", "mn", "ms", "mtext", "mglyph", "malignmark":
			end := skipElement(lower, i, to, name)
			contentEnd := end
			if close := strings.LastIndex(lower[i:end], "</"+name); close >= 0 {
				contentEnd = i + close
			}
			spans = append(spans, [2]int{i, contentEnd})
			i = end
		case "annotation-xml":
			// An HTML integration point only with an HTML
			// encoding; otherwise its content is MathML.
			end := skipElement(lower, i, to, name)
			encoding := strings.TrimSpace(parseAttrs(lower[tagStart:tagEnd])["encoding"])
			if encoding == "text/html" || encoding == "application/xhtml+xml" {
				contentEnd := end
				if close := strings.LastIndex(lower[i:end], "</"+name); close >= 0 {
					contentEnd = i + close
				}
				spans = append(spans, [2]int{i, contentEnd})
			}
			i = end
		case "template":
			i = skipTemplate(lower, i, to)
		default:
			if isRawTextName(name) {
				i = skipRawText(lower, i, to, name)
			}
		}
	}
	return spans
}

func isRawTextName(name string) bool {
	switch name {
	case "script", "style", "textarea", "title", "xmp",
		"iframe", "noembed", "noframes", "noscript":
		return true
	}
	return false
}

// asciiFields splits on HTML ASCII whitespace only.
func asciiFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\f' || r == '\r'
	})
}

// normalizeRef applies browser URL cleanup: tab/LF/CR
// removed, leading/trailing C0/space trimmed, backslashes
// read as slashes in special-scheme / protocol-relative
// references. A special-scheme reference without slashes
// names a host only when its scheme differs from the
// page's; with the same scheme it is a relative path.
func normalizeRef(ref, pageScheme string) string {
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
	if i := strings.Index(ref, ":"); i > 0 {
		scheme := strings.ToLower(ref[:i])
		if scheme == "http" || scheme == "https" {
			rest := ref[i+1:]
			switch {
			case strings.HasPrefix(rest, "//"):
				// Extra slashes before the host are ignored.
				ref = scheme + "://" + strings.TrimLeft(rest, "/")
			case strings.EqualFold(scheme, pageScheme):
				ref = rest // relative path on the page origin
			default:
				ref = scheme + "://" + strings.TrimLeft(rest, "/")
			}
		}
	}
	return ref
}

// sameOrigin compares scheme, canonical host and
// effective port (default ports, leading zeros folded).
func sameOrigin(page, ref *url.URL) bool {
	return strings.EqualFold(page.Scheme, ref.Scheme) &&
		canonicalHost(page.Hostname()) == canonicalHost(ref.Hostname()) &&
		effectivePort(page) == effectivePort(ref)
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

// foldLookalike folds fullwidth ASCII and Cyrillic/Greek
// letters that render as Latin ones to the Latin letter
// they imitate (sibling shadow/fieldvis rule, 2026-12-19).
func foldLookalike(r rune) rune {
	if r >= '\uff01' && r <= '\uff5e' {
		return r - 0xFEE0
	}
	if folded, ok := lookalikes[r]; ok {
		return folded
	}
	return foldDisguisedRune(r)
}

var lookalikes = map[rune]rune{
	'\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K', '\u041c': 'M',
	'\u041d': 'H', '\u041e': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T',
	'\u0425': 'X', '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
	'\u0441': 'c', '\u0445': 'x', '\u0443': 'y', '\u043a': 'k', '\u0456': 'i',
	'\u0455': 's', '\u0458': 'j', '\u04bb': 'h',
	'\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0397': 'H', '\u0399': 'I',
	'\u039a': 'K', '\u039c': 'M', '\u039d': 'N', '\u039f': 'O', '\u03a1': 'P',
	'\u03a4': 'T', '\u03a7': 'X', '\u0396': 'Z', '\u03b1': 'a', '\u03b5': 'e',
	'\u03b9': 'i', '\u03ba': 'k', '\u03bd': 'v', '\u03bf': 'o', '\u03c1': 'p',
	'\u03c4': 't', '\u03c7': 'x', '\u03c9': 'w',
}

// isFormatRune reports Unicode format/bidi/variation
// characters that must never ride into a report or split
// an identity, method, host or route spelling.
func isFormatRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) ||
		(r >= 0xFE00 && r <= 0xFE0F) || r == 0x034F
}

// cleanSegment folds lookalikes and drops control/format
// characters from one template segment.
func cleanSegment(seg string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || isFormatRune(r) {
			return -1
		}
		return foldLookalike(r)
	}, seg)
}

// scrubTemplate cleans a (possibly hand-built) template
// segment by segment for Detail().
func scrubTemplate(template string) string {
	parts := strings.Split(template, "/")
	for i, seg := range parts {
		seg = cleanSegment(seg)
		if utf8.RuneCountInString(seg) > 128 || containsSecretShape(seg) ||
			isEmailShaped(seg) || credentialPrefixedValue(seg) {
			seg = "{redacted}"
		} else if folded, ok := foldIDSegment(seg); ok {
			seg = folded
		}
		parts[i] = seg
	}
	return strings.Join(parts, "/")
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled (sibling shadow rule).
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin",
	"whsec_", "npm_", "hf_", "pypi-", "xoxe-",
	"ghp-", "gho-",
}

func isAlnumByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9'
}

// containsSecretShape reports whether a credential shape
// appears anywhere in s: known prefixes as substrings,
// AKIA/ASIA/AIza key IDs at key length, and token-shaped
// fields judged individually.
func containsSecretShape(s string) bool {
	s = foldDisguisedString(s)
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, prefix := range []string{"akia", "asia", "aiza"} {
		for i := strings.Index(lowered, prefix); i >= 0; {
			rest := s[i+len(prefix):]
			run := 0
			for run < len(rest) && isAlnumByte(rest[run]) {
				run++
			}
			if len(prefix)+run >= 16 {
				return true
			}
			next := strings.Index(lowered[i+1:], prefix)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`/:\\|,;`, r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func isEmailShaped(s string) bool {
	// No dot required after the @: alice@intranet is
	// still address-shaped (2026-12-26).
	for _, field := range strings.Fields(s) {
		if at := strings.LastIndex(field, "@"); at > 0 && at < len(field)-1 {
			return true
		}
	}
	return false
}

// normalizeLabel canonicalises an identity label: lookalike
// and case folding, format characters dropped, whitespace
// collapsed, so padded/confusable spellings of one
// identity aggregate together.
func normalizeLabel(label string) string {
	// Commas/semicolons cannot forge a multi-identity
	// list in Detail (2026-12-26).
	label = strings.NewReplacer(",", " ", ";", " ").Replace(label)
	cleaned := strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ' '
		}
		return foldLookalike(r)
	}, label)
	return strings.ToLower(strings.Join(strings.Fields(cleaned), " "))
}

// displayLabel renders a normalised label for a report:
// secret/email-shaped or over-long labels redact with a
// hash suffix so distinct labels stay distinct records.
func displayLabel(label string) string {
	if label == "" {
		return label
	}
	credentialPrefixed := false
	for _, field := range strings.Fields(label) {
		if credentialPrefixedValue(field) {
			credentialPrefixed = true
		}
	}
	if containsSecretShape(label) || isEmailShaped(label) || credentialPrefixed ||
		utf8.RuneCountInString(label) > 64 {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return label
}

// normalizeMethod canonicalises a recorded method:
// lookalikes fold, whitespace/control/format characters
// drop, upper case. A credential-shaped, over-long or
// non-method-shaped value redacts whole; ordinary methods
// (PROPFIND, GET2) stay readable and distinct.
func normalizeMethod(method string) string {
	if containsSecretShape(method) {
		return "{redacted}"
	}
	cleaned := strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || isFormatRune(r) {
			return -1
		}
		return foldLookalike(r)
	}, method)
	cleaned = strings.ToUpper(cleaned)
	if len(cleaned) > 32 {
		return "{redacted}"
	}
	for _, r := range cleaned {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return cleaned
}

// displayHost redacts secret/token-shaped host labels for
// recording; origin comparison uses the raw canonical
// host, never this form.
func displayHost(host string) string {
	labels := strings.Split(host, ".")
	for i, label := range labels {
		// IDNA-only fold (2026-12-25 guard sample 4): a
		// homograph host records as itself, not as the
		// Latin host it imitates.
		label = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || isFormatRune(r) {
				return -1
			}
			if r >= '\uff01' && r <= '\uff5e' {
				return r - 0xfee0
			}
			return r
		}, label)
		if containsSecretShape(label) || models.IsTokenPathSegment(label) ||
			credentialPrefixedValue(label) {
			label = "{redacted}"
		}
		labels[i] = label
	}
	return strings.Join(labels, ".")
}

// isBaseTag reports whether a frameTagRe match is a
// <base> tag rather than an <iframe>.
func isBaseTag(tag string) bool {
	return len(tag) >= 5 && strings.EqualFold(tag[1:5], "base")
}

// isBreakoutTag reports HTML breakout start tags that pop
// out of foreign (svg/math) content in a browser parser.
// font breaks out only with a color/face/size attribute.
func isBreakoutTag(name, tag string) bool {
	switch name {
	case "b", "big", "blockquote", "body", "br", "center",
		"code", "dd", "div", "dl", "dt", "em", "embed",
		"h1", "h2", "h3", "h4", "h5", "h6", "head", "hr",
		"i", "img", "li", "listing", "menu", "meta", "nobr",
		"ol", "p", "pre", "ruby", "s", "small", "span",
		"strong", "strike", "sub", "sup", "table", "tt",
		"u", "ul", "var":
		return true
	case "font":
		attrs := parseAttrs(tag)
		_, color := attrs["color"]
		_, face := attrs["face"]
		_, size := attrs["size"]
		return color || face || size
	}
	return false
}

// parsePage parses a recorded page URL; parseRef an
// iframe src. Browsers percent-decode the host before
// resolving it; Go's parser rejects escapes there, so a
// host that only parses after decoding is decoded and
// re-parsed (the decoded host must be plain host
// characters).
func parsePage(raw string) (*url.URL, error) { return parseLoose(raw) }
func parseRef(raw string) (*url.URL, error)  { return parseLoose(raw) }

func parseLoose(raw string) (*url.URL, error) {
	page, err := url.Parse(raw)
	if err == nil {
		return page, nil
	}
	if decoded, ok := decodeAuthorityHost(raw); ok {
		return url.Parse(decoded)
	}
	return page, err
}

func decodeAuthorityHost(raw string) (string, bool) {
	start := -1
	if i := strings.Index(raw, "://"); i >= 0 {
		start = i + 3
	} else if strings.HasPrefix(raw, "//") {
		start = 2
	} else {
		return "", false
	}
	rest := raw[start:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, err := url.PathUnescape(hostport)
	if err != nil || decoded == hostport {
		return "", false
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return "", false
		}
	}
	return raw[:start] + userinfo + decoded + suffix, true
}

// canonicalHost folds a host the way a browser URL parser
// does before origin comparison: case, trailing dot and
// percent-escapes folded, IP literals in canonical form,
// inet_aton IPv4 spellings (127.1, 0x7f000001) expanded
// to dotted quad. A public name is left as-is.
func canonicalHost(host string) string {
	host = foldHost(host)
	if decoded, err := url.PathUnescape(host); err == nil {
		host = foldHost(decoded)
	}
	if strings.Contains(host, "xn--") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeLabel(label[4:]); ok {
					labels[i] = decoded
				}
			}
		}
		host = strings.Join(labels, ".")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String()
		}
		return ip.String()
	}
	if quad, ok := atonQuad(host); ok {
		return quad
	}
	return host
}

// atonValues parses inet_aton IPv4 parts with browser
// bounds on each part.
func atonValues(host string) ([]uint64, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil, false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		base, digits := 10, part
		if strings.HasPrefix(digits, "0x") {
			base, digits = 16, digits[2:]
		} else if len(digits) > 1 && digits[0] == '0' {
			base = 8
		}
		if digits == "" {
			return nil, false
		}
		n, err := strconv.ParseUint(digits, base, 64)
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
	return values, true
}

func atonQuad(host string) (string, bool) {
	values, ok := atonValues(host)
	if !ok {
		return "", false
	}
	var addr uint32
	for i, v := range values {
		if i == len(values)-1 {
			addr |= uint32(v)
		} else {
			addr |= uint32(v) << (8 * (3 - i))
		}
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16),
		byte(addr>>8), byte(addr)).String(), true
}

// isLoopbackHost reports whether the canonical host is
// one browsers treat as a secure context: localhost and
// *.localhost, and any loopback IP.
func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// foldHost applies the browser IDNA-ish folds origin
// comparison needs: case, fullwidth/lookalike letters,
// unicode full stops as label separators, format
// characters dropped, one trailing root dot dropped (a
// double dot is an invalid host, not the valid host:
// lane AX 2026-12-30, cspguard 2026-12-28b parity).
func foldHost(host string) string {
	host = strings.Map(func(r rune) rune {
		switch r {
		case '\u3002', '\uff0e', '\uff61':
			return '.'
		}
		if isFormatRune(r) {
			return -1
		}
		// IDNA folds fullwidth only (2026-12-25 guard
		// sample 4): a Cyrillic homograph host is a
		// different origin, not the Latin one.
		if r >= '\uff01' && r <= '\uff5e' {
			return r - 0xfee0
		}
		return r
	}, host)
	host = strings.ToLower(host)
	if !strings.HasSuffix(host, "..") {
		host = strings.TrimSuffix(host, ".")
	}
	return host
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492). Bounded and total: malformed input
// reports false and the label compares as spelled.
func decodePunycodeLabel(input string) (string, bool) {
	if input == "" || len(input) > 59 {
		return "", false
	}
	var output []rune
	idx := 0
	if delim := strings.LastIndex(input, "-"); delim >= 0 {
		for _, r := range input[:delim] {
			if r > 0x7f {
				return "", false
			}
			output = append(output, r)
		}
		idx = delim + 1
	}
	const base, tmin, tmax = 36, 1, 26
	n, i, bias := 128, 0, 72
	for idx < len(input) {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(input) {
				return "", false
			}
			c := input[idx]
			idx++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int(c - 'A')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", false
			}
			i += digit * w
			if i > 1<<20 {
				return "", false
			}
			t := tmin
			if k > bias {
				t = k - bias
				if t > tmax {
					t = tmax
				}
			}
			if digit < t {
				break
			}
			w *= base - t
			if w > 1<<20 {
				return "", false
			}
		}
		outLen := len(output) + 1
		delta := i - oldi
		if oldi == 0 {
			delta /= 700
		} else {
			delta /= 2
		}
		delta += delta / outLen
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*delta/(delta+38)
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff || len(output) >= 64 {
			return "", false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return strings.ToLower(string(output)), true
}
