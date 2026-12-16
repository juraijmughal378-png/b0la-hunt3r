// Package sri inventories subresource-integrity and
// mixed-content shapes in recorded HTML responses:
// cross-origin scripts and stylesheets loaded without an
// integrity hash, and https pages pulling http
// subresources.
//
// Why it matters: a cross-origin script without SRI is a
// standing supply-chain delegation — whoever controls
// (or compromises) that origin runs code in the page's
// origin, with the victim's session. Mixed content
// downgrades an https page's transport for the
// subresource, and active mixed content (scripts) is
// script injection for any network attacker. Header
// policy modules judge response headers; this module
// reads what the body actually loads.
//
// Verdicts:
//   - sri_script_no_integrity (loud): cross-origin
//     <script src> with no integrity attribute on a
//     served page.
//   - sri_style_no_integrity (quiet): cross-origin
//     stylesheet without integrity — defacement-grade,
//     inventoried quiet.
//   - sri_mixed_active (loud): https page loading an
//     http script or stylesheet.
//   - sri_mixed_passive (quiet): https page loading http
//     images/media/frames.
//   - sri_integrity_observed (quiet): cross-origin
//     subresources carrying integrity hashes — the good
//     shape, inventoried so coverage is visible.
//
// Markup is tokenised as a browser reads it: comments,
// raw-text and template content are inert, data-*
// lookalikes are not attributes, the first duplicate
// attribute wins, a <base href> retargets relative
// subresources, and integrity metadata only counts when
// a browser would enforce it (known algorithm, digest of
// the right length).
//
// Subresource hosts are recorded (they are page-visible
// infrastructure, not secrets); full URLs and query
// strings are not. Signals, not findings: a first-party
// CDN under the same control may be deliberate.
package sri

import (
	"encoding/base64"
	"fmt"
	"html"
	"net/url"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictScriptNoIntegrity = "sri_script_no_integrity"
	VerdictStyleNoIntegrity  = "sri_style_no_integrity"
	VerdictMixedActive       = "sri_mixed_active"
	VerdictMixedPassive      = "sri_mixed_passive"
	VerdictIntegrityObserved = "sri_integrity_observed"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated sri signal.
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
	ids := strings.Join(e.Identities, ", ")
	hosts := strings.Join(e.Hosts, ", ")
	switch e.Verdict {
	case VerdictScriptNoIntegrity:
		return fmt.Sprintf("%s %s loads cross-origin scripts without integrity hashes (%s) — supply-chain delegation into the page origin; %d hit(s), identities %s, statuses %v — signal only: a first-party CDN may be deliberate; fix if not: pin SRI hashes and a CSP script-src allowlist",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictStyleNoIntegrity:
		return fmt.Sprintf("%s %s loads cross-origin stylesheets without integrity hashes (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictMixedActive:
		return fmt.Sprintf("%s %s is https but loads active subresources over http (%s) — transport downgrade on executable content; %d hit(s), identities %s, statuses %v — signal only: confirm the page is really served over https in production; fix if confirmed: serve every subresource over https and add upgrade-insecure-requests",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictMixedPassive:
		return fmt.Sprintf("%s %s is https but loads passive subresources over http (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s loads cross-origin subresources with integrity hashes (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories SRI/mixed-content shapes in served
// HTML responses, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		hosts      map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, host string) {
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				hosts:      map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[ex.IdentityLabel] = true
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
		if !strings.Contains(strings.ToLower(body), "<") {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		httpsPage := strings.EqualFold(page.Scheme, "https")

		tags := scanTags(body)
		// The document base URL: the first <base href>
		// retargets every relative subresource, while
		// cross-origin is still judged against the page.
		base := page
		for _, tag := range tags {
			if tag.name == "base" {
				if href, ok := tag.attrs["href"]; ok {
					if resolved := resolve(page, href); resolved != nil && resolved.Host != "" {
						base = resolved
					}
					break
				}
			}
		}

		judge := func(rawSrc, kind string, hasIntegrity bool) {
			src := strings.TrimSpace(rawSrc)
			if src == "" {
				return
			}
			resolved := resolve(base, src)
			if resolved == nil || resolved.Host == "" {
				return
			}
			scheme := strings.ToLower(resolved.Scheme)
			if scheme != "http" && scheme != "https" {
				return // data:, blob:, javascript: load nothing cross-origin
			}
			host := strings.ToLower(resolved.Hostname())
			if len(host) > 253 {
				host = "{oversized-host}"
			}
			crossOrigin := isCrossOrigin(page, resolved)
			if httpsPage && scheme == "http" {
				if kind == "script" || kind == "style" || kind == "embed" {
					add(ex, template, VerdictMixedActive, true, host)
				} else {
					add(ex, template, VerdictMixedPassive, false, host)
				}
			}
			if !crossOrigin {
				return
			}
			switch {
			case hasIntegrity:
				add(ex, template, VerdictIntegrityObserved, false, host)
			case kind == "script":
				add(ex, template, VerdictScriptNoIntegrity, true, host)
			case kind == "style":
				add(ex, template, VerdictStyleNoIntegrity, false, host)
			}
		}

		for _, tag := range tags {
			switch tag.name {
			case "script":
				if src, ok := tag.attrs["src"]; ok && scriptTypeLoads(tag.attrs["type"]) {
					judge(src, "script", validIntegrity(tag.attrs["integrity"]))
				}
			case "link":
				rel := asciiFields(strings.ToLower(tag.attrs["rel"]))
				if _, disabled := tag.attrs["disabled"]; disabled {
					continue
				}
				if containsToken(rel, "stylesheet") && !containsToken(rel, "alternate") {
					if href, ok := tag.attrs["href"]; ok {
						judge(href, "style", validIntegrity(tag.attrs["integrity"]))
					}
				}
			case "img", "source", "track":
				if src, ok := tag.attrs["src"]; ok {
					judge(src, "passive", false)
				}
				for _, candidate := range srcsetCandidates(tag.attrs["srcset"]) {
					judge(candidate, "passive", false)
				}
			case "video":
				if src, ok := tag.attrs["src"]; ok {
					judge(src, "passive", false)
				}
				if poster, ok := tag.attrs["poster"]; ok {
					judge(poster, "passive", false)
				}
			case "audio", "iframe":
				if src, ok := tag.attrs["src"]; ok {
					judge(src, "passive", false)
				}
			case "input":
				if strings.EqualFold(strings.TrimSpace(tag.attrs["type"]), "image") {
					if src, ok := tag.attrs["src"]; ok {
						judge(src, "passive", false)
					}
				}
			case "embed":
				if src, ok := tag.attrs["src"]; ok {
					judge(src, "embed", false)
				}
			case "object":
				if data, ok := tag.attrs["data"]; ok {
					judge(data, "embed", false)
				}
			}
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Hosts = sortedKeys(g.hosts)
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

// resolve parses a subresource reference against the page
// (or base) URL the way a browser resolves it: tab/LF/CR
// removed anywhere, leading/trailing C0 controls and
// spaces trimmed, backslashes read as slashes in
// authority spellings (https:\\host, \\host).
func resolve(page *url.URL, src string) *url.URL {
	ref, err := url.Parse(cleanURLRef(src))
	if err != nil {
		return nil
	}
	return page.ResolveReference(ref)
}

func cleanURLRef(src string) string {
	s := strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(src)
	s = strings.Trim(s, " \x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f")
	if len(s) >= 2 && isSlash(s[0]) && isSlash(s[1]) {
		// Authority spelling: //host, \\host, /\host.
		return "//" + strings.ReplaceAll(s[2:], `\`, "/")
	}
	if i := strings.Index(s, ":"); i > 0 {
		scheme := strings.ToLower(s[:i])
		if scheme == "http" || scheme == "https" || scheme == "ws" || scheme == "wss" {
			rest := s[i+1:]
			j := 0
			for j < len(rest) && isSlash(rest[j]) {
				j++
			}
			if j > 0 {
				return scheme + "://" + strings.ReplaceAll(rest[j:], `\`, "/")
			}
		}
	}
	return s
}

func isSlash(b byte) bool { return b == '/' || b == '\\' }

// isCrossOrigin compares canonical hosts: case and a
// trailing dot fold, a default port folds, a non-default
// explicit port is a different origin. Scheme alone does
// not make a same-host http subresource cross-origin here
// — that is the mixed-content verdict's axis.
func isCrossOrigin(page, resolved *url.URL) bool {
	if !strings.EqualFold(strings.TrimSuffix(page.Hostname(), "."),
		strings.TrimSuffix(resolved.Hostname(), ".")) {
		return true
	}
	port := resolved.Port()
	if port == "" || port == defaultPort(resolved.Scheme) {
		return false
	}
	pagePort := page.Port()
	if pagePort == "" {
		pagePort = defaultPort(page.Scheme)
	}
	return port != pagePort
}

func defaultPort(scheme string) string {
	switch strings.ToLower(scheme) {
	case "https", "wss":
		return "443"
	case "http", "ws":
		return "80"
	}
	return ""
}

// validIntegrity reports whether an integrity attribute
// carries at least one token a browser would enforce:
// sha256/384/512 with a base64 digest of the right length.
// Empty, unknown-algorithm and wrong-length metadata
// enforces nothing.
func validIntegrity(attr string) bool {
	for _, token := range asciiFields(attr) {
		algo, digest, ok := strings.Cut(token, "-")
		if !ok {
			continue
		}
		digest, _, _ = strings.Cut(digest, "?")
		want := map[string]int{"sha256": 32, "sha384": 48, "sha512": 64}[strings.ToLower(algo)]
		if want == 0 {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(digest)
		if err != nil {
			raw, err = base64.RawStdEncoding.DecodeString(digest)
		}
		if err == nil && len(raw) == want {
			return true
		}
	}
	return false
}

var jsMIMEEssences = map[string]bool{
	"application/ecmascript": true, "application/javascript": true,
	"application/x-ecmascript": true, "application/x-javascript": true,
	"text/ecmascript": true, "text/javascript": true,
	"text/javascript1.0": true, "text/javascript1.1": true,
	"text/javascript1.2": true, "text/javascript1.3": true,
	"text/javascript1.4": true, "text/javascript1.5": true,
	"text/jscript": true, "text/livescript": true,
	"text/x-ecmascript": true, "text/x-javascript": true,
}

// scriptTypeLoads reports whether a script element's type
// makes a browser fetch and run its src: absent/empty,
// module, or a JavaScript MIME type essence. A text/plain
// or importmap script loads nothing from src.
func scriptTypeLoads(typ string) bool {
	essence := strings.ToLower(strings.TrimSpace(strings.Split(typ, ";")[0]))
	return essence == "" || essence == "module" || jsMIMEEssences[essence]
}

// asciiFields splits on ASCII whitespace only: NBSP does
// not separate HTML tokens.
func asciiFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\f' || r == '\r'
	})
}

func containsToken(tokens []string, want string) bool {
	for _, token := range tokens {
		if token == want {
			return true
		}
	}
	return false
}

// srcsetCandidates returns the URL of each srcset
// candidate; descriptors are dropped. A data: candidate
// keeps its commas and is judged (and skipped) whole.
func srcsetCandidates(srcset string) []string {
	var out []string
	rest := srcset
	for {
		rest = strings.TrimLeft(rest, " \t\n\f\r,")
		if rest == "" {
			return out
		}
		end := strings.IndexAny(rest, " \t\n\f\r")
		if end < 0 {
			out = append(out, strings.TrimSuffix(rest, ","))
			return out
		}
		out = append(out, strings.TrimSuffix(rest[:end], ","))
		rest = rest[end:]
		if i := strings.Index(rest, ","); i >= 0 {
			rest = rest[i+1:]
		} else {
			return out
		}
	}
}

// htmlTag is one opening tag with its attributes, first
// duplicate winning as in HTML parsing, values
// entity-decoded.
type htmlTag struct {
	name  string
	attrs map[string]string
}

// scanTags tokenises opening tags a browser would act on:
// comments, doctypes and processing instructions are
// skipped, quoted attribute values may contain '>', and
// the content of raw-text elements (script, style,
// textarea, title, iframe fallback) and template content
// is inert text, never markup.
func scanTags(body string) []htmlTag {
	var tags []htmlTag
	lower := strings.ToLower(body)
	i := 0
	for i < len(body) {
		lt := strings.IndexByte(body[i:], '<')
		if lt < 0 {
			break
		}
		i += lt
		switch {
		case strings.HasPrefix(body[i:], "<!--"):
			end := strings.Index(body[i+4:], "-->")
			if end < 0 {
				return tags
			}
			i += 4 + end + 3
			continue
		case i+1 < len(body) && (body[i+1] == '!' || body[i+1] == '?' || body[i+1] == '/'):
			end := strings.IndexByte(body[i:], '>')
			if end < 0 {
				return tags
			}
			i += end + 1
			continue
		case i+1 >= len(body) || !isASCIILetter(body[i+1]):
			i++
			continue
		}
		tag, next := parseTag(body, i)
		i = next
		tags = append(tags, tag)
		switch tag.name {
		case "script", "style", "textarea", "title", "iframe", "xmp", "noembed", "noframes":
			i = skipRawText(body, lower, i, tag.name)
		case "template":
			i = skipTemplate(body, lower, i)
		}
	}
	return tags
}

func parseTag(body string, start int) (htmlTag, int) {
	i := start + 1
	nameStart := i
	for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '/' && body[i] != '>' {
		i++
	}
	tag := htmlTag{name: strings.ToLower(body[nameStart:i]), attrs: map[string]string{}}
	for i < len(body) {
		for i < len(body) && (isHTMLSpace(body[i]) || body[i] == '/') {
			i++
		}
		if i >= len(body) {
			break
		}
		if body[i] == '>' {
			i++
			break
		}
		attrStart := i
		for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '=' && body[i] != '/' && body[i] != '>' {
			i++
		}
		name := strings.ToLower(body[attrStart:i])
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		value := ""
		if i < len(body) && body[i] == '=' {
			i++
			for i < len(body) && isHTMLSpace(body[i]) {
				i++
			}
			if i < len(body) && (body[i] == '"' || body[i] == '\'') {
				quote := body[i]
				i++
				valueStart := i
				for i < len(body) && body[i] != quote {
					i++
				}
				value = body[valueStart:i]
				if i < len(body) {
					i++
				}
			} else {
				valueStart := i
				for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '>' {
					i++
				}
				value = body[valueStart:i]
			}
		}
		if name != "" {
			if _, seen := tag.attrs[name]; !seen {
				tag.attrs[name] = html.UnescapeString(value)
			}
		}
	}
	return tag, i
}

func skipRawText(body, lower string, i int, name string) int {
	close := "</" + name
	idx := strings.Index(lower[i:], close)
	if idx < 0 {
		return len(body)
	}
	end := strings.IndexByte(body[i+idx:], '>')
	if end < 0 {
		return len(body)
	}
	return i + idx + end + 1
}

func skipTemplate(body, lower string, i int) int {
	depth := 1
	for i < len(body) {
		open := strings.Index(lower[i:], "<template")
		close := strings.Index(lower[i:], "</template")
		if close < 0 {
			return len(body)
		}
		if open >= 0 && open < close {
			depth++
			i += open + len("<template")
			continue
		}
		depth--
		end := strings.IndexByte(body[i+close:], '>')
		if end < 0 {
			return len(body)
		}
		i += close + end + 1
		if depth == 0 {
			return i
		}
	}
	return i
}

func isASCIILetter(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func isHTMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\f' || b == '\r'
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

// isIDShaped reports whether a segment is a numeric, UUID
// or ObjectId identifier rather than route structure.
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
