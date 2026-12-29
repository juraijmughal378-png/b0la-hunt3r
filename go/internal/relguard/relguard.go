// Package relguard inventories <link rel> shapes in
// recorded HTML: resource hints (preconnect,
// dns-prefetch), preload/modulepreload, canonical and
// hreflang alternates. mixedcontent already flags http
// subresources generically; this module reads the rel
// semantics it cannot — which origins the page warms
// connections to, whether a cross-origin preload can
// actually be reused, and where canonical/hreflang
// signals point. Stylesheet integrity stays with sri.
//
// Loud/quiet principle: loud only where the link loads
// executable code over plaintext. Everything else —
// connection hints, CORS-mode mismatches that waste a
// fetch, SEO signals pointing elsewhere — is inventory,
// because no code runs and no credential moves.
//
// Verdicts (one judgement per relevant rel token):
//   - relguard_http_code_preload (loud): modulepreload
//     over http, or preload as=script/style/worker over
//     http — plaintext code or CSS, the import-map rule
//     applied to link hints.
//   - relguard_resource_hint_cross_origin (quiet):
//     preconnect/dns-prefetch to a cross-origin target;
//     the shape records scheme and whether crossorigin
//     is set (fonts need it, plain hints do not).
//   - relguard_preload_no_crossorigin (quiet): https
//     cross-origin preload without a crossorigin
//     attribute — the preload is fetched in a different
//     CORS mode than the eventual use, so it is
//     typically downloaded twice. Modulepreload is
//     exempt: module fetches are CORS-mode by default.
//   - relguard_cross_origin_preload (quiet): https
//     cross-origin preload with crossorigin, or any
//     cross-origin modulepreload — supply-chain
//     inventory, reusable.
//   - relguard_canonical_mismatch (quiet): canonical
//     pointing cross-origin, or to http from an https
//     page — indexation and trust signal, not code.
//   - relguard_alternate_hreflang_http (quiet):
//     rel=alternate with hreflang pointing at http —
//     the language alternate downgrades its visitors.
//
// Same-origin hints/preloads and https hreflang
// alternates are the expected shape and are not
// inventoried. Shapes carry rel[:as]:form:relation
// categories only — hrefs, hosts and hreflang values
// are never recorded. Signals, not findings: hints may
// be unused and canonicals may be deliberate.
package relguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictHTTPCodePreload         = "relguard_http_code_preload"
	VerdictResourceHintCrossOrigin = "relguard_resource_hint_cross_origin"
	VerdictPreloadNoCrossorigin    = "relguard_preload_no_crossorigin"
	VerdictCrossOriginPreload      = "relguard_cross_origin_preload"
	VerdictCanonicalMismatch       = "relguard_canonical_mismatch"
	VerdictAlternateHreflangHTTP   = "relguard_alternate_hreflang_http"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated relguard signal. Shapes
// carries "preload:script:https:cross-origin" style
// categories only — never hrefs or hosts.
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
	case VerdictHTTPCodePreload:
		return fmt.Sprintf("%s %s preloads code over plain http (%s) — a network attacker can substitute the script or stylesheet; %d hit(s), identities %s, statuses %v — signal only: a CSP may block it; fix if confirmed: preload code over https only",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictResourceHintCrossOrigin:
		return fmt.Sprintf("%s %s warms connections to cross-origin targets (%s) — origin inventory and timing leak, no content loaded; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictPreloadNoCrossorigin:
		return fmt.Sprintf("%s %s preloads cross-origin resources without crossorigin (%s) — CORS-mode mismatch, the resource is typically fetched twice; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCanonicalMismatch:
		return fmt.Sprintf("%s %s declares a canonical pointing away from its own https origin (%s) — indexation and trust signal; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictAlternateHreflangHTTP:
		return fmt.Sprintf("%s %s declares an hreflang alternate over plain http (%s) — that language version downgrades its visitors; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginPreload:
		return fmt.Sprintf("%s %s preloads cross-origin resources with crossorigin (%s) — reusable supply-chain inventory; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s inventoried link shape (%s) — unrecognised verdict, no claim made; signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// asCategory returns the preload "as" category, or
// "no-as"/"other-as" — never an unrecognised raw value.
func asCategory(tag string) string {
	return asCategoryValue(tagAttrs(tag))
}

func asCategoryValue(attrs map[string]string) string {
	raw, ok := attrs["as"]
	if !ok {
		return "no-as"
	}
	// Enumerated attribute: ASCII case-insensitive keyword
	// match with no trimming, so as=" script " is not script.
	switch strings.ToLower(raw) {
	case "script", "style", "font", "image", "fetch",
		"document", "worker", "audio", "video", "track",
		"embed", "object", "serviceworker", "sharedworker",
		"audioworklet", "paintworklet", "xslt":
		return strings.ToLower(raw)
	}
	return "other-as"
}

// relTokens splits a rel value on HTML ASCII whitespace
// only: NBSP joins tokens instead of separating them.
func relTokens(rel string) []string {
	return strings.FieldsFunc(strings.ToLower(rel), func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\f' || r == '\r'
	})
}

// Analyze inventories link rel shapes in served HTML
// responses, loud first, then method, template and
// verdict.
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
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !strings.Contains(asciiLower(body), "<link") {
			continue
		}
		page, err := url.Parse(decodePercentHost(ex.URL))
		if err != nil || page.Host == "" || !validPort(page) {
			continue
		}
		template := templateOf(ex.URL)

		var tags []htmlTag
		scanTags(body, func(tag htmlTag) { tags = append(tags, tag) })
		// The first <base href> retargets relative
		// references after it (2026-12-29b): a link
		// parsed before the base was fetched against
		// the page URL. Relation is still judged
		// against the page origin.
		base := page
		baseSeen := false
		for _, tag := range tags {
			if tag.name == "base" {
				if href, ok := tag.attrs["href"]; ok && !baseSeen {
					baseSeen = true
					if resolved, ok := resolveBaseHref(page, href); ok {
						base = resolved
					}
				}
				continue
			}
			if tag.name != "link" {
				continue
			}
			rel, ok := tag.attrs["rel"]
			if !ok {
				continue
			}
			href, ok := tag.attrs["href"]
			if !ok || strings.TrimSpace(href) == "" ||
				strings.HasPrefix(strings.TrimSpace(href), "#") {
				continue
			}
			t := classifyTargetBase(page, base, href)
			if t.Relation == "opaque" || t.Relation == "malformed" {
				continue // data:/blob: hrefs load nothing here
			}
			_, crossorigin := tag.attrs["crossorigin"]
			seen := map[string]bool{}
			for _, token := range relTokens(rel) {
				if seen[token] {
					continue // one judgement per token
				}
				seen[token] = true
				switch token {
				case "preconnect", "dns-prefetch":
					if t.Relation != "cross-origin" {
						continue
					}
					shape := token + ":" + t.Form + ":" + t.Relation
					if crossorigin {
						shape += ":crossorigin"
					} else {
						shape += ":no-crossorigin"
					}
					add(ex, template, VerdictResourceHintCrossOrigin, false, shape)
				case "preload", "modulepreload", "prefetch", "prerender":
					// Prefetch fetches and prerender
					// executes the target document
					// (2026-12-28): http is the same
					// plaintext-load signal, cross-origin
					// https is hint inventory. Neither
					// takes as=/crossorigin semantics.
					as := asCategoryValue(tag.attrs)
					if token == "modulepreload" {
						as = "script"
					}
					shape := token + ":" + as + ":" + t.Form + ":" + t.Relation
					codeLike := token == "modulepreload" ||
						token == "prefetch" || token == "prerender" ||
						as == "script" || as == "style" || as == "worker" ||
						// 2026-12-28b: plaintext fetch/document/
						// embed/object preload substitution.
						as == "fetch" || as == "document" ||
						as == "embed" || as == "object" ||
						// 2026-12-29: worker/worklet/xslt
						// destinations fetch executable code.
						as == "serviceworker" || as == "sharedworker" ||
						as == "audioworklet" || as == "paintworklet" ||
						as == "xslt"
					switch {
					case t.Scheme == "http" && codeLike && !isLoopbackHost(t.Host):
						add(ex, template, VerdictHTTPCodePreload, true, shape)
					case t.Relation == "cross-origin" && !crossorigin &&
						token != "modulepreload" &&
						token != "prefetch" && token != "prerender":
						// Module fetches are CORS-mode by
						// default, so a modulepreload
						// without crossorigin is still
						// reusable; a classic preload
						// without it is not.
						add(ex, template, VerdictPreloadNoCrossorigin, false, shape)
					case t.Relation == "cross-origin":
						add(ex, template, VerdictCrossOriginPreload, false, shape)
					}
					// Same-origin preloads are the
					// expected shape: not inventoried.
				case "canonical":
					// An http canonical on an https page
					// is cross-origin by scheme, so the
					// relation alone decides.
					if t.Relation == "cross-origin" {
						add(ex, template, VerdictCanonicalMismatch, false,
							"canonical:"+t.Form+":"+t.Relation)
					}
				case "alternate":
					if hreflang, has := tag.attrs["hreflang"]; has &&
						strings.TrimSpace(hreflang) != "" && t.Scheme == "http" &&
						!isLoopbackHost(t.Host) {
						add(ex, template, VerdictAlternateHreflangHTTP, false,
							"alternate:hreflang:"+t.Form+":"+t.Relation)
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

// target is the category-only classification of one
// referenced URL. Host is kept for internal comparison
// only (for example matching a preconnect hint) and is
// never recorded in a shape or detail.
type target struct {
	Form     string // relative, protocol-relative, http, https, data, blob, other-scheme, malformed
	Scheme   string // resolved scheme for http/https forms, else the literal scheme
	Relation string // same-origin, cross-origin, opaque, malformed
	Host     string
}

var schemeRe = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9+.-]*):`)

// classifyTarget categorises raw against the page origin
// without retaining the URL itself in any output.
func classifyTarget(page *url.URL, raw string) target {
	return classifyTargetBase(page, page, raw)
}

// classifyTargetBase resolves raw against base (the
// document base URL) but judges relation against page.
func classifyTargetBase(page, base *url.URL, raw string) target {
	raw = decodePercentHost(cleanURLRef(raw))
	if raw == "" {
		return target{Form: "malformed", Relation: "malformed"}
	}
	if m := schemeRe.FindStringSubmatch(raw); m != nil {
		scheme := strings.ToLower(m[1])
		if scheme != "http" && scheme != "https" {
			form := "other-scheme"
			if scheme == "data" || scheme == "blob" {
				form = scheme
			}
			return target{Form: form, Scheme: scheme, Relation: "opaque"}
		}
		rest := raw[len(m[0]):]
		// WHATWG special-scheme slash recovery is
		// scheme-aware: two or more slashes always name
		// an authority (dotless intranet hosts included);
		// zero or one slash is a relative path when the
		// scheme matches the base, and names an
		// authority when it differs.
		trimmed := strings.TrimLeft(rest, "/")
		slashes := len(rest) - len(trimmed)
		switch {
		case slashes >= 2:
			raw = scheme + "://" + trimmed
		case strings.EqualFold(scheme, base.Scheme):
			refStr := trimmed
			if slashes == 1 {
				refStr = "/" + trimmed
			}
			ref, err := url.Parse(decodePercentHost(refStr))
			if err != nil {
				return target{Form: "malformed", Scheme: scheme,
					Relation: "malformed"}
			}
			resolved := base.ResolveReference(ref)
			if !validPort(resolved) {
				return target{Form: "malformed", Scheme: scheme,
					Relation: "malformed"}
			}
			return target{Form: "relative", Scheme: scheme,
				Relation: originRelation(page, resolved),
				Host:     resolved.Host}
		case trimmed == "" || strings.HasPrefix(trimmed, "?") ||
			strings.HasPrefix(trimmed, "#"):
			// Differing scheme with no authority at all
			// (http:, http:?q) is invalid, not relative.
			return target{Form: "malformed", Scheme: scheme,
				Relation: "malformed"}
		default:
			raw = scheme + "://" + trimmed
		}
		ref, err := url.Parse(decodePercentHost(raw))
		if err != nil || ref.Host == "" || !validPort(ref) {
			return target{Form: "malformed", Scheme: scheme, Relation: "malformed"}
		}
		return target{Form: scheme, Scheme: scheme,
			Relation: originRelation(page, ref), Host: ref.Host}
	}
	protocolRelative := strings.HasPrefix(raw, "//")
	if protocolRelative {
		// Extra leading slashes are ignored for special
		// schemes: ///host and ////host name that host
		// (cleanURLRef already folded /\/host to ///host).
		raw = "//" + strings.TrimLeft(raw, "/")
	}
	ref, err := url.Parse(decodePercentHost(raw))
	if err != nil || protocolRelative && (ref.Host == "" || !validPort(ref)) {
		return target{Form: "malformed", Relation: "malformed"}
	}
	if ref.Host != "" {
		// Protocol-relative inherits the base scheme.
		resolved := *ref
		resolved.Scheme = strings.ToLower(base.Scheme)
		return target{Form: "protocol-relative",
			Scheme:   strings.ToLower(base.Scheme),
			Relation: originRelation(page, &resolved), Host: ref.Host}
	}
	resolved := base.ResolveReference(ref)
	if !validPort(resolved) {
		return target{Form: "malformed", Relation: "malformed"}
	}
	return target{Form: "relative",
		Scheme:   strings.ToLower(resolved.Scheme),
		Relation: originRelation(page, resolved), Host: resolved.Host}
}

// resolveBaseHref resolves a <base href> against the
// page the way a browser freezes the document base URL:
// special-scheme slash spellings follow the same
// scheme-aware rule as link hrefs, and a base a browser
// rejects (bad port, non-http(s) scheme, authority-less
// differing scheme) leaves the page as its own base.
func resolveBaseHref(page *url.URL, href string) (*url.URL, bool) {
	raw := cleanURLRef(href)
	if m := schemeRe.FindStringSubmatch(raw); m != nil {
		scheme := strings.ToLower(m[1])
		if scheme != "http" && scheme != "https" {
			return nil, false
		}
		rest := raw[len(m[0]):]
		trimmed := strings.TrimLeft(rest, "/")
		slashes := len(rest) - len(trimmed)
		switch {
		case slashes >= 2:
			raw = scheme + "://" + trimmed
		case strings.EqualFold(scheme, page.Scheme):
			raw = trimmed
			if slashes == 1 {
				raw = "/" + trimmed
			}
		case trimmed == "" || strings.HasPrefix(trimmed, "?") ||
			strings.HasPrefix(trimmed, "#"):
			return nil, false
		default:
			raw = scheme + "://" + trimmed
		}
	}
	ref, err := url.Parse(decodePercentHost(raw))
	if err != nil || !validPort(ref) {
		return nil, false
	}
	if ref.Scheme != "" && ref.Host == "" {
		return nil, false
	}
	resolved := page.ResolveReference(ref)
	if resolved.Host == "" || !validPort(resolved) ||
		!strings.EqualFold(resolved.Scheme, "http") &&
			!strings.EqualFold(resolved.Scheme, "https") {
		return nil, false
	}
	return resolved, true
}

// validPort reports whether u's port, if any, is one a
// browser accepts: digits naming at most 65535. Go's
// parser accepts 99999, which browsers reject outright,
// so such a reference loads nothing.
func validPort(u *url.URL) bool {
	p := u.Port()
	if p == "" {
		return true
	}
	n, err := strconv.Atoi(p)
	return err == nil && n <= 65535
}

// originRelation classifies ref against page. A scheme
// change is a different origin, and default ports are
// equivalent to no port (https://h == https://h:443).
func originRelation(page, ref *url.URL) string {
	if ref.Host == "" {
		return "same-origin"
	}
	if strings.EqualFold(page.Scheme, ref.Scheme) &&
		canonicalHostname(page.Hostname()) == canonicalHostname(ref.Hostname()) &&
		effectivePort(page) == effectivePort(ref) {
		return "same-origin"
	}
	return "cross-origin"
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			return strconv.Itoa(n)
		}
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

// attrValue returns the value of attribute name in a tag,
// quoted or unquoted. The boolean reports presence, so an
// empty value is distinguishable from a missing attribute.
// Exact names, first duplicate wins, values entity-decoded:
// a lookalike inside a quoted title value is inert.
func attrValue(tag, name string) (string, bool) {
	attrs := tagAttrs(tag)
	v, ok := attrs[strings.ToLower(name)]
	return v, ok
}

// hasAttr reports whether a boolean-style attribute is
// present at all (for example crossorigin with no value).
func hasAttr(tag, name string) bool {
	_, ok := attrValue(tag, name)
	return ok
}

// tagAttrs parses a "<name attr=...>" string (or a bare
// attribute list) into the exact attribute map.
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

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(decodePercentHost(raw))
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
		seg = cleanSegment(seg)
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
