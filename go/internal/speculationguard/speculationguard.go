// Package speculationguard inventories speculation-rules
// shapes in recorded HTML: the prerender and prefetch
// targets a <script type="speculationrules"> declares.
// No other module reads speculation rules; unlike a
// passive hint, prerender actually loads and executes
// the target page, scripts included, before any click.
//
// Why it matters: a cross-origin prerender executes
// another origin's page in the background (browsers
// gate it behind that origin's opt-in, so its presence
// is a deliberate trust decision worth surfacing), an
// http target prerenders or prefetches over plaintext
// where a network attacker controls the bytes, and
// even a same-origin prefetch list reveals which pages
// the site expects next. Eagerness is recorded because
// "immediate" fires without any user signal at all.
//
// Verdicts (one judgement per target, loud wins):
//   - speculationguard_http_target (loud): prerender or
//     prefetch target resolves to http, including
//     relative targets on an http page.
//   - speculationguard_cross_origin_prerender (loud):
//     https cross-origin prerender target.
//   - speculationguard_cross_origin_prefetch (quiet):
//     https cross-origin prefetch target — request and
//     timing leak, no execution.
//   - speculationguard_same_origin_target (quiet):
//     relative or https same-origin prerender/prefetch
//     target — the expected shape.
//   - speculationguard_document_rules (quiet): a
//     source:"document" rule, whose targets are chosen
//     by selector at runtime and cannot be inventoried
//     offline; the rule's existence is the signal.
//   - speculationguard_malformed (quiet): unparseable
//     JSON, a non-string URL, or a non-http(s) scheme.
//
// Shapes carry kind:form:relation[:eagerness]
// categories only — URLs, hosts and selectors are never
// recorded. Signals, not findings: browsers may decline
// a prerender (no opt-in, data-saver, memory pressure),
// which the recording cannot show.
package speculationguard

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictHTTPTarget           = "speculationguard_http_target"
	VerdictCrossOriginPrerender = "speculationguard_cross_origin_prerender"
	VerdictCrossOriginPrefetch  = "speculationguard_cross_origin_prefetch"
	VerdictSameOriginTarget     = "speculationguard_same_origin_target"
	VerdictDocumentRules        = "speculationguard_document_rules"
	VerdictMalformed            = "speculationguard_malformed"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var scriptRe = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)

// Entry is one aggregated speculationguard signal.
// Shapes carries "prerender:https:cross-origin:eager"
// style categories only — never URLs or selectors.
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
	case VerdictHTTPTarget:
		return fmt.Sprintf("%s %s carries speculation rules (%s) targeting plain http — the browser loads attacker-controllable bytes before any click; %d hit(s), identities %s, statuses %v — signal only: the browser may decline; fix if confirmed: speculate only over https",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginPrerender:
		return fmt.Sprintf("%s %s carries speculation rules (%s) prerendering a cross-origin page — another origin's scripts execute in the background; %d hit(s), identities %s, statuses %v — signal only: cross-origin prerender needs that origin's opt-in; fix if confirmed: prerender same-origin pages only",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginPrefetch:
		return fmt.Sprintf("%s %s carries speculation rules (%s) prefetching cross-origin targets — request and timing leak to another origin; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictDocumentRules:
		return fmt.Sprintf("%s %s carries document-source speculation rules (%s) — targets are picked by selector at runtime and cannot be inventoried offline; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictMalformed:
		return fmt.Sprintf("%s %s carries malformed speculation rules (%s) — browsers ignore them; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries speculation rules (%s) with same-origin targets — the expected shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// rule is one speculation rule. URLs stay raw so a
// non-string entry is a malformed signal rather than a
// decode failure for the whole block; the "where"
// selector is deliberately not decoded or recorded.
type rule struct {
	Source    string            `json:"source"`
	URLs      []json.RawMessage `json:"urls"`
	Eagerness string            `json:"eagerness"`
}

type speculationRules struct {
	Prerender                []rule `json:"prerender"`
	Prefetch                 []rule `json:"prefetch"`
	PrefetchWithSubresources []rule `json:"prefetch_with_subresources"`
}

// eagernessOf returns the eagerness category, or "" for
// a missing/unrecognised value (never the raw string).
func eagernessOf(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "immediate", "eager", "moderate", "conservative":
		return strings.ToLower(strings.TrimSpace(raw))
	}
	return ""
}

// Analyze inventories speculation-rules target shapes in
// served HTML responses, loud first, then method,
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
		if !strings.Contains(strings.ToLower(body), "speculationrules") {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		for _, script := range scriptRe.FindAllStringSubmatch(body, -1) {
			typ, ok := attrValue(script[1], "type")
			if !ok || !strings.EqualFold(strings.TrimSpace(typ), "speculationrules") {
				continue
			}
			var rules speculationRules
			if err := json.Unmarshal([]byte(strings.TrimSpace(script[2])), &rules); err != nil {
				add(ex, template, VerdictMalformed, false, "speculationrules:malformed-json")
				continue
			}
			judge := func(kind string, r rule) {
				eagerness := eagernessOf(r.Eagerness)
				suffix := ""
				if eagerness != "" {
					suffix = ":" + eagerness
				}
				if strings.EqualFold(strings.TrimSpace(r.Source), "document") {
					add(ex, template, VerdictDocumentRules, false,
						kind+":document"+suffix)
					return
				}
				for _, raw := range r.URLs {
					var value string
					// json.Unmarshal accepts null into a
					// string silently; require a quoted
					// JSON string explicitly.
					trimmed := strings.TrimSpace(string(raw))
					if !strings.HasPrefix(trimmed, "\"") ||
						json.Unmarshal(raw, &value) != nil {
						add(ex, template, VerdictMalformed, false,
							kind+":non-string-url")
						continue
					}
					t := classifyTarget(page, value)
					shape := kind + ":" + t.Form + ":" + t.Relation + suffix
					switch {
					case t.Relation == "opaque" || t.Relation == "malformed":
						add(ex, template, VerdictMalformed, false, shape)
					case t.Scheme == "http":
						add(ex, template, VerdictHTTPTarget, true, shape)
					case t.Relation == "cross-origin" && kind == "prerender":
						add(ex, template, VerdictCrossOriginPrerender, true, shape)
					case t.Relation == "cross-origin":
						add(ex, template, VerdictCrossOriginPrefetch, false, shape)
					default:
						add(ex, template, VerdictSameOriginTarget, false, shape)
					}
				}
			}
			for _, r := range rules.Prerender {
				judge("prerender", r)
			}
			for _, r := range rules.Prefetch {
				judge("prefetch", r)
			}
			for _, r := range rules.PrefetchWithSubresources {
				judge("prefetch-subresources", r)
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
	raw = strings.TrimSpace(raw)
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
		ref, err := url.Parse(raw)
		if err != nil || ref.Host == "" {
			return target{Form: "malformed", Scheme: scheme, Relation: "malformed"}
		}
		return target{Form: scheme, Scheme: scheme,
			Relation: originRelation(page, ref), Host: ref.Host}
	}
	ref, err := url.Parse(raw)
	if err != nil {
		return target{Form: "malformed", Relation: "malformed"}
	}
	if ref.Host != "" {
		// Protocol-relative inherits the page scheme.
		resolved := *ref
		resolved.Scheme = strings.ToLower(page.Scheme)
		return target{Form: "protocol-relative",
			Scheme:   strings.ToLower(page.Scheme),
			Relation: originRelation(page, &resolved), Host: ref.Host}
	}
	return target{Form: "relative",
		Scheme:   strings.ToLower(page.Scheme),
		Relation: "same-origin", Host: page.Host}
}

// originRelation classifies ref against page. A scheme
// change is a different origin, and default ports are
// equivalent to no port (https://h == https://h:443).
func originRelation(page, ref *url.URL) string {
	if ref.Host == "" {
		return "same-origin"
	}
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

// attrValue returns the value of attribute name in a tag,
// quoted or unquoted. The boolean reports presence, so an
// empty value is distinguishable from a missing attribute.
func attrValue(tag, name string) (string, bool) {
	re := regexp.MustCompile(`(?is)(?:^|\s)` + name +
		`\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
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

// hasAttr reports whether a boolean-style attribute is
// present at all (for example crossorigin with no value).
func hasAttr(tag, name string) bool {
	if _, ok := attrValue(tag, name); ok {
		return true
	}
	re := regexp.MustCompile(`(?is)(?:^|\s)` + name + `(?:\s|/?>|$)`)
	return re.MatchString(tag)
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
