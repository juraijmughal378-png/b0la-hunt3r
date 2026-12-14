// Package importmapguard inventories import-map shapes
// in recorded HTML: the targets a
// <script type="importmap"> maps bare specifiers to, in
// both the top-level "imports" object and nested
// "scopes". No other module reads import maps; a target
// here decides where every bare-specifier import in the
// page actually loads code from.
//
// Why it matters: an import map is a code-loading
// redirect table. A target over plain http lets a
// network attacker substitute the module; a data:/blob:
// target inlines opaque code that no host allowlist,
// SRI hash or code review of a URL can pin; and an
// https cross-origin target hands code execution to
// another origin, which is legitimate CDN use but must
// be visible in the inventory, integrity hash or not.
//
// Verdicts (one judgement per target, loud wins):
//   - importmapguard_http_target (loud): target
//     resolves to http, including relative and
//     protocol-relative targets on an http page.
//   - importmapguard_opaque_target (loud): data: or
//     blob: target — inline code with no fetchable URL.
//   - importmapguard_cross_origin_target (quiet):
//     https cross-origin target; the shape records
//     whether an "integrity" entry covers that exact
//     target.
//   - importmapguard_same_origin_target (quiet):
//     relative or https same-origin target — the good
//     shape.
//   - importmapguard_malformed (quiet): unparseable
//     JSON, a non-string target, or a target that is
//     neither a valid URL nor a known opaque scheme.
//
// Shapes carry section:form:relation categories only —
// specifiers, scope prefixes, hosts and URLs are never
// recorded. Signals, not findings: a CSP script-src may
// still block a target at runtime, which the recording
// may not show.
package importmapguard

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
	VerdictHTTPTarget        = "importmapguard_http_target"
	VerdictOpaqueTarget      = "importmapguard_opaque_target"
	VerdictCrossOriginTarget = "importmapguard_cross_origin_target"
	VerdictSameOriginTarget  = "importmapguard_same_origin_target"
	VerdictMalformed         = "importmapguard_malformed"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var scriptRe = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)

// Entry is one aggregated importmapguard signal. Shapes
// carries "imports:https:cross-origin:no-integrity"
// style categories only — never specifiers or URLs.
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
		return fmt.Sprintf("%s %s carries an import map (%s) whose target resolves over plain http — a network attacker can substitute the module code; %d hit(s), identities %s, statuses %v — signal only: a CSP may block it at runtime; fix if confirmed: serve every mapped module over https from a pinned origin",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictOpaqueTarget:
		return fmt.Sprintf("%s %s carries an import map (%s) with a data:/blob: target — opaque inline code no URL review or host allowlist can pin; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: map specifiers to reviewed https URLs with integrity hashes",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginTarget:
		return fmt.Sprintf("%s %s carries an import map (%s) handing module code to a cross-origin https target; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictMalformed:
		return fmt.Sprintf("%s %s carries a malformed import map (%s) — browsers ignore it, so bare-specifier imports may fail or fall back unexpectedly; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries an import map (%s) with same-origin targets — the good shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// importMap is the recorded JSON shape. Values stay raw
// so a non-string target is a malformed signal rather
// than a decode failure for the whole map; integrity
// keys are compared internally and never recorded.
type importMap struct {
	Imports   map[string]json.RawMessage            `json:"imports"`
	Scopes    map[string]map[string]json.RawMessage `json:"scopes"`
	Integrity map[string]json.RawMessage            `json:"integrity"`
}

// Analyze inventories import-map target shapes in served
// HTML responses, loud first, then method, template and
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
		if !strings.Contains(strings.ToLower(body), "importmap") {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		for _, script := range scriptRe.FindAllStringSubmatch(body, -1) {
			typ, ok := attrValue(script[1], "type")
			if !ok || !strings.EqualFold(strings.TrimSpace(typ), "importmap") {
				continue
			}
			var im importMap
			if err := json.Unmarshal([]byte(strings.TrimSpace(script[2])), &im); err != nil {
				add(ex, template, VerdictMalformed, false, "importmap:malformed-json")
				continue
			}
			judge := func(section string, raw json.RawMessage) {
				var value string
				// json.Unmarshal accepts null into a
				// string silently; require a quoted
				// JSON string explicitly.
				trimmed := strings.TrimSpace(string(raw))
				if !strings.HasPrefix(trimmed, "\"") ||
					json.Unmarshal(raw, &value) != nil {
					add(ex, template, VerdictMalformed, false, section+":non-string-target")
					return
				}
				t := classifyTarget(page, value)
				shape := section + ":" + t.Form
				switch {
				case t.Form == "data" || t.Form == "blob":
					add(ex, template, VerdictOpaqueTarget, true, shape)
				case t.Form == "other-scheme" || t.Form == "malformed":
					add(ex, template, VerdictMalformed, false, shape)
				case t.Scheme == "http":
					add(ex, template, VerdictHTTPTarget, true, shape+":"+t.Relation)
				case t.Relation == "cross-origin":
					cover := "no-integrity"
					if _, ok := im.Integrity[strings.TrimSpace(value)]; ok {
						cover = "integrity"
					}
					add(ex, template, VerdictCrossOriginTarget, false,
						shape+":"+t.Relation+":"+cover)
				default:
					add(ex, template, VerdictSameOriginTarget, false, shape+":"+t.Relation)
				}
			}
			for _, raw := range im.Imports {
				judge("imports", raw)
			}
			for _, scoped := range im.Scopes {
				for _, raw := range scoped {
					judge("scopes", raw)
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
