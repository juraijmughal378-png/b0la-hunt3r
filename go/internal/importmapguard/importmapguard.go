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
	"html"
	"net"
	"net/url"
	"regexp"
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
	VerdictHTTPTarget        = "importmapguard_http_target"
	VerdictOpaqueTarget      = "importmapguard_opaque_target"
	VerdictCrossOriginTarget = "importmapguard_cross_origin_target"
	VerdictSameOriginTarget  = "importmapguard_same_origin_target"
	VerdictMalformed         = "importmapguard_malformed"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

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
	// Scrub identities at render time so a hand-built
	// entry cannot leak a secret-shaped label
	// (2026-12-31 lane E).
	scrubbed := make([]string, 0, len(e.Identities))
	for _, id := range e.Identities {
		if id = normalizeLabel(id); id != "" {
			scrubbed = append(scrubbed, id)
		}
	}
	ids := strings.Join(scrubbed, ", ")
	method := normalizeMethod(e.Method)
	if len(method) > 16 || strings.ContainsAny(method, "=:/") {
		method = "{redacted}"
	}
	template := e.Template
	if strings.Contains(template, "://") ||
		normalizeLabel(template) == "{redacted}" {
		template = "{redacted}"
	}
	cleanShapes := make([]string, 0, len(e.Shapes))
	for _, shape := range e.Shapes {
		if laneEShapeRe.MatchString(shape) {
			cleanShapes = append(cleanShapes, shape)
		} else {
			cleanShapes = append(cleanShapes, "{redacted}")
		}
	}
	shapes := strings.Join(cleanShapes, ", ")
	switch e.Verdict {
	case VerdictHTTPTarget:
		return fmt.Sprintf("%s %s carries an import map (%s) whose target resolves over plain http — a network attacker can substitute the module code; %d hit(s), identities %s, statuses %v — signal only: a CSP may block it at runtime; fix if confirmed: serve every mapped module over https from a pinned origin",
			method, template, shapes, e.Hits, ids, e.Statuses)
	case VerdictOpaqueTarget:
		return fmt.Sprintf("%s %s carries an import map (%s) with a data:/blob: target — opaque inline code no URL review or host allowlist can pin; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: map specifiers to reviewed https URLs with integrity hashes",
			method, template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginTarget:
		return fmt.Sprintf("%s %s carries an import map (%s) handing module code to a cross-origin https target; %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	case VerdictMalformed:
		return fmt.Sprintf("%s %s carries a malformed import map (%s) — browsers ignore it, so bare-specifier imports may fail or fall back unexpectedly; %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameOriginTarget:
		return fmt.Sprintf("%s %s carries an import map (%s) with same-origin targets — the good shape; %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	default:
		// An empty/unknown verdict must not render as
		// the good shape (2026-12-27): a zero Entry
		// claimed same-origin safety it never measured.
		return fmt.Sprintf("%s %s carries an import map (%s) with an unrecognised verdict; %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	}
}

// importMap is the recorded JSON shape. Values stay raw
// so a non-string target is a malformed signal rather
// than a decode failure for the whole map; integrity
// keys are compared internally and never recorded.
var laneEShapeRe = regexp.MustCompile(
	`^(?:imports|scopes|importmap):[a-z][a-z-]*(?::[a-z][a-z-]*)*$`)

var errMalformedIntegrity = &json.UnmarshalTypeError{}

type importMap struct {
	Imports   map[string]json.RawMessage            `json:"imports"`
	Scopes    map[string]map[string]json.RawMessage `json:"scopes"`
	Integrity map[string]json.RawMessage            `json:"integrity"`
	// IntegrityOrdered keeps integrity entries in JSON
	// order so duplicate keys that resolve to the same
	// URL keep their last value (2026-12-31 lane E).
	IntegrityOrdered []integrityEntry
}

type integrityEntry struct {
	key string
	raw json.RawMessage
}

// decodeIntegrityOrdered decodes the integrity object
// preserving entry order, duplicates included.
func decodeIntegrityOrdered(raw json.RawMessage) ([]integrityEntry, bool) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		// null integrity: no entries, not malformed.
		if tok == nil {
			return nil, true
		}
		return nil, false
	}
	var out []integrityEntry
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, false
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, false
		}
		out = append(out, integrityEntry{key, value})
	}
	return out, true
}

// parseImportMap decodes one import map with exact JSON
// keys: browsers ignore "Imports"/"Scopes" case variants,
// so Go's case-insensitive struct decoding must not
// invent a map from them. ok=false is malformed JSON or
// a wrong-typed exact section.
func parseImportMap(content string) (importMap, bool) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.TrimSpace(content)), &top); err != nil {
		return importMap{}, false
	}
	var im importMap
	for key, raw := range top {
		var err error
		switch key {
		case "imports":
			err = json.Unmarshal(raw, &im.Imports)
		case "scopes":
			err = json.Unmarshal(raw, &im.Scopes)
		case "integrity":
			err = json.Unmarshal(raw, &im.Integrity)
			if err == nil {
				var ok bool
				im.IntegrityOrdered, ok = decodeIntegrityOrdered(raw)
				if !ok {
					err = errMalformedIntegrity
				}
			}
		}
		if err != nil {
			return importMap{}, false
		}
	}
	return im, true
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
		method := normalizeMethod(ex.Method)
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
		if id := normalizeLabel(ex.IdentityLabel); id != "" {
			g.identities[id] = true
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
		page, err := parseURLFolded(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		for _, script := range importMapScripts(body) {
			// Relative targets resolve against the
			// document base URL (2026-12-29): the first
			// <base href> before the map retargets them.
			base := page
			if script.baseSeen {
				if ref, err := parseURLFolded(cleanURLReference(
					strings.ReplaceAll(script.baseHref, `\`, "/"))); err == nil {
					if resolved := page.ResolveReference(ref); resolved.Host != "" &&
						(strings.EqualFold(resolved.Scheme, "http") ||
							strings.EqualFold(resolved.Scheme, "https")) {
						base = resolved
					}
				}
			}
			im, ok := parseImportMap(script.content)
			if !ok {
				add(ex, template, VerdictMalformed, false, "importmap:malformed-json")
				continue
			}
			judge := func(section, key string, raw json.RawMessage) {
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
				addrPath := value
				if i := strings.IndexAny(addrPath, "?#"); i >= 0 {
					addrPath = addrPath[:i]
				}
				if key == "" || (strings.HasSuffix(key, "/") &&
					!strings.HasSuffix(addrPath, "/")) {
					// Spec: an empty specifier key, or a
					// "/"-suffixed key mapping to a
					// non-"/" address, invalidates the
					// entry — browsers reject the map, so
					// the target is malformed inventory,
					// not a live load (2026-12-28).
					add(ex, template, VerdictMalformed, false, section+":malformed-key")
					return
				}
				if !urlLikeAddress(value) {
					// An import-map address must be
					// URL-like (scheme, /, ./ or ../);
					// a bare specifier, fragment or
					// query alone is malformed, not
					// a same-origin target.
					add(ex, template, VerdictMalformed, false, section+":malformed")
					return
				}
				t := classifyTargetBase(page, base, value)
				shape := section + ":" + t.Form
				switch {
				case t.Form == "data" || t.Form == "blob":
					add(ex, template, VerdictOpaqueTarget, true, shape)
				case t.Form == "other-scheme" || t.Form == "malformed":
					add(ex, template, VerdictMalformed, false, shape)
				case t.Scheme == "http" && !t.Loopback:
					add(ex, template, VerdictHTTPTarget, true, shape+":"+t.Relation)
				case t.Scheme == "http" && t.Relation == "cross-origin":
					// Loopback http is a secure context:
					// quiet cross-origin inventory, not loud.
					cover := "no-integrity"
					if integrityCovers(base, im.IntegrityOrdered, value) {
						cover = "integrity"
					}
					add(ex, template, VerdictCrossOriginTarget, false,
						shape+":"+t.Relation+":"+cover)
				case t.Relation == "cross-origin":
					cover := "no-integrity"
					if integrityCovers(base, im.IntegrityOrdered, value) {
						cover = "integrity"
					}
					add(ex, template, VerdictCrossOriginTarget, false,
						shape+":"+t.Relation+":"+cover)
				default:
					add(ex, template, VerdictSameOriginTarget, false, shape+":"+t.Relation)
				}
			}
			for key, raw := range im.Imports {
				judge("imports", key, raw)
			}
			for _, scoped := range im.Scopes {
				for key, raw := range scoped {
					judge("scopes", key, raw)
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
// never recorded in a shape or detail. It is normalised:
// lower-case hostname, trailing dot folded, and a
// non-default port appended.
type target struct {
	Form     string // relative, protocol-relative, http, https, data, blob, other-scheme, malformed
	Scheme   string // resolved scheme for http/https forms, else the literal scheme
	Relation string // same-origin, cross-origin, opaque, malformed
	Host     string
	Loopback bool // host is a loopback secure context
}

var schemeRe = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9+.-]*):`)

// cleanURLReference applies WHATWG URL cleanup: leading
// and trailing C0 controls/space trimmed, tab/LF/CR
// removed everywhere.
func cleanURLReference(raw string) string {
	raw = strings.Trim(raw, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	return wsStripReplacer.Replace(raw)
}

// normalizeAuthority rewrites a special-scheme or
// protocol-relative reference so Go's parser sees the
// authority a browser sees: backslashes are slashes, and
// https:\\host, https:/host and https:host all name host.
func normalizeAuthority(raw string) string {
	raw = strings.ReplaceAll(raw, `\`, "/")
	if i := strings.Index(raw, ":"); i > 0 {
		rest := strings.TrimLeft(raw[i+1:], "/")
		return raw[:i+1] + "//" + rest
	}
	if strings.HasPrefix(raw, "/") {
		return "//" + strings.TrimLeft(raw, "/")
	}
	return raw
}

func normalizedHost(u *url.URL) string {
	host := canonicalHost(u.Hostname())
	if host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	port := effectivePort(u)
	if (scheme == "https" && port == "443") ||
		(scheme == "http" && port == "80") || port == "" {
		return host
	}
	return host + ":" + port
}

// classifyTarget categorises raw against the page origin
// without retaining the URL itself in any output.
func classifyTarget(page *url.URL, raw string) target {
	return classifyTargetBase(page, page, raw)
}

// classifyTargetBase resolves relative and
// protocol-relative references against base (the
// document base URL) while judging relation against
// the page origin (2026-12-29).
func classifyTargetBase(page, base *url.URL, raw string) target {
	raw = cleanURLReference(raw)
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
		ref, err := parseURLFolded(normalizeAuthority(raw))
		if err != nil || ref.Host == "" {
			return target{Form: "malformed", Scheme: scheme, Relation: "malformed"}
		}
		return target{Form: scheme, Scheme: scheme,
			Relation: originRelation(page, ref), Host: normalizedHost(ref),
			Loopback: isLoopbackHost(ref.Hostname())}
	}
	// No scheme: relative to a special-scheme page, where
	// backslashes are slashes (\\host is protocol-relative).
	ref, err := parseURLFolded(strings.ReplaceAll(raw, `\`, "/"))
	if err != nil {
		return target{Form: "malformed", Relation: "malformed"}
	}
	if ref.Host != "" {
		resolved := *ref
		resolved.Scheme = strings.ToLower(base.Scheme)
		return target{Form: "protocol-relative",
			Scheme:   strings.ToLower(base.Scheme),
			Relation: originRelation(page, &resolved), Host: normalizedHost(&resolved),
			Loopback: isLoopbackHost(resolved.Hostname())}
	}
	resolved := base.ResolveReference(ref)
	return target{Form: "relative",
		Scheme:   strings.ToLower(resolved.Scheme),
		Relation: originRelation(page, resolved), Host: normalizedHost(resolved),
		Loopback: isLoopbackHost(resolved.Hostname())}
}

// originRelation classifies ref against page. A scheme
// change is a different origin, default ports (leading
// zeros included) are equivalent to no port, and a
// trailing-dot host is the same host.
func originRelation(page, ref *url.URL) string {
	if ref.Host == "" {
		return "same-origin"
	}
	if strings.EqualFold(page.Scheme, ref.Scheme) &&
		canonicalHost(page.Hostname()) ==
			canonicalHost(ref.Hostname()) &&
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

// parseTagAttrs tokenises a tag's attributes: exact names
// (lower-cased, first duplicate wins), quoted values
// consumed whole (a lookalike inside a title value is
// inert) and entity-decoded.
func parseTagAttrs(tag string) map[string]string {
	s := tag
	if strings.HasPrefix(s, "<") {
		s = s[1:]
		// Skip the tag name.
		i := 0
		for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '/' && s[i] != '>' {
			i++
		}
		s = s[i:]
	}
	attrs := map[string]string{}
	for i := 0; i < len(s); {
		for i < len(s) && (isHTMLSpace(s[i]) || s[i] == '/') {
			i++
		}
		if i >= len(s) || s[i] == '>' {
			break
		}
		start := i
		for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '=' && s[i] != '/' && s[i] != '>' {
			i++
		}
		name := strings.ToLower(s[start:i])
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		value := ""
		if i < len(s) && s[i] == '=' {
			i++
			for i < len(s) && isHTMLSpace(s[i]) {
				i++
			}
			if i < len(s) && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				i++
				vstart := i
				for i < len(s) && s[i] != q {
					i++
				}
				value = s[vstart:i]
				if i < len(s) {
					i++
				}
			} else {
				vstart := i
				for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '>' {
					i++
				}
				value = s[vstart:i]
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

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

// attrValue returns the value of attribute name in a tag,
// quoted or unquoted. The boolean reports presence, so an
// empty value is distinguishable from a missing attribute.
func attrValue(tag, name string) (string, bool) {
	value, ok := parseTagAttrs(tag)[strings.ToLower(name)]
	return value, ok
}

// hasAttr reports whether a boolean-style attribute is
// present at all (for example crossorigin with no value).
func hasAttr(tag, name string) bool {
	_, ok := parseTagAttrs(tag)[strings.ToLower(name)]
	return ok
}

// importMapScripts returns the contents of every real
// <script type="importmap"> element: commented-out
// scripts are inert, attribute values are tokenised
// (title lookalikes inert, quoted > honoured, entities
// decoded, first duplicate type wins, solidus before an
// attribute parses).
// inertContainers hold markup a browser does not act
// on as page script: raw-text/RCDATA elements, template
// content and foreign (svg/math) content. An import map
// quoted inside one is not served.
var inertContainers = map[string]bool{
	"textarea": true, "title": true, "style": true,
	"xmp": true, "iframe": true, "noembed": true,
	"noframes": true, "noscript": true,
	"svg": true, "math": true,
}

type importMapScript struct {
	content  string
	baseHref string
	baseSeen bool
}

type foreignFrame struct {
	name    string
	foreign bool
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

func importMapScripts(body string) []importMapScript {
	lower := strings.ToLower(body)
	var out []importMapScript
	var stack []foreignFrame
	baseHref, baseSeen := "", false
	// "In select"/"in frameset" modes (2026-12-29b)
	// ignore a base token; script is still processed.
	inSelect := false
	framesetDepth := 0
	framesetDone := false
	inForeign := func() bool {
		return len(stack) > 0 && stack[len(stack)-1].foreign
	}
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			break
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			rest := body[i+4:]
			if strings.HasPrefix(rest, ">") {
				i += 5
				continue
			}
			if strings.HasPrefix(rest, "->") {
				i += 6
				continue
			}
			end := strings.Index(rest, "-->")
			if bang := strings.Index(rest, "--!>"); bang >= 0 && (end < 0 || bang < end) {
				i += 4 + bang + 4
				continue
			}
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
		for k < len(body) && (body[k] >= 'a' && body[k] <= 'z' ||
			body[k] >= 'A' && body[k] <= 'Z' ||
			body[k] >= '0' && body[k] <= '9' || body[k] == '-') {
			k++
		}
		end := k
		var quote byte
		for end < len(body) {
			c := body[end]
			if quote != 0 {
				if c == quote {
					quote = 0
				}
			} else if c == '"' || c == '\'' {
				quote = c
			} else if c == '>' {
				break
			}
			end++
		}
		if end >= len(body) {
			break
		}
		name := ""
		if start < k {
			name = lower[start:k]
		}
		selfClosing := strings.HasSuffix(
			strings.TrimSpace(body[i:end]), "/")
		if closing {
			if !inForeign() {
				switch name {
				case "select":
					inSelect = false
				case "frameset":
					if framesetDepth > 0 {
						framesetDepth--
						if framesetDepth == 0 {
							framesetDone = true
						}
					}
				}
			}
			for d := len(stack) - 1; d >= 0; d-- {
				if stack[d].name == name {
					stack = stack[:d]
					break
				}
			}
			i = end + 1
			continue
		}
		if name == "plaintext" && !inForeign() {
			if inSelect || framesetDepth > 0 || framesetDone {
				i = end + 1
				continue
			}
			break
		}
		if inForeign() {
			attrs := parseTagAttrs(body[i : end+1])
			breakout := breakoutElements[name]
			if name == "font" {
				_, color := attrs["color"]
				_, face := attrs["face"]
				_, size := attrs["size"]
				breakout = color || face || size
			}
			if breakout {
				// A breakout element pops foreign
				// content (2026-12-29).
				for len(stack) > 0 && stack[len(stack)-1].foreign {
					stack = stack[:len(stack)-1]
				}
			} else if isIntegrationPoint(name, attrs, stack) {
				if !selfClosing {
					stack = append(stack, foreignFrame{name, false})
				}
				i = end + 1
				continue
			} else {
				if name == "script" || name == "style" {
					// Foreign script/style content is
					// raw text: a close spelled there
					// does not pop the foreign root.
					close := strings.Index(lower[end+1:], "</"+name)
					if close < 0 {
						break
					}
					gt := strings.IndexByte(body[end+1+close:], '>')
					if gt < 0 {
						break
					}
					i = end + 1 + close + gt + 1
					continue
				}
				if !selfClosing {
					stack = append(stack, foreignFrame{name, true})
				}
				i = end + 1
				continue
			}
		}
		if (name == "svg" || name == "math") && !selfClosing &&
			!inSelect && framesetDepth == 0 && !framesetDone {
			stack = append(stack, foreignFrame{name, true})
			i = end + 1
			continue
		}
		if inSelect && name != "template" && name != "textarea" &&
			inertContainers[name] {
			i = end + 1 // ignored token; content stays in select
			continue
		}
		if (framesetDepth > 0 || framesetDone) && name != "noframes" &&
			inertContainers[name] {
			i = end + 1
			continue
		}
		if name == "textarea" && inSelect {
			inSelect = false // textarea pops the select (2026-12-29c)
		}
		if (name == "template" || inertContainers[name]) &&
			name != "svg" && name != "math" && !selfClosing {
			nests := name == "template"
			depth := 1
			pos := end + 1
			for pos < len(body) && depth > 0 {
				open := -1
				if nests {
					open = strings.Index(lower[pos:], "<"+name)
				}
				closeIdx := strings.Index(lower[pos:], "</"+name)
				switch {
				case closeIdx < 0:
					pos = len(body)
				case open >= 0 && open < closeIdx &&
					tagNameBoundary(lower, pos+open+1+len(name)):
					depth++
					pos += open + 1 + len(name)
				case tagNameBoundary(lower, pos+closeIdx+2+len(name)):
					depth--
					pos += closeIdx + 2 + len(name)
				default:
					if open >= 0 && (closeIdx < 0 || open < closeIdx) {
						pos += open + 1
					} else {
						pos += closeIdx + 2
					}
				}
			}
			if gt := strings.IndexByte(body[pos:], '>'); gt >= 0 && depth == 0 {
				i = pos + gt + 1
			} else {
				i = len(body)
			}
			continue
		}
		switch {
		case name == "select" && framesetDepth == 0 && !framesetDone:
			inSelect = !inSelect
		case name == "frameset" && !inSelect && !framesetDone:
			framesetDepth++
		case name == "input" || name == "keygen":
			inSelect = false
		}
		if name == "base" && !baseSeen && !inSelect &&
			framesetDepth == 0 && !framesetDone {
			if href, ok := attrValue(body[i:end+1], "href"); ok {
				baseHref, baseSeen = href, true
			}
		}
		if name == "script" {
			tag := body[i : end+1]
			contentStart := end + 1
			close := -1
			for from := contentStart; ; {
				idx := strings.Index(lower[from:], "</script")
				if idx < 0 {
					break
				}
				idx += from
				after := idx + len("</script")
				if after >= len(body) ||
					strings.ContainsRune(" \t\n\f\r/>", rune(body[after])) {
					close = idx
					break
				}
				from = after
			}
			var content string
			if close < 0 {
				content = body[contentStart:]
				i = len(body)
			} else {
				content = body[contentStart:close]
				gt := strings.IndexByte(body[close:], '>')
				if gt < 0 {
					i = len(body)
				} else {
					i = close + gt + 1
				}
			}
			// A src attribute makes the browser skip
			// the element entirely (2026-12-29b):
			// external import maps are unsupported.
			_, hasSrc := attrValue(tag, "src")
			if typ, ok := attrValue(tag, "type"); ok && !hasSrc && !framesetDone &&
				strings.EqualFold(strings.TrimSpace(typ), "importmap") {
				out = append(out, importMapScript{
					content: content, baseHref: baseHref,
					baseSeen: baseSeen})
			}
			continue
		}
		i = end + 1
	}
	return out
}

// isIntegrationPoint reports name opens HTML content
// inside the nearest foreign root on the stack.
func isIntegrationPoint(name string, attrs map[string]string,
	stack []foreignFrame) bool {
	root := ""
	for d := len(stack) - 1; d >= 0; d-- {
		if stack[d].name == "svg" || stack[d].name == "math" {
			root = stack[d].name
			break
		}
	}
	switch root {
	case "svg":
		return name == "foreignobject" || name == "desc" || name == "title"
	case "math":
		switch name {
		case "mi", "mo", "mn", "ms", "mtext":
			return true
		case "annotation-xml":
			enc := strings.ToLower(strings.TrimSpace(attrs["encoding"]))
			return enc == "text/html" || enc == "application/xhtml+xml"
		}
	}
	return false
}

func tagNameBoundary(lower string, i int) bool {
	return i >= len(lower) ||
		strings.ContainsRune(" \t\n\f\r/>", rune(lower[i]))
}

// urlLikeAddress reports whether an import-map address is
// URL-like: a scheme, or starting with /, ./ or ../
// (backslash spellings included, as URL parsing reads
// them).
func urlLikeAddress(value string) bool {
	value = cleanURLReference(value)
	if schemeRe.MatchString(value) {
		return true
	}
	return strings.HasPrefix(value, "/") || strings.HasPrefix(value, `\`) ||
		strings.HasPrefix(value, "./") || strings.HasPrefix(value, "../") ||
		strings.HasPrefix(value, `.\`) || strings.HasPrefix(value, `..\`)
}

// integrityCovers reports whether an integrity entry names
// the same resolved URL as the target: keys resolve
// against the page, default ports and trailing dots fold.
func integrityCovers(page *url.URL, integrity []integrityEntry, value string) bool {
	target := resolvedURLKey(page, value)
	if target == "" {
		return false
	}
	// Duplicate keys resolving to the same URL keep
	// their last value, in JSON order.
	var last json.RawMessage
	found := false
	for _, entry := range integrity {
		if resolvedURLKey(page, entry.key) == target {
			last, found = entry.raw, true
		}
	}
	if !found {
		return false
	}
	// An empty, non-string or unknown-algorithm
	// integrity value pins nothing (2026-12-31 lane E).
	var hash string
	if json.Unmarshal(last, &hash) != nil {
		return false
	}
	for _, token := range strings.Fields(hash) {
		if integrityTokenRe.MatchString(token) {
			return true
		}
	}
	return false
}

var integrityTokenRe = regexp.MustCompile(
	`^sha(?:256|384|512)-[A-Za-z0-9+/=_-]+(?:\?\S*)?$`)

func resolvedURLKey(page *url.URL, raw string) string {
	raw = cleanURLReference(raw)
	if m := schemeRe.FindStringSubmatch(raw); m != nil {
		scheme := strings.ToLower(m[1])
		if scheme != "http" && scheme != "https" {
			return ""
		}
		raw = normalizeAuthority(raw)
	} else {
		raw = strings.ReplaceAll(raw, `\`, "/")
	}
	ref, err := parseURLFolded(raw)
	if err != nil {
		return ""
	}
	resolved := page.ResolveReference(ref)
	return strings.ToLower(resolved.Scheme) + "://" +
		normalizedHost(resolved) + resolved.EscapedPath() +
		"?" + resolved.RawQuery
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
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
				return -1
			}
			return r
		}, seg)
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

// normalizeLabel folds padded/control spellings of one
// identity together (first field wins).
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if r >= 0x200b && r <= 0x200f || r == 0xfeff || r >= 0x202a && r <= 0x202e {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		label = fields[0]
	} else {
		return ""
	}
	// A secret-shaped label (password=…, Bearer …) is
	// credential material, not an identity name
	// (2026-12-31 lane E).
	lower := strings.ToLower(label)
	for _, prefix := range []string{
		"password=", "passwd=", "pwd=", "token=", "secret=",
		"api_key=", "apikey=", "session=", "cookie=", "otp=",
		"bearer", "authorization", "sk-", "whsec_", "ghp_",
	} {
		if strings.Contains(lower, prefix) {
			return "{redacted}"
		}
	}
	return label
}

// normalizeMethod upper-cases a method and drops all
// whitespace/control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

// isLoopbackHost reports whether the host is a loopback
// secure context: localhost/*.localhost, loopback IPs,
// and inet_aton spellings of 127/8.
func isLoopbackHost(host string) bool {
	host = canonicalHost(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	parsePart := func(s string) (uint64, bool) {
		base := 10
		if strings.HasPrefix(s, "0x") {
			base, s = 16, s[2:]
		} else if len(s) > 1 && s[0] == '0' {
			base = 8
		}
		if s == "" {
			return 0, false
		}
		n, err := strconv.ParseUint(s, base, 64)
		return n, err == nil
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		n, ok := parsePart(part)
		if !ok {
			return false
		}
		limit := uint64(256)
		if i == len(parts)-1 {
			limit = 1 << (8 * (5 - len(parts)))
		}
		if n >= limit {
			return false
		}
		values[i] = n
	}
	if len(parts) == 1 {
		return values[0]>>24 == 127
	}
	return values[0] == 127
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
