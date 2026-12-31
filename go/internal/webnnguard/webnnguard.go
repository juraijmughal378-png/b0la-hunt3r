// Package webnnguard inventories WebNN shapes in recorded
// HTML/JS bodies: navigator.ml.createContext, MLGraphBuilder,
// createTensor on a tracked ML context.
//
// Why it matters: On-device ML contexts can run local inference over user
// data without network visibility; inventoried as a data-
// processing surface, gated behind secure contexts.
//
// Verdicts:
//   - webnnguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - webnnguard_create_context (quiet): ml.createContext shape.
//   - webnnguard_graph_builder (quiet): MLGraphBuilder construction
//     or feature-test shape.
//   - webnnguard_create_tensor (quiet): createTensor on a variable
//     assigned from navigator.ml.createContext.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package webnnguard

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
)

const (
	VerdictInsecureContext = "webnnguard_insecure_context"
	VerdictCreateContext   = "webnnguard_create_context"
	VerdictGraphBuilder    = "webnnguard_graph_builder"
	VerdictCreateTensor    = "webnnguard_create_tensor"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated webnnguard signal. Shapes carries
// category shapes only — never values or URLs.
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

// cleanLabel collapses whitespace/control/format runs so
// a label cannot inject fake Detail lines (wave 18 AV).
func cleanLabel(s string) string {
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return r <= ' ' || r == 0x7f || r == 0x85 ||
			unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
	}), " ")
}

// Detail renders the human sentence for the entry. A
// hand-built entry gets the same scrub Analyze gives a
// recorded one: secret-shaped method/template/identity
// text redacts and only the category shapes render
// (review 2026-12-28).
func (e Entry) Detail() string {
	e.Template = scrubTemplate(e.Template)
	e.Method = normalizeMethod(e.Method)
	var ids []string
	seenIDs := map[string]bool{}
	for _, id := range e.Identities {
		if id = normalizeLabel(id); id != "" && !seenIDs[id] {
			seenIDs[id] = true
			ids = append(ids, id)
		}
	}
	var shapeLabels []string
	seenShapes := map[string]bool{}
	for _, shape := range e.Shapes {
		switch shape {
		case "ml.createContext", "MLGraphBuilder", "ml.createTensor":
		default:
			shape = "{redacted}"
		}
		if !seenShapes[shape] {
			seenShapes[shape] = true
			shapeLabels = append(shapeLabels, shape)
		}
	}
	idsJoined := strings.Join(ids, ", ")
	shapes := strings.Join(shapeLabels, ", ")
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses WebNN (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, idsJoined, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses WebNN (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, idsJoined, e.Statuses)
}

// Analyze inventories WebNN shapes in served responses,
// loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		page, err := parsePage(ex.URL)
		if err != nil || page.Host == "" ||
			!strings.EqualFold(page.Scheme, "http") &&
				!strings.EqualFold(page.Scheme, "https") {
			continue
		}
		// A page a browser could not have loaded
		// (out-of-range port) invents no signal.
		if port := page.Port(); port != "" {
			if n, perr := strconv.Atoi(port); perr != nil || n > 65535 {
				continue
			}
		}
		template := templateOf(ex.URL)
		add := func(verdict string, loud bool, shape string) {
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
			if label := normalizeLabel(ex.IdentityLabel); label != "" {
				g.identities[label] = true
			}
			g.statuses[ex.Status] = true
			if shape != "" {
				g.shapes[shape] = true
			}
		}
		scan(body, page, add)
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

var (
	webnnContextRe = regexp.MustCompile(
		navigatorQualifier + `\s*\.\s*ml\s*\.\s*createContext\s*(?:\(|\.\s*(?:call|apply)\s*\()`)
	webnnBuilderCtorRe = regexp.MustCompile(
		`new\s*(?:\(\s*)*` + globalQualifier + `MLGraphBuilder`)
	webnnBuilderReflectRe = regexp.MustCompile(
		globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*` + globalQualifier + `MLGraphBuilder`)
	webnnBuilderFeatureRe = regexp.MustCompile(
		"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)\\s+in\\s+\\(?\\s*(?:window|globalThis|self)\\b")
	webnnBuilderTypeofRe = regexp.MustCompile(
		`typeof\s*(?:\(\s*)?` + globalQualifier + `MLGraphBuilder`)
	// Tracked-alias uses (wave 31).
	webnnAliasContextRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*createContext\s*(?:\(|\.\s*(?:call|apply)\s*\()`)
	webnnAliasTensorRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*createTensor\s*(?:\(|\.\s*(?:call|apply)\s*\()`)
	webnnAliasBuilderRe = regexp.MustCompile(
		`new\s*(?:\(\s*)*([A-Za-z_$][A-Za-z0-9_$]*)`)
	webnnAliasReflectRe = regexp.MustCompile(
		globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	// RHS classifiers for collectBindings.
	webnnMLRHSRe = regexp.MustCompile(
		`^\s*\(?\s*((?:window|globalThis|self)\s*\.\s*)?navigator\s*\.\s*ml\b`)
	webnnCtxRHSRe = regexp.MustCompile(
		`^\s*(?:await\s*)?\(?\s*((?:window|globalThis|self)\s*\.\s*)?navigator\s*\.\s*ml\s*\.\s*createContext\s*\(`)
	webnnAliasCtxRHSRe = regexp.MustCompile(
		`^\s*(?:await\s*)?\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*createContext\s*\(`)
	// The createContext method as a value (review
	// 2026-12-28d): only a receiver-supplying use
	// (cc.call/apply/bind) counts — a bare cc() throws
	// Illegal invocation.
	webnnMethodRHSRe = regexp.MustCompile(
		`^\s*\(?\s*((?:window|globalThis|self)\s*\.\s*)?navigator\s*\.\s*ml\s*\.\s*createContext\b`)
	webnnAliasMethodRHSRe = regexp.MustCompile(
		`^\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*createContext\s*(?:;|,|\)|\]|}|$)`)
	webnnMLTailRe    = regexp.MustCompile(`^\s*\.\s*ml\b`)
	webnnMethodUseRe = regexp.MustCompile(
		`(?:([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(?:call|apply|bind)\s*\(` +
			`|Reflect\s*\.\s*apply\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*,)`)
	webnnBuilderRHSRe = regexp.MustCompile(
		`^\s*\(?\s*((?:window|globalThis|self)\s*\.\s*)?MLGraphBuilder\b`)
	// A navigator alias (review 2026-12-29): the bare
	// navigator object as a value, ml taken from such
	// an alias, and the createContext call through one.
	webnnNavRHSRe = regexp.MustCompile(
		`^\s*\(?\s*((?:window|globalThis|self)\s*\.\s*)?navigator\s*\)?\s*(?:;|,|\)|\]|}|$)`)
	webnnAliasMLRHSRe = regexp.MustCompile(
		`^\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*ml\s*\)?\s*(?:;|,|\)|\]|}|$)`)
	webnnNavAliasContextRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*ml\s*\.\s*createContext\s*(?:\(|\.\s*(?:call|apply)\s*\()`)
	placeholderRe = regexp.MustCompile("\x01([0-9]+)\x02")
)

// "&#" covers event-handler attributes whose keyword
// letters are numeric character references: the attribute
// is entity-decoded before it runs (wave 18 AV).
var scanNeedles = []string{"mlgraph", "graphbuilder", "context", "tensor", `\u`, "&#"}

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert. A bare
// MLGraphBuilder reference (a local class, an object key)
// is not a use: construction or a feature test is.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	insecure := strings.EqualFold(page.Scheme, "http") &&
		!isLoopbackHost(page.Hostname())
	emit := func(verdict, shape string) {
		if insecure {
			add(VerdictInsecureContext, true, shape)
		} else {
			add(verdict, false, shape)
		}
	}
	// Cheap keyword prefilter (wave 31): every matchable
	// shape carries a needle (or a \u escape spelling
	// one); bodies without any cannot match, so skip
	// the lex entirely on large benign bodies.
	lower := asciiLower(body)
	hit := false
	for _, needle := range scanNeedles {
		if strings.Contains(lower, needle) {
			hit = true
			break
		}
	}
	if !hit {
		return
	}
	for _, snippet := range extractJS(body) {
		code, literals := lexJS(snippet)
		code = review29bNormalize(code)
		navShadowed := shadowedGlobal(code, "navigator")
		builderShadowed := shadowedGlobal(code, "MLGraphBuilder")
		bareNav := func(match string) bool {
			return navShadowed && strings.HasPrefix(match, "navigator")
		}
		bareBuilder := func(match string) bool {
			return builderShadowed &&
				!strings.Contains(match, "window.") &&
				!strings.Contains(match, "globalThis.") &&
				!strings.Contains(match, "self.")
		}
		for _, m := range webnnContextRe.FindAllStringIndex(code, -1) {
			if boundaryBefore(code, m[0]) && !bareNav(code[m[0]:m[1]]) {
				emit(VerdictCreateContext, "ml.createContext")
			}
		}
		for _, re := range []*regexp.Regexp{webnnBuilderCtorRe, webnnBuilderReflectRe} {
			for _, m := range re.FindAllStringIndex(code, -1) {
				if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) &&
					!bareBuilder(code[m[0]:m[1]]) {
					emit(VerdictGraphBuilder, "MLGraphBuilder")
				}
			}
		}
		for _, m := range webnnBuilderFeatureRe.FindAllStringSubmatchIndex(code, -1) {
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") ||
				strings.HasPrefix(rest, ")") &&
					strings.HasPrefix(strings.TrimSpace(rest[1:]), ".") {
				continue // 'MLGraphBuilder' in window.foo
			}
			name := ""
			for _, p := range placeholderRe.FindAllStringSubmatch(code[m[2]:m[3]], -1) {
				name += literalValue(literals, p[1])
			}
			if name == "MLGraphBuilder" {
				emit(VerdictGraphBuilder, "MLGraphBuilder")
			}
		}
		for _, m := range webnnBuilderTypeofRe.FindAllStringIndex(code, -1) {
			if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) &&
				!bareBuilder(code[m[0]:m[1]]) {
				emit(VerdictGraphBuilder, "MLGraphBuilder")
			}
		}
		bindings := collectBindings(code,
			func(rhs string, live map[string]string) string {
				if m := webnnCtxRHSRe.FindStringSubmatchIndex(rhs); m != nil {
					if m[2] < 0 && navShadowed {
						return ""
					}
					return "ctx"
				}
				if m := webnnAliasCtxRHSRe.FindStringSubmatch(rhs); m != nil &&
					live[m[1]] == "ml" {
					return "ctx"
				}
				if m := webnnMethodRHSRe.FindStringSubmatchIndex(rhs); m != nil {
					if rhsMemberAfter(rhs, m[1]) || m[2] < 0 && navShadowed {
						return ""
					}
					return "method"
				}
				if m := webnnAliasMethodRHSRe.FindStringSubmatch(rhs); m != nil &&
					live[m[1]] == "ml" {
					return "method"
				}
				if m := webnnMLRHSRe.FindStringSubmatchIndex(rhs); m != nil {
					if rhsMemberAfter(rhs, m[1]) || m[2] < 0 && navShadowed {
						return ""
					}
					return "ml"
				}
				if m := webnnBuilderRHSRe.FindStringSubmatchIndex(rhs); m != nil {
					if rhsMemberAfter(rhs, m[1]) || m[2] < 0 && builderShadowed {
						return ""
					}
					return "builder"
				}
				if m := webnnAliasMLRHSRe.FindStringSubmatch(rhs); m != nil &&
					live[m[1]] == "nav" {
					return "ml"
				}
				if m := webnnNavRHSRe.FindStringSubmatchIndex(rhs); m != nil {
					if m[2] < 0 && navShadowed {
						return ""
					}
					return "nav"
				}
				return chainKind(rhs, live)
			},
			func(rhsName, rhsTail string, entries map[string]string) map[string]string {
				out := map[string]string{}
				if rhsName == "navigator" && !navShadowed {
					if alias, ok := entries["ml"]; ok {
						out[alias] = "ml"
					}
					// {createContext: cc} = navigator.ml
					// (review 2026-12-28d).
					if alias, ok := entries["createContext"]; ok &&
						webnnMLTailRe.MatchString(rhsTail) {
						out[alias] = "method"
					}
				}
				if rhsName == "window" || rhsName == "globalThis" || rhsName == "self" {
					if alias, ok := entries["MLGraphBuilder"]; ok {
						out[alias] = "builder"
					}
					if alias, ok := entries["navigator"]; ok {
						out[alias] = "nav"
					}
				}
				return out
			})
		for _, m := range webnnAliasContextRe.FindAllStringSubmatchIndex(code, -1) {
			name := code[m[2]:m[3]]
			if name != "navigator" && boundaryBefore(code, m[0]) &&
				trackedKindAt(bindings, name, m[0]) == "ml" {
				emit(VerdictCreateContext, "ml.createContext")
			}
		}
		for _, m := range webnnNavAliasContextRe.FindAllStringSubmatchIndex(code, -1) {
			name := code[m[2]:m[3]]
			if name != "navigator" && boundaryBefore(code, m[0]) &&
				trackedKindAt(bindings, name, m[0]) == "nav" {
				emit(VerdictCreateContext, "ml.createContext")
			}
		}
		for _, m := range webnnMethodUseRe.FindAllStringSubmatchIndex(code, -1) {
			name := code[m[2]:m[3]]
			if m[2] < 0 {
				name = code[m[4]:m[5]]
			}
			if boundaryBefore(code, m[0]) &&
				trackedKindAt(bindings, name, m[0]) == "method" {
				emit(VerdictCreateContext, "ml.createContext")
			}
		}
		for _, m := range webnnAliasTensorRe.FindAllStringSubmatchIndex(code, -1) {
			name := code[m[2]:m[3]]
			if boundaryBefore(code, m[0]) &&
				trackedKindAt(bindings, name, m[0]) == "ctx" {
				emit(VerdictCreateTensor, "ml.createTensor")
			}
		}
		for _, m := range webnnAliasBuilderRe.FindAllStringSubmatchIndex(code, -1) {
			name := code[m[2]:m[3]]
			if name != "MLGraphBuilder" && boundaryBefore(code, m[0]) &&
				boundaryAfter(code, m[1]) &&
				trackedKindAt(bindings, name, m[0]) == "builder" {
				emit(VerdictGraphBuilder, "MLGraphBuilder")
			}
		}
		for _, m := range webnnAliasReflectRe.FindAllStringSubmatchIndex(code, -1) {
			name := code[m[2]:m[3]]
			if name != "MLGraphBuilder" && boundaryBefore(code, m[0]) &&
				trackedKindAt(bindings, name, m[0]) == "builder" {
				emit(VerdictGraphBuilder, "MLGraphBuilder")
			}
		}
	}
}

// navigatorQualifier is navigator, optionally qualified
// by the global object (window., globalThis. or self.);
// bracket access is normalised to dot form by lexJS.
const navigatorQualifier = `(?:(?:window|globalThis|self)\s*\.\s*)?navigator`

// globalQualifier is an optional global-object qualifier
// (window., globalThis. or self.); bracket access is
// normalised to dot form by lexJS before matching.
const globalQualifier = `(?:(?:window|globalThis|self)\s*\.\s*)?`

// shadowedGlobal reports whether the snippet declares a
// local binding with the global's name (class/function/
// var/parameter/import/destructure from a non-global), so
// bare uses of the name are the local, not the API. A
// binding taken from the global object itself
// (const X = window.X, const {X} = window) is not a
// shadow. Snippet-wide and scope-blind by design: the
// FP-killer stance prefers quiet over guessing scopes.
func shadowedGlobal(code, name string) bool {
	q := regexp.QuoteMeta(name)
	decls := []string{
		`\b(?:class|function)\s*\*?\s*` + q + `\b`,
		`\bimport\s+(?:\{\s*` + q + `\s*(?:,|\})|` + q + `\b)`,
		`\bimport\s*\{[^}]*\bas\s+` + q + `\b`,
		`\b(?:let|var)\s+` + q + `\s*(?:;|,|\)|\bin\b|\bof\b)`,
		`\b(?:const|let|var)\s*\[[^\[\]]*\b` + q + `\b`,
		`\bcatch\s*\(\s*` + q + `\b`,
		`\bfunction\s*\*?\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\b` + q + `\b[^)]*\)`,
		`\([^)]*\b` + q + `\b[^)]*\)\s*=>`,
		`\b` + q + `\s*=>`,
	}
	for _, pat := range decls {
		if regexcache.MustCompile(pat).MatchString(code) {
			return true
		}
	}
	// First or later declarator, parameter default or a
	// plain reassignment: `, name =` binds name too.
	assignRe := regexcache.MustCompile(
		`(?:\b(?:const|let|var)\s+|,\s*)` + q + `\s*=`)
	selfRe := regexcache.MustCompile(`^\s*\(?\s*(?:window|globalThis|self)\s*\.\s*` + q + `\b`)
	for _, m := range assignRe.FindAllStringIndex(code, -1) {
		if !selfRe.MatchString(code[m[1]:]) {
			return true
		}
	}
	destructureRe := regexcache.MustCompile(
		`\{[^{}]*\b` + q + `\s*(?:=[^,}]*)?(?:,|\})\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	for _, m := range destructureRe.FindAllStringSubmatch(code, -1) {
		if m[1] != "window" && m[1] != "globalThis" && m[1] != "self" {
			return true
		}
	}
	return false
}

// --- tracked-alias machinery (wave 31) ---
//
// Aliases and instances are resolved in one pass over
// assignment events in source order, so a use counts
// only while its binding is live: use-before-assignment
// and use-after-reassignment stay inert, alias chains
// resolve, and the cost stays linear in body size
// however many aliases a body declares (the previous
// per-alias regex rescan was quadratic).

type bindingEvent struct {
	pos  int
	name string
	kind string // "" invalidates the binding
}

var (
	assignEventRe   = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\s*=`)
	compoundEventRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\*\*|<<|>>|>>>|&&|\|\||\?\?|\+|-|\*|/|%|&|\||\^)=`)
	chainRHSRe = regexp.MustCompile(
		`^\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)?\s*(?:;|,|\)|\]|$)`)
	destructureRe = regexp.MustCompile(
		`\{([^{}]*)\}\s*=\s*(?:(?:window|globalThis|self)\s*\.\s*)?([A-Za-z_$][A-Za-z0-9_$]*)`)
	chainAssignRe = regexp.MustCompile(
		`^\s*[A-Za-z_$][A-Za-z0-9_$]*\s*=`)
)

// rawBinding is an unresolved assignment: either a fixed
// kind (destructuring) or an RHS to classify in order.
type rawBinding struct {
	pos     int
	name    string
	kind    string
	rhsPos  int
	hasKind bool
}

// collectBindings gathers assignment and destructuring
// events, then resolves them in source order with the
// package's RHS classifier (which may consult the live
// binding state for alias chains).
func collectBindings(code string,
	classify func(rhs string, live map[string]string) string,
	destructure func(rhsName, rhsTail string, entries map[string]string) map[string]string,
) map[string][]bindingEvent {
	// Destructuring spans first: an `alias = default`
	// inside the braces is not an assignment event.
	var destructureSpans [][2]int
	for _, m := range destructureRe.FindAllStringIndex(code, -1) {
		destructureSpans = append(destructureSpans, [2]int{m[0], m[1]})
	}
	inDestructure := func(pos int) bool {
		for _, span := range destructureSpans {
			if pos >= span[0] && pos < span[1] {
				return true
			}
		}
		return false
	}
	var raw []rawBinding
	for _, m := range assignEventRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || inDestructure(m[0]) {
			continue
		}
		if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') {
			continue // == or =>
		}
		raw = append(raw, rawBinding{pos: m[0], name: code[m[2]:m[3]], rhsPos: m[1]})
	}
	for _, m := range compoundEventRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && !inDestructure(m[0]) {
			raw = append(raw, rawBinding{pos: m[0], name: code[m[2]:m[3]], hasKind: true})
		}
	}
	for _, m := range destructureRe.FindAllStringSubmatchIndex(code, -1) {
		entries := map[string]string{}
		for _, part := range strings.Split(code[m[2]:m[3]], ",") {
			part = strings.TrimSpace(part)
			if part == "" || strings.HasPrefix(part, "...") {
				continue
			}
			key, alias := part, part
			if i := strings.Index(part, ":"); i >= 0 {
				key = strings.TrimSpace(part[:i])
				alias = strings.TrimSpace(part[i+1:])
			}
			if i := strings.Index(alias, "="); i >= 0 {
				alias = strings.TrimSpace(alias[:i])
			}
			if identRe.MatchString(key) && identRe.MatchString(alias) {
				entries[key] = alias
			}
		}
		for alias, kind := range destructure(code[m[4]:m[5]], code[m[5]:], entries) {
			raw = append(raw, rawBinding{pos: m[0], name: alias, kind: kind, hasKind: true})
		}
	}
	sort.SliceStable(raw, func(i, j int) bool { return raw[i].pos < raw[j].pos })
	live := map[string]string{}
	out := map[string][]bindingEvent{}
	for _, b := range raw {
		kind := b.kind
		if !b.hasKind {
			rhs := code[b.rhsPos:]
			// Chained assignment a = b = <rhs>: a takes
			// the same value as b.
			for {
				m := chainAssignRe.FindStringIndex(rhs)
				if m == nil || m[1] < len(rhs) && rhs[m[1]] == '=' {
					break
				}
				rhs = rhs[m[1]:]
			}
			kind = classify(rhs, live)
		}
		live[b.name] = kind
		out[b.name] = append(out[b.name], bindingEvent{pos: b.pos, name: b.name, kind: kind})
	}
	return out
}

// trackedKindAt returns the live binding kind for name
// just before pos, or "" if unbound/invalidated.
func trackedKindAt(bindings map[string][]bindingEvent, name string, pos int) string {
	events := bindings[name]
	i := sort.Search(len(events), func(i int) bool { return events[i].pos >= pos }) - 1
	if i < 0 {
		return ""
	}
	return events[i].kind
}

// rhsMemberAfter reports whether an RHS match ending at
// end is immediately member-accessed (binding a member,
// not the tracked object itself).
func rhsMemberAfter(rhs string, end int) bool {
	rest := strings.TrimSpace(rhs[end:])
	rest = strings.TrimSpace(strings.TrimPrefix(rest, ")"))
	return strings.HasPrefix(rest, ".")
}

// chainKind resolves a bare-identifier RHS through the
// live bindings (const E = D where D is tracked).
func chainKind(rhs string, live map[string]string) string {
	m := chainRHSRe.FindStringSubmatch(rhs)
	if m == nil {
		return ""
	}
	return live[m[1]]
}

// boundaryBefore reports whether a match at i is not glued
// to a preceding identifier character or dot, so lookalike
// identifiers and member expressions (foo.Name) stay inert.
func boundaryBefore(code string, i int) bool {
	if i == 0 {
		return true
	}
	c := code[i-1]
	return !isIdentByte(c) && c != '.' && c < 0x80
}

// boundaryAfter reports whether a match ending at i is not
// glued to a following identifier character or dot, so
// Name2 and Name.member stay inert while a bare
// construction without parentheses still counts.
func boundaryAfter(code string, i int) bool {
	if i >= len(code) {
		return true
	}
	c := code[i]
	return !isIdentByte(c) && c != '.' && c < 0x80
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' ||
		c >= '0' && c <= '9' ||
		c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z'
}

// parsePage parses a recorded page URL. Browsers
// percent-decode the host before resolving it; Go's
// parser rejects escapes there, so a host that only
// parses after decoding is decoded and re-parsed
// (the decoded host must be plain host characters).
// isDetailBreaker reports runes that must never reach a
// rendered detail: controls, unicode line/paragraph
// separators and bidi controls, which would let a label,
// method or path segment inject or spoof detail lines.
func isDetailBreaker(r rune) bool {
	return r < 0x20 || r == 0x7f || r == 0x85 ||
		r == 0x2028 || r == 0x2029 ||
		r >= 0x202a && r <= 0x202e ||
		r >= 0x2066 && r <= 0x2069
}

func parsePage(raw string) (*url.URL, error) {
	// Browsers strip tabs/newlines anywhere in a URL,
	// trim leading/trailing C0 controls and space, and
	// treat backslashes as slashes for special schemes:
	// a recorded ht<TAB>tp:\\host page is an http page.
	raw = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, raw)
	raw = strings.TrimFunc(raw, func(r rune) bool { return r <= 0x20 })
	if lower := strings.ToLower(raw); strings.HasPrefix(lower, "http:") ||
		strings.HasPrefix(lower, "https:") {
		raw = strings.ReplaceAll(raw, "\\", "/")
	}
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

// containsSecretShape reports credential-shaped material
// anywhere in s: a known provider prefix, a credential
// pair (password=…), or a token/email-shaped field.
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "whsec_", "ghp_", "gho_",
		"github_pat_", "glpat-", "xoxb-", "xoxp-", "akia", "aiza",
		"password=", "passwd=", "token=", "secret=", "api_key=",
		"apikey=", "access_token=", "authorization:", "bearer ",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`/:\\|,;=?&`, r)
	}) {
		if strings.Contains(field, "@") || models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

// scrubTemplate redacts secret-shaped or unbounded
// segments of a (possibly hand-built) template.
func scrubTemplate(template string) string {
	parts := strings.Split(cleanLabel(template), "/")
	for i, seg := range parts {
		if seg != "" && (containsSecretShape(seg) || len([]rune(seg)) > 128) {
			parts[i] = "{redacted}"
		}
	}
	return strings.Join(parts, "/")
}

// normalizeLabel trims an identity label and drops
// control characters, so padded spellings of one
// identity aggregate together and a label cannot
// inject lines into a rendered detail. A secret/email/
// credential-pair or over-long label is never recorded;
// the hash suffix keeps distinct labels distinct
// records instead of merging them (review 2026-12-28).
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if isDetailBreaker(r) {
			return -1
		}
		return r
	}, label)
	label = strings.TrimSpace(label)
	if label == "" {
		return ""
	}
	if containsSecretShape(label) || strings.ContainsAny(label, ",;") ||
		len([]rune(label)) > 64 {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return label
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it. A
// credential recorded as the method, or an unbounded/
// non-token method, is never printed.
func normalizeMethod(method string) string {
	if containsSecretShape(method) {
		return "{redacted}"
	}
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || isDetailBreaker(r) {
			return -1
		}
		return r
	}, method)
	method = strings.ToUpper(method)
	if len(method) > 32 || strings.IndexFunc(method, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
	}) >= 0 {
		return "{redacted}"
	}
	return method
}

// isLoopbackHost reports whether the host is one
// browsers treat as a secure context even over http:
// localhost and *.localhost (trailing dot included),
// any loopback IP (the whole 127/8 range, ::1 in any
// spelling), and inet_aton spellings of 127/8
// (127.1, 0x7f000001, 2130706433) with browser
// bounds on each part. A public name that merely
// resolves to loopback is not loopback here.
func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return isAtonLoopback(host)
}

func isAtonLoopback(host string) bool {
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
		// Non-final parts are single bytes; the final
		// part fills the remaining bytes.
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
			if isDetailBreaker(r) {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else if containsSecretShape(seg) {
			parts = append(parts, "{redacted}")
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
