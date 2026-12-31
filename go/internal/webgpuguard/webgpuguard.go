// Package webgpuguard inventories WebGPU shapes in recorded
// HTML/JS bodies: navigator.gpu.requestAdapter.
//
// Why it matters: GPU adapter info is a strong fingerprint and compute
// shaders enable local cryptomining; inventoried so a
// reviewer separates graphics features from abuse shapes,
// gated behind secure contexts.
//
// Verdicts:
//   - webgpuguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - webgpuguard_request_adapter (quiet): gpu.requestAdapter shape.
//   - webgpuguard_request_device (quiet): adapter.requestDevice shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package webgpuguard

import (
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
	VerdictInsecureContext = "webgpuguard_insecure_context"
	VerdictRequestAdapter  = "webgpuguard_request_adapter"
	VerdictRequestDevice   = "webgpuguard_request_device"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated webgpuguard signal. Shapes carries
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

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses WebGPU (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses WebGPU (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories WebGPU shapes in served responses,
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
		if err != nil || page.Host == "" {
			continue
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
			g.identities[normalizeLabel(ex.IdentityLabel)] = true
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

// adapterRe matches a requestAdapter call on the global
// navigator.gpu (bare or window/globalThis/self-
// qualified); member lookalikes stay inert via the
// boundary check.
// A parenthesised receiver is the same object (review
// 2026-12-28d): (navigator).gpu.requestAdapter() and
// (navigator.gpu).requestAdapter() count like the plain
// spelling. The opening parens are part of the match, so
// foo(navigator.gpu).requestAdapter() — a call result —
// fails boundaryBefore at the paren glued to foo.
var adapterRe = regexp.MustCompile(
	`(?:(?:\(\s*)+(?:(?:window|globalThis|self)\s*\.\s*)?navigator(?:\s*\))+\s*\.\s*gpu` +
		`|(?:\(\s*)+(?:(?:window|globalThis|self)\s*\.\s*)?navigator\s*\.\s*gpu(?:\s*\))+` +
		`|(?:(?:window|globalThis|self)\s*\.\s*)?navigator\s*\.\s*gpu)` +
		`\s*\.\s*requestAdapter\s*(?:\(|\.\s*(?:call|apply|bind)\s*\()`)

// deviceRe matches a requestDevice call on some receiver
// (a GPUAdapter in real code). Receivers that are
// navigator or a navigator device namespace
// (bluetooth/usb/hid/serial) are other APIs sharing the
// method name and stay inert — see deviceReceiverOK.
var deviceRe = regexp.MustCompile(`\.\s*requestDevice\s*\(`)

// Tracked-alias shapes: const gpu = navigator.gpu or
// const nav = navigator (or a destructured spelling), so a
// later gpu.requestAdapter() / nav.gpu.requestAdapter()
// still inventories, while an untracked receiver stays
// inert. A locally shadowed navigator is not the global.
var (
	gpuAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*(?:(?:window|globalThis|self)\s*\.\s*)?navigator\s*\)?\s*\.\s*gpu\b`)
	navAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*(?:(?:window|globalThis|self)\s*\.\s*)?navigator\b`)
	gpuDestructureRe = regexp.MustCompile(
		`\{\s*gpu(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^,}]*)?(?:,[^}]*)?\}\s*=\s*(?:(?:window|globalThis|self)\s*\.\s*)?navigator\b`)
	navDestructureRe = regexp.MustCompile(
		`\{\s*navigator(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^,}]*)?(?:,[^}]*)?\}\s*=\s*(?:window|globalThis|self)\b`)
	gpuFromNavRe = regexp.MustCompile(
		`\{\s*gpu(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^,}]*)?(?:,[^}]*)?\}\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	// assignRe matches a plain or compound assignment to a
	// bare identifier, capturing the operator; the caller
	// rejects == and =>.
	assignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(\+=|-=|\*=|/=|%=|\*\*=|&&=|\|\|=|\?\?=|=)`)
	gpuUseRe = regexp.MustCompile(
		`(?:\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)|([A-Za-z_$][A-Za-z0-9_$]*))` +
			`\s*\.\s*requestAdapter\s*\(`)
	navUseRe = regexp.MustCompile(
		`(?:\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)|([A-Za-z_$][A-Za-z0-9_$]*))` +
			`\s*\.\s*gpu\s*\.\s*requestAdapter\s*\(`)
	// The requestAdapter method as a value (review
	// 2026-12-29): only a receiver-supplying use
	// (ra.call/apply/bind, Reflect.apply) counts — a
	// bare ra() throws Illegal invocation.
	methodAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*(?:(?:window|globalThis|self)\s*\.\s*)?navigator\s*\)?\s*\.\s*gpu\s*\)?\s*\.\s*requestAdapter\b`)
	methodFromGPURe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)?\s*\.\s*requestAdapter\b`)
	methodDestructureRe = regexp.MustCompile(
		`\{\s*requestAdapter(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^,}]*)?(?:,[^}]*)?\}\s*=\s*(?:(?:window|globalThis|self)\s*\.\s*)?navigator\s*\.\s*gpu\b`)
	methodFromGPUDestructureRe = regexp.MustCompile(
		`\{\s*requestAdapter(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^,}]*)?(?:,[^}]*)?\}\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	methodUseRe = regexp.MustCompile(
		`(?:Reflect\s*\.\s*apply\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*,` +
			`|([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(?:call|apply|bind)\s*\()`)
	forRebindRe    = regexp.MustCompile(`\bfor\s*\(\s*(?:await\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s+(?:of|in)\b`)
	incDecRe       = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\+\+|--)|(?:\+\+|--)\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	qualifiedNavRe = regexp.MustCompile(`(?:window|globalThis|self)\s*\.\s*navigator\b`)
)

// Tracked-alias categories: which object a binding holds.
const (
	catGPU    = iota // navigator.gpu
	catNav           // navigator
	catMethod        // navigator.gpu.requestAdapter as a value
)

// scanAdapterAliases inventories requestAdapter calls
// through tracked navigator/gpu aliases in one lexed
// snippet. Events run in source order: a use counts only
// while its binding still holds the object; reassignment
// from an untracked value invalidates it, and an exact
// copy of a tracked alias stays tracked.
func scanAdapterAliases(code string, navShadowed bool, emit func(verdict, shape string)) {
	type aliasEvent struct {
		pos       int
		name      string
		kind      int // 0 define, 1 invalidate, 2 use, 3 assign
		cat       int // category defined/used (kind 0/2)
		from      string
		fromCat   int // category from must hold, or -1
		fromGPUOf string
		op        string
	}
	var events []aliasEvent
	defPositions := map[int]bool{}
	var destructureSpans [][2]int
	define := func(pos int, name string, cat int) {
		events = append(events, aliasEvent{pos: pos, name: name, kind: 0, cat: cat, fromCat: -1})
		defPositions[pos] = true
	}
	for _, m := range gpuAliasRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		if rest := strings.TrimSpace(strings.TrimLeft(
			strings.TrimSpace(code[m[1]:]), ")")); strings.HasPrefix(rest, ".") {
			continue // member alias (…gpu.requestAdapter), not the gpu object
		}
		if navShadowed && !qualifiedNavRe.MatchString(code[m[0]:m[1]]) {
			continue
		}
		define(m[0], code[m[2]:m[3]], catGPU)
	}
	for _, m := range navAliasRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		if rest := strings.TrimSpace(strings.TrimLeft(
			strings.TrimSpace(code[m[1]:]), ")")); strings.HasPrefix(rest, ".") {
			continue // gpu/member alias, judged elsewhere
		}
		if navShadowed && !qualifiedNavRe.MatchString(code[m[0]:m[1]]) {
			continue
		}
		define(m[0], code[m[2]:m[3]], catNav)
	}
	for _, m := range gpuDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) ||
			(navShadowed && !qualifiedNavRe.MatchString(code[m[0]:m[1]])) {
			continue
		}
		alias := "gpu"
		if m[2] >= 0 {
			alias = code[m[2]:m[3]]
		}
		define(m[0], alias, catGPU)
		destructureSpans = append(destructureSpans, [2]int{m[0], m[1]})
	}
	for _, m := range navDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		alias := "navigator"
		if m[2] >= 0 {
			alias = code[m[2]:m[3]]
		}
		define(m[0], alias, catNav)
		destructureSpans = append(destructureSpans, [2]int{m[0], m[1]})
	}
	// const {gpu: g} = nav, where nav is a tracked
	// navigator alias: conditional define.
	for _, m := range gpuFromNavRe.FindAllStringSubmatchIndex(code, -1) {
		source := code[m[4]:m[5]]
		if source == "navigator" || source == "window" ||
			source == "globalThis" || source == "self" ||
			!boundaryBefore(code, m[0]) {
			continue
		}
		alias := "gpu"
		if m[2] >= 0 {
			alias = code[m[2]:m[3]]
		}
		events = append(events, aliasEvent{pos: m[0], name: alias,
			kind: 0, cat: catGPU, from: source, fromCat: catNav})
		destructureSpans = append(destructureSpans, [2]int{m[0], m[1]})
	}
	// Method-value defines: a member or call after
	// requestAdapter binds something else, not the
	// method itself.
	methodTailOK := func(end int) bool {
		rest := strings.TrimSpace(code[end:])
		return !strings.HasPrefix(rest, ".") &&
			!strings.HasPrefix(rest, "(")
	}
	for _, m := range methodAliasRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || !methodTailOK(m[1]) ||
			(navShadowed && !qualifiedNavRe.MatchString(code[m[0]:m[1]])) {
			continue
		}
		define(m[0], code[m[2]:m[3]], catMethod)
	}
	for _, m := range methodFromGPURe.FindAllStringSubmatchIndex(code, -1) {
		source := code[m[4]:m[5]]
		if source == "navigator" || !boundaryBefore(code, m[0]) ||
			!methodTailOK(m[1]) || defPositions[m[0]] {
			continue
		}
		events = append(events, aliasEvent{pos: m[0],
			name: code[m[2]:m[3]], kind: 0, cat: catMethod,
			from: source, fromCat: catGPU})
		defPositions[m[0]] = true
	}
	for _, m := range methodDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) ||
			(navShadowed && !qualifiedNavRe.MatchString(code[m[0]:m[1]])) {
			continue
		}
		alias := "requestAdapter"
		if m[2] >= 0 {
			alias = code[m[2]:m[3]]
		}
		define(m[0], alias, catMethod)
		destructureSpans = append(destructureSpans, [2]int{m[0], m[1]})
	}
	for _, m := range methodFromGPUDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		source := code[m[4]:m[5]]
		if source == "navigator" || source == "window" ||
			source == "globalThis" || source == "self" ||
			!boundaryBefore(code, m[0]) {
			continue
		}
		alias := "requestAdapter"
		if m[2] >= 0 {
			alias = code[m[2]:m[3]]
		}
		events = append(events, aliasEvent{pos: m[0], name: alias,
			kind: 0, cat: catMethod, from: source, fromCat: catGPU})
		destructureSpans = append(destructureSpans, [2]int{m[0], m[1]})
	}
	for _, m := range assignRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || defPositions[m[0]] {
			continue
		}
		op := code[m[4]:m[5]]
		if op == "=" && m[1] < len(code) &&
			(code[m[1]] == '=' || code[m[1]] == '>') {
			continue // == comparison or => arrow
		}
		inDestructure := false
		for _, span := range destructureSpans {
			if m[0] >= span[0] && m[0] < span[1] {
				inDestructure = true
			}
		}
		if inDestructure {
			continue
		}
		// Only an exact copy (RHS is one bare or
		// parenthesised identifier, or ident.gpu, then a
		// terminator) carries the binding.
		from, fromGPUOf := "", ""
		if op == "=" {
			rhs := strings.TrimSpace(code[m[1]:])
			rhs = strings.TrimPrefix(rhs, "(")
			end := 0
			for end < len(rhs) && isIdentByte(rhs[end]) {
				end++
			}
			if end > 0 {
				rest := strings.TrimSpace(rhs[end:])
				if strings.HasPrefix(rest, ".") {
					member := strings.TrimSpace(rest[1:])
					mend := 0
					for mend < len(member) && isIdentByte(member[mend]) {
						mend++
					}
					tail := strings.TrimSpace(member[mend:])
					tail = strings.TrimSpace(strings.TrimPrefix(tail, ")"))
					if member[:mend] == "gpu" &&
						(tail == "" || strings.ContainsRune(";,})]", rune(tail[0]))) {
						fromGPUOf = rhs[:end]
					}
				}
				rest = strings.TrimSpace(strings.TrimPrefix(rest, ")"))
				if rest == "" || strings.ContainsRune(";,})]", rune(rest[0])) {
					from = rhs[:end]
				}
			}
		}
		events = append(events, aliasEvent{pos: m[0],
			name: code[m[2]:m[3]], kind: 3, from: from,
			fromGPUOf: fromGPUOf, op: op})
	}
	for _, m := range forRebindRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			events = append(events, aliasEvent{pos: m[0], name: code[m[2]:m[3]], kind: 1})
		}
	}
	for _, m := range incDecRe.FindAllStringSubmatchIndex(code, -1) {
		if m[2] >= 0 && boundaryBefore(code, m[0]) {
			events = append(events, aliasEvent{pos: m[0], name: code[m[2]:m[3]], kind: 1})
		} else if m[4] >= 0 && boundaryBefore(code, m[0]) {
			events = append(events, aliasEvent{pos: m[0], name: code[m[4]:m[5]], kind: 1})
		}
	}
	pickName := func(m []int) string {
		if m[2] >= 0 {
			return code[m[2]:m[3]]
		}
		return code[m[4]:m[5]]
	}
	for _, m := range gpuUseRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			events = append(events, aliasEvent{pos: m[0],
				name: pickName(m), kind: 2, cat: catGPU})
		}
	}
	for _, m := range navUseRe.FindAllStringSubmatchIndex(code, -1) {
		if name := pickName(m); name != "navigator" &&
			boundaryBefore(code, m[0]) {
			events = append(events, aliasEvent{pos: m[0],
				name: name, kind: 2, cat: catNav})
		}
	}
	for _, m := range methodUseRe.FindAllStringSubmatchIndex(code, -1) {
		name := ""
		if m[2] >= 0 {
			name = code[m[2]:m[3]]
		} else {
			name = code[m[4]:m[5]]
		}
		if boundaryBefore(code, m[0]) {
			events = append(events, aliasEvent{pos: m[0],
				name: name, kind: 2, cat: catMethod})
		}
	}
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].pos != events[j].pos {
			return events[i].pos < events[j].pos
		}
		return events[i].kind < events[j].kind
	})
	tracked := map[string][3]bool{}
	for _, ev := range events {
		switch ev.kind {
		case 0:
			cats := tracked[ev.name]
			cats[ev.cat] = ev.fromCat < 0 ||
				tracked[ev.from][ev.fromCat]
			tracked[ev.name] = cats
		case 1:
			tracked[ev.name] = [3]bool{}
		case 3:
			switch {
			case ev.op == "&&=" || ev.op == "||=" || ev.op == "??=":
				// Logical assignment keeps a truthy /
				// non-nullish tracked object.
			case ev.op != "=":
				tracked[ev.name] = [3]bool{}
			case ev.fromGPUOf != "":
				var cats [3]bool
				cats[catGPU] = tracked[ev.fromGPUOf][catNav]
				tracked[ev.name] = cats
			case ev.from != "":
				tracked[ev.name] = tracked[ev.from]
			default:
				tracked[ev.name] = [3]bool{}
			}
		case 2:
			if tracked[ev.name][ev.cat] {
				emit(VerdictRequestAdapter, "gpu.requestAdapter")
			}
		}
	}
}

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
		`\bimport\b[^;\n]*\bas\s+` + q + `\b`,
		`\bcatch\s*\(\s*` + q + `\b`,
		`\bcatch\s*\(\s*[\{\[][^}\]]*\b` + q + `\s*(?:[,}\]=])`,
		`\bfunction\s*\*?\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\b` + q + `\b[^)]*\)`,
		`\([^)]*\b` + q + `\b[^)]*\)\s*=>`,
		`\b` + q + `\s*=>`,
		`\b(?:let|var)\s+` + q + `\s*(?:;|,|\)|\bin\b|\bof\b|$)`,
		`\b(?:let|var)\s+[^;=]*,\s*` + q + `\s*(?:;|,|\)|$)`,
		`\bfor\s*\(\s*(?:const|let|var)\b[^)]*\b` + q + `\b[^)]*\b(?:of|in)\b`,
	}
	for _, pat := range decls {
		if regexcache.MustCompile(pat).MatchString(code) {
			return true
		}
	}
	methodRe := regexcache.MustCompile(
		`(?:^|[{\s,;])(?:async\s+)?\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\b` + q + `\b[^)]*\)\s*\{`)
	for _, m := range methodRe.FindAllStringSubmatch(code, -1) {
		switch m[1] {
		case "if", "while", "for", "switch", "with", "catch", "function":
		default:
			return true
		}
	}
	assignRe := regexcache.MustCompile(`\b(?:const|let|var)\s+` + q + `\s*=`)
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

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert.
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
	for _, snippet := range extractJS(body) {
		// Keyword prefilter before lexing: a real shape
		// carries request/Adapter/Device/gpu text, or a
		// unicode/hex escape spelling one of them.
		if !strings.Contains(snippet, "request") &&
			!strings.Contains(snippet, "Adapter") &&
			!strings.Contains(snippet, "Device") &&
			!strings.Contains(snippet, "gpu") &&
			!strings.Contains(snippet, `\u`) &&
			!strings.Contains(snippet, `\x`) {
			continue
		}
		code, _ := lexJS(snippet)
		code = review29bNormalize(code)
		navShadowed := shadowedGlobal(code, "navigator")
		for _, m := range adapterRe.FindAllStringIndex(code, -1) {
			if boundaryBefore(code, m[0]) &&
				!(navShadowed && !qualifiedNavRe.MatchString(code[m[0]:m[1]])) {
				emit(VerdictRequestAdapter, "gpu.requestAdapter")
			}
		}
		scanAdapterAliases(code, navShadowed, emit)
		for _, m := range deviceRe.FindAllStringIndex(code, -1) {
			if deviceReceiverOK(code, m[0]) {
				emit(VerdictRequestDevice, "adapter.requestDevice")
			}
		}
	}
}

// deviceReceiverOK reports whether the receiver ending
// just before the dot at i is a plausible GPUAdapter:
// an identifier or member chain whose last segment is
// not navigator/bluetooth/usb/hid/serial, and not a
// bare navigator chain (navigator.requestDevice is not
// WebGPU). A call result receiver (foo().requestDevice)
// is accepted.
func deviceReceiverOK(code string, i int) bool {
	j := i
	for j > 0 && (code[j-1] == ' ' || code[j-1] == '\t' ||
		code[j-1] == '\n' || code[j-1] == '\r' ||
		code[j-1] == '\f' || code[j-1] == '\v') {
		j--
	}
	if j == 0 {
		return false
	}
	if code[j-1] == ')' || code[j-1] == ']' {
		return true
	}
	end := j
	for j > 0 && isIdentByte(code[j-1]) {
		j--
	}
	if j == end {
		return false
	}
	switch code[j:end] {
	case "navigator", "bluetooth", "usb", "hid", "serial":
		return false
	}
	return true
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
func parsePage(raw string) (*url.URL, error) {
	// Browsers strip tab/CR/LF anywhere in a URL and
	// trim leading/trailing C0 controls and space
	// before parsing (WHATWG URL), so a recorded
	// "ht\ttp://…" is still an http page.
	raw = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, raw)
	raw = strings.TrimFunc(raw, func(r rune) bool { return r <= 0x20 })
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

// normalizeLabel trims an identity label and drops
// control characters, so padded spellings of one
// identity aggregate together and a label cannot
// inject lines into a rendered detail.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if r < 0x20 || r == 0x7f || isFormatRune(r) {
			return -1
		}
		return r
	}, label)
	return strings.Join(strings.Fields(label), " ")
}

// isFormatRune reports zero-width / bidi format
// characters that pad a label or method invisibly.
func isFormatRune(r rune) bool {
	return r >= 0x200b && r <= 0x200f || r == 0x2060 ||
		r == 0xfeff || r == 0x00ad ||
		r >= 0x202a && r <= 0x202e
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f ||
			isFormatRune(r) {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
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
			if r < 0x20 || r == 0x7f {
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
