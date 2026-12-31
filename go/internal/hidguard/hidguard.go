// Package hidguard inventories WebHID shapes in recorded
// HTML/JS bodies: navigator.hid device access.
//
// Why it matters: HID devices are keyboards, gamepads and security keys; a
// page that can request one sits beside credential hardware,
// so the shape is inventoried and browsers gate it behind
// secure contexts.
//
// Verdicts:
//   - hidguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - hidguard_request_device (quiet): hid.requestDevice shape.
//   - hidguard_get_devices (quiet): hid.getDevices shape.
//   - hidguard_device_event (quiet): hid connect/disconnect
//     listener or handler shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package hidguard

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
)

const (
	VerdictInsecureContext = "hidguard_insecure_context"
	VerdictRequestDevice   = "hidguard_request_device"
	VerdictGetDevices      = "hidguard_get_devices"
	VerdictDeviceEvent     = "hidguard_device_event"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated hidguard signal. Shapes carries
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
	e = reviewCleanEntry(e)
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	if !(e.Verdict == VerdictInsecureContext ||
		e.Verdict == VerdictRequestDevice ||
		e.Verdict == VerdictGetDevices ||
		e.Verdict == VerdictDeviceEvent) {
		return fmt.Sprintf("%s %s carries an unjudged hidguard verdict (%s) — no shape is claimed for it; signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses WebHID (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses WebHID (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories Vibration shapes in served responses,
// loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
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
			key := strings.Join([]string{reviewOriginKey(ex.URL), method, template, verdict}, "\x00")
			g, ok := groups[key]
			if !ok {
				g = &agg{
					entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
					origin:     reviewOriginKey(ex.URL),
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

// hidReceiver spells navigator.hid with an optional
// global qualifier and optional parentheses around either
// segment: (navigator).hid, (navigator.hid), window.navigator.hid.
const hidReceiver = `(?:\(\s*)?` + globalQualifier +
	`(?:\(\s*)?navigator(?:\s*\))?\s*\.\s*(?:\(\s*)?hid(?:\s*\))?`

var (
	hidCallRe = regexp.MustCompile(`(?:\(\s*0\s*,\s*)?` + hidReceiver +
		`\s*\.\s*(requestDevice|getDevices)\s*(?:\(|\.\s*(?:call|apply)\s*\(|\)\s*\()`)
	hidReflectRe = regexp.MustCompile(
		`Reflect\s*\.\s*apply\s*\(\s*` + hidReceiver +
			`\s*\.\s*(requestDevice|getDevices)\b`)
	hidEventRe = regexp.MustCompile(hidReceiver +
		`\s*\.\s*addEventListener\s*\(\s*` +
		"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)")
	hidHandlerRe = regexp.MustCompile(hidReceiver +
		`\s*\.\s*on(connect|disconnect)\s*=`)
	hidNavCallRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*hid\s*\.\s*(requestDevice|getDevices)\s*(?:\(|\.\s*(?:call|apply)\s*\()`)
	hidMethodRHSRe = regexp.MustCompile(
		`^\s*\(?\s*((?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*\s*\.\s*)+)?navigator\s*\.\s*hid\s*\.\s*(requestDevice|getDevices)\b`)
	hidNavRHSRe = regexp.MustCompile(
		`^\s*\(?\s*((?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*\s*\.\s*)+)?navigator\b`)
	hidAliasMemberRe = regexp.MustCompile(
		`^\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(hid|requestDevice|getDevices)\b`)
	// Tracked-alias uses (wave 31): receiver captured,
	// checked against live bindings, so an untracked
	// hid.requestDevice() stays inert.
	hidAliasCallRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(requestDevice|getDevices)\s*(?:\(|\.\s*(?:call|apply)\s*\()`)
	hidAliasEventRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*addEventListener\s*\(\s*` +
			"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)")
	hidAliasHandlerRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*on(connect|disconnect)\s*=`)
	hidRHSRe = regexp.MustCompile(
		`^\s*\(?\s*((?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*\s*\.\s*)+)?navigator\s*\.\s*hid\b`)
	placeholderRe = regexp.MustCompile("\x01([0-9]+)\x02")
)

var scanNeedles = []string{"navigator", "device", `\u`}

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
	emitCall := func(method string) {
		if method == "requestDevice" {
			emit(VerdictRequestDevice, "hid.requestDevice")
		} else {
			emit(VerdictGetDevices, "hid.getDevices")
		}
	}
	emitEvent := func(name string) {
		if name == "connect" || name == "disconnect" {
			emit(VerdictDeviceEvent, "hid."+name)
		}
	}
	// Cheap keyword prefilter (wave 31): every matchable
	// shape carries a needle (or a \u escape spelling
	// one); bodies without any cannot match, so skip
	// the lex entirely on large benign bodies.
	lower := strings.ToLower(body)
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
		code, literals = review29bNormalize(code, literals)
		code = reviewCNormalize(code, literals)
		navShadowed := shadowedGlobal(code, "navigator")
		frameShadowed := frameShadowedNames(code)
		shadowedFrameUse := func(match string) bool {
			return usesShadowedFrame(match, frameShadowed)
		}
		qualShadowed := func(rhs string, m []int) bool {
			return m[2] >= 0 && shadowedFrameUse(rhs[m[2]:m[3]])
		}
		bareNav := func(match string) bool {
			match = strings.TrimLeft(match, "( \t")
			match = strings.TrimPrefix(match, "0,")
			match = strings.TrimLeft(match, "( \t")
			return shadowedFrameUse(match) || navShadowed && strings.HasPrefix(match, "navigator")
		}
		boundaryOK := func(i int) bool {
			return boundaryBefore(code, i) || i < len(code) && code[i] == '('
		}
		// restBindOrEnd: an extracted method may be bound
		// (const r = ....requestDevice.bind(...); r()) but a
		// .call/.apply RHS is the call itself, not an alias.
		restBindOrEnd := func(rest string) bool {
			rest = strings.TrimSpace(rest)
			return rest == "" || strings.HasPrefix(rest, ";") ||
				strings.HasPrefix(rest, ",") || strings.HasPrefix(rest, ")") ||
				strings.HasPrefix(rest, "]") || strings.HasPrefix(rest, "}") ||
				regexcache.MustCompile(`^\.\s*bind\s*\(`).MatchString(rest)
		}
		bindings := collectBindings(code, frameShadowed,
			func(rhs string, live map[string]string) string {
				if m := hidMethodRHSRe.FindStringSubmatchIndex(rhs); m != nil {
					if m[2] < 0 && navShadowed || qualShadowed(rhs, m) || !restBindOrEnd(rhs[m[1]:]) {
						return ""
					}
					return "method:" + rhs[m[4]:m[5]]
				}
				if m := hidRHSRe.FindStringSubmatchIndex(rhs); m != nil {
					if rhsMemberAfter(rhs, m[1]) || m[2] < 0 && navShadowed || qualShadowed(rhs, m) {
						return ""
					}
					return "hid"
				}
				if m := hidAliasMemberRe.FindStringSubmatch(rhs); m != nil {
					if m[2] == "hid" && live[m[1]] == "nav" {
						return "hid"
					}
					if m[2] != "hid" && live[m[1]] == "hid" &&
						restBindOrEnd(rhs[strings.Index(rhs, m[2])+len(m[2]):]) {
						return "method:" + m[2]
					}
				}
				if m := hidNavRHSRe.FindStringSubmatchIndex(rhs); m != nil {
					if rhsMemberAfter(rhs, m[1]) || m[2] < 0 && navShadowed || qualShadowed(rhs, m) {
						return ""
					}
					return "nav"
				}
				return chainKind(rhs, live)
			},
			func(rhsName string, entries map[string]string) map[string]string {
				out := map[string]string{}
				switch {
				case rhsName == "navigator" && !navShadowed:
					if alias, ok := entries["hid"]; ok {
						out[alias] = "hid"
					}
				case rhsName == "navigator.hid" && !navShadowed:
					for _, method := range []string{"requestDevice", "getDevices"} {
						if alias, ok := entries[method]; ok {
							out[alias] = "method:" + method
						}
					}
				case rhsName == "window" || rhsName == "globalThis" || rhsName == "self" ||
					rhsName == "top" || rhsName == "parent" || rhsName == "frames" || rhsName == "opener":
					if alias, ok := entries["navigator"]; ok {
						out[alias] = "nav"
					}
				}
				return out
			})
		tracked := func(m []int) bool {
			name := code[m[2]:m[3]]
			return name != "navigator" && boundaryBefore(code, m[0]) &&
				trackedKindAt(bindings, name, m[0]) == "hid"
		}
		for _, re := range []*regexp.Regexp{hidCallRe, hidReflectRe} {
			for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
				if boundaryOK(m[0]) && !bareNav(code[m[0]:m[1]]) {
					emitCall(code[m[2]:m[3]])
				}
			}
		}
		for _, m := range hidNavCallRe.FindAllStringSubmatchIndex(code, -1) {
			name := code[m[2]:m[3]]
			if boundaryBefore(code, m[0]) &&
				trackedKindAt(bindings, name, m[0]) == "nav" {
				emitCall(code[m[4]:m[5]])
			}
		}
		// Extracted-method aliases: bare call, .call/.apply
		// or Reflect.apply(alias, ...) while the binding lives.
		for name, events := range bindings {
			isMethod := false
			for _, e := range events {
				isMethod = isMethod || strings.HasPrefix(e.kind, "method:")
			}
			if !isMethod {
				continue
			}
			callRe := regexcache.MustCompile(regexp.QuoteMeta(name) +
				`(?:\s*\.\s*(?:call|apply)\s*)?\s*\(`)
			reflectRe := regexcache.MustCompile(
				`Reflect\s*\.\s*apply\s*\(\s*` + regexp.QuoteMeta(name) + `\b`)
			for _, re := range []*regexp.Regexp{callRe, reflectRe} {
				for _, m := range re.FindAllStringIndex(code, -1) {
					kind := trackedKindAt(bindings, name, m[0])
					if boundaryBefore(code, m[0]) &&
						strings.HasPrefix(kind, "method:") {
						emitCall(strings.TrimPrefix(kind, "method:"))
					}
				}
			}
		}
		for _, m := range hidAliasCallRe.FindAllStringSubmatchIndex(code, -1) {
			if tracked(m) {
				emitCall(code[m[4]:m[5]])
			}
		}
		eventName := func(m []int, group int) (string, bool) {
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, "+") {
				return "", false
			}
			name := ""
			for _, p := range placeholderRe.FindAllStringSubmatch(code[m[group]:m[group+1]], -1) {
				name += literalValue(literals, p[1])
			}
			return name, true
		}
		for _, m := range hidEventRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryOK(m[0]) || bareNav(code[m[0]:m[1]]) {
				continue
			}
			if name, ok := eventName(m, 2); ok {
				emitEvent(name)
			}
		}
		for _, m := range hidAliasEventRe.FindAllStringSubmatchIndex(code, -1) {
			if !tracked(m) {
				continue
			}
			if name, ok := eventName(m, 4); ok {
				emitEvent(name)
			}
		}
		for _, m := range hidHandlerRe.FindAllStringSubmatchIndex(code, -1) {
			if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') {
				continue
			}
			if boundaryOK(m[0]) && !bareNav(code[m[0]:m[1]]) {
				emitEvent(code[m[2]:m[3]])
			}
		}
		for _, m := range hidAliasHandlerRe.FindAllStringSubmatchIndex(code, -1) {
			if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') {
				continue
			}
			if tracked(m) {
				emitEvent(code[m[4]:m[5]])
			}
		}
	}
}

// globalQualifier is an optional global-object qualifier
// (window., top., frames[0]., opener., ...;
// 2026-12-29); bracket access is
// normalised to dot form by lexJS before matching.
const globalQualifier = `(?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*\s*\.\s*)*`

// frameShadowedNames reports which frame-object names
// (top, parent, frames, opener — window objects like
// window itself, 2026-12-29) the snippet binds locally,
// so a locally bound frame stays inert while the real
// frame qualifier counts.
func frameShadowedNames(code string) map[string]bool {
	out := map[string]bool{}
	for _, name := range []string{"top", "parent", "frames", "opener"} {
		if shadowedGlobal(code, name) {
			out[name] = true
		}
	}
	return out
}

var frameNameRe = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`)

// usesShadowedFrame reports whether match spells a
// locally bound frame name.
func usesShadowedFrame(match string, shadowed map[string]bool) bool {
	if len(shadowed) == 0 {
		return false
	}
	for _, name := range frameNameRe.FindAllString(match, -1) {
		if shadowed[name] {
			return true
		}
	}
	return false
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
		`\bimport\s+(?:\{[^}]*\bas\s+` + q + `\b|\{\s*` + q + `\s*(?:,|\})|\*\s+as\s+` + q + `\b|` + q + `\b)`,
		`\bcatch\s*\(\s*` + q + `\b`,
		`\bfunction\s*\*?\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\b` + q + `\b[^)]*\)`,
		`\([^)]*\b` + q + `\b[^)]*\)\s*=>`,
		`\b` + q + `\s*=>`,
		// Method definition parameter: {m(name) { ... }}
		// (keywords excluded so if (name) { } guards stay live).
		`[{,;]\s*(?:async\s+|static\s+|get\s+|set\s+|\*\s*)?` +
			`(?:[A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\b` + q + `\b[^)]*\)\s*\{`,
	}

	for _, pat := range decls {
		for _, m := range regexcache.MustCompile(pat).FindAllString(code, -1) {
			if strings.Contains(m, "(if") || methodKeywordRe.MatchString(m) {
				continue
			}
			return true
		}
	}
	assignRe := regexcache.MustCompile(`\b(?:const|let|var)\s+` + q + `\s*=`)
	selfRe := regexcache.MustCompile(`^\s*\(?\s*(?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*\s*\.\s*)+` + q + `\b`)
	for _, m := range assignRe.FindAllStringIndex(code, -1) {
		if !selfRe.MatchString(code[m[1]:]) {
			return true
		}
	}
	destructureRe := regexcache.MustCompile(
		`\{[^{}]*\b` + q + `\s*(?:=[^,}]*)?(?:,|\})\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	for _, m := range destructureRe.FindAllStringSubmatch(code, -1) {
		if m[1] != "window" && m[1] != "globalThis" && m[1] != "self" &&
			m[1] != "top" && m[1] != "parent" && m[1] != "frames" && m[1] != "opener" {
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
		`\{([^{}]*)\}\s*=\s*((?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*\s*\.\s*)*)([A-Za-z_$][A-Za-z0-9_$]*)(\s*\[\s*[0-9]+\s*\])?(\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)?`)
	chainAssignRe = regexp.MustCompile(
		`^\s*[A-Za-z_$][A-Za-z0-9_$]*\s*=`)
	postfixEventRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\+\+|--)`)
	prefixEventRe = regexp.MustCompile(
		`(?:\+\+|--)\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	methodKeywordRe = regexp.MustCompile(
		`[{,;]\s*(?:if|for|while|switch|catch|with)\s*\(`)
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
func collectBindings(code string, frameShadowed map[string]bool,
	classify func(rhs string, live map[string]string) string,
	destructure func(rhsName string, entries map[string]string) map[string]string,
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
	for _, re := range []*regexp.Regexp{postfixEventRe, prefixEventRe} {
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) && !inDestructure(m[0]) {
				raw = append(raw, rawBinding{pos: m[0], name: code[m[2]:m[3]], hasKind: true})
			}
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
		rhsName := code[m[6]:m[7]]
		if m[10] >= 0 {
			rhsName += strings.ReplaceAll(strings.ReplaceAll(code[m[10]:m[11]], " ", ""), "\t", "")
		}
		kinds := destructure(rhsName, entries)
		if usesShadowedFrame(code[m[4]:m[5]], frameShadowed) || frameShadowed[code[m[6]:m[7]]] {
			kinds = map[string]string{}
		}
		for _, alias := range entries {
			// A destructured name the classifier does not
			// track is still rebound: invalidate any prior
			// tracked binding of that name.
			raw = append(raw, rawBinding{pos: m[0], name: alias, kind: kinds[alias], hasKind: true})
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
	if strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, "[") {
		return true
	}
	rest = strings.TrimSpace(strings.TrimPrefix(rest, ")"))
	return strings.HasPrefix(rest, ".") ||
		strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, "[")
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

// normalizeLabel trims an identity label and drops
// control characters, so padded spellings of one
// identity aggregate together and a label cannot
// inject lines into a rendered detail.
func normalizeLabel(label string) string {
	return reviewLabel(label)
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string {
	return reviewMethod(method)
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
		} else {
			parts = append(parts, reviewSegment(seg))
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
