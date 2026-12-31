// Package usbguard inventories WebUSB shapes in recorded
// HTML/JS bodies: navigator.usb device access.
//
// Why it matters: A page that can request USB devices can talk to hardware
// directly; an unexpected device request is a phishing and
// data-exfiltration surface, and browsers gate it behind
// secure contexts.
//
// Verdicts:
//   - usbguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - usbguard_request_device (quiet): usb.requestDevice shape.
//   - usbguard_get_devices (quiet): usb.getDevices shape.
//   - usbguard_transfer (quiet): device.transfer shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package usbguard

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
	VerdictInsecureContext = "usbguard_insecure_context"
	VerdictRequestDevice   = "usbguard_request_device"
	VerdictGetDevices      = "usbguard_get_devices"
	VerdictTransfer        = "usbguard_transfer"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated usbguard signal. Shapes carries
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
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses WebUSB (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	if e.Verdict != VerdictRequestDevice && e.Verdict != VerdictGetDevices &&
		e.Verdict != VerdictTransfer {
		return fmt.Sprintf("%s %s WebUSB verdict unjudged (%s) — signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses WebUSB (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories WebUSB shapes in served responses,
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
			method := reviewMethod(ex.Method)
			key := strings.Join([]string{method, template, verdict, reviewCanonicalOriginKey(ex.URL)}, "\x00")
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
			if label := reviewLabel(ex.IdentityLabel); label != "" {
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

// globalChain is a (possibly empty, possibly repeated)
// global-object qualifier chain: window., globalThis.,
// self., top. or parent., plus the frame qualifiers
// frames./opener. and indexed frames (frames[0].,
// window[0]., top[0][1]. — review 2026-12-28b), which
// reach the same navigator; bracket access is
// normalised to dot form by lexJS before matching. The
// chain is captured so a shadowed qualifier can stay
// quiet.
const globalChain = `((?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*\s*\.\s*)*)`

var (
	usbCallRe = regexp.MustCompile(globalChain +
		`navigator\s*\.\s*usb\s*\.\s*(requestDevice|getDevices)\s*(?:\.\s*(?:call|apply|bind)\s*)?\(`)
	usbReflectRe = regexp.MustCompile(globalChain +
		`Reflect\s*\.\s*apply\s*\(\s*(?:\(\s*)*` + globalChain +
		`navigator\s*\.\s*usb\s*\.\s*(requestDevice|getDevices)\b`)
	// transferRe is the data-transfer method call on a
	// device object; a bare transferIn() with no receiver
	// is some other function and stays inert.
	transferRe = regexp.MustCompile(
		`\.\s*transfer(?:In|Out)\s*(?:\.\s*(?:call|apply|bind)\s*)?\(`)
	aliasAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(\?\?|\|\||&&)?=`)
	aliasCompoundRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\+\+|--|\+=|-=|\*=|/=|%=|\*\*=|<<=|>>=|>>>=|&=|\|=|\^=)` +
			`|(?:\+\+|--)\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	aliasUseRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(requestDevice|getDevices)\s*(?:\.\s*(?:call|apply|bind)\s*)?\(`)
	aliasReflectUseRe = regexp.MustCompile(globalChain +
		`Reflect\s*\.\s*apply\s*\(\s*(?:\(\s*)*` +
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(requestDevice|getDevices)\b`)
	// An alias RHS must end at a terminator that keeps
	// the USB object itself as the value: || / ?? keep
	// it, && / a ternary would replace it, so those
	// spellings do not track.
	aliasUSBRHSRe = regexp.MustCompile(
		`^\s*(?:\(\s*)*` + globalChain +
			`navigator\s*\.\s*usb\s*(?:\)\s*)*\s*(?:\|\||\?\?|[;,\]\)]|:|$)`)
	aliasCopyRHSRe = regexp.MustCompile(
		`^\s*(?:\(\s*)*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\)\s*)*\s*(?:\|\||\?\?|[;,\]\)]|:|$)`)
	destructureUSBRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\{((?:[^{}]|\{[^{}]*\})*)\}\s*=\s*` + globalChain + `navigator\b`)
	destructureAssignUSBRe = regexp.MustCompile(
		`\(\s*\{((?:[^{}]|\{[^{}]*\})*)\}\s*=\s*` + globalChain + `navigator\b`)
	funcParamRe        = regexp.MustCompile(`\bfunction\s*\*?\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\(([^()]*)\)`)
	arrowParamRe       = regexp.MustCompile(`\(([^()]*)\)\s*=>`)
	methodParamRe      = regexp.MustCompile(`(?:^|[{;},])\s*(?:(?:static|async|get|set)\s+|\*\s*)*#?([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^()]*)\)\s*\{`)
	catchDestructureRe = regexp.MustCompile(`\bcatch\s*\(\s*\{((?:[^{}]|\{[^{}]*\})*)\}\s*\)`)
	catchArrayRe       = regexp.MustCompile(`\bcatch\s*\(\s*\[([^\]]*)\]\s*\)`)
	forDestructureRe   = regexp.MustCompile(`\bfor\s*\(\s*(?:(?:const|let|var)\s+)?\{((?:[^{}]|\{[^{}]*\})*)\}\s+(?:of|in)\b`)
	forArrayRe         = regexp.MustCompile(`\bfor\s*\(\s*(?:(?:const|let|var)\s+)?\[([^\]]*)\]\s+(?:of|in)\b`)
	arrayDestructureRe = regexp.MustCompile(`\b(?:const|let|var)\s*\[([^\]]*)\]\s*=`)
	chainWordRe        = regexp.MustCompile(`[A-Za-z]+`)
)

func chainShadowed(chain string, shadowed map[string]bool) bool {
	for _, word := range chainWordRe.FindAllString(chain, -1) {
		if shadowed[word] {
			return true
		}
	}
	return false
}

// shadowedGlobals reports navigator / qualifier / Reflect
// names bound to something other than the global in this
// snippet. Qualifiers and Reflect count as shadowed only
// on an explicit declaration or assignment, so an IIFE
// window parameter stays live; navigator also shadows as
// a parameter, catch or import binding. A navigator
// derived from the global itself (const navigator =
// window.navigator, const {navigator} = window) is the
// global, not a shadow.
// Precompiled shadow patterns, so a body with
// thousands of snippets does not recompile them.
var qualifierShadowRes = func() map[string][]*regexp.Regexp {
	out := map[string][]*regexp.Regexp{}
	for _, name := range []string{
		"window", "globalThis", "self", "top", "parent",
		"frames", "opener", "Reflect",
	} {
		for _, p := range []string{
			`\b(?:const|let|var|function|class)\s*\*?\s*` + name + `\b`,
			`(?:^|[;,{])\s*` + name + `\s*=(?:[^=>]|$)`,
			`\bfor\s*\(\s*` + name + `\s+(?:of|in)\b`,
		} {
			out[name] = append(out[name], regexcache.MustCompile(p))
		}
	}
	return out
}()

var navigatorShadowRes = func() []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, p := range []string{
		`\b(?:const|let|var|function|class)\s*\*?\s*navigator\b`,
		`(?:^|[;,{])\s*navigator\s*=(?:[^=>]|$)`,
		`\bnavigator\s*=>`,
		`\bcatch\s*\(\s*navigator\s*\)`,
		`\bimport\s+navigator\b`,
		`\bimport\s*\{[^}]*\bas\s+navigator\b`,
		`\bimport\s*\*\s*as\s+navigator\b`,
		`\bimport\s*\{[^}]*\bnavigator\s*[,}]`,
		`\bfor\s*\(\s*navigator\s+(?:of|in)\b`,
	} {
		out = append(out, regexcache.MustCompile(p))
	}
	return out
}()

var (
	navigatorDerivedDeclRe = regexp.MustCompile(
		`(?:\b(?:const|let|var)\s+|(?:^|[;,{])\s*)navigator\s*=\s*` +
			globalChain + `navigator\b`)
	navigatorDerivedDestrRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\{((?:[^{}]|\{[^{}]*\})*)\}\s*=\s*(window|globalThis|self|top|parent)\b`)
	navigatorDestrRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\{((?:[^{}]|\{[^{}]*\})*)\}\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)?`)
)

func shadowedGlobals(code string) map[string]bool {
	shadowed := map[string]bool{}
	for name, res := range qualifierShadowRes {
		for _, re := range res {
			if re.MatchString(code) {
				shadowed[name] = true
			}
		}
	}
	if !navigatorDerived(code) && navigatorShadowed(code) {
		shadowed["navigator"] = true
	}
	return shadowed
}

func navigatorDerived(code string) bool {
	for _, m := range navigatorDerivedDeclRe.FindAllStringSubmatch(code, -1) {
		if m[1] != "" { // qualified RHS; bare self-reference is TDZ
			return true
		}
	}
	for _, m := range navigatorDerivedDestrRe.FindAllStringSubmatchIndex(code, -1) {
		if followedByDot(code, m[1]) {
			continue
		}
		for _, binding := range destructureBindings(code[m[2]:m[3]]) {
			if binding == "navigator" {
				return true
			}
		}
	}
	return false
}

func navigatorShadowed(code string) bool {
	for _, re := range navigatorShadowRes {
		if re.MatchString(code) {
			return true
		}
	}
	for _, re := range []*regexp.Regexp{funcParamRe, arrowParamRe} {
		for _, m := range re.FindAllStringSubmatch(code, -1) {
			for _, binding := range bindingNames(m[1]) {
				if binding == "navigator" {
					return true
				}
			}
		}
	}
	// Method/constructor/setter parameters, catch and
	// for-of/in destructuring, and array destructuring
	// bind navigator like a parameter does. A control
	// keyword condition is not a parameter list.
	for _, m := range methodParamRe.FindAllStringSubmatch(code, -1) {
		if methodParamKeywords[m[1]] {
			continue
		}
		for _, binding := range bindingNames(m[2]) {
			if binding == "navigator" {
				return true
			}
		}
	}
	for _, re := range []*regexp.Regexp{
		catchDestructureRe, forDestructureRe,
	} {
		for _, m := range re.FindAllStringSubmatch(code, -1) {
			for _, binding := range destructureBindings(m[1]) {
				if binding == "navigator" {
					return true
				}
			}
		}
	}
	for _, re := range []*regexp.Regexp{
		catchArrayRe, forArrayRe, arrayDestructureRe,
	} {
		for _, m := range re.FindAllStringSubmatch(code, -1) {
			for _, binding := range bindingNames(m[1]) {
				if binding == "navigator" {
					return true
				}
			}
		}
	}
	// Destructuring navigator from a non-global binds it
	// to something else (from a global is derived, above).
	for _, m := range navigatorDestrRe.FindAllStringSubmatchIndex(code, -1) {
		rhs := ""
		if m[4] >= 0 {
			rhs = code[m[4]:m[5]]
		}
		if isGlobalName(rhs) && !followedByDot(code, m[1]) {
			continue
		}
		for _, binding := range destructureBindings(code[m[2]:m[3]]) {
			if binding == "navigator" {
				return true
			}
		}
	}
	return false
}

var methodParamKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true,
	"catch": true, "with": true, "function": true,
	"return": true, "new": true, "typeof": true,
	"delete": true, "void": true, "in": true,
	"instanceof": true, "else": true, "do": true,
	"throw": true, "yield": true, "await": true,
	"case": true,
}

func isGlobalName(name string) bool {
	switch name {
	case "window", "globalThis", "self", "top", "parent":
		return true
	}
	return false
}

func followedByDot(code string, i int) bool {
	for i < len(code) && (code[i] == ' ' || code[i] == '\t' ||
		code[i] == '\n' || code[i] == '\r') {
		i++
	}
	return i < len(code) && code[i] == '.'
}

// bindingNames extracts bound identifiers from a
// parameter list.
func bindingNames(list string) []string {
	var out []string
	for _, part := range splitTopLevel(list) {
		part = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(part), "..."))
		if part == "" {
			continue
		}
		if part[0] == '{' {
			if end := strings.LastIndex(part, "}"); end > 0 {
				out = append(out, destructureBindings(part[1:end])...)
			}
			continue
		}
		if part[0] == '[' {
			if end := strings.LastIndex(part, "]"); end > 0 {
				out = append(out, bindingNames(part[1:end])...)
			}
			continue
		}
		if i := strings.Index(part, "="); i >= 0 {
			part = strings.TrimSpace(part[:i])
		}
		if identRe.MatchString(part) {
			out = append(out, part)
		}
	}
	return out
}

// destructureBindings extracts bound identifiers from an
// object-destructure body: {a, b: c, d: {e}} binds a, c, e.
func destructureBindings(body string) []string {
	var out []string
	for _, part := range splitTopLevel(body) {
		part = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(part), "..."))
		if part == "" {
			continue
		}
		if i := strings.Index(part, ":"); i >= 0 {
			part = strings.TrimSpace(part[i+1:])
		}
		if i := strings.Index(part, "="); i >= 0 {
			part = strings.TrimSpace(part[:i])
		}
		if strings.HasPrefix(part, "{") {
			if end := strings.LastIndex(part, "}"); end > 0 {
				out = append(out, destructureBindings(part[1:end])...)
			}
			continue
		}
		if strings.HasPrefix(part, "[") {
			if end := strings.LastIndex(part, "]"); end > 0 {
				out = append(out, bindingNames(part[1:end])...)
			}
			continue
		}
		if identRe.MatchString(part) {
			out = append(out, part)
		}
	}
	return out
}

func splitTopLevel(s string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{', '[', '(':
			depth++
		case '}', ']', ')':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, s[start:])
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
	emitCall := func(method string) {
		if method == "requestDevice" {
			emit(VerdictRequestDevice, "usb.requestDevice")
		} else {
			emit(VerdictGetDevices, "usb.getDevices")
		}
	}
	for _, snippet := range extractJS(body) {
		code, _ := lexJSStringEvalE(snippet)
		// Trigger prefilter (2026-12-21 speed): every
		// emit path needs one of these lexed-code
		// substrings (usb call/alias/destructure,
		// requestDevice/getDevices use, Reflect form,
		// device.transfer). Lexing already decoded
		// escape spellings, so absence here proves no
		// emit; the shadow battery is skipped.
		if !strings.Contains(code, "usb") &&
			!strings.Contains(code, "requestDevice") &&
			!strings.Contains(code, "getDevices") &&
			!strings.Contains(code, "transfer") &&
			!strings.Contains(code, "Reflect") {
			continue
		}
		shadowed := shadowedGlobals(code)
		// receiverOK: a bare navigator must not be
		// shadowed, and no qualifier in the chain may be.
		receiverOK := func(chain string) bool {
			if chain == "" {
				return !shadowed["navigator"]
			}
			return !chainShadowed(chain, shadowed)
		}
		for _, m := range usbCallRe.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) && receiverOK(code[m[2]:m[3]]) {
				emitCall(code[m[4]:m[5]])
			}
		}
		for _, m := range usbReflectRe.FindAllStringSubmatchIndex(code, -1) {
			reflectChain := code[m[2]:m[3]]
			reflectOK := !chainShadowed(reflectChain, shadowed)
			if reflectChain == "" && shadowed["Reflect"] {
				reflectOK = false
			}
			if boundaryBefore(code, m[0]) && reflectOK &&
				receiverOK(code[m[4]:m[5]]) {
				emitCall(code[m[6]:m[7]])
			}
		}
		scanAliases(code, shadowed, receiverOK, emitCall)
		for range transferRe.FindAllStringIndex(code, -1) {
			emit(VerdictTransfer, "device.transfer")
		}
	}
}

// scanAliases tracks variables bound to navigator.usb in
// source order: const u = navigator.usb, a copy of a
// tracked alias, and const {usb: u} = navigator (extra
// properties and defaults included). A use before the
// assignment, or after the alias is reassigned, does
// not count; an untracked usb.requestDevice() is inert.
func scanAliases(code string, shadowed map[string]bool,
	receiverOK func(string) bool, emitCall func(string)) {
	type event struct {
		at     int
		assign bool
		name   string
		method string
		rhs    string
		logic  string
		kind   bool // pre-classified destructure alias
		kill   bool
	}
	var events []event
	for _, m := range aliasAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || isCompareOrArrow(code, m[1]) {
			continue
		}
		logic := ""
		if m[4] >= 0 {
			logic = code[m[4]:m[5]]
		}
		events = append(events, event{
			at: m[0], assign: true, name: code[m[2]:m[3]],
			rhs: code[m[1]:], logic: logic,
		})
	}
	for _, m := range aliasCompoundRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		name := ""
		if m[2] >= 0 {
			name = code[m[2]:m[3]]
		} else if m[4] >= 0 {
			name = code[m[4]:m[5]]
		}
		if name != "" {
			events = append(events, event{at: m[0], assign: true, name: name, kill: true})
		}
	}
	addDestructured := func(body, chain string, at int) {
		if !receiverOK(chain) {
			return
		}
		for _, part := range splitTopLevel(body) {
			prop, binding := strings.TrimSpace(part), ""
			if i := strings.Index(prop, ":"); i >= 0 {
				binding = strings.TrimSpace(prop[i+1:])
				prop = strings.TrimSpace(prop[:i])
			} else {
				binding = prop
			}
			if i := strings.Index(binding, "="); i >= 0 {
				binding = strings.TrimSpace(binding[:i])
			}
			if prop != "usb" || !identRe.MatchString(binding) {
				continue
			}
			events = append(events, event{at: at, assign: true, name: binding, kind: true})
		}
	}
	for _, m := range destructureUSBRe.FindAllStringSubmatchIndex(code, -1) {
		if !followedByDot(code, m[1]) {
			addDestructured(code[m[2]:m[3]], code[m[4]:m[5]], m[1])
		}
	}
	for _, m := range destructureAssignUSBRe.FindAllStringSubmatchIndex(code, -1) {
		if !followedByDot(code, m[1]) {
			addDestructured(code[m[2]:m[3]], code[m[4]:m[5]], m[1])
		}
	}
	for _, m := range aliasUseRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			events = append(events, event{
				at: m[0], name: code[m[2]:m[3]], method: code[m[4]:m[5]],
			})
		}
	}
	for _, m := range aliasReflectUseRe.FindAllStringSubmatchIndex(code, -1) {
		chain := code[m[2]:m[3]]
		if !boundaryBefore(code, m[0]) || chainShadowed(chain, shadowed) ||
			(chain == "" && shadowed["Reflect"]) {
			continue
		}
		events = append(events, event{
			at: m[0], name: code[m[4]:m[5]], method: code[m[6]:m[7]],
		})
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		return events[i].assign && !events[j].assign
	})
	rhsIsUSB := func(rhs string, tracked map[string]bool) bool {
		// Chained assignment: a = b = navigator.usb.
		for {
			trimmed := strings.TrimSpace(rhs)
			eq := strings.Index(trimmed, "=")
			if eq > 0 && identRe.MatchString(strings.TrimSpace(trimmed[:eq])) &&
				!strings.HasPrefix(trimmed[eq:], "==") &&
				!strings.HasPrefix(trimmed[eq:], "=>") {
				rhs = trimmed[eq+1:]
				continue
			}
			break
		}
		if m := aliasUSBRHSRe.FindStringSubmatch(rhs); m != nil {
			return receiverOK(m[1])
		}
		if m := aliasCopyRHSRe.FindStringSubmatch(rhs); m != nil {
			return tracked[m[1]]
		}
		return false
	}
	tracked := map[string]bool{}
	for _, e := range events {
		if !e.assign {
			if tracked[e.name] {
				emitCall(e.method)
			}
			continue
		}
		if e.kill {
			delete(tracked, e.name)
			continue
		}
		kind := e.kind
		if !kind && e.rhs != "" {
			kind = rhsIsUSB(e.rhs, tracked)
		}
		switch {
		case kind && e.logic != "&&":
			tracked[e.name] = true
		case kind && tracked[e.name]:
			// &&= with the USB object keeps the alias.
		case e.logic == "" || e.logic == "&&":
			delete(tracked, e.name)
		}
		// ??= / ||= with a non-USB RHS keep any existing
		// alias: they only assign when nullish/falsy.
	}
}

// isCompareOrArrow reports whether the = ending at i
// is really ==, === or =>, not an assignment.
func isCompareOrArrow(code string, i int) bool {
	return i < len(code) && (code[i] == '=' || code[i] == '>')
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
// control/format characters, so padded spellings of
// one identity aggregate together and a label cannot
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
	return r >= 0x200b && r <= 0x200f ||
		r >= 0x2060 && r <= 0x206f ||
		r >= 0x202a && r <= 0x202e ||
		r >= 0xfe00 && r <= 0xfe0f ||
		r == 0xfeff || r == 0x00ad ||
		r == 0x061c || r == 0x180e || r == 0x034f
}

// normalizeMethod upper-cases a method and drops
// whitespace and control/format characters inside it.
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
			if r < 0x20 || r == 0x7f || r == 0x85 ||
				r == 0x2028 || r == 0x2029 || isFormatRune(r) {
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
