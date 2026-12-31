// Package speechguard inventories Web Speech shapes in recorded
// HTML/JS bodies: SpeechRecognition/SpeechSynthesis.
//
// Why it matters: Speech recognition opens the microphone pipeline and sends
// audio to a recognition service on some browsers; synthesis
// can voice phishing prompts. Both shapes are inventoried;
// recognition is gated behind secure contexts.
//
// Verdicts:
//   - speechguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - speechguard_recognition (quiet): SpeechRecognition shape.
//   - speechguard_synthesis (quiet): speechSynthesis.speak shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package speechguard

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
	VerdictInsecureContext = "speechguard_insecure_context"
	VerdictRecognition     = "speechguard_recognition"
	VerdictSynthesis       = "speechguard_synthesis"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated speechguard signal. Shapes carries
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
	// Hand-built entries get the same hygiene Analyze
	// applies (review 2026-12-28): secret-shaped fields
	// redact, duplicates and implausible statuses drop,
	// negative hits clamp, an unknown verdict claims
	// nothing.
	e.Method = review28Method(e.Method)
	e.Template = review28ScrubTemplate(e.Template)
	if e.Hits < 0 {
		e.Hits = 0
	}
	e.Statuses = review28CleanStatuses(e.Statuses)
	ids := strings.Join(review28Dedupe(e.Identities, review28Label), ", ")
	shapes := strings.Join(review28Dedupe(e.Shapes, review28ScrubShape), ", ")
	if e.Verdict != VerdictInsecureContext &&
		e.Verdict != VerdictRecognition && e.Verdict != VerdictSynthesis {
		return fmt.Sprintf("%s %s inventoried shape (%s) — unrecognised verdict, no claim made; signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses Web Speech (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses Web Speech (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories Web Speech shapes in served responses,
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
			method := review28Method(ex.Method)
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
			if label := review28Label(ex.IdentityLabel); label != "" {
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
// self., top. or parent.; bracket access is normalised
// to dot form by lexJS before matching. The chain is
// captured so a shadowed qualifier can stay quiet.
const globalChain = `((?:(?:window|globalThis|self|top|parent)\s*\.\s*)*)`

var (
	// recognitionNewRe matches construction of the global
	// SpeechRecognition (webkit-prefixed included, bare or
	// global-qualified); parentheses are optional after
	// new. Member lookalikes stay inert via the boundary
	// checks in scanCode.
	recognitionNewRe = regexp.MustCompile(
		`new\s*(?:\(\s*)*` + globalChain + `((?:webkit)?SpeechRecognition)`)
	recognitionReflectRe = regexp.MustCompile(
		globalChain + `Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*` +
			globalChain + `((?:webkit)?SpeechRecognition)`)
	// synthesisRe matches a speak call on the global
	// speechSynthesis (bare or global-qualified).
	synthesisRe = regexp.MustCompile(
		globalChain + `(speechSynthesis)\s*\.\s*speak\s*(?:\.\s*(?:call|apply|bind)\s*)?\(`)
	synthesisReflectRe = regexp.MustCompile(
		globalChain + `Reflect\s*\.\s*apply\s*\(\s*(?:\(\s*)*` +
			globalChain + `(speechSynthesis)\s*\.\s*speak\b`)
)

// scanNeedles is the cheap prefilter: every matchable
// shape carries a needle (or a \u escape, an HTML entity
// or a percent-encoded javascript: spelling one, or a
// global qualifier for a bracket-concatenated name);
// bodies without any cannot match, so skip the lex
// entirely instead of lexing a huge inert body.
var scanNeedles = []string{
	"speech", "peech", "ecognition", "ynthesis",
	"window", "globalthis", "self", "top", "parent",
	`\u`, "&#", "%", "eval", "function",
	"settimeout", "setinterval", "import",
}

func mayContain(body string) bool {
	lower := strings.ToLower(body)
	for _, needle := range scanNeedles {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	if !mayContain(body) {
		return
	}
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
		code, _ := lexJSStringEvalE(snippet)
		scanCode(code, emit)
	}
}

func scanCode(code string, emit func(verdict, shape string)) {
	shadowed := shadowedGlobals(code)
	// receiverOK reports whether a shape spelled with
	// this qualifier chain and API name is the global:
	// a bare name must not be shadowed, and no qualifier
	// in the chain may be shadowed.
	receiverOK := func(chain, name string) bool {
		if chain == "" {
			return !shadowed[name]
		}
		return !chainShadowed(chain, shadowed)
	}
	for _, m := range recognitionNewRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) &&
			receiverOK(code[m[2]:m[3]], code[m[4]:m[5]]) {
			emit(VerdictRecognition, "SpeechRecognition")
		}
	}
	for _, m := range recognitionReflectRe.FindAllStringSubmatchIndex(code, -1) {
		reflectChain := code[m[2]:m[3]]
		reflectOK := !chainShadowed(reflectChain, shadowed)
		if reflectChain == "" && shadowed["Reflect"] {
			reflectOK = false
		}
		if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) &&
			reflectOK && receiverOK(code[m[4]:m[5]], code[m[6]:m[7]]) {
			emit(VerdictRecognition, "SpeechRecognition")
		}
	}
	for _, m := range synthesisRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) &&
			receiverOK(code[m[2]:m[3]], code[m[4]:m[5]]) {
			emit(VerdictSynthesis, "speechSynthesis.speak")
		}
	}
	for _, m := range synthesisReflectRe.FindAllStringSubmatchIndex(code, -1) {
		reflectChain := code[m[2]:m[3]]
		reflectOK := !chainShadowed(reflectChain, shadowed)
		if reflectChain == "" && shadowed["Reflect"] {
			reflectOK = false
		}
		if boundaryBefore(code, m[0]) && reflectOK &&
			receiverOK(code[m[4]:m[5]], code[m[6]:m[7]]) {
			emit(VerdictSynthesis, "speechSynthesis.speak")
		}
	}
	scanAliases(code, shadowed, emit)
}

var chainWordRe = regexp.MustCompile(`[A-Za-z]+`)

func chainShadowed(chain string, shadowed map[string]bool) bool {
	for _, word := range chainWordRe.FindAllString(chain, -1) {
		if shadowed[word] {
			return true
		}
	}
	return false
}

// apiNames are the globals whose shadowing matters.
var apiNames = []string{
	"SpeechRecognition", "webkitSpeechRecognition", "speechSynthesis",
}

// shadowedGlobals reports names bound to something other
// than the global in this snippet: declarations,
// parameters, catch/import bindings and destructuring
// from a non-global. A same-name declaration derived
// from the global itself (const SpeechRecognition =
// window.SpeechRecognition, const {speechSynthesis} =
// window) is the global, not a shadow. Qualifiers and
// Reflect count as shadowed only on an explicit
// declaration, so an IIFE window parameter stays live.
func shadowedGlobals(code string) map[string]bool {
	derived := globalDerivedNames(code)
	shadowed := map[string]bool{}
	for _, name := range apiNames {
		if !derived[name] && nameShadowed(code, name) {
			shadowed[name] = true
		}
	}
	for name, res := range qualifierShadowRes {
		for _, re := range res {
			if re.MatchString(code) {
				shadowed[name] = true
			}
		}
	}
	return shadowed
}

// Precompiled shadow patterns, keyed by name, so a body
// with thousands of snippets does not recompile them
// per snippet.
var qualifierShadowRes = func() map[string][]*regexp.Regexp {
	out := map[string][]*regexp.Regexp{}
	for _, name := range []string{
		"window", "globalThis", "self", "top", "parent", "Reflect",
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

var nameShadowRes = func() map[string][]*regexp.Regexp {
	out := map[string][]*regexp.Regexp{}
	for _, name := range apiNames {
		for _, p := range []string{
			`\b(?:const|let|var|function|class)\s*\*?\s*` + name + `\b`,
			`(?:^|[;,{])\s*` + name + `\s*=(?:[^=>]|$)`,
			`\b` + name + `\s*=>`,
			`\bcatch\s*\(\s*` + name + `\s*\)`,
			`\bimport\s+` + name + `\b`,
			`\bimport\s*\{[^}]*\bas\s+` + name + `\b`,
			`\bimport\s*\*\s*as\s+` + name + `\b`,
			`\bimport\s*\{[^}]*\b` + name + `\s*[,}]`,
			`\bfor\s*\(\s*` + name + `\s+(?:of|in)\b`,
		} {
			out[name] = append(out[name], regexcache.MustCompile(p))
		}
	}
	return out
}()

func nameShadowed(code, name string) bool {
	for _, re := range nameShadowRes[name] {
		if re.MatchString(code) {
			return true
		}
	}
	// Function and arrow parameters.
	for _, re := range []*regexp.Regexp{funcParamRe, arrowParamRe} {
		for _, m := range re.FindAllStringSubmatch(code, -1) {
			for _, binding := range bindingNames(m[1]) {
				if binding == name {
					return true
				}
			}
		}
	}
	// Method, constructor and setter parameters:
	// class A { m(SpeechRecognition) { ... } },
	// { set x(speechSynthesis) { ... } }. A call
	// followed by a block is not a method, and control
	// keywords are excluded by name.
	for _, m := range methodParamRe.FindAllStringSubmatch(code, -1) {
		if methodParamKeywords[m[1]] {
			continue
		}
		for _, binding := range bindingNames(m[2]) {
			if binding == name {
				return true
			}
		}
	}
	// Catch and for-of/in destructuring bindings.
	for _, m := range catchDestructureRe.FindAllStringSubmatch(code, -1) {
		for _, binding := range destructureBindings(m[1]) {
			if binding == name {
				return true
			}
		}
	}
	for _, m := range catchArrayRe.FindAllStringSubmatch(code, -1) {
		for _, binding := range bindingNames(m[1]) {
			if binding == name {
				return true
			}
		}
	}
	for _, m := range forDestructureRe.FindAllStringSubmatch(code, -1) {
		for _, binding := range destructureBindings(m[1]) {
			if binding == name {
				return true
			}
		}
	}
	for _, m := range forArrayRe.FindAllStringSubmatch(code, -1) {
		for _, binding := range bindingNames(m[1]) {
			if binding == name {
				return true
			}
		}
	}
	// Destructuring from a non-global, and array
	// destructuring, bind the name to something else.
	for _, m := range destructureDeclRe.FindAllStringSubmatchIndex(code, -1) {
		rhs := ""
		if m[4] >= 0 {
			rhs = code[m[4]:m[5]]
		}
		if isGlobalName(rhs) && !followedByDot(code, m[1]) {
			continue
		}
		for _, binding := range destructureBindings(code[m[2]:m[3]]) {
			if binding == name {
				return true
			}
		}
	}
	for _, m := range arrayDestructureRe.FindAllStringSubmatch(code, -1) {
		for _, binding := range bindingNames(m[1]) {
			if binding == name {
				return true
			}
		}
	}
	return false
}

var (
	funcParamRe        = regexp.MustCompile(`\bfunction\s*\*?\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\(([^()]*)\)`)
	arrowParamRe       = regexp.MustCompile(`\(([^()]*)\)\s*=>`)
	destructureDeclRe  = regexp.MustCompile(`\b(?:const|let|var)\s*\{((?:[^{}]|\{[^{}]*\})*)\}\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)?`)
	methodParamRe      = regexp.MustCompile(`(?:^|[{;},])\s*(?:(?:static|async|get|set)\s+|\*\s*)*#?([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^()]*)\)\s*\{`)
	catchDestructureRe = regexp.MustCompile(`\bcatch\s*\(\s*\{((?:[^{}]|\{[^{}]*\})*)\}\s*\)`)
	catchArrayRe       = regexp.MustCompile(`\bcatch\s*\(\s*\[([^\]]*)\]\s*\)`)
	forDestructureRe   = regexp.MustCompile(`\bfor\s*\(\s*(?:(?:const|let|var)\s+)?\{((?:[^{}]|\{[^{}]*\})*)\}\s+(?:of|in)\b`)
	forArrayRe         = regexp.MustCompile(`\bfor\s*\(\s*(?:(?:const|let|var)\s+)?\[([^\]]*)\]\s+(?:of|in)\b`)
	arrayDestructureRe = regexp.MustCompile(`\b(?:const|let|var)\s*\[([^\]]*)\]\s*=`)
	derivedDeclRe      = regexp.MustCompile(
		`(?:\b(?:const|let|var)\s+|(?:^|[;,{])\s*)` +
			`(SpeechRecognition|webkitSpeechRecognition|speechSynthesis)\s*=\s*` +
			globalChain + `((?:webkit)?SpeechRecognition|speechSynthesis)\b`)
)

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

// globalDerivedNames reports API names declared from the
// global itself in this snippet.
func globalDerivedNames(code string) map[string]bool {
	derived := map[string]bool{}
	for _, m := range derivedDeclRe.FindAllStringSubmatch(code, -1) {
		name, chain, rhs := m[1], m[2], m[3]
		// const SpeechRecognition = SpeechRecognition is
		// a TDZ self-reference, not the global; a
		// qualified or webkit-variant RHS is.
		if chain != "" || rhs != name {
			derived[name] = true
		}
	}
	for _, m := range destructureDeclRe.FindAllStringSubmatchIndex(code, -1) {
		rhs := ""
		if m[4] >= 0 {
			rhs = code[m[4]:m[5]]
		}
		if !isGlobalName(rhs) || followedByDot(code, m[1]) {
			continue
		}
		for _, binding := range destructureBindings(code[m[2]:m[3]]) {
			derived[binding] = true
		}
	}
	return derived
}

// bindingNames extracts bound identifiers from a
// parameter or array-destructure list.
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

// Alias shapes: const SR = window.SpeechRecognition ||
// window.webkitSpeechRecognition; new SR(), and
// const s = speechSynthesis; s.speak(u). Assignments and
// uses are processed in source order, so a use before
// the assignment, or after the alias is reassigned,
// does not count.
var (
	aliasAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(\?\?|\|\||&&)?=`)
	aliasCompoundRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\+\+|--|\+=|-=|\*=|/=|%=|\*\*=|<<=|>>=|>>>=|&=|\|=|\^=)` +
			`|(?:\+\+|--)\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	aliasCtorUseRe = regexp.MustCompile(
		`(?:new\s*(?:\(\s*)*|` + globalChain +
			`Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*)` +
			`([A-Za-z_$][A-Za-z0-9_$]*)`)
	aliasSynthUseRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*speak\s*(?:\.\s*(?:call|apply|bind)\s*)?\(`)
	aliasSynthReflectUseRe = regexp.MustCompile(
		globalChain + `Reflect\s*\.\s*apply\s*\(\s*(?:\(\s*)*` +
			`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*speak\b`)
	aliasCtorRHSRe = regexp.MustCompile(
		`^\s*(?:\(\s*)*` + globalChain +
			`((?:webkit)?SpeechRecognition)\s*(?:\)\s*)*\s*(?:\|\||\?\?|[;,\]\)]|:|$)`)
	aliasSynthRHSRe = regexp.MustCompile(
		`^\s*(?:\(\s*)*` + globalChain +
			`(speechSynthesis)\s*(?:\)\s*)*\s*(?:\|\||\?\?|[;,\]\)]|:|$)`)
	aliasCopyRHSRe = regexp.MustCompile(
		`^\s*(?:\(\s*)*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\)\s*)*\s*(?:\|\||\?\?|[;,\]\)]|:|$)`)
	destructureAssignRe = regexp.MustCompile(
		`\(\s*\{((?:[^{}]|\{[^{}]*\})*)\}\s*=\s*(window|globalThis|self|top|parent)\b`)
)

func scanAliases(code string, shadowed map[string]bool,
	emit func(verdict, shape string)) {
	type event struct {
		at     int
		assign bool
		name   string
		rhs    string
		logic  string
		kind   string // pre-classified destructure alias
		kill   bool   // compound assignment / ++ / --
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
			events = append(events, event{
				at: m[0], assign: true, name: name, kill: true,
			})
		}
	}
	// Destructured aliases from a global object:
	// const {webkitSpeechRecognition: SR} = window.
	addDestructured := func(body, rhs string, at int) {
		if shadowed[rhs] {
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
			kind := ""
			switch prop {
			case "SpeechRecognition", "webkitSpeechRecognition":
				kind = "ctor"
			case "speechSynthesis":
				kind = "synth"
			}
			// Same-name bindings are the direct shape,
			// already counted; tracking them would
			// double-count.
			if kind == "" || !identRe.MatchString(binding) ||
				binding == "SpeechRecognition" ||
				binding == "webkitSpeechRecognition" ||
				binding == "speechSynthesis" {
				continue
			}
			events = append(events, event{
				at: at, assign: true, name: binding, kind: kind,
			})
		}
	}
	for _, m := range destructureDeclRe.FindAllStringSubmatchIndex(code, -1) {
		rhs := ""
		if m[4] >= 0 {
			rhs = code[m[4]:m[5]]
		}
		if isGlobalName(rhs) && !followedByDot(code, m[1]) {
			addDestructured(code[m[2]:m[3]], rhs, m[1])
		}
	}
	for _, m := range destructureAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if !followedByDot(code, m[1]) {
			addDestructured(code[m[2]:m[3]], code[m[4]:m[5]], m[1])
		}
	}
	for _, m := range aliasCtorUseRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || !boundaryAfter(code, m[1]) {
			continue
		}
		name := code[m[4]:m[5]]
		if name == "SpeechRecognition" || name == "webkitSpeechRecognition" {
			continue // direct shape, already counted
		}
		chain := ""
		if m[2] >= 0 {
			chain = code[m[2]:m[3]]
		}
		if chain != "" || strings.Contains(code[m[0]:m[1]], "Reflect") {
			if chainShadowed(chain, shadowed) ||
				(chain == "" && shadowed["Reflect"]) {
				continue
			}
		}
		events = append(events, event{at: m[0], name: name, kind: "ctor"})
	}
	for _, m := range aliasSynthUseRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		name := code[m[2]:m[3]]
		if name == "speechSynthesis" {
			continue // direct shape, already counted
		}
		events = append(events, event{at: m[0], name: name, kind: "synth"})
	}
	for _, m := range aliasSynthReflectUseRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		name := code[m[4]:m[5]]
		if name == "speechSynthesis" {
			continue // direct shape, already counted
		}
		chain := code[m[2]:m[3]]
		if chainShadowed(chain, shadowed) ||
			(chain == "" && shadowed["Reflect"]) {
			continue
		}
		events = append(events, event{at: m[0], name: name, kind: "synth"})
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		return events[i].assign && !events[j].assign
	})
	// rhsKind classifies an assignment RHS: a global
	// constructor/receiver (shadow-aware), a copy of a
	// tracked alias, or neither.
	rhsKind := func(rhs string, tracked map[string]string) string {
		// Chained assignment: a = b = SpeechRecognition.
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
		if m := aliasCtorRHSRe.FindStringSubmatch(rhs); m != nil {
			if m[1] == "" && shadowed[m[2]] ||
				m[1] != "" && chainShadowed(m[1], shadowed) {
				return ""
			}
			return "ctor"
		}
		if m := aliasSynthRHSRe.FindStringSubmatch(rhs); m != nil {
			if m[1] == "" && shadowed[m[2]] ||
				m[1] != "" && chainShadowed(m[1], shadowed) {
				return ""
			}
			return "synth"
		}
		if m := aliasCopyRHSRe.FindStringSubmatch(rhs); m != nil {
			return tracked[m[1]]
		}
		return ""
	}
	tracked := map[string]string{}
	for _, e := range events {
		if !e.assign {
			if tracked[e.name] == e.kind {
				if e.kind == "ctor" {
					emit(VerdictRecognition, "SpeechRecognition")
				} else {
					emit(VerdictSynthesis, "speechSynthesis.speak")
				}
			}
			continue
		}
		if e.kill {
			delete(tracked, e.name)
			continue
		}
		kind := e.kind
		if kind == "" && e.rhs != "" {
			kind = rhsKind(e.rhs, tracked)
		}
		switch {
		case kind != "" && e.logic != "&&":
			tracked[e.name] = kind
		case kind != "" && tracked[e.name] == kind:
			// &&= with the same kind keeps the alias.
		case e.logic == "" || e.logic == "&&":
			delete(tracked, e.name)
		}
		// ??= / ||= with a non-alias RHS keep any
		// existing alias: they only assign when the
		// current value is nullish/falsy.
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
	raw = review28bSpecialScheme(raw)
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
	return r >= 0x200b && r <= 0x200f ||
		r >= 0x2060 && r <= 0x206f ||
		r >= 0x202a && r <= 0x202e ||
		r >= 0xfe00 && r <= 0xfe0f ||
		r == 0xfeff || r == 0x00ad ||
		r == 0x061c || r == 0x180e || r == 0x034f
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
			parts = append(parts, review28Segment(seg))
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
