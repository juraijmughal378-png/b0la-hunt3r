// Package historyguard inventories History API shapes
// in recorded HTML/JS bodies: history.pushState and
// history.replaceState calls, the origin shape of their
// URL argument, and sensitive-looking keys in their
// state object.
//
// Why it matters: pushState rewrites the address bar
// without a navigation, so it is the primitive behind
// both legitimate SPA routing and URL-spoofing tricks.
// Browsers throw a SecurityError for a cross-origin URL
// argument, so recorded code attempting one is either
// broken or probing the boundary — either way a reviewer
// should see it. A javascript: URL argument is the same
// class of attempt. State objects are persisted in
// session history and readable by any script on the
// page, so token/password/session keys parked there
// widen the blast radius of any XSS.
//
// Verdicts:
//   - historyguard_cross_origin_url (loud): URL argument
//     is an absolute or protocol-relative URL whose
//     origin differs from the page origin.
//   - historyguard_javascript_url (loud): URL argument
//     is a javascript: URL.
//   - historyguard_foreign_scheme_url (loud): URL
//     argument carries another non-http(s) scheme
//     (data:, vbscript:, file:, ...).
//   - historyguard_same_origin_url (quiet): relative or
//     same-origin absolute URL — normal SPA routing.
//   - historyguard_dynamic_url (quiet): URL argument is
//     a variable or template expression this scan cannot
//     classify offline.
//   - historyguard_no_url (quiet): no URL argument, or
//     null/undefined — state-only update.
//   - historyguard_sensitive_state_key (quiet): state
//     object carries a sensitive-category key (token,
//     password, session, ...); category only.
//
// URL values, hosts, state values and full key names
// never are recorded. Signals, not findings: the call
// may sit in dead code or behind a guard, and the
// browser would refuse the loud shapes at runtime — a
// human confirms intent.
package historyguard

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
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

const (
	VerdictCrossOriginURL    = "historyguard_cross_origin_url"
	VerdictJavascriptURL     = "historyguard_javascript_url"
	VerdictForeignSchemeURL  = "historyguard_foreign_scheme_url"
	VerdictSameOriginURL     = "historyguard_same_origin_url"
	VerdictDynamicURL        = "historyguard_dynamic_url"
	VerdictNoURL             = "historyguard_no_url"
	VerdictSensitiveStateKey = "historyguard_sensitive_state_key"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated historyguard signal. Shapes
// carries category shapes only — never values or hosts.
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
	switch e.Verdict {
	case VerdictCrossOriginURL:
		return fmt.Sprintf("%s %s calls the History API with a cross-origin URL argument (%s) — browsers refuse this with a SecurityError, so the code is broken or probing the URL-spoofing boundary; signal only: it may be dead code; fix if confirmed: keep pushState/replaceState URLs same-origin; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictJavascriptURL:
		return fmt.Sprintf("%s %s calls the History API with a javascript: URL argument (%s) — never a legitimate routing target; signal only: it may be dead code and browsers refuse it; fix if confirmed: remove the javascript: URL from history calls; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictForeignSchemeURL:
		return fmt.Sprintf("%s %s calls the History API with a non-http(s) scheme URL argument (%s) — browsers refuse foreign schemes here; signal only: it may be dead code; fix if confirmed: keep history URLs http(s) and same-origin; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameOriginURL:
		return fmt.Sprintf("%s %s rewrites the URL same-origin via the History API (%s) — normal SPA routing, inventoried beside the loud shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictDynamicURL:
		return fmt.Sprintf("%s %s calls the History API with a dynamic URL argument (%s) this offline scan cannot classify — a reviewer traces where the value comes from; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSensitiveStateKey:
		return fmt.Sprintf("%s %s parks a sensitive-category key in history state (%s) — state persists in session history and is readable by any script on the page; signal only: the value may be a harmless flag; fix if confirmed: keep secrets out of history state; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictNoURL:
		return fmt.Sprintf("%s %s updates history state without a URL argument (%s) — inventoried beside the URL shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries an unjudged historyguard verdict (%s) — no history shape is claimed for it; signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories History API shapes in served
// HTML/JS responses, loud first, then method, template
// and verdict.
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
		lower := strings.ToLower(body)
		// Keyword prefilter before lexing: fragments so
		// escape/concat spellings still pass.
		if !(strings.Contains(lower, "push") ||
			strings.Contains(lower, "replace") ||
			strings.Contains(lower, `\u`)) {
			continue
		}
		page, err := reviewParsePage(ex.URL)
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

// Frame qualifiers (frames, frames[0], window[0],
// window.frames[1]) reach the same History object as
// top/parent (review 2026-12-29).
var (
	historyCallRe = regexp.MustCompile(
		`(?:\(\s*0\s*,\s*)?(?:\(\s*)?(?:\b((?:window|self|globalThis|top|parent|frames)(?:\s*\[\s*[0-9]+\s*\])?(?:\s*\.\s*frames(?:\s*\[\s*[0-9]+\s*\])?)*)(?:\s*\))?\s*\.\s*(?:\(\s*)?history(?:\s*\))?|\bhistory(?:\s*\))?)` +
			`\s*\.\s*(pushState|replaceState)\s*(?:\.\s*(call|apply)\s*)?(?:\(|\)\s*\()`)
	historyReflectRe = regexp.MustCompile(
		`Reflect\s*\.\s*apply\s*\(\s*(?:\(\s*)?(?:((?:window|self|globalThis|top|parent|frames)(?:\s*\[\s*[0-9]+\s*\])?(?:\s*\.\s*frames(?:\s*\[\s*[0-9]+\s*\])?)*)\s*\.\s*)?history\s*\.\s*(pushState|replaceState)\b`)
	stateKeyRe = regexp.MustCompile(
		`(?:\x01([0-9]+)\x02|\[\s*\x01([0-9]+)\x02\s*\]|(?:^|[{,])\s*\.?\s*([A-Za-z_$][\w$]*))\s*:`)
	shorthandKeyRe = regexp.MustCompile(
		`[{,]\s*([A-Za-z_$][\w$]*)\s*[,}]`)
	schemeRe      = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*):`)
	placeholderRe = regexp.MustCompile("\x01([0-9]+)\x02")
	// Parameter shadowing only in a real parameter list:
	// a call argument f(history, x) is the global.
	shadowRe = regexp.MustCompile(
		`\b(?:const|let|var|function|class)\s+history\b` +
			`|\bimport\s+(?:\{[^}]*\bas\s+history\b|\{\s*history\s*(?:,|\})|\*\s+as\s+history\b|history\b)|\bcatch\s*\(\s*history\b` +
			`|\bfunction\s*\*?\s*(?:[A-Za-z_$][\w$]*)?\s*\([^)]*\bhistory\b[^)]*\)` +
			`|\([^)]*\bhistory\b[^)]*\)\s*=>|\bhistory\s*=>`)
	shadowMethodRe = regexp.MustCompile(
		`[{,;]\s*(?:async\s+|static\s+|get\s+|set\s+|\*\s*)?([A-Za-z_$][\w$]*)\s*\([^)]*\bhistory\b[^)]*\)\s*\{`)
	shadowDestructureRe = regexp.MustCompile(
		`\{[^{}]*\bhistory\s*(?::\s*history\b)?\s*(?:=[^},]*)?(?:,|\})\s*=\s*([A-Za-z_$][\w$]*)`)
	aliasRe = regexp.MustCompile(
		`(?:\b(?:const|let|var)\s+|\b)([A-Za-z_$][\w$]*)\s*=\s*` +
			`(?:((?:window|self|globalThis|top|parent|frames)(?:\s*\[\s*[0-9]+\s*\])?(?:\s*\.\s*frames(?:\s*\[\s*[0-9]+\s*\])?)*\s*\.\s*))?history\b`)
	historyDestructureRe = regexp.MustCompile(
		`\{[^{}]*\bhistory\s*:\s*([A-Za-z_$][\w$]*)\s*(?:=[^},]*)?(?:,[^}]*)?\}\s*=\s*(?:(?:window|self|globalThis|top|parent|frames)(?:\s*\[\s*[0-9]+\s*\])?(?:\s*\.\s*frames(?:\s*\[\s*[0-9]+\s*\])?)*)(?:[^\w$]|$)`)
	methodAliasRe = regexp.MustCompile(
		`([A-Za-z_$][\w$]*)\s*=\s*(?:\(\s*)?(?:((?:window|self|globalThis|top|parent|frames)(?:\s*\[\s*[0-9]+\s*\])?(?:\s*\.\s*frames(?:\s*\[\s*[0-9]+\s*\])?)*\s*\.\s*))?history\s*\.\s*(pushState|replaceState)\b`)
	methodDestructureRe = regexp.MustCompile(
		`\{[^{}]*\b(pushState|replaceState)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*(?:=[^},]*)?(?:,[^}]*)?\}\s*=\s*(?:((?:window|self|globalThis|top|parent)\s*\.\s*))?history\b`)
	nestedMethodDestructureRe = regexp.MustCompile(
		`\{[^{}]*\bhistory\s*:\s*\{[^{}]*\b(pushState|replaceState)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*(?:=[^},]*)?(?:,[^}]*)?\}\s*(?:,[^}]*)?\}\s*=\s*(?:(?:window|self|globalThis|top|parent|frames)(?:\s*\[\s*[0-9]+\s*\])?(?:\s*\.\s*frames(?:\s*\[\s*[0-9]+\s*\])?)*)(?:[^\w$]|$)`)
	chainAliasRe = regexp.MustCompile(
		`([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)(?:\s*\.\s*(pushState|replaceState|history)\b)?`)
	windowAliasRe = regexp.MustCompile(
		`(?:\b(?:const|let|var)\s+|\b)([A-Za-z_$][\w$]*)\s*=\s*(?:window|self|globalThis)\b`)
)

// scan inventories one body: only executable JS (script
// elements with a JS type and no src, inline handlers; a
// non-HTML body is one script), comments/strings/prose
// inert, literals as placeholders. add records one hit.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	for _, snippet := range extractJS(body) {
		lower := strings.ToLower(snippet)
		if !(strings.Contains(lower, "push") ||
			strings.Contains(lower, "replace") ||
			strings.Contains(lower, `\u`)) {
			continue
		}
		code, literals := lexJS(snippet)
		code = reviewCNormalize(code, literals)
		scanCode(code, literals, page, add)
	}
}

func scanCode(code string, literals []string, page *url.URL,
	add func(verdict string, loud bool, shape string)) {
	shadowed := shadowRe.MatchString(code)
	if !shadowed {
		for _, m := range shadowMethodRe.FindAllStringSubmatch(code, -1) {
			switch m[1] {
			case "if", "for", "while", "switch", "catch", "with":
			default:
				shadowed = true
			}
		}
	}
	if !shadowed {
		for _, m := range shadowDestructureRe.FindAllStringSubmatch(code, -1) {
			switch m[1] {
			case "window", "self", "globalThis", "top", "parent":
			default:
				shadowed = true
			}
		}
	}
	type call struct {
		start  int
		method string
		argsAt int
		mode   string // "", "call", "apply" or "reflect"
	}
	var calls []call
	for _, m := range historyCallRe.FindAllStringSubmatchIndex(code, -1) {
		if code[m[0]] != '(' && precededByMember(code, m[0]) {
			continue
		}
		if shadowed && m[2] < 0 {
			continue
		}
		mode := ""
		if m[6] >= 0 {
			mode = code[m[6]:m[7]]
		}
		calls = append(calls, call{m[0], code[m[4]:m[5]], m[1], mode})
	}
	for _, m := range historyReflectRe.FindAllStringSubmatchIndex(code, -1) {
		if precededByMember(code, m[0]) || shadowed && m[2] < 0 {
			continue
		}
		argsAt := m[0] + strings.Index(code[m[0]:m[1]], "(") + 1
		calls = append(calls, call{m[0], code[m[4]:m[5]], argsAt, "reflect"})
	}
	// Aliases: const h = history; h.pushState(...) and
	// extracted methods: const p = history.pushState; p(...)
	// — only between declaration and any rebinding.
	type aliasDef struct {
		name, method string // method "" = the history object
		defEnd       int
	}
	var defs []aliasDef
	seenDef := map[string]bool{}
	addDef := func(name, method string, defEnd int) bool {
		key := name + "\x00" + method + "\x00" + strconv.Itoa(defEnd)
		if name == "" || seenDef[key] {
			return false
		}
		seenDef[key] = true
		defs = append(defs, aliasDef{name, method, defEnd})
		return true
	}
	restBindOrEnd := func(rest string) bool {
		rest = strings.TrimSpace(rest)
		return rest == "" || strings.HasPrefix(rest, ";") ||
			strings.HasPrefix(rest, ",") || strings.HasPrefix(rest, ")") ||
			strings.HasPrefix(rest, "]") || strings.HasPrefix(rest, "}") ||
			regexp.MustCompile(`^\.\s*bind\s*\(`).MatchString(rest)
	}
	for _, am := range aliasRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[am[2]:am[3]]
		if gluedBefore(code, am[2]) || name == "history" || shadowed && am[4] < 0 {
			continue
		}
		if rest := strings.TrimSpace(code[am[1]:]); strings.HasPrefix(rest, ".") ||
			strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, "[") {
			continue
		}
		addDef(name, "", am[1])
	}
	for _, am := range historyDestructureRe.FindAllStringIndex(code, -1) {
		m := historyDestructureRe.FindStringSubmatch(code[am[0]:am[1]])
		addDef(m[1], "", am[1])
	}
	for _, am := range methodAliasRe.FindAllStringSubmatchIndex(code, -1) {
		if !gluedBefore(code, am[0]) && restBindOrEnd(code[am[1]:]) &&
			!(shadowed && am[4] < 0) {
			addDef(code[am[2]:am[3]], code[am[6]:am[7]], am[1])
		}
	}
	for _, am := range methodDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if shadowed && am[6] < 0 {
			continue
		}
		if rest := strings.TrimSpace(code[am[1]:]); strings.HasPrefix(rest, ".") ||
			strings.HasPrefix(rest, "[") {
			continue
		}
		alias := code[am[2]:am[3]]
		if am[4] >= 0 {
			alias = code[am[4]:am[5]]
		}
		addDef(alias, code[am[2]:am[3]], am[1])
	}
	for _, am := range nestedMethodDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		alias := code[am[2]:am[3]]
		if am[4] >= 0 {
			alias = code[am[4]:am[5]]
		}
		addDef(alias, code[am[2]:am[3]], am[1])
	}
	for _, am := range windowAliasRe.FindAllStringSubmatchIndex(code, -1) {
		if gluedBefore(code, am[2]) {
			continue
		}
		if rest := strings.TrimSpace(code[am[1]:]); strings.HasPrefix(rest, ".") ||
			strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, "[") {
			continue
		}
		// method "window" marks a window-object alias
		// (review 2026-12-29b).
		addDef(code[am[2]:am[3]], "window", am[1])
	}
	// Alias chains and methods taken off an alias:
	// const h2 = h; const p = h.pushState; const q = p.
	for changed := true; changed; {
		changed = false
		for _, am := range chainAliasRe.FindAllStringSubmatchIndex(code, -1) {
			if gluedBefore(code, am[0]) || !restBindOrEnd(code[am[1]:]) {
				continue
			}
			name, rhs := code[am[2]:am[3]], code[am[4]:am[5]]
			for _, d := range defs {
				if d.name != rhs || d.defEnd > am[0] {
					continue
				}
				switch {
				case am[6] >= 0 && code[am[6]:am[7]] == "history" && d.method == "window":
					changed = addDef(name, "", am[1]) || changed
				case am[6] >= 0 && code[am[6]:am[7]] != "history" && d.method == "":
					changed = addDef(name, code[am[6]:am[7]], am[1]) || changed
				case am[6] < 0:
					changed = addDef(name, d.method, am[1]) || changed
				}
			}
		}
	}
	for _, d := range defs {
		end := len(code)
		killRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(d.name) +
			`\s*(?:\+\+|--|\+=|-=|\*=|/=|%=|&&=|\|\|=|\?\?=|=(?:[^=>]|$))` +
			`|(?:\+\+|--)\s*` + regexp.QuoteMeta(d.name) + `\b`)
		if loc := killRe.FindStringIndex(code[d.defEnd:]); loc != nil {
			end = d.defEnd + loc[0]
		}
		live := func(pos int) bool {
			return pos >= d.defEnd && pos < end && !precededByMember(code, pos)
		}
		if d.method == "" || d.method == "window" {
			recv := `\s*\.\s*`
			if d.method == "window" {
				recv = `\s*\.\s*history\s*\.\s*`
			}
			useRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(d.name) +
				recv + `(pushState|replaceState)\s*(?:\.\s*(call|apply)\s*)?\(`)
			for _, m := range useRe.FindAllStringSubmatchIndex(code, -1) {
				if live(m[0]) {
					mode := ""
					if m[4] >= 0 {
						mode = code[m[4]:m[5]]
					}
					calls = append(calls, call{m[0], code[m[2]:m[3]], m[1], mode})
				}
			}
			continue
		}
		useRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(d.name) +
			`(?:\s*\.\s*(call|apply)\s*)?\s*\(`)
		for _, m := range useRe.FindAllStringSubmatchIndex(code, -1) {
			if live(m[0]) {
				mode := ""
				if m[2] >= 0 {
					mode = code[m[2]:m[3]]
				}
				calls = append(calls, call{m[0], d.method, m[1], mode})
			}
		}
		reflectRe := regexp.MustCompile(
			`Reflect\s*\.\s*apply\s*\(\s*` + regexp.QuoteMeta(d.name) + `\b`)
		for _, m := range reflectRe.FindAllStringIndex(code, -1) {
			if live(m[0]) {
				argsAt := m[0] + strings.Index(code[m[0]:m[1]], "(") + 1
				calls = append(calls, call{m[0], d.method, argsAt, "reflect"})
			}
		}
	}
	sort.Slice(calls, func(i, j int) bool { return calls[i].start < calls[j].start })
	for _, c := range calls {
		args := splitTopLevel(callArgs(code, c.argsAt))
		switch c.mode {
		case "call":
			if len(args) > 0 {
				args = args[1:]
			}
		case "apply", "reflect":
			// Effective arguments ride in the array argument.
			if len(args) >= 3 {
				inner := strings.TrimSpace(args[2])
				inner = strings.TrimSuffix(strings.TrimPrefix(inner, "["), "]")
				args = splitTopLevel(inner)
			} else {
				args = nil
			}
		}
		if len(args) > 0 {
			seen := map[string]bool{}
			note := func(key string) {
				if cat := categorizeKey(key); cat != "" && !seen[cat] {
					seen[cat] = true
					add(VerdictSensitiveStateKey, false,
						c.method+":state-key:"+cat)
				}
			}
			for _, km := range stateKeyRe.FindAllStringSubmatch(args[0], -1) {
				switch {
				case km[1] != "":
					note(literalValue(literals, km[1]))
				case km[2] != "":
					note(literalValue(literals, km[2]))
				default:
					note(km[3])
				}
			}
			for _, km := range shorthandKeyRe.FindAllStringSubmatch(args[0], -1) {
				note(km[1])
			}
		}
		verdict, loud, suffix := classifyCallLexed(args, literals, page)
		add(verdict, loud, c.method+":"+suffix)
	}
}

// gluedBefore reports whether pos is glued to a preceding
// identifier character or dot (foo.name, $name), without
// skipping spaces: `const p = ...` is a definition.
func gluedBefore(code string, pos int) bool {
	if pos == 0 {
		return false
	}
	c := code[pos-1]
	return c == '.' || c == '$' || c == '_' ||
		('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
		('0' <= c && c <= '9') || c >= 0x80
}

// precededByMember reports whether the match at start is
// a member of some other object (foo.history,
// $history) rather than the global it spells.
func precededByMember(code string, start int) bool {
	for start > 0 && (code[start-1] == ' ' || code[start-1] == '\t') {
		start--
	}
	if start == 0 {
		return false
	}
	c := code[start-1]
	return c == '.' || c == '$' || c == '_' ||
		('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
		('0' <= c && c <= '9') || c >= 0x80
}

// classifyCall judges the URL argument (third) of one
// history call. The returned suffix completes the shape.
func classifyCallLexed(args []string, literals []string, page *url.URL) (string, bool, string) {
	if len(args) < 3 {
		return VerdictNoURL, false, "no-url"
	}
	raw := strings.TrimSpace(args[2])
	if raw == "null" || raw == "undefined" {
		return VerdictNoURL, false, "no-url"
	}
	literal, ok := literalConcat(raw, literals)
	if !ok {
		return VerdictDynamicURL, false, "dynamic-url"
	}
	return classifyURL(literal, page)
}

// classifyCall is the unlexed direct form (quoted
// literal third argument), kept for coverage callers.
func classifyCall(args []string, page *url.URL) (string, bool, string) {
	if len(args) < 3 {
		return VerdictNoURL, false, "no-url"
	}
	raw := strings.TrimSpace(args[2])
	if raw == "null" || raw == "undefined" {
		return VerdictNoURL, false, "no-url"
	}
	literal, ok := stringLiteral(raw)
	if !ok {
		return VerdictDynamicURL, false, "dynamic-url"
	}
	return classifyURL(literal, page)
}

// literalConcat resolves a placeholder literal or a
// concatenation of literals (parentheses allowed); any
// other expression is dynamic. Unterminated literals
// (marked with a trailing NUL by the lexer) never pose
// as a valid argument.
func literalConcat(raw string, literals []string) (string, bool) {
	rest := placeholderRe.ReplaceAllString(raw, "\x03")
	rest = strings.Map(func(r rune) rune {
		if r == '+' || r == '(' || r == ')' || unicode.IsSpace(r) {
			return -1
		}
		return r
	}, rest)
	if rest != strings.Repeat("\x03", len(placeholderRe.FindAllString(raw, -1))) ||
		rest == "" {
		return "", false
	}
	var b strings.Builder
	for _, m := range placeholderRe.FindAllStringSubmatch(raw, -1) {
		v := literalValue(literals, m[1])
		if strings.HasSuffix(v, "\x00") {
			return "", false
		}
		b.WriteString(v)
	}
	return b.String(), true
}

// classifyURL judges one literal URL argument against
// the page origin, WHATWG-style: tabs/newlines vanish,
// backslashes read as slashes on special schemes, and a
// special scheme spelled without slashes resolves
// against the page scheme (same scheme = relative path,
// different special scheme = that host).
func classifyURL(literal string, page *url.URL) (string, bool, string) {
	trimmed := strings.Trim(literal, " \t\r\n\x00")
	trimmed = wsStripReplacer.Replace(trimmed)
	if trimmed == "" {
		return VerdictSameOriginURL, false, "same-origin:empty"
	}
	if m := schemeRe.FindStringSubmatch(trimmed); m != nil {
		scheme := strings.ToLower(m[1])
		rest := trimmed[len(m[0]):]
		switch scheme {
		case "javascript":
			return VerdictJavascriptURL, true, "javascript-url"
		case "http", "https":
			rest = strings.ReplaceAll(rest, `\`, "/")
			if !strings.HasPrefix(rest, "//") {
				if strings.EqualFold(scheme, page.Scheme) {
					// https:path on an https page is a
					// relative path, not a host.
					return VerdictSameOriginURL, false, "same-origin:relative"
				}
				// http:host on an https page names the host.
				rest = "//" + strings.TrimLeft(rest, "/")
			}
			u, err := url.Parse(scheme + ":" + rest)
			if err != nil || u.Host == "" {
				return VerdictDynamicURL, false, "dynamic-url"
			}
			if sameOrigin(u, page) {
				return VerdictSameOriginURL, false, "same-origin:absolute"
			}
			return VerdictCrossOriginURL, true, "cross-origin:absolute"
		default:
			return VerdictForeignSchemeURL, true, "foreign-scheme-url"
		}
	}
	normalized := strings.ReplaceAll(trimmed, `\`, "/")
	if strings.HasPrefix(normalized, "//") {
		u, err := url.Parse(normalized)
		if err != nil || u.Host == "" {
			return VerdictDynamicURL, false, "dynamic-url"
		}
		u.Scheme = page.Scheme
		if sameOrigin(u, page) {
			return VerdictSameOriginURL, false, "same-origin:protocol-relative"
		}
		return VerdictCrossOriginURL, true, "cross-origin:protocol-relative"
	}
	return VerdictSameOriginURL, false, "same-origin:relative"
}

// sameOrigin compares scheme, canonical host and
// effective port. Loopback spellings (localhost, 127/8
// in any WHATWG form, ::1) are one origin family for
// this judgement, as browsers treat them alike here.
func sameOrigin(u, page *url.URL) bool {
	return strings.EqualFold(u.Scheme, page.Scheme) &&
		canonicalHost(u.Hostname()) == canonicalHost(page.Hostname()) &&
		effectivePort(u) == effectivePort(page)
}

func canonicalHost(host string) string {
	host = reviewHost(strings.Trim(host, "[]"))
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			return "localhost"
		}
		return ip.String()
	}
	if v4, ok := whatwgIPv4(host); ok {
		if strings.HasPrefix(v4, "127.") {
			return "localhost"
		}
		return v4
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "localhost"
	}
	return host
}

func whatwgIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return "", false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		v, ok := parseIPv4Part(part)
		if !ok {
			return "", false
		}
		nums[i] = v
	}
	for i := 0; i < len(nums)-1; i++ {
		if nums[i] > 255 {
			return "", false
		}
	}
	last := nums[len(nums)-1]
	if last >= uint64(1)<<(8*(5-len(nums))) {
		return "", false
	}
	addr := last
	for i := 0; i < len(nums)-1; i++ {
		addr += nums[i] << (8 * (3 - i))
	}
	return strconv.Itoa(int(addr>>24)) + "." +
		strconv.Itoa(int(addr>>16&0xff)) + "." +
		strconv.Itoa(int(addr>>8&0xff)) + "." +
		strconv.Itoa(int(addr&0xff)), true
}

func parseIPv4Part(part string) (uint64, bool) {
	base := 10
	digits := part
	if len(part) >= 2 && (part[:2] == "0x" || part[:2] == "0X") {
		base, digits = 16, part[2:]
	} else if len(part) >= 2 && part[0] == '0' {
		base, digits = 8, part[1:]
	}
	if digits == "" {
		return 0, true
	}
	v, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			return strconv.Itoa(n)
		}
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// categorizeKey maps a state-object key to a sensitive
// category by whole word parts (camel/snake/kebab), so
// secretary/tokenizer/passwordless stay quiet while
// sessionId/access_token count. Only the category is
// ever recorded, never the key or its value.
func categorizeKey(key string) string {
	parts := keyParts(key)
	has := func(words ...string) bool {
		for _, p := range parts {
			for _, w := range words {
				if p == w {
					return true
				}
			}
		}
		return false
	}
	switch {
	case has("password", "passwd", "pwd"):
		return "password"
	case has("apikey") || hasAdjacent(parts, "api", "key"):
		return "api-key"
	case has("credential", "credentials"):
		return "credential"
	case has("token"):
		return "token"
	case has("secret"):
		return "secret"
	case has("session"):
		return "session"
	case has("csrf"):
		return "csrf"
	case has("authorization", "auth"):
		return "auth"
	case has("otp"):
		return "otp"
	}
	return ""
}

func hasAdjacent(parts []string, a, b string) bool {
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == a && parts[i+1] == b {
			return true
		}
	}
	return false
}

// keyParts splits a key on separators and camel humps,
// lower-cased, digit suffixes dropped (token2 -> token).
func keyParts(key string) []string {
	var parts []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			parts = append(parts, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	runes := []rune(key)
	for i, r := range runes {
		switch {
		case r == '_' || r == '-' || r == ' ' || r == '.':
			flush()
		case unicode.IsDigit(r):
			flush()
		case unicode.IsUpper(r) && len(cur) > 0 &&
			(unicode.IsLower(runes[i-1]) ||
				(i+1 < len(runes) && unicode.IsLower(runes[i+1]))):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
	}
	flush()
	return parts
}

// callArgs returns the argument text of a call whose
// opening parenthesis ends at start (lexed code:
// literals are placeholders, so nesting is all that
// matters); unterminated calls run to the end.
func callArgs(code string, start int) string {
	depth := 1
	var quote byte
	for i := start; i < len(code); i++ {
		c := code[i]
		if quote != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return code[start:i]
			}
		}
	}
	return code[start:]
}

// splitTopLevel splits an argument list on commas that
// are not nested (lexed code has no quoted commas).
func splitTopLevel(args string) []string {
	if strings.TrimSpace(args) == "" {
		return nil
	}
	parts := []string{}
	depth := 0
	var quote byte
	start := 0
	for i := 0; i < len(args); i++ {
		c := args[i]
		if quote != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, args[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, args[start:])
}

// stringLiteral is kept for direct-call coverage: a
// plain quoted literal, template interpolation dynamic.
func stringLiteral(raw string) (string, bool) {
	if len(raw) < 2 {
		return "", false
	}
	q := raw[0]
	if q != '\'' && q != '"' && q != '`' {
		return "", false
	}
	if raw[len(raw)-1] != q {
		return "", false
	}
	inner := raw[1 : len(raw)-1]
	if q == '`' && strings.Contains(inner, "${") {
		return "", false
	}
	return inner, true
}

// normalizeLabel folds an identity label for aggregation
// (review 2026-12-26).
func normalizeLabel(label string) string {
	return reviewLabel(label)
}

// normalizeMethod folds a method (review 2026-12-26).
func normalizeMethod(method string) string {
	return reviewMethod(method)
}

func templateOf(raw string) string {
	u, err := reviewParsePage(raw)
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
