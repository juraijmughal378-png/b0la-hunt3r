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
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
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
// top/parent (review 2026-12-29). Named frames
// (frames.child, window.frames.child, top.child) are
// the same access by name (lane CA 2026-12-30);
// namedFrameOK rejects known non-frame window
// properties spelled as a segment (window.location).
const frameQual = `(?:window|self|globalThis|top|parent|frames)` +
	`(?:\s*\[\s*[0-9]+\s*\]|\s*\.\s*[A-Za-z_$][\w$]*)*`

var (
	historyCallRe = regexp.MustCompile(
		`(?:\(\s*0\s*,\s*)?(?:\(\s*)?(?:\b(` + frameQual + `)(?:\s*\))?\s*\.\s*(?:\(\s*)?history(?:\s*\))?|\bhistory(?:\s*\))?)` +
			`\s*\.\s*(pushState|replaceState)\s*(?:\.\s*(call|apply)\s*)?(?:\(|\)\s*\()`)
	historyReflectRe = regexp.MustCompile(
		`Reflect\s*\.\s*apply\s*\(\s*(?:\(\s*)?(?:(` + frameQual + `)\s*\.\s*)?history\s*\.\s*(pushState|replaceState)\b`)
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
			`(?:(` + frameQual + `\s*\.\s*))?history\b`)
	historyDestructureRe = regexp.MustCompile(
		`\{[^{}]*\bhistory\s*:\s*([A-Za-z_$][\w$]*)\s*(?:=[^},]*)?(?:,[^}]*)?\}\s*=\s*(` + frameQual + `)(?:[^\w$]|$)`)
	methodAliasRe = regexp.MustCompile(
		`([A-Za-z_$][\w$]*)\s*=\s*(?:\(\s*)?(?:(` + frameQual + `\s*\.\s*))?history\s*\.\s*(pushState|replaceState)\b`)
	methodDestructureRe = regexp.MustCompile(
		`\{[^{}]*\b(pushState|replaceState)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*(?:=[^},]*)?(?:,[^}]*)?\}\s*=\s*(?:(` + frameQual + `\s*\.\s*))?history\b`)
	nestedMethodDestructureRe = regexp.MustCompile(
		`\{[^{}]*\bhistory\s*:\s*\{[^{}]*\b(pushState|replaceState)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*(?:=[^},]*)?(?:,[^}]*)?\}\s*(?:,[^}]*)?\}\s*=\s*(` + frameQual + `)(?:[^\w$]|$)`)
	chainAliasRe = regexp.MustCompile(
		`([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)(?:\s*\.\s*(pushState|replaceState|history)\b)?`)
	windowAliasRe = regexp.MustCompile(
		`(?:\b(?:const|let|var)\s+|\b)([A-Za-z_$][\w$]*)\s*=\s*(` + frameQual + `)`)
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
		scanCode(code, literals, page, add, 0, nil, false)
	}
}

// namedFrameOK rejects a frame qualifier whose named
// segment is a known non-frame window property
// (window.location.history is not a frame's history),
// while frames.child / top.child / window.frames.child
// pass (lane CA 2026-12-30).
func namedFrameOK(qual string) bool {
	qual = strings.Trim(strings.ReplaceAll(qual, " ", ""), ".")
	parts := strings.Split(qual, ".")
	for _, seg := range parts[1:] {
		if i := strings.Index(seg, "["); i >= 0 {
			seg = seg[:i]
		}
		switch seg {
		case "", "frames", "top", "parent", "self", "window":
		case "location", "document", "navigator", "console",
			"opener", "localStorage", "sessionStorage",
			"indexedDB", "crypto", "performance", "screen",
			"event", "name", "length", "closed", "origin",
			"history", "caches", "customElements", "visualViewport":
			return false
		}
	}
	return true
}

var (
	directBindRe = regexp.MustCompile(
		`(?:\b(` + frameQual + `)\s*\.\s*)?history\s*\.\s*(pushState|replaceState)(\s*\.\s*bind\s*\()`)
	evalSinkRe = regexp.MustCompile(
		`(?:\b(window|self|globalThis)\s*\.\s*(eval|Function|setTimeout|setInterval)|\(\s*(eval)\s*\)|\b(eval|Function|setTimeout|setInterval))\s*\(`)
	constDeclRe    = regexp.MustCompile(`\bconst\s+`)
	identStartRe   = regexp.MustCompile(`^[A-Za-z_$][\w$]*`)
	constExprRe    = regexp.MustCompile(`^\(?\s*(?:\x01[0-9]+\x02|[A-Za-z_$][\w$]*)(?:\s*\+\s*\(?\s*(?:\x01[0-9]+\x02|[A-Za-z_$][\w$]*)\s*\)?)*\s*\)?`)
	exprTokenRe    = regexp.MustCompile(`\x01([0-9]+)\x02|([A-Za-z_$][\w$]*)`)
	bindPartRe     = regexp.MustCompile(`^\s*\.\s*bind\s*\(`)
	bindImmRe      = regexp.MustCompile(`^\s*\)?\s*(?:\.\s*(call|apply)\s*)?\(`)
	bindAssignRe   = regexp.MustCompile(`(?:\b(?:const|let|var)\s+|\b)([A-Za-z_$][\w$]*)\s*=\s*\(?\s*$`)
	windowMethodRe = regexp.MustCompile(
		`([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*\.\s*history\s*\.\s*(pushState|replaceState)\b`)
)

// nameShadowed reports a local declaration/parameter of
// name, making a bare use ambiguous for this scan.
func nameShadowed(code, name string) bool {
	q := regexp.QuoteMeta(name)
	re := regexcache.MustCompile(`\b(?:const|let|var|function|class)\s+` + q + `\b` +
		`|\bcatch\s*\(\s*` + q + `\b|\([^)]*\b` + q + `\b[^)]*\)\s*=>|\b` + q + `\s*=>` +
		`|\bfunction\s*\*?\s*(?:[A-Za-z_$][\w$]*\s*)?\([^)]*\b` + q + `\b`)
	return re.MatchString(code)
}

// constStrings collects const declarations whose value is
// a string literal, a concatenation of literals, or a
// concatenation naming earlier const strings (lane CA
// 2026-12-30). resolve judges an expression at a
// position: literal/concat/const-name only, declaration
// must precede the position, a shadowed or reassigned
// name never resolves. visibleAt snapshots the consts a
// direct eval at pos would inherit.
func constStrings(code string, literals []string,
	inherited map[string]string) (func(string, int) (string, bool), func(int) map[string]string) {
	type constDef struct {
		name, value string
		end         int
	}
	var defs []constDef
	localNames := map[string]bool{}
	ambiguous := map[string]bool{}
	// Declarator walk, run twice: names first (so an
	// inherited name a local const shadows anywhere is
	// blocked), then values in source order.
	walk := func(record func(name string, expr string, exprAt, end int)) {
		for _, m := range constDeclRe.FindAllStringIndex(code, -1) {
			pos := m[1]
			for {
				for pos < len(code) && (code[pos] == ' ' || code[pos] == '\t') {
					pos++
				}
				name := identStartRe.FindString(code[pos:])
				if name == "" {
					break
				}
				pos += len(name)
				for pos < len(code) && (code[pos] == ' ' || code[pos] == '\t') {
					pos++
				}
				if pos >= len(code) || code[pos] != '=' ||
					pos+1 < len(code) && (code[pos+1] == '=' || code[pos+1] == '>') {
					break
				}
				pos++
				for pos < len(code) && (code[pos] == ' ' || code[pos] == '\t') {
					pos++
				}
				exprAt := pos
				expr := constExprRe.FindString(code[pos:])
				end := pos + len(expr)
				rest := strings.TrimLeft(code[end:], " \t")
				if expr == "" || rest != "" &&
					!strings.ContainsRune(",;)]}\n\r", rune(rest[0])) {
					// Non-string RHS: skip to the next
					// top-level comma/semicolon.
					depth := 0
					end = pos
					for end < len(code) {
						switch code[end] {
						case '(', '[', '{':
							depth++
						case ')', ']', '}':
							if depth == 0 {
								goto skipped
							}
							depth--
						case ',', ';':
							if depth == 0 {
								goto skipped
							}
						case '\n':
							if depth == 0 {
								goto skipped
							}
						}
						end++
					}
				skipped:
					record(name, "", exprAt, end)
				} else {
					record(name, expr, exprAt, end)
				}
				pos = end
				for pos < len(code) && (code[pos] == ' ' || code[pos] == '\t') {
					pos++
				}
				if pos < len(code) && code[pos] == ',' {
					pos++
					continue
				}
				break
			}
		}
	}
	walk(func(name, expr string, exprAt, end int) { localNames[name] = true })
	for name := range localNames {
		// A let/var/function/parameter of the same name
		// anywhere makes resolution ambiguous. (The
		// const declaration itself is not a shadow.)
		q := regexp.QuoteMeta(name)
		re := regexcache.MustCompile(`\b(?:let|var|function|class)\s+` + q + `\b` +
			`|\bcatch\s*\(\s*` + q + `\b|\([^)]*\b` + q + `\b[^)]*\)\s*=>|\b` + q + `\s*=>` +
			`|\bfunction\s*\*?\s*(?:[A-Za-z_$][\w$]*\s*)?\([^)]*\b` + q + `\b`)
		if re.MatchString(code) {
			ambiguous[name] = true
		}
	}
	var resolveName func(name string, pos int) (string, bool)
	resolveExpr := func(expr string, pos int) (string, bool) {
		rest := exprTokenRe.ReplaceAllString(expr, "\x03")
		rest = strings.Map(func(r rune) rune {
			if r == '+' || r == '(' || r == ')' || unicode.IsSpace(r) {
				return -1
			}
			return r
		}, rest)
		tokens := exprTokenRe.FindAllStringSubmatch(expr, -1)
		if rest != strings.Repeat("\x03", len(tokens)) || len(tokens) == 0 {
			return "", false
		}
		var b strings.Builder
		for _, tok := range tokens {
			if tok[1] != "" {
				v := literalValue(literals, tok[1])
				if strings.HasSuffix(v, "\x00") {
					return "", false
				}
				b.WriteString(v)
				continue
			}
			v, ok := resolveName(tok[2], pos)
			if !ok {
				return "", false
			}
			b.WriteString(v)
		}
		return b.String(), true
	}
	resolveName = func(name string, pos int) (string, bool) {
		if ambiguous[name] {
			return "", false
		}
		var found *constDef
		for i := range defs {
			if defs[i].name == name && defs[i].end <= pos {
				found = &defs[i]
			}
		}
		if found == nil {
			if !localNames[name] {
				if v, ok := inherited[name]; ok {
					return v, true
				}
			}
			return "", false
		}
		killRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
			`\s*(?:\+\+|--|\+=|-=|\*=|/=|%=|&&=|\|\|=|\?\?=|=(?:[^=>]|$))`)
		if killRe.MatchString(code[found.end:pos]) {
			return "", false
		}
		return found.value, true
	}
	walk(func(name, expr string, exprAt, end int) {
		if expr == "" || ambiguous[name] {
			return
		}
		for _, d := range defs {
			if d.name == name {
				ambiguous[name] = true // second scope/redeclare
				return
			}
		}
		if v, ok := resolveExpr(expr, exprAt); ok {
			defs = append(defs, constDef{name, v, end})
		}
	})
	visibleAt := func(pos int) map[string]string {
		out := map[string]string{}
		for name, v := range inherited {
			if !localNames[name] && !ambiguous[name] {
				out[name] = v
			}
		}
		for _, d := range defs {
			if d.end <= pos && !ambiguous[d.name] {
				out[d.name] = d.value
			}
		}
		return out
	}
	return resolveExpr, visibleAt
}

func scanCode(code string, literals []string, page *url.URL,
	add func(verdict string, loud bool, shape string),
	depth int, inherited map[string]string, inheritedShadow bool) {
	resolve, visibleAt := constStrings(code, literals, inherited)
	shadowed := inheritedShadow || shadowRe.MatchString(code)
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
			case "window", "self", "globalThis", "top", "parent", "frames":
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
		preset []argVal
	}
	var calls []call
	for _, m := range historyCallRe.FindAllStringSubmatchIndex(code, -1) {
		if code[m[0]] != '(' && precededByMember(code, m[0]) {
			continue
		}
		if shadowed && m[2] < 0 {
			continue
		}
		if m[2] >= 0 && !namedFrameOK(code[m[2]:m[3]]) {
			continue
		}
		mode := ""
		if m[6] >= 0 {
			mode = code[m[6]:m[7]]
		}
		calls = append(calls, call{start: m[0], method: code[m[4]:m[5]], argsAt: m[1], mode: mode})
	}
	for _, m := range historyReflectRe.FindAllStringSubmatchIndex(code, -1) {
		if precededByMember(code, m[0]) || shadowed && m[2] < 0 {
			continue
		}
		if m[2] >= 0 && !namedFrameOK(code[m[2]:m[3]]) {
			continue
		}
		argsAt := m[0] + strings.Index(code[m[0]:m[1]], "(") + 1
		calls = append(calls, call{start: m[0], method: code[m[4]:m[5]], argsAt: argsAt, mode: "reflect"})
	}
	// Aliases: const h = history; h.pushState(...) and
	// extracted methods: const p = history.pushState; p(...)
	// — only between declaration and any rebinding. A
	// bound method carries its preset arguments (lane CA).
	type aliasDef struct {
		name, method string // method "" = history, "window" = a frame window
		defEnd       int
		preset       []argVal
	}
	var defs []aliasDef
	seenDef := map[string]bool{}
	addDef := func(name, method string, defEnd int, preset []argVal) bool {
		var pb strings.Builder
		for _, a := range preset {
			pb.WriteString(a.text)
			pb.WriteByte(0)
		}
		key := name + "\x00" + method + "\x00" + strconv.Itoa(defEnd) + "\x00" + pb.String()
		if name == "" || seenDef[key] {
			return false
		}
		seenDef[key] = true
		defs = append(defs, aliasDef{name, method, defEnd, preset})
		return true
	}
	restEnd := func(rest string) bool {
		rest = strings.TrimSpace(rest)
		return rest == "" || strings.HasPrefix(rest, ";") ||
			strings.HasPrefix(rest, ",") || strings.HasPrefix(rest, ")") ||
			strings.HasPrefix(rest, "]") || strings.HasPrefix(rest, "}")
	}
	liveEnd := func(d aliasDef) int {
		killRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(d.name) +
			`\s*(?:\+\+|--|\+=|-=|\*=|/=|%=|&&=|\|\|=|\?\?=|=(?:[^=>]|$))` +
			`|(?:\+\+|--)\s*` + regexp.QuoteMeta(d.name) + `\b`)
		if loc := killRe.FindStringIndex(code[d.defEnd:]); loc != nil {
			return d.defEnd + loc[0]
		}
		return len(code)
	}
	for _, am := range aliasRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[am[2]:am[3]]
		if gluedBefore(code, am[2]) || name == "history" || shadowed && am[4] < 0 {
			continue
		}
		if am[4] >= 0 && !namedFrameOK(code[am[4]:am[5]]) {
			continue
		}
		if rest := strings.TrimSpace(code[am[1]:]); strings.HasPrefix(rest, ".") ||
			strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, "[") {
			continue
		}
		addDef(name, "", am[1], nil)
	}
	for _, am := range historyDestructureRe.FindAllStringIndex(code, -1) {
		m := historyDestructureRe.FindStringSubmatch(code[am[0]:am[1]])
		if namedFrameOK(m[2]) {
			addDef(m[1], "", am[1], nil)
		}
	}
	for _, am := range methodAliasRe.FindAllStringSubmatchIndex(code, -1) {
		if !gluedBefore(code, am[0]) && restEnd(code[am[1]:]) &&
			!(shadowed && am[4] < 0) &&
			(am[4] < 0 || namedFrameOK(code[am[4]:am[5]])) {
			addDef(code[am[2]:am[3]], code[am[6]:am[7]], am[1], nil)
		}
	}
	for _, am := range methodDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if shadowed && am[6] < 0 {
			continue
		}
		if am[6] >= 0 && !namedFrameOK(code[am[6]:am[7]]) {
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
		addDef(alias, code[am[2]:am[3]], am[1], nil)
	}
	for _, am := range nestedMethodDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if am[6] >= 0 && !namedFrameOK(code[am[6]:am[7]]) {
			continue
		}
		alias := code[am[2]:am[3]]
		if am[4] >= 0 {
			alias = code[am[4]:am[5]]
		}
		addDef(alias, code[am[2]:am[3]], am[1], nil)
	}
	for _, am := range windowAliasRe.FindAllStringSubmatchIndex(code, -1) {
		if gluedBefore(code, am[2]) {
			continue
		}
		rhs := code[am[4]:am[5]]
		if !namedFrameOK(rhs) ||
			strings.HasSuffix(strings.ReplaceAll(rhs, " ", ""), ".history") {
			continue
		}
		if rest := strings.TrimSpace(code[am[1]:]); strings.HasPrefix(rest, ".") ||
			strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, "[") {
			continue
		}
		addDef(code[am[2]:am[3]], "window", am[1], nil)
	}
	// Bind expressions (lane CA): method.bind(thisArg,
	// preset...) either invoked at once or assigned to a
	// name whose calls then carry the preset arguments.
	// Chained binds accumulate presets.
	seenBindCall := map[string]bool{}
	handleBind := func(start int, method string, basePreset []argVal, methodEnd int) bool {
		preset := append([]argVal{}, basePreset...)
		pos, bound := methodEnd, false
		for {
			loc := bindPartRe.FindStringIndex(code[pos:])
			if loc == nil {
				break
			}
			inner, end := callArgsEnd(code, pos+loc[1])
			if args := splitTopLevel(inner); len(args) > 0 {
				preset = append(preset, wrapArgs(args[1:], start)...)
			}
			pos, bound = end, true
		}
		if !bound {
			return false
		}
		if loc := bindImmRe.FindStringSubmatchIndex(code[pos:]); loc != nil {
			mode := ""
			if loc[2] >= 0 {
				mode = code[pos+loc[2] : pos+loc[3]]
			}
			argsAt := pos + loc[1]
			key := strconv.Itoa(start) + "\x00" + strconv.Itoa(argsAt) + "\x00" + method
			if seenBindCall[key] {
				return false
			}
			seenBindCall[key] = true
			calls = append(calls, call{start: start, method: method,
				argsAt: argsAt, mode: mode, preset: preset})
			return true
		}
		prefix := code[:start]
		loc := bindAssignRe.FindStringSubmatchIndex(prefix)
		if loc == nil {
			return false
		}
		name := prefix[loc[2]:loc[3]]
		if name == "history" || loc[2] > 0 && prefix[loc[2]-1] == '.' {
			return false
		}
		return addDef(name, method, pos, preset)
	}
	discoverBinds := func() bool {
		changed := false
		for _, m := range directBindRe.FindAllStringSubmatchIndex(code, -1) {
			if precededByMember(code, m[0]) || shadowed && m[2] < 0 {
				continue
			}
			if m[2] >= 0 && !namedFrameOK(code[m[2]:m[3]]) {
				continue
			}
			changed = handleBind(m[0], code[m[4]:m[5]], nil, m[6]) || changed
		}
		for i := 0; i < len(defs); i++ {
			d := defs[i]
			end := liveEnd(d)
			var re *regexp.Regexp
			switch d.method {
			case "":
				re = regexcache.MustCompile(`\b` + regexp.QuoteMeta(d.name) +
					`\s*\.\s*(pushState|replaceState)(\s*\.\s*bind\s*\()`)
			case "window":
				re = regexcache.MustCompile(`\b` + regexp.QuoteMeta(d.name) +
					`\s*\.\s*history\s*\.\s*(pushState|replaceState)(\s*\.\s*bind\s*\()`)
			default:
				re = regexcache.MustCompile(`\b` + regexp.QuoteMeta(d.name) +
					`(\s*\.\s*bind\s*\()`)
			}
			for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
				if m[0] < d.defEnd || m[0] >= end || precededByMember(code, m[0]) {
					continue
				}
				if d.method == "" || d.method == "window" {
					changed = handleBind(m[0], code[m[2]:m[3]], nil, m[4]) || changed
				} else {
					changed = handleBind(m[0], d.method, d.preset, m[2]) || changed
				}
			}
		}
		return changed
	}
	// Alias chains, methods taken off an alias, and bind
	// definitions feed each other until stable:
	// const h2 = h; const p = h.pushState; const q = p;
	// const r = w.history.pushState; const s = p.bind(...).
	for changed := true; changed; {
		changed = false
		for _, am := range chainAliasRe.FindAllStringSubmatchIndex(code, -1) {
			if gluedBefore(code, am[0]) || !restEnd(code[am[1]:]) {
				continue
			}
			name, rhs := code[am[2]:am[3]], code[am[4]:am[5]]
			for _, d := range defs {
				if d.name != rhs || d.defEnd > am[0] || am[0] >= liveEnd(d) {
					continue
				}
				switch {
				case am[6] >= 0 && code[am[6]:am[7]] == "history" && d.method == "window":
					changed = addDef(name, "", am[1], nil) || changed
				case am[6] >= 0 && code[am[6]:am[7]] != "history" && d.method == "":
					changed = addDef(name, code[am[6]:am[7]], am[1], nil) || changed
				case am[6] < 0:
					changed = addDef(name, d.method, am[1], d.preset) || changed
				}
			}
		}
		for _, am := range windowMethodRe.FindAllStringSubmatchIndex(code, -1) {
			if gluedBefore(code, am[0]) || !restEnd(code[am[1]:]) {
				continue
			}
			name, rhs := code[am[2]:am[3]], code[am[4]:am[5]]
			for _, d := range defs {
				if d.name == rhs && d.method == "window" &&
					d.defEnd <= am[0] && am[0] < liveEnd(d) {
					changed = addDef(name, code[am[6]:am[7]], am[1], nil) || changed
				}
			}
		}
		changed = discoverBinds() || changed
	}
	for _, d := range defs {
		end := liveEnd(d)
		live := func(pos int) bool {
			return pos >= d.defEnd && pos < end && !precededByMember(code, pos)
		}
		if d.method == "" || d.method == "window" {
			var useRe *regexp.Regexp
			if d.method == "window" {
				// Named child frames off a window alias:
				// f.child.history.pushState(...).
				useRe = regexcache.MustCompile(`\b` + regexp.QuoteMeta(d.name) +
					`((?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\.\s*history\s*\.\s*(pushState|replaceState)\s*(?:\.\s*(call|apply)\s*)?\(`)
			} else {
				useRe = regexcache.MustCompile(`\b` + regexp.QuoteMeta(d.name) +
					`()\s*\.\s*(pushState|replaceState)\s*(?:\.\s*(call|apply)\s*)?\(`)
			}
			for _, m := range useRe.FindAllStringSubmatchIndex(code, -1) {
				if !live(m[0]) || !namedFrameOK("window"+code[m[2]:m[3]]) {
					continue
				}
				mode := ""
				if m[6] >= 0 {
					mode = code[m[6]:m[7]]
				}
				calls = append(calls, call{start: m[0], method: code[m[4]:m[5]], argsAt: m[1], mode: mode})
			}
			continue
		}
		useRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(d.name) +
			`(?:\s*\.\s*(call|apply)\s*)?\s*\(`)
		for _, m := range useRe.FindAllStringSubmatchIndex(code, -1) {
			if live(m[0]) {
				mode := ""
				if m[2] >= 0 {
					mode = code[m[2]:m[3]]
				}
				calls = append(calls, call{start: m[0], method: d.method,
					argsAt: m[1], mode: mode, preset: d.preset})
			}
		}
		reflectRe := regexcache.MustCompile(
			`Reflect\s*\.\s*apply\s*\(\s*` + regexp.QuoteMeta(d.name) + `\b`)
		for _, m := range reflectRe.FindAllStringIndex(code, -1) {
			if live(m[0]) {
				argsAt := m[0] + strings.Index(code[m[0]:m[1]], "(") + 1
				calls = append(calls, call{start: m[0], method: d.method,
					argsAt: argsAt, mode: "reflect", preset: d.preset})
			}
		}
	}
	sort.Slice(calls, func(i, j int) bool { return calls[i].start < calls[j].start })
	for _, c := range calls {
		args := wrapArgs(splitTopLevel(callArgs(code, c.argsAt)), c.start)
		switch c.mode {
		case "call":
			if len(args) > 0 {
				args = args[1:]
			}
		case "apply":
			// fn.apply(thisArg, [args]): the effective
			// arguments ride in the second argument.
			if len(args) >= 2 {
				args = argListOf(args[1])
			} else {
				args = nil
			}
		case "reflect":
			// Reflect.apply(fn, thisArg, [args]): the
			// effective arguments ride in the third.
			if len(args) >= 3 {
				args = argListOf(args[2])
			} else {
				args = nil
			}
		}
		args = expandSpreadArgs(args)
		if len(c.preset) > 0 {
			args = append(expandSpreadArgs(
				append([]argVal{}, c.preset...)), args...)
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
			for _, km := range stateKeyRe.FindAllStringSubmatch(args[0].text, -1) {
				switch {
				case km[1] != "":
					note(literalValue(literals, km[1]))
				case km[2] != "":
					note(literalValue(literals, km[2]))
				default:
					note(km[3])
				}
			}
			for _, km := range shorthandKeyRe.FindAllStringSubmatch(args[0].text, -1) {
				note(km[1])
			}
		}
		verdict, loud, suffix := classifyCallLexed(args, literals, page, resolve)
		add(verdict, loud, c.method+":"+suffix)
	}
	// Eval rescan (lane CA): a string literal / const
	// string handed to eval, Function or a string timer
	// is code a browser runs, so rescan it as code.
	// Depth-bounded; a shadowed sink name never rescans;
	// only a direct eval inherits consts/history shadow.
	if depth >= 3 {
		return
	}
	for _, m := range evalSinkRe.FindAllStringSubmatchIndex(code, -1) {
		if precededByMember(code, m[0]) {
			continue
		}
		sink := ""
		for _, gi := range []int{4, 6, 8} {
			if m[gi] >= 0 {
				sink = code[m[gi]:m[gi+1]]
			}
		}
		qualified := m[2] >= 0
		direct := m[8] >= 0
		if !qualified && nameShadowed(code, sink) {
			continue
		}
		inner, end := callArgsEnd(code, m[1])
		args := expandSpreadArgs(wrapArgs(splitTopLevel(inner), m[0]))
		if len(args) == 0 {
			continue
		}
		arg := args[0]
		if sink == "Function" {
			arg = args[len(args)-1]
			// A created function runs only if invoked:
			// immediate call, or assigned then called.
			invoked := bindImmRe.MatchString(code[end:])
			if !invoked {
				if loc := bindAssignRe.FindStringSubmatchIndex(code[:m[0]]); loc != nil {
					name := code[:m[0]][loc[2]:loc[3]]
					invoked = regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
						`\s*\(`).MatchString(code[end:])
				}
			}
			if !invoked {
				continue
			}
		}
		src, ok := resolve(strings.TrimSpace(arg.text), arg.pos)
		if !ok || len(src) > maxBodyScan {
			continue
		}
		lower := strings.ToLower(src)
		if !(strings.Contains(lower, "push") ||
			strings.Contains(lower, "replace") ||
			strings.Contains(lower, `\u`)) {
			continue
		}
		innerCode, innerLiterals := lexJS(src)
		innerCode = reviewCNormalize(innerCode, innerLiterals)
		var inherit map[string]string
		inheritShadow := false
		if sink == "eval" && direct {
			inherit = visibleAt(m[0])
			inheritShadow = shadowed
		}
		scanCode(innerCode, innerLiterals, page, add, depth+1,
			inherit, inheritShadow)
	}
}

// argVal is one effective argument with the position it
// was written at, so a const-string URL resolves only
// when its declaration precedes that position (a bind
// preset is judged at the bind, not the later call).
type argVal struct {
	text string
	pos  int
}

// dynamicArg stands in for an argument whose value this
// scan cannot see (a non-literal argument list or spread):
// it classifies dynamic, never no-url and never loud.
const dynamicArg = "__dynamic__"

// argListOf resolves an apply argument list: an array
// literal yields its elements, null/undefined yields no
// arguments, and anything else is one dynamic list.
func argListOf(raw argVal) []argVal {
	trimmed := strings.TrimSpace(raw.text)
	if trimmed == "null" || trimmed == "undefined" {
		return nil
	}
	if inner, ok := arrayLiteralInner(trimmed); ok {
		return wrapArgs(splitTopLevel(inner), raw.pos)
	}
	return []argVal{{dynamicArg, raw.pos}, {dynamicArg, raw.pos},
		{dynamicArg, raw.pos}}
}

func wrapArgs(texts []string, pos int) []argVal {
	out := make([]argVal, len(texts))
	for i, t := range texts {
		out[i] = argVal{t, pos}
	}
	return out
}

// expandSpreadArgs expands spread array literals in
// place (...[a, b] is a, b); a spread of anything else
// stands in as dynamic arguments, since its length and
// values are unseen.
func expandSpreadArgs(args []argVal) []argVal {
	out := make([]argVal, 0, len(args))
	for _, arg := range args {
		trimmed := strings.TrimSpace(arg.text)
		if !strings.HasPrefix(trimmed, "...") {
			out = append(out, arg)
			continue
		}
		if inner, ok := arrayLiteralInner(
			strings.TrimSpace(trimmed[3:])); ok {
			out = append(out, expandSpreadArgs(
				wrapArgs(splitTopLevel(inner), arg.pos))...)
			continue
		}
		out = append(out, argVal{dynamicArg, arg.pos},
			argVal{dynamicArg, arg.pos}, argVal{dynamicArg, arg.pos})
	}
	return out
}

// arrayLiteralInner returns the element text of raw when
// raw is exactly one array literal (the opening bracket
// closes at the last byte, so [a][0] and [a].concat(b)
// are not literals).
func arrayLiteralInner(raw string) (string, bool) {
	if len(raw) < 2 || raw[0] != '[' || raw[len(raw)-1] != ']' {
		return "", false
	}
	depth := 0
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '[', '{', '(':
			depth++
		case ']', '}', ')':
			depth--
			if depth == 0 && i != len(raw)-1 {
				return "", false
			}
			if depth < 0 {
				return "", false
			}
		}
	}
	if depth != 0 {
		return "", false
	}
	return raw[1 : len(raw)-1], true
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
func classifyCallLexed(args []argVal, literals []string, page *url.URL,
	resolve func(expr string, pos int) (string, bool)) (string, bool, string) {
	if len(args) < 3 {
		return VerdictNoURL, false, "no-url"
	}
	raw := strings.TrimSpace(args[2].text)
	if raw == "null" || raw == "undefined" {
		return VerdictNoURL, false, "no-url"
	}
	literal, ok := resolve(raw, args[2].pos)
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
	inner, _ := callArgsEnd(code, start)
	return inner
}

// callArgsEnd is callArgs plus the index just past the
// closing parenthesis (len(code) when unterminated).
func callArgsEnd(code string, start int) (string, int) {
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
				return code[start:i], i + 1
			}
		}
	}
	return code[start:], len(code)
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
