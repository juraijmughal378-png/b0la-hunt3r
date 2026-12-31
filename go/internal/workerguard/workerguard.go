// Package workerguard inventories dedicated and shared
// Web Worker construction shapes in recorded HTML/JS:
// which script a page hands to new Worker(...) or
// new SharedWorker(...). Service workers are left to the
// serviceworker module.
//
// Why it matters: a worker runs script with the page's
// origin privileges, off the main thread and largely out
// of sight. An http script URL means that code travels a
// network-writable channel; a cross-origin script is
// refused by browsers (workers must be same-origin), so
// its presence signals a broken or hijacked construction
// path. blob:/data: workers are built from inline code
// assembled at runtime — a shape worth inventorying
// because the executed code never appears as a fetchable
// file a reviewer can pin.
//
// Verdicts:
//   - workerguard_http_script (loud): worker script over
//     http on a non-loopback host.
//   - workerguard_cross_origin_script (loud): worker
//     script resolving to a different host than the page.
//   - workerguard_inline_script (quiet): blob: or data:
//     worker, including URL.createObjectURL(...) — code
//     assembled inline at runtime.
//   - workerguard_same_origin_script (quiet): same-host
//     https (or loopback http) script — the ordinary
//     shape.
//
// Worker-kind and origin-category shapes are recorded;
// script URLs, hosts and inline code never are. Only
// literal string arguments (including a literal new URL(...)
// argument and createObjectURL calls) are inventoried — a
// variable argument's value is unknowable offline and is
// skipped, never guessed. Only executable JS is scanned:
// script elements with a JS type and no src, inline event
// handlers, javascript: URLs and srcdoc documents (see
// htmlscan.go); worker text in prose, templates, raw-text
// elements, comments or string literals never counts.
// Signals, not findings: construction may be guarded by
// runtime checks the recording does not show.
package workerguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
)

const (
	VerdictHTTPScript        = "workerguard_http_script"
	VerdictCrossOriginScript = "workerguard_cross_origin_script"
	VerdictInlineScript      = "workerguard_inline_script"
	VerdictSameOriginScript  = "workerguard_same_origin_script"
)

// maxBodyScan bounds the HTML/JS scanned per response.
const maxBodyScan = 256 * 1024

// Worker identifiers are case-sensitive in JavaScript, so
// the constructor parser is too: new worker(...) is some
// other constructor, not a Web Worker. The constructor may
// be bare, on a global object in dot, bracket (including
// literal-concat bracket) or optional-chain notation,
// parenthesised, or a tracked alias of one of those
// (const W = Worker; new W(...)); a locally declared
// Worker/window/... shadows the global and is quiet.
var globalObjects = map[string]bool{
	"window": true, "self": true, "globalThis": true,
	"top": true, "parent": true,
}

// Entry is one aggregated workerguard signal. Shapes
// carries "worker:http"/"sharedworker:blob" style shapes
// only — never script URLs, hosts or inline code.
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
	// One line, whatever the recorded labels carried.
	e.Hits = reviewClampNonNeg(e.Hits)
	e.Statuses = reviewCleanStatuses(e.Statuses)
	ids := strings.Join(reviewDedupeLabels(e.Identities), ", ")
	shapes := strings.Join(reviewShapes(e.Shapes,
		"worker:http", "worker:cross-origin", "worker:blob", "worker:data", "worker:same-origin",
		"sharedworker:http", "sharedworker:cross-origin", "sharedworker:blob", "sharedworker:data", "sharedworker:same-origin"), ", ")
	method, template := reviewMethod(e.Method), reviewScrubTemplate(e.Template)
	switch e.Verdict {
	case VerdictHTTPScript:
		return fmt.Sprintf("%s %s constructs a Web Worker (%s) from an http script URL — worker code over a network-writable channel; %d hit(s), identities %s, statuses %v — signal only: confirm the construction is intended; fix if confirmed: serve and construct the worker over https same-origin",
			method, template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginScript:
		return fmt.Sprintf("%s %s constructs a Web Worker (%s) from a cross-origin script URL — browsers refuse cross-origin workers, so this signals a broken or hijacked construction path; %d hit(s), identities %s, statuses %v — signal only: confirm the script origin is intended; fix if confirmed: host the worker same-origin over https",
			method, template, shapes, e.Hits, ids, e.Statuses)
	case VerdictInlineScript:
		return fmt.Sprintf("%s %s constructs a Web Worker (%s) from inline blob:/data: code assembled at runtime — the executed code is not a fetchable file; %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameOriginScript:
		return fmt.Sprintf("%s %s constructs a same-origin Web Worker (%s); %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s workerguard shape could not be judged from the recording; %d hit(s), identities %s, statuses %v",
			method, template, e.Hits, ids, e.Statuses)
	}
}

// oneLine strips control characters so a recorded label
// or path segment cannot inject extra Detail lines.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// normalizeLabel folds an identity label to its first
// field with control/bidi characters stripped, so padding
// variants aggregate and an empty label is not listed.
func normalizeLabel(label string) string { return reviewLabel(label) }

// normalizeMethod folds a method to its first field,
// upper-cased, so padding variants aggregate.
func normalizeMethod(method string) string { return reviewMethod(method) }

// Analyze inventories Web Worker construction shapes in
// served HTML/JS responses, loud first, then method,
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
		method := normalizeMethod(ex.Method)
		origin := ""
		if parsed, err := url.Parse(decodeAuthorityHost(ex.URL)); err == nil {
			origin = reviewOrigin(parsed)
		}
		key := strings.Join([]string{origin, method, template, verdict}, "\x00")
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

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !mayContainWorker(body) {
			continue // keyword prefilter: no spelling possible
		}
		page, err := url.Parse(decodeAuthorityHost(ex.URL))
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		for _, snippet := range snippetsFor(ex, body) {
			scan(snippet, page, func(verdict string, loud bool, shape string) {
				add(ex, template, verdict, loud, shape)
			})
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

// mayContainWorker is the keyword prefilter run before
// any HTML extraction or lexing: every Worker spelling
// (bare, qualified, bracket/concat-bracket, unicode-escaped,
// alias assignment, entity/percent-encoded in markup)
// carries one of these fragments.
func mayContainWorker(body string) bool {
	return strings.Contains(body, "orker") ||
		strings.Contains(body, "Work") ||
		strings.Contains(body, `\u`) ||
		strings.Contains(body, `["`) ||
		strings.Contains(body, "['") ||
		strings.Contains(body, "[`") ||
		// Review 2026-12-29c: string-eval / Reflect.get /
		// named-frame spellings may assemble the
		// constructor name from concatenated pieces.
		strings.Contains(body, "Reflect") ||
		strings.Contains(body, "eval") ||
		strings.Contains(body, "Function") ||
		strings.Contains(body, "setTimeout") ||
		strings.Contains(body, "setInterval") ||
		strings.Contains(body, "frames")
}

// scanState is the alias/shadow state at one point in a
// snippet: tracked constructor aliases by name (kind, or
// "" once reassigned to something else) and global-object
// names reassigned away from the global.
type scanState struct {
	aliases map[string]string
	// globals tracks alias chains through the global
	// object itself (const a = window; const b = a;
	// new b.Worker(...), review 2026-12-29b).
	globals    map[string]bool
	badGlobals map[string]bool
	shadowed   map[string]bool
}

// scan inventories one executable JS snippet. add records
// one hit.
func scan(rawBody string, page *url.URL,
	add func(verdict string, loud bool, shape string)) {
	// Review 2026-12-29c rewrite first: a Worker assembled
	// by Reflect.get/eval string concatenation may carry
	// no worker needle until it is canonicalised.
	rawBody = rewrite20261229c(rawBody)
	if !mayContainWorker(rawBody) {
		return
	}
	body, spans := codeViewSpans(rawBody)
	shadowed := shadowedNames(body, spans)
	state := &scanState{
		aliases: map[string]string{},
		globals: map[string]bool{},
		// A locally declared Reflect starts bad; an
		// assignment from a global Reflect expression
		// (const Reflect = window.Reflect) restores it,
		// mirroring tracked Worker aliases.
		badGlobals: map[string]bool{"Reflect": shadowed["Reflect"]},
		shadowed:   shadowed,
	}
	events := aliasEvents(body, spans)
	// Construction sites and alias events in source order,
	// so a use before its alias assignment, or after the
	// alias is reassigned, does not count.
	ei := 0
	for i := 0; i < len(body); {
		// Construction sites: new Worker(…) and
		// Reflect.construct(Worker, […]) (review
		// 2026-12-28d), whichever comes first.
		jNew := strings.Index(body[i:], "new")
		jRef := strings.Index(body[i:], "Reflect")
		if jNew < 0 && jRef < 0 {
			break
		}
		isReflect := jRef >= 0 && (jNew < 0 || jRef < jNew)
		at, keyword := i+jNew, "new"
		if isReflect {
			at, keyword = i+jRef, "Reflect"
		}
		i = at + len(keyword)
		for ei < len(events) && events[ei].at < at {
			applyAliasEvent(body, state, events[ei])
			ei++
		}
		if inSpans(spans, at) {
			continue
		}
		// A Reflect head may be bare, qualified through a
		// global object (window.Reflect) or parenthesised
		// ((Reflect)); a shadowed/reassigned Reflect or a
		// non-global qualifier is some other object. The
		// head check also reports how many grouping
		// parentheses close after Reflect before
		// .construct.
		headParens := 0
		if isReflect {
			parens, headOK := reflectHeadParens(body, at, state)
			if !headOK {
				continue
			}
			headParens = parens
		} else if precededByMember(body, at) {
			continue
		}
		if i < len(body) && isIdentByte(body[i]) {
			continue // newWorker / Reflect2 and friends
		}
		var kind string
		var argPos int
		var ok bool
		if isReflect {
			kind, argPos, ok = parseReflectConstruction(body, i, state, headParens)
		} else {
			kind, argPos, ok = parseConstruction(body, i, state)
		}
		if !ok {
			continue
		}
		script, base, blob, ok := parseWorkerArg(body, argPos, state)
		if !ok {
			continue // variable/dynamic argument: never guessed
		}
		if blob {
			add(VerdictInlineScript, false, kind+":blob")
			continue
		}
		script = strings.Trim(script, " \x00\x01\x02\x03\x04\x05\x06\x07\x08"+
			"\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19"+
			"\x1a\x1b\x1c\x1d\x1e\x1f")
		script = perfReplacer1.
			Replace(script)
		if script == "" {
			continue
		}
		lower := strings.ToLower(script)
		switch {
		case strings.HasPrefix(lower, "blob:"):
			add(VerdictInlineScript, false, kind+":blob")
			continue
		case strings.HasPrefix(lower, "data:"):
			add(VerdictInlineScript, false, kind+":data")
			continue
		}
		resolved, cross, ok := classify(page, script, base)
		if !ok {
			continue // non-http(s) script: not inventoried
		}
		plainHTTP := strings.EqualFold(resolved.Scheme, "http") &&
			!isLoopback(resolved.Hostname())
		category := "same-origin"
		if cross {
			category = "cross-origin"
		}
		if plainHTTP {
			category = "http"
		}
		shape := kind + ":" + category
		loud := false
		if plainHTTP {
			add(VerdictHTTPScript, true, shape)
			loud = true
		}
		if cross {
			add(VerdictCrossOriginScript, true, shape)
			loud = true
		}
		if !loud {
			add(VerdictSameOriginScript, false, shape)
		}
	}
}

// skipSpace returns the first non-whitespace index at/after i.
func skipSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' ||
		s[i] == '\r' || s[i] == '\f' || s[i] == '\v') {
		i++
	}
	return i
}

// readIdent reads an identifier at i, or "" if none.
func readIdent(s string, i int) (string, int) {
	if i >= len(s) || !(isIdentByte(s[i]) && !(s[i] >= '0' && s[i] <= '9') ||
		s[i] >= 0x80) {
		return "", i
	}
	j := i + 1
	for j < len(s) && (isIdentByte(s[j]) || s[j] >= 0x80) {
		j++
	}
	return s[i:j], j
}

// parseMemberName reads .name, ?.name, ["name"], [`name`]
// or a literal-concat bracket (["Work"+"er"]) at i.
func parseMemberName(s string, i int) (string, int, bool) {
	i = skipSpace(s, i)
	if i+1 < len(s) && s[i] == '?' && s[i+1] == '.' &&
		!(i+2 < len(s) && s[i+2] >= '0' && s[i+2] <= '9') {
		i += 2
		i = skipSpace(s, i)
		if i < len(s) && s[i] == '[' {
			return parseBracketName(s, i)
		}
		name, end := readIdent(s, i)
		return name, end, name != ""
	}
	if i < len(s) && s[i] == '.' {
		name, end := readIdent(s, skipSpace(s, i+1))
		return name, end, name != ""
	}
	if i < len(s) && s[i] == '[' {
		return parseBracketName(s, i)
	}
	return "", i, false
}

func parseBracketName(s string, i int) (string, int, bool) {
	value, end, ok := parseLiteralConcat(s, i+1)
	if !ok {
		return "", i, false
	}
	end = skipSpace(s, end)
	if end >= len(s) || s[end] != ']' {
		return "", i, false
	}
	return value, end + 1, true
}

// parseCtorExpr reads a Worker/SharedWorker constructor
// expression at i: bare, global-qualified, parenthesised
// or a tracked alias. Returns the kind and the index just
// past the expression.
func parseCtorExpr(s string, i int, state *scanState) (string, int, bool) {
	i = skipSpace(s, i)
	parens := 0
	for i < len(s) && s[i] == '(' {
		parens++
		i = skipSpace(s, i+1)
	}
	name, end := readIdent(s, i)
	if name == "" {
		return "", i, false
	}
	kind := ""
	switch {
	case globalObjects[name]:
		if state.shadowed[name] || state.badGlobals[name] {
			return "", i, false
		}
		member, mend, ok := parseMemberName(s, end)
		if !ok || (member != "Worker" && member != "SharedWorker") {
			return "", i, false
		}
		kind, end = strings.ToLower(member), mend
	case name == "Worker" || name == "SharedWorker":
		if tracked, seen := state.aliases[name]; seen {
			if tracked == "" {
				return "", i, false // reassigned away
			}
			kind = tracked
		} else if state.shadowed[name] {
			return "", i, false
		} else {
			kind = strings.ToLower(name)
		}
	default:
		if state.globals[name] {
			member, mend, ok := parseMemberName(s, end)
			if !ok || (member != "Worker" && member != "SharedWorker") {
				return "", i, false
			}
			kind, end = strings.ToLower(member), mend
			break
		}
		tracked, seen := state.aliases[name]
		if !seen || tracked == "" {
			return "", i, false
		}
		kind = tracked
	}
	for ; parens > 0; parens-- {
		end = skipSpace(s, end)
		if end >= len(s) || s[end] != ')' {
			return "", i, false
		}
		end++
	}
	return kind, end, true
}

// parseConstruction reads the constructor expression and
// opening parenthesis after a `new` keyword ending at i,
// returning the kind and the argument start.
func parseConstruction(s string, i int, state *scanState) (string, int, bool) {
	kind, end, ok := parseCtorExpr(s, i, state)
	if !ok {
		return "", i, false
	}
	end = skipSpace(s, end)
	if end >= len(s) || s[end] != '(' {
		return "", i, false
	}
	return kind, end + 1, true
}

// parseReflectConstruction reads .construct(Ctor, [arg…])
// after a Reflect keyword ending at i, consuming the
// headParens grouping parentheses that wrap the Reflect
// head, returning the kind and the first argument-array
// element start.
func parseReflectConstruction(s string, i int, state *scanState, headParens int) (string, int, bool) {
	end, ok := closeParens(s, i, headParens)
	if !ok {
		return "", i, false
	}
	member, end, ok := parseMemberName(s, end)
	if !ok || member != "construct" {
		return "", i, false
	}
	end = skipSpace(s, end)
	if end >= len(s) || s[end] != '(' {
		return "", i, false
	}
	kind, end, ok := parseCtorExpr(s, end+1, state)
	if !ok {
		return "", i, false
	}
	end = skipSpace(s, end)
	if end >= len(s) || s[end] != ',' {
		return "", i, false
	}
	end = skipSpace(s, end+1)
	if end >= len(s) || s[end] != '[' {
		return "", i, false
	}
	return kind, end + 1, true
}

// trimSpaceBack returns i moved back over whitespace, so
// s[:result] ends at the last non-whitespace byte before i.
func trimSpaceBack(s string, i int) int {
	for i > 0 && (s[i-1] == ' ' || s[i-1] == '\t' || s[i-1] == '\n' ||
		s[i-1] == '\r' || s[i-1] == '\f' || s[i-1] == '\v') {
		i--
	}
	return i
}

// groupingParens counts the grouping parentheses
// immediately wrapping the expression starting at start:
// ((Reflect)) is two, while the call parenthesis in
// foo(Reflect) is none — a '(' after a value (identifier,
// ), ], string, number) calls it rather than grouping,
// unless the identifier is an operator keyword such as
// return or typeof.
func groupingParens(s string, start int) int {
	count, pos := 0, start
	for {
		p := trimSpaceBack(s, pos)
		if p == 0 || s[p-1] != '(' {
			return count
		}
		paren := p - 1
		q := trimSpaceBack(s, paren)
		if q > 0 {
			c := s[q-1]
			if c == ')' || c == ']' || c == '"' || c == '\'' || c == '`' {
				return count
			}
			if q >= 2 && s[q-2:q] == "?." {
				return count // foo?.(…) optional call
			}
			if isIdentByte(c) || c >= 0x80 {
				wordStart := q
				for wordStart > 0 && (isIdentByte(s[wordStart-1]) ||
					s[wordStart-1] >= 0x80) {
					wordStart--
				}
				switch s[wordStart:q] {
				case "return", "typeof", "case", "delete", "void",
					"in", "of", "instanceof", "new", "throw",
					"yield", "await", "else", "do":
				default:
					return count
				}
			}
		}
		count++
		pos = paren
	}
}

// reflectHeadParens judges the Reflect keyword at at: a
// bare Reflect must not be shadowed or reassigned away, a
// qualified window.Reflect must hang off an unshadowed
// global object (foo.Reflect and foo(window).Reflect are
// dynamic), and either may be parenthesised. It returns
// how many grouping parentheses close after Reflect
// before .construct: ((window.Reflect)) is two,
// (window).Reflect is none.
func reflectHeadParens(s string, at int, state *scanState) (int, bool) {
	j := trimSpaceBack(s, at)
	if j == 0 || s[j-1] != '.' {
		if precededByMember(s, at) || state.badGlobals["Reflect"] {
			return 0, false
		}
		return groupingParens(s, at), true
	}
	qualEnd := j - 1 // before the dot
	if qualEnd > 0 && s[qualEnd-1] == '?' {
		qualEnd-- // optional chain window?.Reflect
	}
	qualEnd = trimSpaceBack(s, qualEnd)
	qualParens := 0
	for qualEnd > 0 && s[qualEnd-1] == ')' {
		qualParens++
		qualEnd = trimSpaceBack(s, qualEnd-1)
	}
	qualStart := qualEnd
	for qualStart > 0 && (isIdentByte(s[qualStart-1]) ||
		s[qualStart-1] >= 0x80) {
		qualStart--
	}
	qualifier := s[qualStart:qualEnd]
	globalQual := globalObjects[qualifier] &&
		!state.shadowed[qualifier] && !state.badGlobals[qualifier]
	if !globalQual && !state.globals[qualifier] ||
		precededByMember(s, qualStart) {
		return 0, false
	}
	grouping := groupingParens(s, qualStart)
	if grouping < qualParens {
		return 0, false // foo(window).Reflect: a call result
	}
	return grouping - qualParens, true
}

// parseReflectExpr reads a Reflect expression at i —
// bare, global-qualified or parenthesised — for judging
// an assignment to Reflect itself. A bare Reflect counts
// only while it still names the global.
func parseReflectExpr(s string, i int, state *scanState) (int, bool) {
	i = skipSpace(s, i)
	parens := 0
	for i < len(s) && s[i] == '(' {
		parens++
		i = skipSpace(s, i+1)
	}
	name, end := readIdent(s, i)
	switch {
	case name == "Reflect":
		if state.badGlobals["Reflect"] {
			return i, false
		}
	case globalObjects[name]:
		if state.shadowed[name] || state.badGlobals[name] {
			return i, false
		}
		member, mend, ok := parseMemberName(s, end)
		if !ok || member != "Reflect" {
			return i, false
		}
		end = mend
	default:
		if !state.globals[name] {
			return i, false
		}
		member, mend, ok := parseMemberName(s, end)
		if !ok || member != "Reflect" {
			return i, false
		}
		end = mend
	}
	return closeParens(s, end, parens)
}

// parseWorkerArg reads the first constructor argument at i:
// a literal (optionally parenthesised/concatenated), a
// URL.createObjectURL(...) call (blob), or a literal
// new URL(...) with an optional literal or page base —
// each optionally parenthesised as a whole. Anything
// dynamic is rejected, never guessed.
func parseWorkerArg(s string, i int, state *scanState) (script, base string, blob, ok bool) {
	i = skipSpace(s, i)
	parens, j := 0, i
	for j < len(s) && s[j] == '(' {
		parens++
		j = skipSpace(s, j+1)
	}
	if parens > 0 {
		// Parentheses around the whole argument do not
		// change its value: (new URL("http://…")) is
		// the same worker script as the bare call, and
		// (URL.createObjectURL(b)) the same blob. The
		// wrapping parens must close and end the
		// argument, so (new URL(…)).href stays dynamic.
		if end, cok := parseCreateObjectURLCall(s, j, state); cok {
			end, cok = closeParens(s, end, parens)
			if cok && literalArgEnds(s, end) {
				return "", "", true, true
			}
			return "", "", false, false
		}
		if script, base, end, uok := parseNewURLArgEnd(s, j, state); uok {
			end, uok = closeParens(s, end, parens)
			if uok && literalArgEnds(s, end) {
				return script, base, false, true
			}
			return "", "", false, false
		}
		i = j
	} else {
		if parseCreateObjectURL(s, i, state) {
			return "", "", true, true
		}
		if script, base, ok := parseNewURLArg(s, i, state); ok {
			return script, base, false, true
		}
	}
	value, end, ok := parseLiteralConcat(s, i)
	if !ok {
		return "", "", false, false
	}
	for ; parens > 0; parens-- {
		end = skipSpace(s, end)
		if end >= len(s) || s[end] != ')' {
			return "", "", false, false
		}
		end++
	}
	if !literalArgEnds(s, end) {
		return "", "", false, false
	}
	return value, "", false, true
}

// closeParens consumes exactly n closing parentheses at
// or after end, returning the index just past them.
func closeParens(s string, end, n int) (int, bool) {
	for ; n > 0; n-- {
		end = skipSpace(s, end)
		if end >= len(s) || s[end] != ')' {
			return end, false
		}
		end++
	}
	return end, true
}

// parseCreateObjectURLCall is parseCreateObjectURL plus
// the index just past the call's closing parenthesis, so
// a parenthesised call can be checked to end the whole
// worker argument. String literals inside the call are
// skipped whole; a template interpolation inside it is
// not modelled and the parenthesised form is rejected
// rather than guessed.
func parseCreateObjectURLCall(s string, i int, state *scanState) (int, bool) {
	open, ok := createObjectURLOpen(s, i, state)
	if !ok {
		return i, false
	}
	depth := 0
	for j := open; j < len(s) && j-open <= maxLiteralScan; j++ {
		switch s[j] {
		case '\'', '"', '`':
			_, end, sok := parseJSString(s, j)
			if !sok {
				return i, false
			}
			j = end - 1
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return j + 1, true
			}
		}
	}
	return i, false
}

// parseCreateObjectURL reports whether s[i:] is a
// URL.createObjectURL( call on the global URL object, in
// dot, bracket or qualified spelling.
func parseCreateObjectURL(s string, i int, state *scanState) bool {
	_, ok := createObjectURLOpen(s, i, state)
	return ok
}

// createObjectURLOpen returns the index of the call's
// opening parenthesis.
func createObjectURLOpen(s string, i int, state *scanState) (int, bool) {
	name, end := readIdent(s, i)
	switch {
	case name == "URL":
		if state.shadowed[name] || state.badGlobals[name] {
			return i, false
		}
	case globalObjects[name]:
		if state.shadowed[name] || state.badGlobals[name] {
			return i, false
		}
		member, mend, ok := parseMemberName(s, end)
		if !ok || member != "URL" {
			return i, false
		}
		end = mend
	default:
		return i, false
	}
	member, mend, ok := parseMemberName(s, end)
	if !ok || member != "createObjectURL" {
		return i, false
	}
	mend = skipSpace(s, mend)
	return mend, mend < len(s) && s[mend] == '('
}

// parseNewURLArg reads new URL("literal"[, base]) as the
// whole worker argument. A literal base is returned for
// resolution; a page base (location, import.meta.url,
// document.URL/baseURI, or no base) resolves against the
// page; any other base is dynamic and rejected.
func parseNewURLArg(s string, i int, state *scanState) (script, base string, ok bool) {
	script, base, end, ok := parseNewURLArgEnd(s, i, state)
	if !ok || !literalArgEnds(s, end) {
		return "", "", false
	}
	return script, base, true
}

// parseNewURLArgEnd is parseNewURLArg plus the index just
// past the call's closing parenthesis, without requiring
// the call to end the argument (a parenthesised call is
// checked by the caller).
func parseNewURLArgEnd(s string, i int, state *scanState) (script, base string, end int, ok bool) {
	if !strings.HasPrefix(s[i:], "new") ||
		(i+3 < len(s) && isIdentByte(s[i+3])) {
		return "", "", i, false
	}
	j := skipSpace(s, i+3)
	name, nameEnd := readIdent(s, j)
	end = nameEnd
	switch {
	case name == "URL":
		if state.shadowed[name] || state.badGlobals[name] {
			return "", "", i, false
		}
	case globalObjects[name]:
		if state.shadowed[name] || state.badGlobals[name] {
			return "", "", i, false
		}
		member, mend, mok := parseMemberName(s, end)
		if !mok || member != "URL" {
			return "", "", i, false
		}
		end = mend
	default:
		return "", "", i, false
	}
	end = skipSpace(s, end)
	if end >= len(s) || s[end] != '(' {
		return "", "", i, false
	}
	script, end, ok = parseLiteralConcat(s, end+1)
	if !ok {
		return "", "", i, false
	}
	end = skipSpace(s, end)
	if end < len(s) && s[end] == ',' {
		rest := skipSpace(s, end+1)
		if value, vend, vok := parseLiteralConcat(s, rest); vok {
			base, end = value, skipSpace(s, vend)
		} else if bend, bok := parsePageBase(s, rest); bok {
			end = skipSpace(s, bend)
		} else {
			return "", "", i, false
		}
	}
	if end >= len(s) || s[end] != ')' {
		return "", "", i, false
	}
	return script, base, end + 1, true
}

// parsePageBase reads a base expression that names the
// page itself: location[.href], window/self/globalThis
// .location[.href], import.meta.url, document.URL or
// document.baseURI.
func parsePageBase(s string, i int) (int, bool) {
	name, end := readIdent(s, i)
	switch name {
	case "location":
		if member, mend, ok := parseMemberName(s, end); ok &&
			member == "href" {
			return mend, true
		}
		return end, true
	case "import":
		meta, mend, ok := parseMemberName(s, end)
		if !ok || meta != "meta" {
			return i, false
		}
		urlName, uend, ok := parseMemberName(s, mend)
		return uend, ok && urlName == "url"
	case "document":
		member, mend, ok := parseMemberName(s, end)
		return mend, ok && (member == "URL" || member == "baseURI")
	default:
		if !globalObjects[name] {
			return i, false
		}
		member, mend, ok := parseMemberName(s, end)
		if !ok || member != "location" {
			return i, false
		}
		if href, hend, ok := parseMemberName(s, mend); ok &&
			href == "href" {
			return hend, true
		}
		return mend, true
	}
}

// aliasEvent is one assignment-shaped site in a snippet:
// name = <rhs at rhs>, a destructuring from a global
// object, or a compound assignment/declaration that
// invalidates any tracked alias of name.
type aliasEvent struct {
	at      int
	name    string
	rhs     int // -1: invalidate
	kind    string
	destrct bool
}

var (
	assignRe = regexp.MustCompile(
		`(?:\b(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=`)
	compoundAssignRe = regexp.MustCompile(
		`\b([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\+=|-=|\*=|/=|%=|\+\+|--)`)
	declNoInitRe = regexp.MustCompile(
		`\b(?:let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*[;,]`)
	destructureRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\{([^{}]*)\}\s*=`)
)

// aliasEvents collects assignment sites outside literal
// spans, in source order.
func aliasEvents(body string, spans []litSpan) []aliasEvent {
	var events []aliasEvent
	for _, m := range destructureRe.FindAllStringSubmatchIndex(body, -1) {
		if inSpans(spans, m[0]) || isCompareOrArrow(body, m[1]) {
			continue
		}
		// Every property, not just a lone Worker:
		// const {Worker: W, location} = window binds W.
		for _, prop := range strings.Split(body[m[2]:m[3]], ",") {
			name, target, found := strings.Cut(prop, ":")
			name, _, _ = strings.Cut(name, "=")
			name = strings.Trim(strings.TrimSpace(name), `'"`+"`")
			if name != "Worker" && name != "SharedWorker" &&
				name != "Reflect" && !globalObjects[name] {
				continue
			}
			target, _, _ = strings.Cut(target, "=")
			target = strings.TrimSpace(target)
			if !found {
				target = name
			}
			events = append(events, aliasEvent{
				at: m[0], name: target, rhs: m[1],
				kind: strings.ToLower(name), destrct: true,
			})
		}
	}
	for _, m := range assignRe.FindAllStringSubmatchIndex(body, -1) {
		if inSpans(spans, m[0]) || precededByMember(body, m[2]) ||
			isCompareOrArrow(body, m[1]) {
			continue // quoted, or a property assignment x.W =
		}
		events = append(events, aliasEvent{
			at: m[0], name: body[m[2]:m[3]], rhs: m[1],
		})
	}
	for _, re := range []*regexp.Regexp{compoundAssignRe, declNoInitRe} {
		for _, m := range re.FindAllStringSubmatchIndex(body, -1) {
			if inSpans(spans, m[0]) || precededByMember(body, m[2]) {
				continue
			}
			events = append(events, aliasEvent{
				at: m[0], name: body[m[2]:m[3]], rhs: -1,
			})
		}
	}
	sort.Slice(events, func(i, j int) bool {
		return events[i].at < events[j].at
	})
	return events
}

// isCompareOrArrow reports whether the = ending at i is
// really == or => (RE2 has no lookahead).
func isCompareOrArrow(s string, i int) bool {
	return i < len(s) && (s[i] == '=' || s[i] == '>')
}

// applyAliasEvent folds one assignment into the state: a
// pure constructor-expression RHS tracks the alias, any
// other RHS invalidates it. Reassigning a global-object
// name to a non-global invalidates that qualifier.
func applyAliasEvent(body string, state *scanState, ev aliasEvent) {
	if ev.rhs < 0 {
		state.aliases[ev.name] = ""
		state.globals[ev.name] = false
		if globalObjects[ev.name] || ev.name == "URL" ||
			ev.name == "Reflect" {
			state.badGlobals[ev.name] = true
		}
		return
	}
	if ev.destrct {
		// const {Worker: W} = window — only a global
		// object RHS makes W the real constructor.
		// const {Reflect} = window likewise restores a
		// shadowed Reflect; any other RHS leaves it bad.
		// const {window: a} = globalThis binds a to the
		// global object itself (review 2026-12-29b).
		rhs, rhsEnd := readIdent(body, skipSpace(body, ev.rhs))
		global := globalObjects[rhs] && !state.shadowed[rhs] &&
			!state.badGlobals[rhs] || state.globals[rhs]
		if globalObjects[ev.kind] {
			end, ok := parseGlobalExpr29b(body, ev.rhs, state)
			state.globals[ev.name] = ok && assignmentEnds(body, end)
			state.aliases[ev.name] = ""
			return
		}
		if ev.kind == "reflect" {
			if ev.name == "Reflect" {
				state.badGlobals["Reflect"] =
					!(global && assignmentEnds(body, rhsEnd))
			}
			return
		}
		if global {
			state.aliases[ev.name] = ev.kind
		} else {
			state.aliases[ev.name] = ""
		}
		return
	}
	if kind, end, ok := parseCtorExpr(body, ev.rhs, state); ok &&
		assignmentEnds(body, end) {
		state.aliases[ev.name] = kind
		state.globals[ev.name] = false
		return
	}
	if end, ok := parseGlobalExpr29b(body, ev.rhs, state); ok &&
		assignmentEnds(body, end) {
		// const a = window / const b = a: a global-object
		// alias chain (review 2026-12-29b).
		state.globals[ev.name] = true
		state.aliases[ev.name] = ""
		if globalObjects[ev.name] {
			state.badGlobals[ev.name] = false
		}
		return
	}
	state.aliases[ev.name] = ""
	state.globals[ev.name] = false
	if ev.name == "Reflect" {
		// Reflect = window.Reflect keeps the global;
		// any other RHS reassigns it away.
		end, ok := parseReflectExpr(body, ev.rhs, state)
		state.badGlobals["Reflect"] = !(ok && assignmentEnds(body, end))
	} else if globalObjects[ev.name] || ev.name == "URL" {
		rhs, _ := readIdent(body, skipSpace(body, ev.rhs))
		state.badGlobals[ev.name] = !globalObjects[rhs]
	}
}

// parseGlobalExpr29b reads a pure global-object
// expression at i: a global-object name that is not
// shadowed or reassigned away, or a tracked global
// alias, optionally parenthesised and followed by
// global-object members (window.window, a.self).
func parseGlobalExpr29b(s string, i int, state *scanState) (int, bool) {
	i = skipSpace(s, i)
	parens := 0
	for i < len(s) && s[i] == '(' {
		parens++
		i = skipSpace(s, i+1)
	}
	name, end := readIdent(s, i)
	if name == "" {
		return i, false
	}
	if globalObjects[name] {
		if state.shadowed[name] || state.badGlobals[name] {
			return i, false
		}
	} else if !state.globals[name] {
		return i, false
	}
	for {
		if member, mend, ok := parseMemberName(s, end); ok {
			if !globalObjects[member] {
				return i, false
			}
			end = mend
			continue
		}
		break
	}
	return closeParens(s, end, parens)
}

// assignmentEnds reports whether the expression ending at
// end is the whole assignment RHS: the next token ends the
// statement/declaration rather than continuing the
// expression (Worker || foo, Worker() are not aliases).
func assignmentEnds(s string, end int) bool {
	for end < len(s) && (s[end] == ' ' || s[end] == '\t') {
		end++
	}
	if end >= len(s) {
		return true
	}
	switch s[end] {
	case ';', ',', ')', ']', '}':
		return true
	case '\n', '\r':
		// ASI: the assignment ends unless the next
		// line continues the expression with an
		// operator/member/call token.
		next := skipSpace(s, end)
		if next >= len(s) {
			return true
		}
		return !strings.ContainsRune(".[(`+-*/%&|^?:<>=!", rune(s[next]))
	}
	return false
}

// shadowedNames reports which global names the snippet
// declares locally (function/class/const/let/var,
// function/arrow parameter, catch binding, destructuring
// or import binding) outside literal spans. A renamed
// destructuring ({Worker: W}) binds W, not Worker, and
// does not shadow. Snippet-level and scope-blind by
// design: a shadowed bare name is quiet, qualified
// spellings of an unshadowed global still count.
var shadowDeclRes = map[string]*regexp.Regexp{}

func init() {
	for _, name := range []string{
		"Worker", "SharedWorker", "window", "self",
		"globalThis", "top", "parent", "URL", "Reflect",
	} {
		shadowDeclRes[name] = regexcache.MustCompile(
			`(?:function|class|const|let|var)\s+` + name + `\b|` +
				`\bfunction\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\b` + name + `\b|` +
				`\([^)]*\b` + name + `\b[^)]*\)\s*=>|` +
				`\b` + name + `\s*=>|catch\s*\(\s*` + name + `\b|` +
				`\b(?:const|let|var)\s*\{\s*(?:[^{}]*,\s*)?` + name +
				`\s*(?:=[^,{}]*)?(?:,|\})|` +
				`\bimport\s+` + name + `\b|\bimport\b[^;]*\bas\s+` + name + `\b`)
	}
}

func shadowedNames(body string, spans []litSpan) map[string]bool {
	out := map[string]bool{}
	for name, decl := range shadowDeclRes {
		if !strings.Contains(body, name) {
			continue
		}
		for _, m := range decl.FindAllStringIndex(body, -1) {
			if !inSpans(spans, m[0]) {
				out[name] = true
				break
			}
		}
	}
	return out
}

// literalArgEnds reports whether a parsed literal is the
// whole argument: the next token is , or ). A literal
// followed by .method() or another operator is a dynamic
// expression whose value is not the literal.
func literalArgEnds(body string, end int) bool {
	for end < len(body) && (body[end] == ' ' || body[end] == '\t' ||
		body[end] == '\n' || body[end] == '\r') {
		end++
	}
	return end < len(body) && (body[end] == ',' || body[end] == ')' ||
		body[end] == ']') // ] ends a Reflect.construct arg array
}

func firstGroup(groups []string) string {
	for _, g := range groups {
		if g != "" {
			return g
		}
	}
	return ""
}

// isLoopback reports whether host is a loopback name or
// address, where browsers treat http as a secure context:
// localhost and subdomains, the whole 127/8 range in any
// WHATWG spelling, and ::1.
func isLoopback(host string) bool {
	return isLoopbackCanonical(host)
}

// classify resolves a literal script reference against
// the page (or a literal new URL base) with browser URL
// cleanup, and judges cross-origin by canonical host:port
// (default ports and trailing dots fold, a non-default
// port is a different origin).
func classify(page *url.URL, ref, base string) (resolved *url.URL, cross, ok bool) {
	against := page
	if base != "" {
		b, err := url.Parse(decodeAuthorityHost(cleanURLRef(base)))
		if err != nil || b.Host == "" ||
			(b.Scheme != "http" && b.Scheme != "https") {
			return nil, false, false
		}
		against = b
	}
	u, err := url.Parse(decodeAuthorityHost(
		cleanURLRefAgainst(ref, against.Scheme)))
	if err != nil {
		return nil, false, false
	}
	resolved = against.ResolveReference(u)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return nil, false, false
	}
	if resolved.Host == "" {
		return nil, false, false
	}
	// Cross-origin by host:port, and by an https script
	// on an http page (a different origin browsers
	// refuse, with no http-script verdict to carry it).
	// An http script on an https page keeps the single
	// http-script verdict even on the same host.
	cross = canonicalHostPort(resolved) != canonicalHostPort(page) ||
		(strings.EqualFold(page.Scheme, "http") &&
			strings.EqualFold(resolved.Scheme, "https"))
	return resolved, cross, true
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(decodeAuthorityHost(raw))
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
		// A percent-encoded control in a segment
		// (%0a) must not ride into the template:
		// strip controls, and drop a segment that
		// was only controls or a fake line after one.
		if i := strings.IndexFunc(seg, func(r rune) bool {
			return r < 0x20 || r == 0x7f
		}); i >= 0 {
			seg = seg[:i]
		}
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

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("\t", "", "\r", "", "\n", "")
