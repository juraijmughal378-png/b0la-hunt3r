// Package xhrguard inventories XMLHttpRequest open()
// shapes in recorded HTML/JS bodies whose method and URL
// arguments are string literals, together with
// withCredentials assignments on the same receiver name.
//
// Why it matters: XHR is the older credentialed-call
// surface. withCredentials=true on a cross-origin open()
// sends cookies to another host; an https page opening
// an http URL leaks the exchange to the network. Both
// shapes are declared in the recorded body, beside the
// ordinary same-origin calls.
//
// Verdicts:
//   - xhrguard_credentialed_cross_origin (loud):
//     withCredentials=true on the receiver and a literal
//     target on another host.
//   - xhrguard_http_downgrade (loud): https page, literal
//     http target.
//   - xhrguard_cross_origin (quiet): literal target on
//     another host, no credentialed shape.
//   - xhrguard_same_origin (quiet): literal same-origin
//     target — the ordinary shape.
//
// Literal method/URL arguments only. withCredentials is
// matched by receiver chain (obj.xhr, a simple alias of
// it) anywhere in the same snippet, so a reused variable
// name can attribute the flag to more than one open() —
// one reason these are signals, not findings. A bare
// new XMLHttpRequest() with no literal open() is not
// inventoried; an anonymous call-result receiver is
// inventoried but never credentialed. Target categories
// and the method are recorded; target URLs and hosts
// never are.
package xhrguard

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictCredentialedCrossOrigin = "xhrguard_credentialed_cross_origin"
	VerdictHTTPDowngrade           = "xhrguard_http_downgrade"
	VerdictCrossOrigin             = "xhrguard_cross_origin"
	VerdictSameOrigin              = "xhrguard_same_origin"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated xhrguard signal. Shapes carries
// category shapes only — never target URLs, hosts or
// argument values.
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
	ids := reviewDedupeLabels(e.Identities)
	method := normalizeMethod(e.Method)
	template := reviewScrubTemplate(cleanDetailField(e.Template))
	shapeList := make([]string, 0, len(e.Shapes))
	for _, sh := range e.Shapes {
		if strings.HasPrefix(sh, "open:") && !reviewContainsSecret(sh) && len(sh) <= 80 {
			shapeList = append(shapeList, sh)
		} else {
			shapeList = append(shapeList, "{redacted}")
		}
	}
	shapes := strings.Join(shapeList, ", ")
	hits := reviewClampNonNeg(e.Hits)
	statuses := reviewCleanStatuses(e.Statuses)
	switch e.Verdict {
	case VerdictCredentialedCrossOrigin:
		return fmt.Sprintf("%s %s opens an XMLHttpRequest to a literal cross-origin target with withCredentials=true (%s) — the request fires with the user's cookies to another host; signal only: a first-party API subdomain looks like this; fix if confirmed: scope credentials to origins that need them and require CSRF tokens on state-changing calls; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, strings.Join(ids, ", "), statuses)
	case VerdictHTTPDowngrade:
		return fmt.Sprintf("%s %s is an https page opening an XMLHttpRequest to a literal http target (%s) — the exchange downgrades to cleartext; fix if confirmed: open the https target; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, strings.Join(ids, ", "), statuses)
	case VerdictCrossOrigin:
		return fmt.Sprintf("%s %s opens an XMLHttpRequest to a literal cross-origin target (%s) — inventoried beside the same-origin shapes; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, strings.Join(ids, ", "), statuses)
	case VerdictSameOrigin:
		return fmt.Sprintf("%s %s opens an XMLHttpRequest to a literal same-origin target (%s) — the ordinary shape; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, strings.Join(ids, ", "), statuses)
	default:
		return fmt.Sprintf("%s %s carries an unjudged XMLHttpRequest signal (%s) — no verdict is claimed; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, strings.Join(ids, ", "), statuses)
	}
}

// Analyze inventories XMLHttpRequest open() in served HTML/JS
// responses, loud first, then method, template and
// verdict.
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
		// Cheap prefilter that cannot hide an executed
		// spelling: a literal method/URL argument needs a
		// quote or backtick, and the spellings without one
		// (entity- or escape-spelled member names in a
		// handler) carry "op", a \u/\x escape or an entity
		// reference. Bracket concatenation ("o"+"p"+"e"+"n")
		// carries quotes but no "op".
		if !strings.ContainsAny(body, "\"'`") &&
			!strings.Contains(body, "op") &&
			!strings.Contains(body, `\u`) &&
			!strings.Contains(body, `\x`) &&
			!strings.Contains(body, "&#") {
			continue
		}
		page, err := url.Parse(decodePercentHost(ex.URL))
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		method := normalizeMethod(ex.Method)
		identity := normalizeIdentity(ex.IdentityLabel)
		add := func(verdict string, loud bool, shape string) {
			key := strings.Join([]string{reviewOrigin(page), method, template, verdict}, "\x00")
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
			if identity != "" {
				g.identities[identity] = true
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

// Identifiers may carry non-ASCII letters (ßx, xé): the
// lexer has already folded unicode whitespace, so a
// non-ASCII byte in code position is identifier material
// for receiver-matching purposes.
const identStartPat = `(?:[A-Za-z_$]|[^\x00-\x7F])`
const identPartPat = `(?:[A-Za-z0-9_$]|[^\x00-\x7F])`
const chainPat = identStartPat + identPartPat +
	`*(?:\s*\.\s*` + identStartPat + identPartPat + `*)*`

var (
	// A receiver is a dotted chain (obj.xhr), a
	// parenthesised chain ((x)), or an anonymous
	// call/index result (getXHR(), arr[0]) whose
	// withCredentials cannot be named.
	xhrOpenRe = regexp.MustCompile(
		`(?:\(\s*(` + chainPat + `)\s*\)|(` + chainPat + `)|([)\]](?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*))\s*\.\s*open\s*\(`)
	xhrOpenCallRe = regexp.MustCompile(
		`(` + chainPat + `)\s*\.\s*open\s*\.\s*(call|apply)\s*\(\s*(` + chainPat + `)?\s*,`)
	withCredentialsRe = regexp.MustCompile(
		`(?:\(\s*(` + chainPat + `)\s*\)|(` + chainPat + `))\s*\.\s*withCredentials\s*(\|\|=|&&=|\?\?=|=)\s*`)
	// x.open.bind(x[, "GET"])("GET"/url, ...): the bound
	// thisArg is the receiver, an optional bound literal
	// is the method.
	xhrOpenBindRe = regexp.MustCompile(
		`(` + chainPat + `)\s*\.\s*open\s*\.\s*bind\s*\(\s*(` + chainPat + `)\s*(?:,\s*((?:\x01[0-9]+\x02)(?:\s*\+\s*\x01[0-9]+\x02)*)\s*)?\)\s*\(`)
	aliasRe = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9_$.])(?:var\s+|let\s+|const\s+)?` +
			`(` + identStartPat + identPartPat + `*)\s*=\s*\(?\s*(` + chainPat + `)\s*\)?\s*(?:[;,)\]}]|$)`)
	// Object.assign(x, {withCredentials: true}) sets the
	// same flag (review 2026-12-28d); every source
	// argument is copied in order and a repeated key's
	// last value wins, so the head is matched here and
	// the sources scanned by assignCredentialEvents.
	objectAssignHeadRe = regexp.MustCompile(
		`(?:(?:window|globalThis|self)\s*\.\s*)?Object\s*\.\s*assign\s*\(\s*(` +
			chainPat + `)\s*,`)
	placeholderRe = regexp.MustCompile(`^\x01([0-9]+)\x02`)
)

// httpMethods bounds open() to HTTP method literals, so
// db.open("name", "1") and friends are not XHR shapes.
var httpMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true,
	"DELETE": true, "HEAD": true, "OPTIONS": true,
}

// scan inventories one body. add records one hit. Only
// executable code is scanned (lex.go): calls quoted in
// comments/strings/regexes/prose are inert, while bracket
// access, optional chaining, escaped identifiers and
// literal concatenation are the same call.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	for _, snippet := range extractJS(body) {
		// 29c, then the 2026-12-30 Reflect.apply/set and
		// eval .call/.apply pass, then 29c again so code
		// spliced by either pass is canonicalised too.
		code, literals := lexJS(rewrite20261229c(
			rewrite20261230(rewrite20261229c(snippet))))
		code = normalizeParenOpen29b(code)
		code = wave7XhrRewrite(code, literals)
		aliases := receiverAliases(code)
		credentialed := credentialedReceivers(code, literals, aliases)
		record := func(receiver string, pos int, apply bool, presetMethod string) {
			switch receiver {
			case "null", "undefined", "true", "false":
				return // a literal thisArg/receiver is no XHR
			}
			if apply {
				pos = skipSpace(code, pos)
				if pos >= len(code) || code[pos] != '[' {
					return
				}
				pos++
			}
			method := presetMethod
			end := pos
			if method == "" {
				var ok bool
				method, end, ok = literalExpr(code, literals, pos)
				if !ok {
					return
				}
				end = skipSpace(code, end)
				if end >= len(code) || code[end] != ',' {
					return
				}
				end++
			}
			if !httpMethods[strings.ToUpper(method)] {
				return
			}
			literal, end, ok := literalExpr(code, literals, end)
			if !ok {
				return
			}
			// A literal glued to a dynamic part ("https://h/"
			// + path) is not a literal target.
			end = skipSpace(code, end)
			if apply {
				if end >= len(code) || code[end] != ']' {
					return
				}
				end = skipSpace(code, end+1)
			}
			if end < len(code) && code[end] != ',' && code[end] != ')' {
				return
			}
			target := targetKind(page, literal)
			if target == "script-scheme" || target == "data-scheme" ||
				target == "other-scheme" || target == "unparseable" {
				return
			}
			shape := "open:" + strings.ToUpper(method) + ":" + target
			if credentialed[receiver] {
				shape += ":withCredentials"
			}
			loud := false
			if target == "http-downgrade" {
				add(VerdictHTTPDowngrade, true, shape)
				loud = true
			}
			if credentialed[receiver] &&
				(target == "cross-origin" || target == "http-downgrade") {
				add(VerdictCredentialedCrossOrigin, true, shape)
				loud = true
			}
			if loud {
				return
			}
			if target == "cross-origin" {
				add(VerdictCrossOrigin, false, shape)
			} else {
				add(VerdictSameOrigin, false, shape)
			}
		}
		for _, m := range xhrOpenRe.FindAllStringSubmatchIndex(code, -1) {
			receiver, ok := receiverOf(code, m, aliases)
			if !ok {
				continue
			}
			record(receiver, m[1], false, "")
		}
		for _, m := range xhrOpenCallRe.FindAllStringSubmatchIndex(code, -1) {
			if m[0] > 0 && (isIdentByte(code[m[0]-1]) || code[m[0]-1] == '.') {
				continue
			}
			// The thisArg, when a plain chain, is the
			// receiver whose credentials ride along.
			receiver := code[m[2]:m[3]]
			if m[6] >= 0 {
				receiver = code[m[6]:m[7]]
			}
			receiver = resolveReceiver(receiver, aliases)
			if isPopupReceiver(receiver) {
				continue
			}
			record(receiver, m[1], code[m[4]:m[5]] == "apply", "")
		}
		for _, m := range xhrOpenBindRe.FindAllStringSubmatchIndex(code, -1) {
			if m[0] > 0 && (isIdentByte(code[m[0]-1]) || code[m[0]-1] == '.') {
				continue
			}
			receiver := resolveReceiver(code[m[4]:m[5]], aliases)
			if isPopupReceiver(receiver) {
				continue
			}
			preset := ""
			if m[6] >= 0 {
				method, end, ok := literalExpr(code, literals, m[6])
				if !ok || skipSpace(code, end) != m[7] {
					continue
				}
				preset = method
			}
			record(receiver, m[1], false, preset)
		}
	}
}

// receiverOf resolves an xhrOpenRe match to its canonical
// receiver chain ("" for an anonymous call/index result),
// or reports the match is a popup open() or the suffix of
// a longer expression.
func receiverOf(code string, m []int, aliases map[string]string) (string, bool) {
	switch {
	case m[6] >= 0:
		return "", true // getXHR().open / arr[0].open
	case m[2] >= 0:
		// Parenthesised chain: foo(x).open is a call
		// result, not the parenthesised x.
		if m[0] > 0 && (isIdentByte(code[m[0]-1]) ||
			code[m[0]-1] == '.' || code[m[0]-1] == ')' ||
			code[m[0]-1] == ']') {
			return "", true
		}
		receiver := resolveReceiver(code[m[2]:m[3]], aliases)
		return receiver, !isPopupReceiver(receiver)
	default:
		if m[0] > 0 && (isIdentByte(code[m[0]-1]) || code[m[0]-1] == '.') {
			return "", false // suffix of a longer expression
		}
		receiver := resolveReceiver(code[m[4]:m[5]], aliases)
		return receiver, !isPopupReceiver(receiver)
	}
}

// isPopupReceiver reports whether open() on this chain is
// a window/document popup shape, not XHR: the last segment
// names a window or document however it was reached
// (window.document, frame.contentWindow, an alias of
// window). window.xhr is an XHR held on the window.
func isPopupReceiver(receiver string) bool {
	last := receiver
	if i := strings.LastIndex(receiver, "."); i >= 0 {
		last = receiver[i+1:]
	}
	switch last {
	case "window", "document", "self", "globalThis",
		"contentWindow", "parent", "top", "opener", "frames":
		return true
	}
	return false
}

// receiverAliases collects simple receiver aliases
// (const y = x, let y = obj.xhr) by name, last assignment
// winning, so a flag set through one name credentials a
// call through the other. Scope is not modelled, as with
// the receiver-name matching itself.
func receiverAliases(code string) map[string]string {
	aliases := map[string]string{}
	for _, m := range aliasRe.FindAllStringSubmatch(code, -1) {
		if target := normalizeChain(m[2]); target != m[1] {
			aliases[m[1]] = target
		}
	}
	return aliases
}

// resolveReceiver canonicalises a receiver chain: spaces
// dropped, and an aliased head segment expanded through
// the alias map (cycle-guarded).
func resolveReceiver(chain string, aliases map[string]string) string {
	chain = normalizeChain(chain)
	// The step cap bounds a pathological alias chain
	// (a1=a2, a2=a3, ... with many calls) to linear work.
	for seen, steps := map[string]bool{}, 0; !seen[chain] && steps < 64; steps++ {
		seen[chain] = true
		head, rest := chain, ""
		if i := strings.Index(chain, "."); i >= 0 {
			head, rest = chain[:i], chain[i:]
		}
		target, ok := aliases[head]
		if !ok {
			return chain
		}
		chain = target + rest
	}
	return chain
}

func normalizeChain(chain string) string {
	return perfReplacerMain1.Replace(chain)
}

// credentialedReceivers judges withCredentials by its
// last simple assignment per receiver name: a later
// false/0/""/unknown value clears an earlier true, and a
// compound expression is not a plain true. Logical
// assignment keeps its browser semantics: ||= with a
// truthy literal ends true whatever came before, &&=
// with a falsy/unknown value ends not-credentialed, and
// ??= never assigns at all — the IDL boolean attribute
// coerces to false, never null/undefined, so the prior
// value stands.
func credentialedReceivers(code string, literals []string, aliases map[string]string) map[string]bool {
	credentialed := map[string]bool{}
	type credEvent struct {
		pos      int
		receiver string
		op       string
		valuePos int
	}
	var events []credEvent
	for _, m := range withCredentialsRe.FindAllStringSubmatchIndex(code, -1) {
		if m[0] > 0 && (isIdentByte(code[m[0]-1]) || code[m[0]-1] == '.') {
			continue
		}
		op := code[m[6]:m[7]]
		if op == "=" && m[1] < len(code) &&
			(code[m[1]] == '=' || code[m[1]] == '>') {
			continue // == / === / => is not an assignment
		}
		chain := ""
		if m[2] >= 0 && m[0] > 0 && (isIdentByte(code[m[0]-1]) ||
			code[m[0]-1] == '.' || code[m[0]-1] == ')' ||
			code[m[0]-1] == ']') {
			continue // foo(x).withCredentials is not x's flag
		}
		if m[2] >= 0 {
			chain = code[m[2]:m[3]]
		} else {
			chain = code[m[4]:m[5]]
		}
		events = append(events, credEvent{
			pos: m[0], receiver: resolveReceiver(chain, aliases),
			op: op, valuePos: m[1],
		})
	}
	for _, m := range objectAssignHeadRe.FindAllStringSubmatchIndex(code, -1) {
		if m[0] > 0 && (isIdentByte(code[m[0]-1]) || code[m[0]-1] == '.') {
			continue
		}
		receiver := resolveReceiver(code[m[2]:m[3]], aliases)
		assignCredentialEvents(code, literals, m[1],
			func(pos, valuePos int) {
				events = append(events, credEvent{
					pos: pos, receiver: receiver,
					op: "=", valuePos: valuePos,
				})
			})
	}
	sort.SliceStable(events, func(i, j int) bool {
		return events[i].pos < events[j].pos
	})
	for _, ev := range events {
		receiver, op := ev.receiver, ev.op
		truthy, known := simpleValue(code, literals, ev.valuePos)
		switch op {
		case "=":
			credentialed[receiver] = truthy
		case "||=":
			if known && truthy {
				credentialed[receiver] = true
			}
		case "&&=":
			if !known || !truthy {
				credentialed[receiver] = false
			}
		case "??=":
			// Never assigns on a boolean attribute.
		}
	}
	return credentialed
}

// maxAssignScan bounds one Object.assign call's source
// scan, so deeply nested assign calls in a capped body
// cannot rescan quadratically.
const maxAssignScan = 8192

// assignCredentialEvents walks the source arguments of
// an Object.assign call (i is just past the comma after
// the target) in order, reporting each top-level
// withCredentials entry of each object-literal source —
// a key nested inside a value object is not the
// receiver's flag, a spread object literal copies its
// keys, and later sources/keys override earlier ones
// by their position. A non-literal source is skipped
// whole: it may carry the flag, but nothing literal is
// claimed from it.
func assignCredentialEvents(code string, literals []string, i int,
	emit func(pos, valuePos int)) {
	limit := i + maxAssignScan
	if limit > len(code) {
		limit = len(code)
	}
	for i < limit {
		i = skipSpace(code, i)
		if i >= limit || code[i] == ')' {
			return
		}
		if code[i] == '{' {
			i = scanAssignObject(code, literals, i, limit, 0, emit)
		} else {
			i = skipAssignExpr(code, i, limit)
		}
		i = skipSpace(code, i)
		if i < limit && code[i] == ',' {
			i++
			continue
		}
		return
	}
}

// scanAssignObject reports the top-level withCredentials
// entries of the object literal at i ('{'), in order,
// and returns the index just past its matching '}'.
func scanAssignObject(code string, literals []string, i, limit, depth int,
	emit func(pos, valuePos int)) int {
	i++ // past '{'
	entryStart := true
	for i < limit {
		i = skipSpace(code, i)
		if i >= limit {
			return i
		}
		switch code[i] {
		case '}':
			return i + 1
		case ',':
			entryStart = true
			i++
			continue
		}
		if entryStart {
			// A spread object literal copies its keys
			// at this position.
			if strings.HasPrefix(code[i:], "...") {
				j := skipSpace(code, i+3)
				if j < limit && code[j] == '{' && depth < 32 {
					i = scanAssignObject(code, literals, j, limit, depth+1, emit)
					entryStart = false
					continue
				}
			}
			if valuePos, ok := assignKeyValuePos(code, literals, i); ok {
				emit(i, valuePos)
			}
			entryStart = false
		}
		// Skip this entry's remainder (key, colon and
		// value) to its top-level comma or the close.
		if next := skipAssignExpr(code, i, limit); next > i {
			i = next
		} else {
			i++ // malformed entry: always progress
		}
	}
	return i
}

// assignKeyValuePos reports whether an object entry at i
// is a withCredentials key — bare, quoted (a literal
// placeholder), or computed, which the lexer has
// normalised to .withCredentials — and where its value
// starts.
func assignKeyValuePos(code string, literals []string, i int) (int, bool) {
	j := i
	if j < len(code) && code[j] == '.' {
		j++ // computed key, lexed to dot form
	}
	if strings.HasPrefix(code[j:], "withCredentials") {
		j += len("withCredentials")
		if j < len(code) && isIdentByte(code[j]) {
			return 0, false
		}
	} else if m := placeholderRe.FindStringSubmatch(code[j:]); m != nil &&
		literalValue(literals, m[1]) == "withCredentials" {
		j += len(m[0])
	} else {
		return 0, false
	}
	j = skipSpace(code, j)
	if j >= len(code) || code[j] != ':' {
		return 0, false // shorthand/getter: no literal value
	}
	return j + 1, true
}

// skipAssignExpr returns the index of the top-level ','
// or closing bracket ending the expression at i,
// honouring nested (), [] and {} (string literals are
// placeholders by now, so no bracket hides in one).
func skipAssignExpr(code string, i, limit int) int {
	depth := 0
	for i < limit {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return i
			}
			depth--
		case ',':
			if depth == 0 {
				return i
			}
		}
		i++
	}
	return i
}

// simpleValue reports whether the expression at i is a
// single literal (true, !0, (!false), ((!!1)), a non-zero
// number, a non-empty string) followed by a statement
// terminator, and whether that value is known at all: a
// compound expression is unknown, not falsy.
func simpleValue(code string, literals []string, i int) (bool, bool) {
	truthy, end, known := simpleExpr(code, literals, i, 0)
	if !known {
		return false, false
	}
	end = skipSpace(code, end)
	if end < len(code) && !strings.ContainsRune(";,)]}", rune(code[end])) {
		return false, false // compound expression: not a plain value
	}
	return truthy, true
}

// simpleExpr reads one possibly negated/parenthesised
// literal at i, returning its truthiness, the index just
// past it, and whether it was a plain literal at all.
func simpleExpr(code string, literals []string, i, depth int) (bool, int, bool) {
	if depth > 32 {
		return false, i, false
	}
	i = skipSpace(code, i)
	if i < len(code) && code[i] == '!' {
		truthy, end, known := simpleExpr(code, literals, i+1, depth+1)
		return !truthy, end, known
	}
	if i < len(code) && code[i] == '(' {
		truthy, end, known := simpleExpr(code, literals, i+1, depth+1)
		if !known {
			return false, i, false
		}
		end = skipSpace(code, end)
		if end >= len(code) || code[end] != ')' {
			return false, i, false
		}
		return truthy, end + 1, true
	}
	truthy, n := simpleLiteral(code, literals, i)
	if n == 0 {
		return false, i, false
	}
	return truthy, i + n, true
}

// simpleLiteral reads one literal at i, returning its
// truthiness and bytes consumed (0 if not a literal).
func simpleLiteral(code string, literals []string, i int) (bool, int) {
	rest := code[i:]
	if m := placeholderRe.FindStringSubmatch(rest); m != nil {
		return literalValue(literals, m[1]) != "", len(m[0])
	}
	for _, kw := range []struct {
		word   string
		truthy bool
	}{
		{"true", true}, {"false", false},
		{"null", false}, {"undefined", false},
	} {
		if strings.HasPrefix(rest, kw.word) &&
			(len(rest) == len(kw.word) || !isIdentByte(rest[len(kw.word)])) {
			return kw.truthy, len(kw.word)
		}
	}
	// Numeric literal (decimal, hex, binary, octal,
	// exponent, BigInt suffix): truthy iff non-zero.
	j := 0
	for j < len(rest) && (isASCIIAlnum(rest[j]) || rest[j] == '.' ||
		rest[j] == '_' ||
		(rest[j] == '+' || rest[j] == '-') && j > 0 &&
			(rest[j-1] == 'e' || rest[j-1] == 'E')) {
		j++
	}
	if j > 0 && (rest[0] >= '0' && rest[0] <= '9' || rest[0] == '.') {
		token := strings.ReplaceAll(rest[:j], "_", "")
		token = strings.TrimSuffix(token, "n")
		for prefix, base := range map[string]int{
			"0x": 16, "0X": 16, "0b": 2, "0B": 2, "0o": 8, "0O": 8,
		} {
			if strings.HasPrefix(token, prefix) {
				n, err := strconv.ParseUint(token[2:], base, 64)
				if err != nil && !errors.Is(err, strconv.ErrRange) {
					return false, 0
				}
				// An overflowing integer literal is a
				// large non-zero number in a browser,
				// not an unknown value.
				return n != 0, j
			}
		}
		f, err := strconv.ParseFloat(token, 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			return false, 0
		}
		// 1e999 is Infinity (truthy), 1e-999 underflows
		// to 0 (falsy): the range-error value decides.
		return f != 0, j
	}
	return false, 0
}

// literalExpr reads a string literal or a concatenation
// of string literals at or after i in lexed code.
// Parenthesised pieces (("GET"), "GE"+("T")) are the
// same literal to a browser.
func literalExpr(code string, literals []string, i int) (string, int, bool) {
	return literalExprDepth(code, literals, i, 0)
}

func literalExprDepth(code string, literals []string, i, depth int) (string, int, bool) {
	if depth > 8 {
		return "", i, false
	}
	i = skipSpace(code, i)
	var b strings.Builder
	for {
		i = skipSpace(code, i)
		if i < len(code) && code[i] == '(' {
			inner, end, ok := literalExprDepth(code, literals, i+1, depth+1)
			if !ok {
				return "", i, false
			}
			end = skipSpace(code, end)
			if end >= len(code) || code[end] != ')' {
				return "", i, false
			}
			b.WriteString(inner)
			i = end + 1
		} else {
			m := placeholderRe.FindStringSubmatch(code[i:])
			if m == nil {
				return "", i, false
			}
			b.WriteString(literalValue(literals, m[1]))
			i += len(m[0])
		}
		i = skipSpace(code, i)
		if i < len(code) && code[i] == '+' {
			next := skipSpace(code, i+1)
			if next < len(code) && (code[next] == '(' ||
				placeholderRe.MatchString(code[next:])) {
				i = next
				continue
			}
		}
		if placeholderRe.MatchString(code[i:]) {
			// Adjacent placeholder: a template literal
			// whose interpolation was itself a literal
			// (`GE${'T'}`) lexes to adjacent pieces.
			continue
		}
		return b.String(), i, true
	}
}

func skipSpace(code string, i int) int {
	for i < len(code) && (code[i] == ' ' || code[i] == '\t' ||
		code[i] == '\n' || code[i] == '\r' || code[i] == '\f' || code[i] == '\v') {
		i++
	}
	return i
}

func isIdentByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '_' || c == '$' || c >= 0x80
}

// targetKind classifies a literal target against the
// page origin. Categories only — the target itself is
// never recorded. "cross-origin" means a different host
// (a scheme-only difference is the downgrade shape);
// default ports are normalised away.
func targetKind(page *url.URL, literal string) string {
	cleaned := cleanURLRefAgainst(literal, page.Scheme)
	lower := strings.ToLower(cleaned)
	for _, scheme := range []string{"javascript:", "vbscript:"} {
		if strings.HasPrefix(lower, scheme) {
			return "script-scheme"
		}
	}
	if strings.HasPrefix(lower, "data:") {
		return "data-scheme"
	}
	ref, err := url.Parse(cleaned)
	if err != nil {
		return "unparseable"
	}
	if ref.Scheme != "" && !strings.EqualFold(ref.Scheme, "http") &&
		!strings.EqualFold(ref.Scheme, "https") {
		return "other-scheme"
	}
	resolved := page.ResolveReference(ref)
	// An http loopback target is potentially trustworthy:
	// browsers exempt it from mixed-content blocking and
	// it never crosses the network, so it is not a
	// cleartext downgrade. Credentialed cross-host
	// loopback is still judged cross-origin below.
	loopback := isLoopbackHost(canonicalHostname(resolved.Hostname()))
	if strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http") && !loopback {
		return "http-downgrade"
	}
	if !strings.EqualFold(originHost(page), originHost(resolved)) {
		return "cross-origin"
	}
	if !strings.EqualFold(page.Scheme, resolved.Scheme) && !loopback {
		return "cross-origin"
	}
	return "same-origin"
}

// originHost is the canonical host with a default port
// stripped, so app.test, app.test:0443, APP.example.test.
// and 127.1 (for 127.0.0.1) compare equal.
func originHost(u *url.URL) string {
	host := canonicalHostname(u.Hostname())
	port := u.Port()
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			port = strconv.Itoa(n)
		}
	}
	if port == "" ||
		(strings.EqualFold(u.Scheme, "https") && port == "443") ||
		(strings.EqualFold(u.Scheme, "http") && port == "80") {
		return host
	}
	return host + ":" + port
}

// parseLiteral reads a JS string literal at or after i
// (skipping spaces). Only plain literals count: a
// template literal containing ${ is dynamic and rejected,
// as is any non-literal expression. Returns the value and
// the index just past the closing quote.
func parseLiteral(s string, i int) (string, int, bool) {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	if i >= len(s) || (s[i] != '\'' && s[i] != '"' && s[i] != '`') {
		return "", i, false
	}
	quote := s[i]
	i++
	var b strings.Builder
	for i < len(s) {
		c := s[i]
		if c == quote {
			return b.String(), i + 1, true
		}
		if quote == '`' && c == '$' && i+1 < len(s) && s[i+1] == '{' {
			return "", i, false
		}
		if c == '\\' && i+1 < len(s) {
			n := s[i+1]
			switch n {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			default:
				b.WriteByte(n)
			}
			i += 2
			continue
		}
		if quote != '`' && c == '\n' {
			return "", i, false
		}
		b.WriteByte(c)
		i++
	}
	return "", i, false
}

// maxCallScan bounds one call's argument window.
const maxCallScan = 2000

// callWindow returns the text inside the parentheses that
// open at openIdx, respecting string literals and nesting,
// capped at maxCallScan bytes.
func callWindow(s string, openIdx int) string {
	depth := 0
	i := openIdx
	for i < len(s) && i-openIdx <= maxCallScan {
		c := s[i]
		switch c {
		case '\'', '"', '`':
			_, end, ok := parseLiteral(s, i)
			if !ok {
				// Dynamic template or broken string:
				// step over the quote and keep scanning.
				i++
				continue
			}
			i = end
			continue
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[openIdx+1 : i]
			}
		}
		i++
	}
	end := openIdx + 1 + maxCallScan
	if end > len(s) {
		end = len(s)
	}
	if openIdx+1 > end {
		return ""
	}
	return s[openIdx+1 : end]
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
		if len(parts) >= 32 {
			break // a pathological path stays one line
		}
		if seg == "" {
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		if strings.ContainsFunc(seg, func(r rune) bool {
			return r < 0x20 || r == 0x7f
		}) {
			// A control-bearing segment (a %0A in the
			// recorded path) must not inject lines
			// into the template or Detail.
			parts = append(parts, "{id}")
		} else if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			if runes := []rune(seg); len(runes) > 64 {
				seg = string(runes[:64])
			}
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

// normalizeIdentity folds an identity label for grouping
// and display: padding trimmed, internal whitespace and
// commas collapsed, so " alice " groups with "alice", an
// empty label lists nothing, and a newline/comma in a
// label cannot inject a Detail line or a fake identity.
func normalizeIdentity(label string) string {
	return reviewLabel(label)
}

// normalizeMethod folds an exchange method to one token:
// upper-cased, padding and any non-token character (a
// newline above all) read as '-', empty as "-".
func normalizeMethod(method string) string {
	if m := reviewMethod(method); m != "" {
		return m
	}
	return "-"
}

// cleanDetailField collapses control characters and
// whitespace runs so a rendered field stays on one line.
func cleanDetailField(s string) string {
	cleaned := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(cleaned), " ")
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
var perfReplacerMain1 = strings.NewReplacer(" ", "", "\t", "", "\n", "",
	"\r", "", "\f", "", "\v", "")
