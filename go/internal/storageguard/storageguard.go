// Package storageguard inventories Web Storage
// (localStorage / sessionStorage) usage shapes in
// recorded HTML/JS bodies, with attention to sensitive
// key names being stored.
//
// Why it matters: anything in localStorage is readable
// by every script on the origin, so one XSS anywhere
// exfiltrates a stored token, password or secret —
// unlike an HttpOnly cookie, which script cannot read.
// localStorage also persists across sessions, so the
// secret outlives logout on a shared machine.
// sessionStorage at least dies with the tab, so the
// same shape there is inventoried quietly.
//
// Verdicts:
//   - storageguard_local_sensitive_key (loud): a
//     token/password/secret-shaped key name written to
//     localStorage (setItem, property or bracket write)
//     on a public host; on a loopback host the same
//     shape is inventoried quietly (dev origin).
//   - storageguard_session_sensitive_key (quiet): the
//     same key shape written to sessionStorage.
//   - storageguard_storage_use (quiet): any other
//     storage operation, recorded by operation shape.
//
// Only the key CATEGORY (token/password/secret) is
// recorded — never the key name itself and never any
// stored value. Signals, not findings: the value under
// a token-shaped key may be a harmless preference, and
// the write may be dead code — a human confirms.
package storageguard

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

const (
	VerdictLocalSensitiveKey   = "storageguard_local_sensitive_key"
	VerdictSessionSensitiveKey = "storageguard_session_sensitive_key"
	VerdictStorageUse          = "storageguard_storage_use"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated storageguard signal. Shapes carries
// category shapes only — never values, hosts or URLs.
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
	switch e.Verdict {
	case VerdictLocalSensitiveKey:
		return fmt.Sprintf("%s %s writes a sensitive-shaped key to localStorage (%s) — any script on the origin can read it back, so one XSS exfiltrates it and it persists across sessions; signal only: the value may be harmless; fix if confirmed: keep tokens/secrets in HttpOnly cookies, never Web Storage; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSessionSensitiveKey:
		return fmt.Sprintf("%s %s writes a sensitive-shaped key to sessionStorage (%s) — readable by any script on the origin while the tab lives; signal only: the value may be harmless; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s uses Web Storage (%s) — inventoried so storage surface is visible beside the sensitive-key shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories Web Storage usage shapes in served HTML/JS responses, loud first, then
// method, template and verdict.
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
		if !mayContain(body) {
			continue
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
					entry:      Entry{Template: template, Method: method, Verdict: verdict},
					identities: map[string]bool{},
					statuses:   map[int]bool{},
					shapes:     map[string]bool{},
				}
				groups[key] = g
			}
			if loud {
				g.entry.Loud = true // loud wins on merge, any order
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

// scanNeedles is the cheap prefilter: every matchable
// shape carries a needle (a storage name or fragment, a
// global qualifier for bracket-concatenated names, a \u
// escape or an HTML entity spelling one); bodies and
// snippets without any cannot match, so skip the lex.
var scanNeedles = []string{
	"torage", "Storage", "Sto", "local", "session",
	"window", "globalThis", "self", `\u`, "&#",
}

func mayContain(s string) bool {
	for _, needle := range scanNeedles {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

// scan inventories one body. Only executable code is
// scanned (lex.go): writes quoted in comments, strings,
// regexes, raw-text elements or prose are inert, while
// bracket access, optional chaining, escaped identifiers,
// literal concatenation, aliases and logical assignment
// are the same write. Alias/shadow state carries across
// snippets in document order (scripts share a scope).
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	s := newScanner(add, isLoopbackHost(page.Hostname()))
	for _, snippet := range extractJS(body) {
		if !mayContain(snippet) && !s.hasAliases() {
			continue
		}
		code, literals := lexJS(snippet)
		s.scanCode(code, literals)
	}
}

func scanCode(code string, literals []string, add func(verdict string, loud bool, shape string)) {
	newScanner(add, false).scanCode(code, literals)
}

type methodRef struct {
	store  string
	method string
}

// scanner tracks, in source order, which paths currently
// denote a storage object, the global object, a storage
// method or a bound storage method, and which bare names
// are shadowed by a local declaration. A use before the
// assignment, or after reassignment to something else,
// does not count; a member lookalike (foo.localStorage)
// never resolves.
type scanner struct {
	add         func(verdict string, loud bool, shape string)
	loopback    bool
	tracked     map[string]string
	globalAlias map[string]bool
	methodAlias map[string]methodRef
	boundAlias  map[string]methodRef
	shadowed    map[string]bool
	knownOther  map[string]bool
	knownEmpty  map[string]bool
}

func newScanner(add func(verdict string, loud bool, shape string), loopback bool) *scanner {
	return &scanner{
		add:         add,
		loopback:    loopback,
		tracked:     map[string]string{},
		globalAlias: map[string]bool{},
		methodAlias: map[string]methodRef{},
		boundAlias:  map[string]methodRef{},
		shadowed:    map[string]bool{},
		knownOther:  map[string]bool{},
		knownEmpty:  map[string]bool{},
	}
}

func (s *scanner) hasAliases() bool {
	return len(s.tracked)+len(s.methodAlias)+len(s.boundAlias) > 0
}

const pathPat = `[A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*`

var (
	opRe = regexp.MustCompile(`(` + pathPat + `)\s*\.\s*` +
		`(setItem|getItem|removeItem|clear)\s*` +
		`(?:\.\s*(call|apply)\s*)?\(`)
	assignRe = regexp.MustCompile(`(` + pathPat + `)\s*` +
		`(\?\?=|\|\|=|&&=|\+=|-=|\*\*=|\*=|/=|%=|<<=|>>>=|>>=|&=|\|=|\^=|=)`)
	bracketAssignRe = regexp.MustCompile(`(` + pathPat + `)\s*\[\s*` +
		"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)" +
		`\s*\]\s*(\?\?=|\|\|=|&&=|\+=|=)`)
	bracketDynamicRe = regexp.MustCompile(`(` + pathPat + `)\s*\[[^\]]*\]\s*` +
		`(\?\?=|\|\|=|&&=|\+=|=)`)
	methodCallRe  = regexp.MustCompile(`(` + pathPat + `)\s*\.\s*(call|apply)\s*\(`)
	boundCallRe   = regexp.MustCompile(`(` + pathPat + `)\s*\(`)
	destructureRe = regexp.MustCompile(`\{\s*([^{}]*)\}\s*=\s*(` + pathPat + `)`)
	arrayDestrRe  = regexp.MustCompile(`\[\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\]\s*=\s*\[\s*(` + pathPat + `)\s*\]`)
	placeholderRe = regexp.MustCompile(`^\x01([0-9]+)\x02`)
	declShadowRe  = regexp.MustCompile(`\b(?:const|let|var|class|function)\s+` +
		`(localStorage|sessionStorage|window|globalThis|self)\b`)
	commaShadowRe = regexp.MustCompile(`,\s*(localStorage|sessionStorage|window|globalThis|self)\s*=`)
	funcParamsRe  = regexp.MustCompile(`\bfunction\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\(([^)]*)\)|` +
		`\bfunction\s*\(([^)]*)\)`)
	arrowParamsRe = regexp.MustCompile(`\(([^()]*)\)\s*=>`)
	catchRe       = regexp.MustCompile(`\bcatch\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	declEmptyRe   = regexp.MustCompile(`\b(?:let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:;|,)`)
	rhsBindRe     = regexp.MustCompile(`^\s*(?:await\s+)?\(?\s*(` + pathPat + `)\s*\.\s*` +
		`(setItem|getItem|removeItem|clear)\s*\.\s*bind\s*\(\s*(` + pathPat + `)\s*\)`)
	rhsMethodRe = regexp.MustCompile(`^\s*(?:await\s+)?\(?\s*(` + pathPat + `)\s*\.\s*` +
		`(setItem|getItem|removeItem|clear)\s*\)?\s*(?:$|[;,)\]}]|\|\||\?\?)`)
	rhsPathRe    = regexp.MustCompile(`^\s*(?:await\s+)?\(?\s*(` + pathPat + `)\s*\)?\s*(?:$|[;,)\]}]|\|\||\?\?)`)
	rhsEmptyRe   = regexp.MustCompile(`^\s*(?:null|undefined)\s*(?:$|[;,)\]}])`)
	destrEntryRe = regexp.MustCompile(`^\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=.*)?$`)
	identStartRe = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*`)
)

type scanEvent struct {
	at       int
	kind     int
	path     string // receiver, LHS or callee path, normalised
	name     string // method or property name
	key      string
	hasKey   bool
	callKind string // "", "call" or "apply"
	argAt    int    // index just after '('
	op       string // assignment operator
	rhs      string // code after the assignment operator
	source   string // destructuring source path
	entries  string // destructuring entry list
	bracket  bool
}

const (
	evAssign = iota
	evDestructure
	evOp
	evBracketWrite
	evMethodCall
	evBoundCall
)

func (s *scanner) scanCode(code string, literals []string) {
	s.collectShadows(code)
	var events []scanEvent
	addEvent := func(e scanEvent) {
		if boundaryBefore(code, e.at) {
			events = append(events, e)
		}
	}
	for _, m := range assignRe.FindAllStringSubmatchIndex(code, -1) {
		op := code[m[4]:m[5]]
		if op == "=" && m[1] < len(code) &&
			(code[m[1]] == '=' || code[m[1]] == '>') {
			continue // == / === / => is not an assignment
		}
		addEvent(scanEvent{at: m[0], kind: evAssign,
			path: normalizePath(code[m[2]:m[3]]), op: op, rhs: code[m[1]:]})
	}
	for _, m := range destructureRe.FindAllStringSubmatchIndex(code, -1) {
		addEvent(scanEvent{at: m[0], kind: evDestructure,
			entries: code[m[2]:m[3]],
			source:  normalizePath(code[m[4]:m[5]])})
	}
	for _, m := range arrayDestrRe.FindAllStringSubmatchIndex(code, -1) {
		addEvent(scanEvent{at: m[0], kind: evDestructure,
			entries: "\x00" + code[m[2]:m[3]],
			source:  normalizePath(code[m[4]:m[5]])})
	}
	for _, m := range opRe.FindAllStringSubmatchIndex(code, -1) {
		e := scanEvent{at: m[0], kind: evOp,
			path: normalizePath(code[m[2]:m[3]]),
			name: code[m[4]:m[5]], argAt: m[1]}
		if m[6] >= 0 {
			e.callKind = code[m[6]:m[7]]
		}
		addEvent(e)
	}
	literalBracketAt := map[int]bool{}
	for _, m := range bracketAssignRe.FindAllStringSubmatchIndex(code, -1) {
		op := code[m[6]:m[7]]
		if op == "=" && m[1] < len(code) &&
			(code[m[1]] == '=' || code[m[1]] == '>') {
			continue
		}
		key, ok := concatLiterals(code[m[4]:m[5]], literals)
		literalBracketAt[m[0]] = true
		addEvent(scanEvent{at: m[0], kind: evBracketWrite,
			path: normalizePath(code[m[2]:m[3]]), op: op,
			key: key, hasKey: ok, bracket: true})
	}
	for _, m := range bracketDynamicRe.FindAllStringSubmatchIndex(code, -1) {
		op := code[m[4]:m[5]]
		if literalBracketAt[m[0]] ||
			op == "=" && m[1] < len(code) &&
				(code[m[1]] == '=' || code[m[1]] == '>') {
			continue
		}
		addEvent(scanEvent{at: m[0], kind: evBracketWrite,
			path: normalizePath(code[m[2]:m[3]]), op: op, bracket: true})
	}
	for _, m := range methodCallRe.FindAllStringSubmatchIndex(code, -1) {
		addEvent(scanEvent{at: m[0], kind: evMethodCall,
			path:     normalizePath(code[m[2]:m[3]]),
			callKind: code[m[4]:m[5]], argAt: m[1]})
	}
	for _, m := range boundCallRe.FindAllStringSubmatchIndex(code, -1) {
		addEvent(scanEvent{at: m[0], kind: evBoundCall,
			path: normalizePath(code[m[2]:m[3]]), argAt: m[1]})
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		return events[i].kind < events[j].kind
	})
	for _, e := range events {
		switch e.kind {
		case evAssign:
			s.processAssign(e)
		case evDestructure:
			s.processDestructure(e)
		case evOp:
			if store := s.resolveReceiver(e.path); store != "" {
				s.emitCall(code, literals, store, e.name, e.callKind, e.argAt)
			}
		case evBracketWrite:
			if store := s.resolveReceiver(e.path); store != "" {
				s.emitPropWrite(store, e.key, e.hasKey, true)
			}
		case evMethodCall:
			if ref, ok := s.methodAlias[e.path]; ok {
				s.emitCall(code, literals, ref.store, ref.method, e.callKind, e.argAt)
			}
		case evBoundCall:
			if ref, ok := s.boundAlias[e.path]; ok {
				key, hasKey := literalExpr(code, literals, e.argAt)
				s.emitOp(ref.store, ref.method, key, hasKey)
			}
		}
	}
}

// collectShadows records bare names a local declaration
// shadows in this snippet (declaration, parameter, catch
// binding, destructuring from a non-global source), so
// bare uses are not the global object; qualified
// window./self./globalThis. spellings still count. A
// declaration initialised from the real object re-tracks
// the name via its assignment event.
func (s *scanner) collectShadows(code string) {
	for _, m := range declShadowRe.FindAllStringSubmatch(code, -1) {
		s.shadowed[m[1]] = true
	}
	for _, m := range commaShadowRe.FindAllStringSubmatch(code, -1) {
		s.shadowed[m[1]] = true
	}
	for _, re := range []*regexp.Regexp{funcParamsRe, arrowParamsRe} {
		for _, m := range re.FindAllStringSubmatch(code, -1) {
			params := m[1]
			if params == "" && len(m) > 2 {
				params = m[2]
			}
			for _, param := range strings.Split(params, ",") {
				if name := identStartRe.FindString(strings.TrimSpace(param)); isShadowName(name) {
					s.shadowed[name] = true
				}
			}
		}
	}
	for _, m := range catchRe.FindAllStringSubmatch(code, -1) {
		if isShadowName(m[1]) {
			s.shadowed[m[1]] = true
		}
	}
	for _, m := range destructureRe.FindAllStringSubmatch(code, -1) {
		if isQualifier(normalizePath(m[2])) {
			continue
		}
		for _, entry := range strings.Split(m[1], ",") {
			sub := destrEntryRe.FindStringSubmatch(entry)
			if sub == nil {
				continue
			}
			alias := sub[2]
			if alias == "" {
				alias = sub[1]
			}
			if isShadowName(alias) {
				s.shadowed[alias] = true
			}
		}
	}
	for _, m := range declEmptyRe.FindAllStringSubmatch(code, -1) {
		if _, ok := s.tracked[m[1]]; !ok {
			s.knownEmpty[m[1]] = true
		}
	}
}

func isShadowName(name string) bool {
	return name == "localStorage" || name == "sessionStorage" || isQualifier(name)
}

func isQualifier(name string) bool {
	return name == "window" || name == "globalThis" || name == "self"
}

func isStoreName(name string) bool {
	return name == "localStorage" || name == "sessionStorage"
}

// resolveReceiver reports which storage object a receiver
// path denotes right now, or "".
func (s *scanner) resolveReceiver(path string) string {
	path = strings.Trim(path, "()")
	if store, ok := s.tracked[path]; ok {
		return store
	}
	if s.knownOther[path] {
		return ""
	}
	if isStoreName(path) && !s.shadowed[path] {
		return path
	}
	if i := strings.LastIndex(path, "."); i > 0 {
		head, tail := path[:i], path[i+1:]
		if isStoreName(tail) && s.isGlobalPath(head) {
			return tail
		}
	}
	return ""
}

// isGlobalPath reports whether a path denotes the global
// object: an unshadowed qualifier, a tracked global
// alias, or window.window-style chains of those.
func (s *scanner) isGlobalPath(path string) bool {
	for {
		if s.globalAlias[path] {
			return true
		}
		if isQualifier(path) {
			return !s.shadowed[path] && !s.knownOther[path]
		}
		i := strings.LastIndex(path, ".")
		if i <= 0 || !isQualifier(path[i+1:]) {
			return false
		}
		path = path[:i]
	}
}

func (s *scanner) clearPath(path string) {
	delete(s.tracked, path)
	delete(s.globalAlias, path)
	delete(s.methodAlias, path)
	delete(s.boundAlias, path)
	delete(s.knownOther, path)
	delete(s.knownEmpty, path)
}

type rhsClass struct {
	kind  string // store, global, method, bound, empty, other
	store string
	ref   methodRef
}

func (s *scanner) classifyRHS(rhs string) rhsClass {
	if m := rhsBindRe.FindStringSubmatch(rhs); m != nil {
		receiver := normalizePath(m[1])
		thisStore := s.resolveReceiver(normalizePath(m[3]))
		if s.resolveReceiver(receiver) != "" && thisStore != "" {
			return rhsClass{kind: "bound",
				ref: methodRef{store: thisStore, method: m[2]}}
		}
		return rhsClass{kind: "other"}
	}
	if m := rhsMethodRe.FindStringSubmatch(rhs); m != nil {
		if store := s.resolveReceiver(normalizePath(m[1])); store != "" {
			return rhsClass{kind: "method",
				ref: methodRef{store: store, method: m[2]}}
		}
		return rhsClass{kind: "other"}
	}
	if rhsEmptyRe.MatchString(rhs) {
		return rhsClass{kind: "empty"}
	}
	if m := rhsPathRe.FindStringSubmatch(rhs); m != nil {
		path := normalizePath(m[1])
		if ref, ok := s.boundAlias[path]; ok {
			return rhsClass{kind: "bound", ref: ref}
		}
		if ref, ok := s.methodAlias[path]; ok {
			return rhsClass{kind: "method", ref: ref}
		}
		if store := s.resolveReceiver(path); store != "" {
			return rhsClass{kind: "store", store: store}
		}
		if s.isGlobalPath(path) {
			return rhsClass{kind: "global"}
		}
		if s.knownEmpty[path] {
			return rhsClass{kind: "empty"}
		}
	}
	return rhsClass{kind: "other"}
}

func (s *scanner) applyClass(path string, class rhsClass) {
	s.clearPath(path)
	switch class.kind {
	case "store":
		s.tracked[path] = class.store
	case "global":
		s.globalAlias[path] = true
	case "method":
		s.methodAlias[path] = class.ref
	case "bound":
		s.boundAlias[path] = class.ref
	case "empty":
		s.knownEmpty[path] = true
		if isShadowName(path) {
			s.shadowed[path] = true
		}
	default:
		s.knownOther[path] = true
		if isShadowName(path) {
			s.shadowed[path] = true
		}
	}
}

func (s *scanner) processAssign(e scanEvent) {
	// A write through a storage receiver is a key write,
	// not an alias assignment.
	if i := strings.LastIndex(e.path, "."); i > 0 {
		receiver, prop := e.path[:i], e.path[i+1:]
		if store := s.resolveReceiver(receiver); store != "" {
			switch e.op {
			case "=", "+=", "??=", "||=", "&&=":
				if !isStorageMember(prop) {
					s.emitPropWrite(store, prop, true, false)
				}
			}
			s.clearPath(e.path)
			return
		}
	}
	class := s.classifyRHS(e.rhs)
	switch e.op {
	case "=":
		s.applyClass(e.path, class)
	case "||=", "??=":
		// A tracked truthy value survives; a known-other
		// value may be truthy, so it stays other; an
		// empty or unknown slot takes the RHS.
		if _, ok := s.tracked[e.path]; ok || s.globalAlias[e.path] {
			return
		}
		if s.knownOther[e.path] && !s.knownEmpty[e.path] {
			return
		}
		s.applyClass(e.path, class)
	case "&&=":
		if s.knownEmpty[e.path] {
			return
		}
		if _, ok := s.tracked[e.path]; ok || s.globalAlias[e.path] {
			s.applyClass(e.path, class)
			return
		}
		s.applyClass(e.path, rhsClass{kind: "other"})
	default: // compound arithmetic etc. destroys the alias
		s.applyClass(e.path, rhsClass{kind: "other"})
	}
}

func (s *scanner) processDestructure(e scanEvent) {
	if strings.HasPrefix(e.entries, "\x00") {
		alias := e.entries[1:]
		if store := s.resolveReceiver(e.source); store != "" {
			s.applyClass(alias, rhsClass{kind: "store", store: store})
		} else if s.isGlobalPath(e.source) {
			s.applyClass(alias, rhsClass{kind: "global"})
		} else {
			s.applyClass(alias, rhsClass{kind: "other"})
		}
		return
	}
	type entry struct{ name, alias string }
	var entries []entry
	for _, part := range strings.Split(e.entries, ",") {
		m := destrEntryRe.FindStringSubmatch(part)
		if m == nil {
			continue
		}
		alias := m[2]
		if alias == "" {
			alias = m[1]
		}
		entries = append(entries, entry{m[1], alias})
	}
	if s.isGlobalPath(e.source) {
		for _, en := range entries {
			switch {
			case isStoreName(en.name):
				s.applyClass(en.alias, rhsClass{kind: "store", store: en.name})
			case isQualifier(en.name):
				s.applyClass(en.alias, rhsClass{kind: "global"})
			default:
				s.applyClass(en.alias, rhsClass{kind: "other"})
			}
		}
		return
	}
	if store := s.resolveReceiver(e.source); store != "" {
		for _, en := range entries {
			if isStorageMethod(en.name) {
				s.applyClass(en.alias, rhsClass{kind: "method",
					ref: methodRef{store: store, method: en.name}})
			} else {
				s.applyClass(en.alias, rhsClass{kind: "other"})
			}
		}
		return
	}
	for _, en := range entries {
		s.applyClass(en.alias, rhsClass{kind: "other"})
	}
}

func isStorageMethod(name string) bool {
	switch name {
	case "setItem", "getItem", "removeItem", "clear":
		return true
	}
	return false
}

// emitCall records a storage method call, resolving the
// key literal for plain, .call and .apply spellings. For
// call/apply the this-argument must itself resolve to a
// storage object, and that object is the one written.
func (s *scanner) emitCall(code string, literals []string,
	store, method, callKind string, argAt int) {
	if callKind == "" {
		key, hasKey := literalExpr(code, literals, argAt)
		s.emitOp(store, method, key, hasKey)
		return
	}
	thisArg, keyAt, ok := splitFirstArg(code, argAt)
	if !ok {
		return
	}
	thisStore := s.resolveReceiver(normalizePath(strings.TrimSpace(thisArg)))
	if thisStore == "" {
		return
	}
	if callKind == "apply" {
		keyAt = skipSpace(code, keyAt)
		if keyAt < len(code) && code[keyAt] == '[' {
			key, hasKey := literalExpr(code, literals, keyAt+1)
			s.emitOp(thisStore, method, key, hasKey)
			return
		}
		s.emitOp(thisStore, method, "", false)
		return
	}
	key, hasKey := literalExpr(code, literals, keyAt)
	s.emitOp(thisStore, method, key, hasKey)
}

// splitFirstArg returns the first argument text and the
// index just after the top-level comma following it. The
// scan is bounded: a receiver path is never huge, and an
// unbounded scan per call would be quadratic on crafted
// bodies with many comma-less calls.
func splitFirstArg(code string, i int) (string, int, bool) {
	depth := 0
	limit := i + 4096
	if limit > len(code) {
		limit = len(code)
	}
	for j := i; j < limit; j++ {
		switch code[j] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return "", 0, false
			}
			depth--
		case ',':
			if depth == 0 {
				return code[i:j], j + 1, true
			}
		}
	}
	return "", 0, false
}

func (s *scanner) emitOp(store, op, key string, hasKey bool) {
	category := ""
	if hasKey {
		category = keyCategory(key)
	}
	if op == "setItem" && category != "" {
		s.addSensitive(store, category)
		return
	}
	shape := store + ":" + op
	switch {
	case category != "":
		shape += ":" + category + "-key"
	case op != "clear" && !hasKey:
		shape += ":dynamic-key"
	}
	s.add(VerdictStorageUse, false, shape)
}

func (s *scanner) emitPropWrite(store, key string, hasKey, bracket bool) {
	if hasKey {
		if category := keyCategory(key); category != "" {
			s.addSensitive(store, category)
			return
		}
	}
	shape := store + ":property-write"
	if bracket {
		shape = store + ":bracket-write"
	}
	s.add(VerdictStorageUse, false, shape)
}

// addSensitive records a sensitive-shaped key write: loud
// for localStorage on a public host, quiet for
// sessionStorage and for loopback hosts (a dev origin is
// inventoried, not alarmed).
func (s *scanner) addSensitive(store, category string) {
	shape := store + ":" + category + "-key"
	if store == "localStorage" {
		s.add(VerdictLocalSensitiveKey, !s.loopback, shape)
	} else {
		s.add(VerdictSessionSensitiveKey, false, shape)
	}
}

// literalExpr reads a string literal or a concatenation
// of string literals at or after i in lexed code. A
// literal glued to a dynamic part is dynamic, not a key.
func literalExpr(code string, literals []string, i int) (string, bool) {
	i = skipSpace(code, i)
	parens := 0
	for i < len(code) && code[i] == '(' {
		parens++
		i = skipSpace(code, i+1)
	}
	var b strings.Builder
	for {
		m := placeholderRe.FindStringSubmatch(code[i:])
		if m == nil {
			return "", false
		}
		b.WriteString(literalValue(literals, m[1]))
		if b.Len() > 65536 {
			return "", false
		}
		i = skipSpace(code, i+len(m[0]))
		if i < len(code) && code[i] == '+' {
			next := skipSpace(code, i+1)
			if placeholderRe.MatchString(code[next:]) {
				i = next
				continue
			}
			return "", false // dynamic concatenation
		}
		for parens > 0 && i < len(code) && code[i] == ')' {
			parens--
			i = skipSpace(code, i+1)
		}
		if i < len(code) && code[i] != ',' && code[i] != ')' &&
			code[i] != ']' && code[i] != '}' {
			return "", false
		}
		return b.String(), true
	}
}

// concatLiterals joins the placeholder literals of a
// bracket-concatenated key, bounded in total length.
func concatLiterals(expr string, literals []string) (string, bool) {
	var b strings.Builder
	for _, m := range placeholderIdxRe.FindAllStringSubmatch(expr, -1) {
		b.WriteString(literalValue(literals, m[1]))
		if b.Len() > 65536 {
			return "", false
		}
	}
	return b.String(), true
}

func skipSpace(code string, i int) int {
	for i < len(code) && (code[i] == ' ' || code[i] == '\t' ||
		code[i] == '\n' || code[i] == '\r' || code[i] == '\f' || code[i] == '\v') {
		i++
	}
	return i
}

// boundaryBefore reports whether a match at i is not
// glued to a preceding identifier character or dot, so
// lookalike identifiers and member expressions stay inert.
func boundaryBefore(code string, i int) bool {
	if i == 0 {
		return true
	}
	c := code[i-1]
	return !isIdentByte(c) && c != '.' && c < 0x80
}

func normalizePath(path string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, path)
}

// keyCategory classifies a storage key NAME into the
// token/password/secret category it resembles, or "".
// The name itself is never recorded. Matching is by name
// segment (camel/snake/kebab split) and known compounds,
// so tokenizer/secretary/passwordless and metadata keys
// (token_type, jwt_issuer, password_hint) are not
// sensitive, while accessToken/client_secret/apiKey are.
func keyCategory(key string) string {
	segments := keySegments(key)
	if len(segments) == 0 {
		return ""
	}
	if metadataSegments[segments[len(segments)-1]] && len(segments) > 1 {
		return ""
	}
	// Whole-key shapes with no keyword segment.
	if len(segments) == 1 {
		switch segments[0] {
		case "auth", "bearer", "authorization":
			return "token"
		}
	}
	// Password wins over secret wins over token.
	for _, category := range []struct {
		name     string
		keywords []string
	}{
		{"password", []string{"password", "passwd", "pwd"}},
		{"secret", []string{"secret", "apikey", "privatekey",
			"credential", "credentials"}},
		{"token", []string{"token", "jwt"}},
	} {
		for _, seg := range segments {
			for _, kw := range category.keywords {
				if segmentMatches(seg, kw) {
					return category.name
				}
			}
		}
	}
	return ""
}

// metadataSegments are trailing name segments that make
// a key metadata about a credential, not the credential.
var metadataSegments = map[string]bool{
	"type": true, "expiry": true, "expires": true,
	"expiration": true, "issuer": true, "hint": true,
	"question": true, "count": true, "length": true,
	"enabled": true, "mode": true, "policy": true,
	"format": true, "version": true, "url": true,
	"endpoint": true, "required": true, "strength": true,
	"visible": true, "visibility": true, "state": true,
	"name": true, "label": true,
}

// segmentMatches reports whether one name segment is the
// keyword, a compound ending in it (accesstoken,
// clientsecret, userpassword), or the keyword plus a
// value-ish suffix (tokenvalue, secretkey, passwordhash).
// Tokenizer, secretary and passwordless match none.
func segmentMatches(seg, kw string) bool {
	seg = strings.TrimRight(seg, "0123456789")
	if seg == kw {
		return true
	}
	if strings.HasSuffix(seg, kw) && len(seg) > len(kw) {
		return true
	}
	if strings.HasPrefix(seg, kw) {
		switch seg[len(kw):] {
		case "value", "key", "hash", "code", "data", "string", "text":
			return true
		}
	}
	return false
}

// keySegments splits a key name on non-alphanumerics and
// camel-case transitions, lower-cased. Adjacent
// api/private + key segments fuse into apikey/privatekey.
func keySegments(key string) []string {
	var segments []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			segments = append(segments, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	runes := []rune(key)
	for i, r := range runes {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9') {
			flush()
			continue
		}
		if r >= 'A' && r <= 'Z' && cur.Len() > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) &&
				runes[i+1] >= 'a' && runes[i+1] <= 'z'
			if prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' ||
				(prev >= 'A' && prev <= 'Z' && nextLower) {
				flush()
			}
		}
		cur.WriteRune(r)
	}
	flush()
	fused := segments[:0]
	for i := 0; i < len(segments); i++ {
		if (segments[i] == "api" || segments[i] == "private") &&
			i+1 < len(segments) && segments[i+1] == "key" {
			fused = append(fused, segments[i]+"key")
			i++
			continue
		}
		fused = append(fused, segments[i])
	}
	return fused
}

func isStorageMember(prop string) bool {
	switch prop {
	case "setItem", "getItem", "removeItem", "clear", "key", "length":
		return true
	}
	return false
}

// parsePage parses a recorded page URL. Browsers
// percent-decode the host before resolving it; Go's
// parser rejects escapes there, so a host that only
// parses after decoding is decoded and re-parsed
// (the decoded host must be plain host characters).
func parsePage(raw string) (*url.URL, error) {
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
// control/format characters, so padded spellings of one
// identity aggregate together and a label cannot inject
// lines into a rendered detail. Empty stays "".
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
	return unicode.Is(unicode.Cf, r) ||
		r >= 0x200b && r <= 0x200f || r == 0x2060 ||
		r == 0xfeff || r == 0x00ad || r == 0x061c ||
		r == 0x180e || r >= 0x202a && r <= 0x202e ||
		r >= 0x2066 && r <= 0x2069 ||
		r >= 0xfe00 && r <= 0xfe0f
}

// normalizeMethod upper-cases a method and drops
// whitespace, control and format characters inside it,
// so " post " and "P OST" aggregate with POST.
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

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped,
// control/format-bearing and credential name=value
// segments are redacted whole, and token-shaped segments
// fold via models.FoldPathSegment. Userinfo, query and
// fragment never enter the template.
func templateOf(raw string) string {
	u, err := parsePage(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.FieldsFunc(u.Path, func(r rune) bool {
		return r == '/' || r == '\\'
	}) {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		switch {
		case hasControlOrFormat(seg), isSensitiveNameValue(seg):
			parts = append(parts, "{redacted}")
		case isIDShaped(seg):
			parts = append(parts, "{id}")
		default:
			parts = append(parts, models.FoldPathSegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

// hasControlOrFormat reports whether a decoded path
// segment carries control, line-separator or format
// characters (e.g. a %0a segment): such a segment is
// redacted whole so it can neither inject Detail lines
// nor carry a secret past the fold.
func hasControlOrFormat(seg string) bool {
	for _, r := range seg {
		if r < 0x20 || r == 0x7f || r == 0x85 ||
			r == 0x2028 || r == 0x2029 ||
			unicode.Is(unicode.Cf, r) || isFormatRune(r) {
			return true
		}
	}
	return false
}

// isSensitiveNameValue reports whether a path segment is
// a credential/identifier name=value pair (token=...,
// jsessionid=..., user_id=...), whose value must not
// ride into the template however short it is.
func isSensitiveNameValue(seg string) bool {
	i := strings.Index(seg, "=")
	if i <= 0 {
		return false
	}
	name := strings.ToLower(seg[:i])
	if keyCategory(name) != "" {
		return true
	}
	switch name {
	case "id", "sid", "session", "sessionid", "jsessionid",
		"phpsessid", "key", "auth", "bearer", "credential",
		"credentials":
		return true
	}
	return strings.HasSuffix(name, "_id") ||
		strings.HasSuffix(name, "-id")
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
