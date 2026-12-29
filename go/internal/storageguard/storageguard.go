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
	"unicode/utf8"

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
// Hand-built entries get the same scrubbing Analyze
// applies, so a secret-shaped method, template,
// identity or shape never prints (wave 11, mirroring
// cookieprefix 2026-12-19).
func (e Entry) Detail() string {
	method := normalizeMethod(e.Method)
	template := scrubTemplate(e.Template)
	var idList []string
	for _, id := range e.Identities {
		if id = normalizeLabel(id); id != "" {
			idList = append(idList, id)
		}
	}
	ids := strings.Join(capDedup(idList), ", ")
	var shapeList []string
	for _, s := range e.Shapes {
		if isKnownShape(s) {
			shapeList = append(shapeList, s)
		}
	}
	shapes := strings.Join(capDedup(shapeList), ", ")
	seenStatus := map[int]bool{}
	statuses := []int{}
	for _, st := range e.Statuses {
		if st < 100 || st > 599 || seenStatus[st] {
			continue
		}
		seenStatus[st] = true
		statuses = append(statuses, st)
		if len(statuses) == 64 {
			break
		}
	}
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	if shapes == "" && len(e.Shapes) > 0 {
		shapes = "unrecognised shapes"
	}
	switch e.Verdict {
	case VerdictLocalSensitiveKey:
		return fmt.Sprintf("%s %s writes a sensitive-shaped key to localStorage (%s) — any script on the origin can read it back, so one XSS exfiltrates it and it persists across sessions; signal only: the value may be harmless; fix if confirmed: keep tokens/secrets in HttpOnly cookies, never Web Storage; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	case VerdictSessionSensitiveKey:
		return fmt.Sprintf("%s %s writes a sensitive-shaped key to sessionStorage (%s) — readable by any script on the origin while the tab lives; signal only: the value may be harmless; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	case VerdictStorageUse:
		return fmt.Sprintf("%s %s uses Web Storage (%s) — inventoried so storage surface is visible beside the sensitive-key shapes; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	default:
		return fmt.Sprintf("%s %s carries Web Storage shapes (%s) with an unrecognised verdict — not judged; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	}
}

// capDedup de-duplicates a Detail list and caps it, so a
// hand-built entry with a huge or repeated identity/shape
// list cannot mint an unbounded Detail line (wave 41,
// mirroring basetag wave 38).
func capDedup(list []string) []string {
	seen := map[string]bool{}
	out := list[:0]
	for _, v := range list {
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
		if len(out) == 64 {
			break
		}
	}
	return out
}

// isKnownShape reports whether a shape is one scan can
// emit; Detail prints no other shape string.
func isKnownShape(shape string) bool {
	parts := strings.Split(shape, ":")
	if len(parts) < 2 || len(parts) > 3 || !isStoreName(parts[0]) {
		return false
	}
	switch parts[1] {
	case "setItem", "getItem", "removeItem", "clear", "delete",
		"property-write", "bracket-write",
		"token-key", "password-key", "secret-key":
	default:
		return false
	}
	if len(parts) == 3 {
		switch parts[2] {
		case "token-key", "password-key", "secret-key", "dynamic-key":
		default:
			return false
		}
	}
	return true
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
		code = h29bNormalizeReflectGet(code, literals)
		s.scanCode(code, literals)
	}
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

const pathPat = `[A-Za-z_$][A-Za-z0-9_$]*(?:\s*\[\s*[0-9]+\s*\])*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*(?:\s*\[\s*[0-9]+\s*\])*)*`

var (
	opRe = regexp.MustCompile(`(` + pathPat + `)\s*\.\s*` +
		`(setItem|getItem|removeItem|clear)\s*` +
		`(?:\.\s*(call|apply)\s*)?\(`)
	assignRe = regexp.MustCompile(`(` + pathPat + `)\s*` +
		`(\?\?=|\|\|=|&&=|\+=|-=|\*\*=|\*=|/=|%=|<<=|>>>=|>>=|&=|\|=|\^=|=)`)
	bracketAssignRe = regexp.MustCompile(`(` + pathPat + `)\s*\[\s*` +
		"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)" +
		`\s*\]\s*(\?\?=|\|\|=|&&=|\+=|-=|\*\*=|\*=|/=|%=|<<=|>>>=|>>=|&=|\|=|\^=|=)`)
	bracketDynamicRe = regexp.MustCompile(`(` + pathPat + `)\s*\[[^\]]*\]\s*` +
		`(\?\?=|\|\|=|&&=|\+=|-=|\*\*=|\*=|/=|%=|<<=|>>>=|>>=|&=|\|=|\^=|=)`)
	methodCallRe = regexp.MustCompile(`(` + pathPat + `)\s*\.\s*(call|apply)\s*\(`)
	reflectSetRe = regexp.MustCompile(`(` + pathPat + `)\s*\.\s*(set|defineProperty|defineProperties|assign|deleteProperty)\s*\(`)
	incRe        = regexp.MustCompile(`(` + pathPat + `)\s*(\+\+|--)`)
	prefixIncRe  = regexp.MustCompile(`(\+\+|--)\s*(` + pathPat + `)`)
	bracketIncRe = regexp.MustCompile(`(` + pathPat + `)\s*\[\s*` +
		"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)" +
		`\s*\]\s*(\+\+|--)`)
	boundCallRe = regexp.MustCompile(`(` + pathPat + `)\s*\(`)
	// recv.method.bind(store)(key, v) and the .call/.apply
	// spellings of the bound function (wave 41).
	boundImmediateRe = regexp.MustCompile(`(` + pathPat + `)\s*\.\s*bind\s*\(\s*(` +
		pathPat + `)?\s*\)\s*(?:\.\s*(call|apply)\s*)?\(`)
	bindExprRe = regexp.MustCompile(`^\(?\s*(` + pathPat +
		`)\s*\.\s*bind\s*\(\s*(` + pathPat + `)?\s*\)\s*\)?$`)
	destructureRe = regexp.MustCompile(`\{\s*([^{}]*)\}\s*=\s*(` + pathPat + `)`)
	arrayDestrRe  = regexp.MustCompile(`\[\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\]\s*=\s*\[\s*(` + pathPat + `)\s*\]`)
	placeholderRe = regexp.MustCompile(`^\x01([0-9]+)\x02`)
	declShadowRe  = regexp.MustCompile(`\b(?:const|let|var|class|function)\s+` +
		`(localStorage|sessionStorage|window|globalThis|self|top|parent|frames|opener|document|Reflect|Object|Storage|String)\b`)
	commaShadowRe = regexp.MustCompile(`,\s*(localStorage|sessionStorage|window|globalThis|self|top|parent|frames|opener|document|Reflect|Object|Storage|String)\s*=`)
	funcParamsRe  = regexp.MustCompile(`\bfunction\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\(([^)]*)\)|` +
		`\bfunction\s*\(([^)]*)\)`)
	arrowParamsRe = regexp.MustCompile(`\(([^()]*)\)\s*=>`)
	catchRe       = regexp.MustCompile(`\bcatch\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	declEmptyRe   = regexp.MustCompile(`\b(?:let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:;|,)`)
	rhsBindRe     = regexp.MustCompile(`^\s*(?:await\s+)?\(?\s*(` + pathPat + `)\s*\.\s*` +
		`(setItem|getItem|removeItem|clear)\s*\.\s*bind\s*\(\s*(` + pathPat + `)\s*\)`)
	rhsMethodRe = regexp.MustCompile(`^\s*(?:await\s+)?\(?\s*(` + pathPat + `)\s*\.\s*` +
		`(setItem|getItem|removeItem|clear)\s*\)?\s*(?:$|[;,)\]}]|\|\||\?\?)`)
	rhsPathRe = regexp.MustCompile(`^\s*(?:await\s+)?\(?\s*(` + pathPat + `)\s*\)?\s*(?:$|[;,)\]}]|\|\||\?\?)`)
	// [store][0], {x: store}.x and {store}.store alias
	// spellings, and a ternary whose branches agree
	// (wave 41).
	rhsArrayRe   = regexp.MustCompile(`^\s*(?:await\s+)?\(?\s*\[\s*(` + pathPat + `)\s*\]\s*\[\s*0\s*\]`)
	rhsObjectRe  = regexp.MustCompile(`^\s*(?:await\s+)?\(?\s*\{\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*(` + pathPat + `)\s*\}\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	rhsShortRe   = regexp.MustCompile(`^\s*(?:await\s+)?\(?\s*\{\s*(` + pathPat + `)\s*\}\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	rhsTernaryRe = regexp.MustCompile(`^\s*[^?:;{}]+?\?\s*(` + pathPat + `)\s*:\s*(` + pathPat + `)\s*(?:$|[;,)\]}])`)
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
	evReflectWrite
	evIncWrite
	evBoundImmediate
	evDeleteWrite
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
	for _, m := range reflectSetRe.FindAllStringSubmatchIndex(code, -1) {
		// Reflect.set / Reflect.defineProperty /
		// Object.defineProperty(receiver, key, ...) is a
		// property write on the receiver (wave 11).
		addEvent(scanEvent{at: m[0], kind: evReflectWrite,
			path: normalizePath(code[m[2]:m[3]]),
			name: code[m[4]:m[5]], argAt: m[1]})
	}
	for _, m := range boundImmediateRe.FindAllStringSubmatchIndex(code, -1) {
		e := scanEvent{at: m[0], kind: evBoundImmediate,
			path: normalizePath(code[m[2]:m[3]]), argAt: m[1]}
		if m[4] >= 0 {
			e.source = normalizePath(code[m[4]:m[5]])
		}
		if m[6] >= 0 {
			e.callKind = code[m[6]:m[7]]
		}
		addEvent(e)
	}
	for _, m := range boundCallRe.FindAllStringSubmatchIndex(code, -1) {
		addEvent(scanEvent{at: m[0], kind: evBoundCall,
			path: normalizePath(code[m[2]:m[3]]), argAt: m[1]})
	}
	for _, m := range incRe.FindAllStringSubmatchIndex(code, -1) {
		addEvent(scanEvent{at: m[0], kind: evIncWrite,
			path: normalizePath(code[m[2]:m[3]])})
	}
	for _, m := range prefixIncRe.FindAllStringSubmatchIndex(code, -1) {
		addEvent(scanEvent{at: m[0], kind: evIncWrite,
			path: normalizePath(code[m[4]:m[5]])})
	}
	for _, m := range bracketIncRe.FindAllStringSubmatchIndex(code, -1) {
		key, ok := concatLiterals(code[m[4]:m[5]], literals)
		addEvent(scanEvent{at: m[0], kind: evBracketWrite,
			path: normalizePath(code[m[2]:m[3]]),
			key:  key, hasKey: ok, bracket: true})
	}
	// delete store.key / delete store["key"] /
	// delete store[dynamic] removes the key like
	// removeItem (review 2026-12-28). A literal bracket
	// key also matches the dynamic form; keep one event.
	deleteBracketAt := map[int]bool{}
	for _, m := range deleteBracketRe.FindAllStringSubmatchIndex(code, -1) {
		key, ok := concatLiterals(code[m[4]:m[5]], literals)
		deleteBracketAt[m[0]] = true
		addEvent(scanEvent{at: m[0], kind: evDeleteWrite,
			path: normalizePath(code[m[2]:m[3]]),
			key:  key, hasKey: ok, bracket: true})
	}
	for _, m := range deleteDynamicRe.FindAllStringSubmatchIndex(code, -1) {
		if deleteBracketAt[m[0]] {
			continue
		}
		addEvent(scanEvent{at: m[0], kind: evDeleteWrite,
			path: normalizePath(code[m[2]:m[3]]), bracket: true})
	}
	for _, m := range deletePropRe.FindAllStringSubmatchIndex(code, -1) {
		if deleteBracketAt[m[0]] {
			continue
		}
		addEvent(scanEvent{at: m[0], kind: evDeleteWrite,
			path: normalizePath(code[m[2]:m[3]])})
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
			} else if e.callKind != "" && s.isStoragePrototypePath(e.path) {
				// Storage.prototype.setItem.call(store, key, v):
				// emitCall verifies the this-argument is a
				// real storage object and writes that one.
				s.emitCall(code, literals, "localStorage", e.name, e.callKind, e.argAt)
			}
		case evReflectWrite:
			if s.isReflectPath(e.path, e.name) {
				if e.name == "assign" || e.name == "defineProperties" {
					// Object.assign(store, {key: v, ...}) and
					// Object.defineProperties(store, {key: {...}})
					// write every own key of the source object
					// (wave 23).
					s.emitObjectWrite(code, literals, e.argAt,
						e.name == "assign")
				} else if e.name == "deleteProperty" {
					// Reflect.deleteProperty(store, key)
					// removes the key like removeItem
					// (review 2026-12-28).
					s.emitCall(code, literals, "localStorage", "delete", "call", e.argAt)
				} else {
					// Same argument shape as setItem.call:
					// (receiver, key, ...) — emitCall resolves
					// the receiver and reads the key literal.
					s.emitCall(code, literals, "localStorage", "setItem", "call", e.argAt)
				}
			}
		case evIncWrite:
			// localStorage.token++ / --localStorage.token
			// writes the key back (wave 23).
			if i := strings.LastIndex(e.path, "."); i > 0 {
				receiver, prop := e.path[:i], e.path[i+1:]
				if store := s.resolveReceiver(receiver); store != "" &&
					!isStorageMember(prop) {
					s.emitPropWrite(store, prop, true, false)
				}
			}
		case evBracketWrite:
			if store := s.resolveReceiver(e.path); store != "" {
				s.emitPropWrite(store, e.key, e.hasKey, true)
			}
		case evDeleteWrite:
			if e.bracket {
				if store := s.resolveReceiver(e.path); store != "" &&
					!(e.hasKey && isStorageMember(e.key)) {
					s.emitOp(store, "delete", e.key, e.hasKey)
				}
			} else if i := strings.LastIndex(e.path, "."); i > 0 {
				receiver, prop := e.path[:i], e.path[i+1:]
				if store := s.resolveReceiver(receiver); store != "" &&
					!isStorageMember(prop) {
					s.emitOp(store, "delete", prop, true)
				}
			}
		case evMethodCall:
			if ref, ok := s.boundAlias[e.path]; ok && ref.store != "" {
				// A bound method writes its bound store
				// whatever this-argument call/apply pass.
				s.emitBoundCall(code, literals, ref, e.callKind, e.argAt)
			} else if ref, ok := s.methodAlias[e.path]; ok {
				s.emitCall(code, literals, ref.store, ref.method, e.callKind, e.argAt)
			} else if e.callKind == "apply" && s.isReflectPath(e.path, "apply") {
				// Reflect.apply(store.setItem, store, [key, v])
				// and the Storage.prototype spelling (wave 23).
				s.emitReflectApply(code, literals, e.argAt)
			}
		case evBoundCall:
			if ref, ok := s.boundAlias[e.path]; ok && ref.store != "" {
				key, hasKey := s.literalExpr(code, literals, e.argAt)
				s.emitOp(ref.store, ref.method, key, hasKey)
			}
		case evBoundImmediate:
			if ref, ok := s.resolveBindExpr(e.path, e.source); ok {
				s.emitBoundCall(code, literals, ref, e.callKind, e.argAt)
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
	for _, name := range importShadowNames(code) {
		s.shadowed[name] = true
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
	return name == "localStorage" || name == "sessionStorage" ||
		name == "document" ||
		name == "Reflect" || name == "Object" || name == "Storage" ||
		name == "String" || isQualifier(name)
}

// isReflectPath reports whether a path denotes the global
// Reflect or Object object (bare unshadowed, or qualified
// through a global path), for Reflect.set /
// Reflect.defineProperty / Object.defineProperty writes.
func (s *scanner) isReflectPath(path, name string) bool {
	switch name {
	case "set", "apply", "deleteProperty":
		if !strings.HasSuffix(path, "Reflect") {
			return false
		}
	case "assign", "defineProperties":
		if !strings.HasSuffix(path, "Object") {
			return false
		}
	case "defineProperty":
		if !strings.HasSuffix(path, "Reflect") &&
			!strings.HasSuffix(path, "Object") {
			return false
		}
	}
	if i := strings.LastIndex(path, "."); i > 0 {
		return s.isGlobalPath(path[:i])
	}
	return !s.shadowed[path] && !s.knownOther[path]
}

// isStoragePrototypePath reports whether a path denotes
// Storage.prototype, whose setItem only writes when
// called with a real storage this-argument.
func (s *scanner) isStoragePrototypePath(path string) bool {
	if path == "Storage.prototype" {
		return !s.shadowed["Storage"] && !s.knownOther["Storage"]
	}
	if strings.HasSuffix(path, ".Storage.prototype") {
		return s.isGlobalPath(strings.TrimSuffix(path, ".Storage.prototype"))
	}
	return false
}

func isQualifier(name string) bool {
	switch name {
	case "window", "globalThis", "self", "top", "parent",
		"frames", "opener":
		return true
	}
	return false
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
// alias, window.window-style chains of those, or
// document.defaultView (the Window object) reached
// through an unshadowed document or a global path
// (2026-12-29).
func (s *scanner) isGlobalPath(path string) bool {
	for {
		if path == "document.defaultView" {
			return !s.shadowed["document"] && !s.knownOther["document"]
		}
		if strings.HasSuffix(path, ".document.defaultView") {
			head := strings.TrimSuffix(path, ".document.defaultView")
			if head != "" && s.isGlobalPath(head) {
				return true
			}
			return false
		}
		if s.globalAlias[path] {
			return true
		}
		// A named frame window (frames.myFrame,
		// window.frames.myFrame) is a Window object
		// exactly as frames[0] is (2026-12-29b); the
		// frame name is a single identifier segment
		// after a frames segment on a global path.
		if i := strings.LastIndex(path, ".frames."); i >= 0 {
			name := path[i+len(".frames."):]
			if name != "" && !strings.Contains(name, ".") &&
				!isStoreName(name) && !isQualifier(name) &&
				name != "document" && s.isGlobalPath(path[:i]) {
				return true
			}
		}
		if strings.HasPrefix(path, "frames.") {
			name := path[len("frames."):]
			if name != "" && !strings.Contains(name, ".") &&
				!isStoreName(name) && !isQualifier(name) &&
				name != "document" {
				return !s.shadowed["frames"] && !s.knownOther["frames"]
			}
		}
		path = review28bStripFrameIndex(path)
		if s.globalAlias[path] {
			return true
		}
		if isQualifier(path) {
			return !s.shadowed[path] && !s.knownOther[path]
		}
		i := strings.LastIndex(path, ".")
		if i <= 0 || !isQualifier(review28bStripFrameIndex(path[i+1:])) {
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
		if (s.resolveReceiver(receiver) != "" ||
			s.isStoragePrototypePath(receiver)) && thisStore != "" {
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
		if s.isStoragePrototypePath(normalizePath(m[1])) {
			// Unbound prototype method: only a .call/.apply
			// with a storage this-argument writes (store "").
			return rhsClass{kind: "method",
				ref: methodRef{store: "", method: m[2]}}
		}
		return rhsClass{kind: "other"}
	}
	if rhsEmptyRe.MatchString(rhs) {
		return rhsClass{kind: "empty"}
	}
	if m := rhsArrayRe.FindStringSubmatch(rhs); m != nil {
		return s.classifyPathValue(normalizePath(m[1]))
	}
	if m := rhsObjectRe.FindStringSubmatch(rhs); m != nil {
		if m[1] == m[3] {
			return s.classifyPathValue(normalizePath(m[2]))
		}
		return rhsClass{kind: "other"}
	}
	if m := rhsShortRe.FindStringSubmatch(rhs); m != nil {
		path := normalizePath(m[1])
		if tail := path[strings.LastIndex(path, ".")+1:]; tail == m[2] {
			return s.classifyPathValue(path)
		}
		return rhsClass{kind: "other"}
	}
	if m := rhsTernaryRe.FindStringSubmatch(rhs); m != nil {
		// Only a ternary whose branches denote the same
		// thing aliases it; disagreeing branches stay
		// unknown rather than guessed (wave 41).
		a := s.classifyPathValue(normalizePath(m[1]))
		b := s.classifyPathValue(normalizePath(m[2]))
		if a == b && a.kind != "other" {
			return a
		}
		return rhsClass{kind: "other"}
	}
	if m := rhsPathRe.FindStringSubmatch(rhs); m != nil {
		return s.classifyPathValue(normalizePath(m[1]))
	}
	return rhsClass{kind: "other"}
}

// classifyPathValue classifies a bare path value: tracked
// alias, storage object, global object, storage method,
// known-empty, or other.
func (s *scanner) classifyPathValue(path string) rhsClass {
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
	if i := strings.LastIndex(path, "."); i > 0 &&
		isStorageMethod(path[i+1:]) {
		if store := s.resolveReceiver(path[:i]); store != "" {
			return rhsClass{kind: "method",
				ref: methodRef{store: store, method: path[i+1:]}}
		}
		if s.isStoragePrototypePath(path[:i]) {
			return rhsClass{kind: "method",
				ref: methodRef{store: "", method: path[i+1:]}}
		}
	}
	if s.knownEmpty[path] {
		return rhsClass{kind: "empty"}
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
			// Every compound assignment is a
			// read-modify-write of the key, not
			// just += (wave 41).
			case "=", "+=", "-=", "*=", "/=", "%=", "**=",
				"<<=", ">>=", ">>>=", "&=", "|=", "^=",
				"??=", "||=", "&&=":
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

// resolveBindExpr resolves fn.bind(thisArg) where fn is a
// storage method, a Storage.prototype method, or a tracked
// method/bound alias. The bound store is the this-argument
// (rebinding a bound function keeps its first store); a
// bind to a non-storage this throws on call and writes
// nothing (wave 41).
func (s *scanner) resolveBindExpr(fn, thisPath string) (methodRef, bool) {
	if ref, ok := s.boundAlias[fn]; ok && ref.store != "" {
		return ref, true
	}
	store := s.resolveReceiver(thisPath)
	if store == "" {
		return methodRef{}, false
	}
	if ref, ok := s.methodAlias[fn]; ok {
		return methodRef{store: store, method: ref.method}, true
	}
	if i := strings.LastIndex(fn, "."); i > 0 &&
		isStorageMethod(fn[i+1:]) &&
		(s.resolveReceiver(fn[:i]) != "" ||
			s.isStoragePrototypePath(fn[:i])) {
		return methodRef{store: store, method: fn[i+1:]}, true
	}
	return methodRef{}, false
}

// emitBoundCall records a bound storage method invocation:
// plain, .call and .apply spellings all write the bound
// store, ignoring any this-argument (wave 41).
func (s *scanner) emitBoundCall(code string, literals []string,
	ref methodRef, callKind string, argAt int) {
	switch callKind {
	case "":
		key, hasKey := s.literalExpr(code, literals, argAt)
		s.emitOp(ref.store, ref.method, key, hasKey)
	case "apply":
		_, keyAt, ok := splitFirstArg(code, argAt)
		if !ok {
			return
		}
		keyAt = skipSpace(code, keyAt)
		if keyAt < len(code) && code[keyAt] == '[' {
			key, hasKey := s.literalExpr(code, literals, keyAt+1)
			s.emitOp(ref.store, ref.method, key, hasKey)
			return
		}
		s.emitOp(ref.store, ref.method, "", false)
	default: // call
		_, keyAt, ok := splitFirstArg(code, argAt)
		if !ok {
			return
		}
		key, hasKey := s.literalExpr(code, literals, keyAt)
		s.emitOp(ref.store, ref.method, key, hasKey)
	}
}

// emitCall records a storage method call, resolving the
// key literal for plain, .call and .apply spellings. For
// call/apply the this-argument must itself resolve to a
// storage object, and that object is the one written.
func (s *scanner) emitCall(code string, literals []string,
	store, method, callKind string, argAt int) {
	if callKind == "" {
		key, hasKey := s.literalExpr(code, literals, argAt)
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
			key, hasKey := s.literalExpr(code, literals, keyAt+1)
			s.emitOp(thisStore, method, key, hasKey)
			return
		}
		s.emitOp(thisStore, method, "", false)
		return
	}
	key, hasKey := s.literalExpr(code, literals, keyAt)
	s.emitOp(thisStore, method, key, hasKey)
}

type argRange struct{ start, end int }

// splitArgs splits a call argument list starting just
// after '(' into top-level argument ranges, bounded so a
// crafted comma-less call cannot force a quadratic scan.
func splitArgs(code string, i int) ([]argRange, bool) {
	limit := i + 16384
	if limit > len(code) {
		limit = len(code)
	}
	var args []argRange
	depth, start := 0, i
	for j := i; j < limit; j++ {
		switch code[j] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				if code[j] != ')' {
					return nil, false
				}
				return append(args, argRange{start, j}), true
			}
			depth--
		case ',':
			if depth == 0 {
				args = append(args, argRange{start, j})
				start = j + 1
				if len(args) > 16 {
					return nil, false
				}
			}
		}
	}
	return nil, false
}

// emitObjectWrite records Object.assign /
// Object.defineProperties writes onto a storage object:
// every literal own key of each source object is a
// property write; a non-literal source or computed key
// is one dynamic write (wave 23).
func (s *scanner) emitObjectWrite(code string, literals []string, argAt int, assign bool) {
	args, ok := splitArgs(code, argAt)
	if !ok || len(args) < 2 {
		return
	}
	target := normalizePath(strings.TrimSpace(code[args[0].start:args[0].end]))
	store := s.resolveReceiver(target)
	if store == "" {
		return
	}
	sources := args[1:]
	if !assign {
		sources = sources[:1]
	}
	for _, src := range sources {
		at := skipSpace(code, src.start)
		if at >= src.end || code[at] != '{' {
			s.emitPropWrite(store, "", false, true)
			continue
		}
		keys, dynamic := objectLiteralKeys(code, literals, at)
		for _, key := range keys {
			s.emitPropWrite(store, key, true, false)
		}
		for ; dynamic > 0; dynamic-- {
			s.emitPropWrite(store, "", false, true)
		}
		if len(keys) == 0 && dynamic == 0 {
			s.emitPropWrite(store, "", false, true)
		}
	}
}

// objectLiteralKeys reads the top-level keys of an object
// literal at code[start]=='{': identifier, string-literal
// (concatenated) and computed-literal keys, shorthand and
// get/set/async spellings included. Spread and computed
// dynamic keys count as dynamic. Bounded in scan and count.
func objectLiteralKeys(code string, literals []string, start int) ([]string, int) {
	return objectLiteralKeysDepth(code, literals, start, 0)
}

func objectLiteralKeysDepth(code string, literals []string, start, depth int) ([]string, int) {
	limit := start + 16384
	if limit > len(code) {
		limit = len(code)
	}
	var keys []string
	dynamic := 0
	i := start + 1
	for i < limit && len(keys)+dynamic < 128 {
		i = skipSpace(code, i)
		if i >= limit || code[i] == '}' {
			break
		}
		if code[i] == ',' {
			i++
			continue
		}
		// {...{access_token: v}} writes the inner
		// literal's keys; spread of anything else is
		// dynamic (wave 41).
		spreadLiteral := false
		if strings.HasPrefix(code[i:], "...") && depth < 8 {
			if j := skipSpace(code, i+3); j < limit && code[j] == '{' {
				inner, innerDynamic := objectLiteralKeysDepth(
					code, literals, j, depth+1)
				keys = append(keys, inner...)
				dynamic += innerDynamic
				i = j
				spreadLiteral = true
			}
		}
		if !spreadLiteral {
			key, hasKey, next := objectKeyAt(code, literals, i)
			if hasKey {
				keys = append(keys, key)
			} else {
				dynamic++
			}
			i = next
		}
		// Skip the rest of this entry to its top-level
		// comma or the object's closing brace.
		braceDepth := 0
		for i < limit {
			switch code[i] {
			case '(', '[', '{':
				braceDepth++
			case ')', ']':
				if braceDepth > 0 {
					braceDepth--
				}
			case '}':
				if braceDepth == 0 {
					return keys, dynamic
				}
				braceDepth--
			case ',':
				if braceDepth == 0 {
					i++
					goto nextEntry
				}
			}
			i++
		}
	nextEntry:
	}
	return keys, dynamic
}

// objectKeyAt parses one object-literal key at i,
// returning the key, whether it is literal, and where
// the entry remainder begins.
func objectKeyAt(code string, literals []string, i int) (string, bool, int) {
	if strings.HasPrefix(code[i:], "...") {
		return "", false, i + 3
	}
	if m := placeholderRe.FindStringSubmatch(code[i:]); m != nil {
		key := literalValue(literals, m[1])
		j := skipSpace(code, i+len(m[0]))
		for j < len(code) && code[j] == '+' {
			next := skipSpace(code, j+1)
			m2 := placeholderRe.FindStringSubmatch(code[next:])
			if m2 == nil {
				return "", false, j
			}
			key += literalValue(literals, m2[1])
			if len(key) > 65536 {
				return "", false, next
			}
			j = skipSpace(code, next+len(m2[0]))
		}
		return key, true, j
	}
	if code[i] == '[' {
		inner := skipSpace(code, i+1)
		if key, ok, next := objectKeyAt(code, literals, inner); ok {
			if end := skipSpace(code, next); end < len(code) && code[end] == ']' {
				return key, true, end + 1
			}
		}
		return "", false, i + 1
	}
	if name := identStartRe.FindString(code[i:]); name != "" {
		j := skipSpace(code, i+len(name))
		// get/set/async prefixes: the real key follows.
		if (name == "get" || name == "set" || name == "async") &&
			j < len(code) && code[j] != ':' && code[j] != ',' &&
			code[j] != '}' && code[j] != '(' {
			return objectKeyAt(code, literals, j)
		}
		return name, true, j
	}
	// Numeric or other key shapes: literal, never sensitive.
	j := i
	for j < len(code) && code[j] != ':' && code[j] != ',' && code[j] != '}' {
		j++
	}
	return code[i:j], true, j
}

// emitReflectApply records Reflect.apply(fn, thisArg,
// [key, ...]) where fn is a storage method, a
// Storage.prototype method or a tracked method/bound
// alias; the this-argument (or the bound store) is the
// object written (wave 23).
func (s *scanner) emitReflectApply(code string, literals []string, argAt int) {
	args, ok := splitArgs(code, argAt)
	if !ok || len(args) < 3 {
		return
	}
	fnText := strings.TrimSpace(code[args[0].start:args[0].end])
	fn := normalizePath(strings.Trim(fnText, "()"))
	var ref methodRef
	if m := bindExprRe.FindStringSubmatch(fnText); m != nil {
		// Reflect.apply(store.setItem.bind(store), null,
		// [key, v]): the bound store is written (wave 41).
		bound, ok := s.resolveBindExpr(normalizePath(m[1]),
			normalizePath(m[2]))
		if !ok {
			return
		}
		ref = bound
	} else if bound, ok := s.boundAlias[fn]; ok {
		ref = bound
	} else if alias, ok := s.methodAlias[fn]; ok {
		ref = alias
	} else if i := strings.LastIndex(fn, "."); i > 0 &&
		isStorageMethod(fn[i+1:]) &&
		(s.resolveReceiver(fn[:i]) != "" ||
			s.isStoragePrototypePath(fn[:i])) {
		ref = methodRef{method: fn[i+1:]}
	} else {
		return
	}
	store := ref.store
	if store == "" {
		thisArg := normalizePath(strings.TrimSpace(
			code[args[1].start:args[1].end]))
		store = s.resolveReceiver(thisArg)
		if store == "" {
			return
		}
	}
	at := skipSpace(code, args[2].start)
	if at < args[2].end && code[at] == '[' {
		key, hasKey := s.literalExpr(code, literals, at+1)
		s.emitOp(store, ref.method, key, hasKey)
		return
	}
	s.emitOp(store, ref.method, "", false)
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
// String("key") and "key".toString()/.valueOf() name the
// same literal key (wave 41); a shadowed String does not.
func (s *scanner) literalExpr(code string, literals []string, i int) (string, bool) {
	key, end, ok := s.literalExprEnd(code, literals, i, 0)
	if !ok {
		return "", false
	}
	end = skipSpace(code, end)
	if end < len(code) && code[end] != ',' && code[end] != ')' &&
		code[end] != ']' && code[end] != '}' {
		return "", false
	}
	return key, true
}

func (s *scanner) literalExprEnd(code string, literals []string,
	i, depth int) (string, int, bool) {
	if depth > 8 {
		return "", 0, false
	}
	i = skipSpace(code, i)
	parens := 0
	for i < len(code) && code[i] == '(' {
		parens++
		i = skipSpace(code, i+1)
	}
	var b strings.Builder
	for {
		part, next, ok := s.literalPart(code, literals, i, depth)
		if !ok {
			return "", 0, false
		}
		b.WriteString(part)
		if b.Len() > 65536 {
			return "", 0, false
		}
		i = skipSpace(code, next)
		// "key".toString() / .valueOf() is the same key.
		for _, suffix := range []string{".toString()", ".valueOf()"} {
			if strings.HasPrefix(code[i:], suffix) {
				i = skipSpace(code, i+len(suffix))
			}
		}
		if i < len(code) && code[i] == '+' {
			i = skipSpace(code, i+1)
			continue
		}
		break
	}
	for parens > 0 && i < len(code) && code[i] == ')' {
		parens--
		i = skipSpace(code, i+1)
	}
	if parens > 0 {
		return "", 0, false
	}
	return b.String(), i, true
}

// literalPart reads one concatenation part: a placeholder
// literal or a String(...) wrapper around a literal
// expression.
func (s *scanner) literalPart(code string, literals []string,
	i, depth int) (string, int, bool) {
	if m := placeholderRe.FindStringSubmatch(code[i:]); m != nil {
		return literalValue(literals, m[1]), i + len(m[0]), true
	}
	rest := code[i:]
	for _, qualifier := range []string{"window.", "globalThis.", "self."} {
		if strings.HasPrefix(rest, qualifier) &&
			s.isGlobalPath(strings.TrimSuffix(qualifier, ".")) {
			rest = rest[len(qualifier):]
			i += len(qualifier)
			break
		}
	}
	if strings.HasPrefix(rest, "String") &&
		!s.shadowed["String"] && !s.knownOther["String"] {
		j := skipSpace(code, i+len("String"))
		if j < len(code) && code[j] == '(' {
			key, end, ok := s.literalExprEnd(code, literals, j+1, depth+1)
			if !ok {
				return "", 0, false
			}
			end = skipSpace(code, end)
			if end < len(code) && code[end] == ')' {
				return key, end + 1, true
			}
		}
	}
	return "", 0, false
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
	// Fullwidth, homoglyph and format-character spellings
	// name the same credential shape (tоken, ｔｏｋｅｎ,
	// tok\u200ben) (wave 23).
	segments := keySegments(foldLookalikes(key))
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
			"encryptionkey", "signingkey", "masterkey",
			"sessionkey", "authkey", "accesskey",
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
	// Plural key names (tokens, secrets, refreshTokens)
	// hold the same credential shape (wave 11).
	if strings.HasSuffix(seg, "s") && segmentMatches(seg[:len(seg)-1], kw) {
		return true
	}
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
// api/private/encryption/signing/master/session/auth/
// access + key segments fuse into the compound.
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
		if (segments[i] == "api" || segments[i] == "private" ||
			segments[i] == "encryption" || segments[i] == "signing" ||
			segments[i] == "master" || segments[i] == "session" ||
			segments[i] == "auth" || segments[i] == "access") &&
			i+1 < len(segments) &&
			(segments[i+1] == "key" || segments[i+1] == "keys") {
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
	raw = normalizeRawURL(raw)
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

// normalizeLabel folds an identity label: lookalikes and
// format characters fold so spelling twins aggregate,
// case folds, and a secret/email-shaped or oversized
// label renders {redacted}~hash so distinct labels stay
// distinct without printing (wave 11). Empty stays "".
func normalizeLabel(label string) string {
	label = foldLookalikes(label)
	label = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if r < 0x20 || r == 0x7f || isFormatRune(r) {
			return -1
		}
		return r
	}, label)
	label = strings.ToLower(strings.Join(strings.Fields(label), " "))
	if label == "" {
		return ""
	}
	if containsSecretShape(label) || strings.ContainsAny(label, "@,;") ||
		isCredentialPairLabel(label) ||
		utf8.RuneCountInString(label) > 64 {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return label
}

// isCredentialPairLabel reports whether a label is a
// credential name=value or name:value pair
// (token=..., access_token:...), whose value must not
// print as an identity (wave 41).
func isCredentialPairLabel(label string) bool {
	if isSensitiveNameValue(label) {
		return true
	}
	if name, _, ok := strings.Cut(label, ":"); ok &&
		(keyCategory(name) != "" || isColonCredentialName(name)) {
		return true
	}
	return false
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

// normalizeMethod folds a method: fullwidth/format
// spellings aggregate with the plain verb, and a
// secret-shaped, oversized or non-method-shaped method
// renders {redacted} instead of printing (wave 11).
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f ||
			isFormatRune(r) {
			return -1
		}
		return r
	}, foldLookalikes(method))
	method = strings.ToUpper(method)
	if method == "" {
		return ""
	}
	if containsSecretShape(method) || utf8.RuneCountInString(method) > 16 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

// foldLookalikes folds fullwidth ASCII and Cyrillic/Greek
// homoglyph letters to the Latin letter they imitate and
// drops format/bidi/variation characters, so spelling
// twins aggregate and spoofing bytes never print.
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		if folded, ok := foldMathCircled(r); ok {
			return folded
		}
		return foldFullwidthFormatRune(r)
	}, s)
}

// foldMathCircled folds mathematical alphanumeric and
// circled/parenthesised letters to the ASCII letter they
// imitate (𝐭𝐨𝐤𝐞𝐧, ⓣⓞⓚⓔⓝ), so lookalike key names
// classify like the plain spelling (wave 41). Hostnames
// deliberately do not use this: a mathematical
// localhost is not loopback.
func foldMathCircled(r rune) (rune, bool) {
	for _, base := range []rune{
		0x1d400, 0x1d434, 0x1d468, 0x1d49c, 0x1d4d0,
		0x1d504, 0x1d538, 0x1d56c, 0x1d5a0, 0x1d5d4,
		0x1d608, 0x1d63c, 0x1d670,
	} {
		if r >= base && r < base+26 {
			return 'A' + r - base, true
		}
		if r >= base+26 && r < base+52 {
			return 'a' + r - base - 26, true
		}
	}
	switch {
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6, true
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0, true
	case r >= 0x249c && r <= 0x24b5:
		return 'a' + r - 0x249c, true
	}
	return r, false
}

// foldFullwidthFormat is foldLookalikes without the
// homoglyph fold, for hostnames.
func foldFullwidthFormat(s string) string {
	return strings.Map(foldFullwidthFormatRune, s)
}

func foldFullwidthFormatRune(r rune) rune {
	switch {
	case r >= 0xff01 && r <= 0xff5e:
		return r - 0xfee0
	case r == 0x3000:
		return ' '
	case r == 0x00ad || r == 0x061c || r == 0x180e ||
		r >= 0x200b && r <= 0x200f ||
		r >= 0x202a && r <= 0x202e ||
		r >= 0x2060 && r <= 0x2064 ||
		r >= 0x2066 && r <= 0x206f ||
		r == 0xfeff || r >= 0xfe00 && r <= 0xfe0f:
		return -1
	}
	return r
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'ν': 'v', 'κ': 'k',
	'ι': 'i', 'ω': 'w', 'χ': 'x',
}

// containsSecretShape reports whether a string carries a
// credential shape anywhere: a known provider prefix
// glued into it, or a token-shaped field.
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-live-", "sk_live_", "rk_live", "whsec_", "npm_", "hf_",
		"pypi-", "xoxe-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
		"glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxs-",
		"akia", "asia", "aiza", "-----begin",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '/' || r == ':' || r == '|' ||
			r == ',' || r == ';' || r == '{' || r == '}'
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

// normalizeRawURL applies the WHATWG cleanups a browser
// applies before navigating: leading/trailing C0-or-space
// trimmed, tab/CR/LF removed anywhere, and for the
// special http/https schemes backslashes are slashes and
// a missing "//" still names a host (wave 11).
func normalizeRawURL(raw string) string {
	// A BOM / format-character prefix is recorder drift,
	// not part of the scheme (wave 41).
	raw = strings.TrimFunc(raw, func(r rune) bool {
		return r <= 0x20 || r == 0xfeff || r == 0x200b ||
			r == 0x2060 || r == 0x00ad
	})
	raw = wsStripReplacer.Replace(raw)
	if i := strings.Index(raw, ":"); i > 0 {
		scheme := strings.ToLower(raw[:i])
		if scheme == "http" || scheme == "https" {
			rest := strings.ReplaceAll(raw[i+1:], "\\", "/")
			if !strings.HasPrefix(rest, "//") {
				rest = "//" + strings.TrimLeft(rest, "/")
			}
			raw = scheme + ":" + rest
		}
	}
	return raw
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
	// Fullwidth and unicode-dot spellings name the same
	// host in a browser; homoglyphs deliberately do not
	// fold — a Cyrillic lookalike is external (wave 11).
	host = foldFullwidthFormat(host)
	host = perfReplacer1.Replace(host)
	host = strings.TrimRight(strings.ToLower(host), ".")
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
	escaped := u.EscapedPath()
	if escaped == "" {
		escaped = u.Path
	}
	for _, seg := range strings.Split(escaped, "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		decoded, err := url.PathUnescape(seg)
		if err != nil {
			decoded = seg
		}
		// Percent-encoded lookalike/format bytes fold
		// like their literal spellings (wave 23).
		decoded = foldLookalikes(decoded)
		if decoded == "" || decoded == "." {
			continue
		}
		if decoded == ".." {
			if len(parts) > 0 {
				parts = parts[:len(parts)-1]
			}
			continue
		}
		// An encoded slash/backslash is one segment, not
		// a separator: it neither resolves dot segments
		// nor groups with the split spelling, and a
		// credential-shaped part redacts the whole
		// segment (wave 23).
		if strings.ContainsAny(decoded, "/\\") {
			redact := false
			for _, part := range strings.FieldsFunc(decoded,
				func(r rune) bool { return r == '/' || r == '\\' }) {
				if keyCategory(part) != "" ||
					isSensitiveNameValue(part+"=x") ||
					containsSecretShape(part) {
					redact = true
				}
			}
			if redact {
				parts = append(parts, "{redacted}")
			} else {
				seg = perfReplacer2.Replace(seg)
				parts = append(parts, scrubSegment(seg))
			}
			continue
		}
		parts = append(parts, scrubSegment(decoded))
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

// scrubSegment folds one template segment for display:
// lookalike spellings aggregate with the plain segment,
// and oversized, secret-shaped, credential-pair and
// control/format-bearing segments never print (wave 11).
func scrubSegment(seg string) string {
	seg = foldLookalikes(seg)
	switch {
	case hasControlOrFormat(seg), isSensitiveNameValue(seg),
		utf8.RuneCountInString(seg) > 128,
		containsSecretShape(strings.Trim(seg, "{}")):
		return "{redacted}"
	case isIDShaped(seg):
		return "{id}"
	}
	if strings.Contains(seg, "@") {
		return "{redacted}"
	}
	if folded, ok := reviewIDSegment(seg); ok {
		return folded
	}
	if name, _, ok := strings.Cut(seg, ":"); ok &&
		(isSensitiveNameValue(name+"=x") ||
			isColonCredentialName(name)) {
		return "{redacted}"
	}
	return models.FoldPathSegment(seg)
}

// scrubTemplate applies segment hygiene to a whole
// template (hand-built entries included).
func scrubTemplate(template string) string {
	parts := strings.Split(foldLookalikes(template), "/")
	for i, part := range parts {
		if part == "" || part == "{id}" || part == "{redacted}" {
			continue
		}
		parts[i] = scrubSegment(part)
	}
	return strings.Join(parts, "/")
}

// isColonCredentialName names the userinfo-shaped colon
// pairs (user:secret) that must never print; plain word
// pairs such as en:us stay route structure.
func isColonCredentialName(name string) bool {
	switch strings.ToLower(foldLookalikes(name)) {
	case "user", "username", "root", "admin":
		return true
	}
	return false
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

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("。", ".", "．", ".", "｡", ".")
var perfReplacer2 = strings.NewReplacer("%2f", "%2F", "%5c", "%5C")
