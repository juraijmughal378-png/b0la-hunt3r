// Package syncguard inventories Background Sync shapes in recorded
// HTML/JS bodies: registration.sync.register,
// registration.periodicSync.register and SyncManager
// feature references.
//
// Why it matters: Background sync retries work after the tab closes —
// persistence a reviewer should see, since it can exfiltrate
// queued data later; gated behind secure contexts via
// service workers.
//
// Verdicts:
//   - syncguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - syncguard_register (quiet): sync.register shape.
//   - syncguard_periodic_register (quiet):
//     periodicSync.register / PeriodicSyncManager shape.
//   - syncguard_manager (quiet): SyncManager shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package syncguard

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
	VerdictInsecureContext  = "syncguard_insecure_context"
	VerdictRegister         = "syncguard_register"
	VerdictManager          = "syncguard_manager"
	VerdictPeriodicRegister = "syncguard_periodic_register"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated syncguard signal. Shapes carries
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
		return fmt.Sprintf("%s %s uses Background Sync (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	if e.Verdict != VerdictRegister && e.Verdict != VerdictManager &&
		e.Verdict != VerdictPeriodicRegister {
		return fmt.Sprintf("%s %s Background Sync verdict unjudged (%s) — signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses Background Sync (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories Background Sync shapes in served responses,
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
			key := strings.Join([]string{method, template, verdict, reviewOriginKey(ex.URL)}, "\x00")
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

var (
	// syncRegisterRe captures the receiver chain before
	// .sync.register( so scan can demand registration
	// evidence: a generic db.sync.register() is some
	// app's own queue, not Background Sync.
	syncRegisterRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*\.\s*sync\s*\.\s*register\s*\(`)
	// syncReadyRe is the directly chained
	// (await navigator.serviceWorker.ready).sync shape.
	syncReadyRe = regexp.MustCompile(
		`(?:await\s*)?\(?\s*` + globalQualifier +
			`navigator\s*\.\s*serviceWorker\s*\.\s*ready\s*\)\s*\.\s*(sync|periodicSync)\s*\.\s*register\s*\(`)
	// periodicRegisterRe captures the receiver chain so
	// scan can demand the same registration evidence as
	// sync.register: foo.periodicSync is an app queue.
	periodicRegisterRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*\.\s*periodicSync\s*\.\s*register\s*\(`)
	syncManagerShadowRe = regexp.MustCompile(
		`\b(?:class|function|const|let|var)\s+(SyncManager|PeriodicSyncManager)\b`)
	syncManagerRe = regexp.MustCompile(globalQualifier +
		`(SyncManager|PeriodicSyncManager)`)
	// syncFeatureRe is a 'SyncManager' in window style
	// feature test, literal possibly concatenated.
	syncFeatureRe = regexp.MustCompile(
		"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)\\s+in\\s+\\(?\\s*(?:window|globalThis|self|top|parent|frames|opener)(?:\\s*\\.\\s*(?:window|globalThis|self|top|parent|frames|opener)|\\s*\\[\\s*[0-9]+\\s*\\])*")
	placeholderRe = regexp.MustCompile("\x01([0-9]+)\x02")
	// syncAssignRe tracks variables assigned the
	// service-worker registration, so r.sync.register
	// counts when r came from serviceWorker.ready or
	// serviceWorker.register(...) in the same snippet.
	syncAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:await\s*)?\(?\s*` +
			globalQualifier +
			`navigator\s*\.\s*serviceWorker\s*\.\s*(ready\b|register\s*\()`)
	// readyThenRe / registerThenRe track the registration
	// parameter of a .then callback on serviceWorker.ready
	// or serviceWorker.register(...), the common shape
	// ready.then(r => r.sync.register(...)).
	callbackParam = `(?:async\s*)?(?:function\s*\*?\s*(?:[A-Za-z_$][\w$]*)?\s*\(\s*([A-Za-z_$][\w$]*)|\(\s*([A-Za-z_$][\w$]*)\s*(?:,[^)]*)?\)\s*=>|([A-Za-z_$][\w$]*)\s*=>)`
	readyThenRe   = regexp.MustCompile(globalQualifier +
		`navigator\s*\.\s*serviceWorker\s*\.\s*ready\s*\.\s*then\s*\(\s*` +
		callbackParam)
	registerStartRe = regexp.MustCompile(globalQualifier +
		`navigator\s*\.\s*serviceWorker\s*\.\s*register\s*\(`)
	thenCallbackRe = regexp.MustCompile(
		`^\s*\.\s*then\s*\(\s*` + callbackParam)
	// destrSyncRe / syncAliasRe track a sync manager taken
	// directly off the awaited registration:
	// const {sync} = await navigator.serviceWorker.ready
	// const s = (await navigator.serviceWorker.ready).sync
	destrSyncRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\{\s*(?:[A-Za-z_$][\w$]*(?:\s*:\s*[A-Za-z_$][\w$]*)?\s*,\s*)*(sync|periodicSync)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*(?:,[^}]*)?\}\s*=\s*(?:await\s*\(?\s*|\(\s*await\s+)` +
			globalQualifier +
			`navigator\s*\.\s*serviceWorker\s*\.\s*(ready\b|register\s*\()`)
	syncAliasRe = regexp.MustCompile(
		`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\(\s*await\s+` +
			globalQualifier +
			`navigator\s*\.\s*serviceWorker\s*\.\s*ready\s*\)\s*\.\s*(sync|periodicSync)\b`)
	// Manager shadowing beyond a plain declaration:
	// parameters, arrow parameters, catch, import and
	// destructuring from a non-global object. Snippet-wide
	// and scope-blind by design: prefer a missed quiet
	// signal over a loud false positive on http.
	syncManagerParamShadowRe = regexp.MustCompile(
		`\bfunction\s*\*?\s*(?:[A-Za-z_$][\w$]*)?\s*\([^)]*\b(SyncManager|PeriodicSyncManager)\b` +
			`|\((?:[^)]*,\s*)?(SyncManager|PeriodicSyncManager)\s*(?:,[^)]*)?\)\s*=>` +
			`|\b(SyncManager|PeriodicSyncManager)\s*=>` +
			`|\bcatch\s*\(\s*(SyncManager|PeriodicSyncManager)\b` +
			`|\bimport\s+(?:\{[^}]*\b)?(SyncManager|PeriodicSyncManager)\b`)
	syncManagerDestrShadowRe = regexp.MustCompile(
		`\b(?:const|let|var)\s*\{[^}]*\b(SyncManager|PeriodicSyncManager)\b[^}]*\}\s*=\s*([A-Za-z_$][\w$]*)`)
)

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
		if !snippetMayMatch(snippet, "ync", "erviceWorker", "eval",
			"unction", "etTimeout", "etInterval", "mport") {
			continue
		}
		code, literals := lexJSStringEvalE(snippet)
		tr := &regTracker{code: code, reassign: map[string]*regexp.Regexp{}}
		for _, m := range syncAssignRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			// const r = navigator.serviceWorker.ready.foo
			// (or .then(...), or register(...).foo) binds
			// a member, not the registration.
			if code[m[4]:m[5]] == "ready" {
				if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") ||
					strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, "[") {
					continue
				}
			} else if memberAfterCall(code, m[1]-1) {
				continue
			}
			tr.assigns = append(tr.assigns,
				trackedAssign{code[m[2]:m[3]], m[1]})
		}
		for _, m := range readyThenRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if name := callbackName(code, m); name != "" {
				tr.assigns = append(tr.assigns, trackedAssign{name, m[1]})
			}
		}
		for _, m := range registerStartRe.FindAllStringIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			callEnd := findCallEnd(code, m[1]-1)
			if callEnd < 0 {
				continue
			}
			tm := thenCallbackRe.FindStringSubmatchIndex(code[callEnd:])
			if tm == nil {
				continue
			}
			if name := callbackName(code[callEnd:], tm); name != "" {
				tr.assigns = append(tr.assigns,
					trackedAssign{name, callEnd + tm[1]})
			}
		}
		type trackedManager struct {
			name, verdict, shape string
			pos                  int
		}
		var managers []trackedManager
		addManager := func(kind, name string, pos int) {
			if name == "" {
				name = kind
			}
			verdict, shape := VerdictRegister, "sync.register"
			if kind == "periodicSync" {
				verdict, shape = VerdictPeriodicRegister, "periodicSync.register"
			}
			managers = append(managers, trackedManager{name, verdict, shape, pos})
		}
		for _, m := range destrSyncRe.FindAllStringSubmatchIndex(code, -1) {
			// A member after ready/register(...) means the
			// destructured value is that member's, not the
			// registration's.
			if code[m[6]:m[7]] == "ready" {
				if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") ||
					strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, "[") {
					continue
				}
			} else if memberAfterCall(code, m[1]-1) {
				continue
			}
			name := ""
			if m[4] >= 0 {
				name = code[m[4]:m[5]]
			}
			addManager(code[m[2]:m[3]], name, m[1])
		}
		for _, m := range syncAliasRe.FindAllStringSubmatchIndex(code, -1) {
			addManager(code[m[4]:m[5]], code[m[2]:m[3]], m[1])
		}
		if len(managers) > 64 {
			managers = managers[:64]
		}
		for _, mgr := range managers {
			useRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(mgr.name) +
				`\s*\.\s*register\s*\(`)
			for _, m := range useRe.FindAllStringIndex(code, -1) {
				if m[0] > mgr.pos && boundaryBefore(code, m[0]) &&
					!tr.reassignedBetween(mgr.name, mgr.pos, m[0]) {
					emit(mgr.verdict, mgr.shape)
				}
			}
		}
		for _, m := range syncRegisterRe.FindAllStringSubmatchIndex(code, -1) {
			chain := code[m[2]:m[3]]
			if boundaryBefore(code, m[0]) && registrationReceiver(chain, m[0], tr) {
				emit(VerdictRegister, "sync.register")
			}
		}
		for _, m := range syncReadyRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if code[m[2]:m[3]] == "periodicSync" {
				emit(VerdictPeriodicRegister, "periodicSync.register")
			} else {
				emit(VerdictRegister, "sync.register")
			}
		}
		for _, m := range periodicRegisterRe.FindAllStringSubmatchIndex(code, -1) {
			chain := code[m[2]:m[3]]
			if boundaryBefore(code, m[0]) && registrationReceiver(chain, m[0], tr) {
				emit(VerdictPeriodicRegister, "periodicSync.register")
			}
		}
		shadowed := map[string]bool{}
		for _, m := range syncManagerShadowRe.FindAllStringSubmatch(code, -1) {
			shadowed[m[1]] = true
		}
		for _, m := range syncManagerParamShadowRe.FindAllStringSubmatch(code, -1) {
			for _, name := range m[1:] {
				if name != "" {
					shadowed[name] = true
				}
			}
		}
		for _, m := range syncManagerDestrShadowRe.FindAllStringSubmatch(code, -1) {
			// const {SyncManager} = window is the platform
			// interface itself, not a shadow.
			switch m[2] {
			case "window", "globalThis", "self", "top", "parent",
				"frames", "opener":
			default:
				shadowed[m[1]] = true
			}
		}
		for _, m := range syncManagerRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) || !boundaryAfter(code, m[1]) {
				continue
			}
			name := code[m[2]:m[3]]
			// A locally declared manager shadows the
			// platform interface for bare references;
			// window-qualified stays the platform's.
			if shadowed[name] && strings.TrimSpace(code[m[0]:m[2]]) == "" {
				continue
			}
			// A local declaration or an object key is
			// not the platform interface.
			before := strings.TrimSpace(code[:m[0]])
			if strings.HasSuffix(before, "class") ||
				strings.HasSuffix(before, "function") ||
				strings.HasSuffix(before, "const") ||
				strings.HasSuffix(before, "let") ||
				strings.HasSuffix(before, "var") {
				continue
			}
			if after := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(after, ":") &&
				(strings.HasSuffix(before, "{") || strings.HasSuffix(before, ",")) {
				continue
			}
			if name == "PeriodicSyncManager" {
				emit(VerdictPeriodicRegister, name)
			} else {
				emit(VerdictManager, name)
			}
		}
		for _, m := range syncFeatureRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) || !receiverEndsHere(code, m[1]) {
				continue
			}
			name := ""
			for _, p := range placeholderRe.FindAllStringSubmatch(code[m[2]:m[3]], -1) {
				name += literalValue(literals, p[1])
				if len(name) > 64 {
					break
				}
			}
			switch name {
			case "SyncManager":
				emit(VerdictManager, name)
			case "PeriodicSyncManager":
				emit(VerdictPeriodicRegister, name)
			}
		}
	}
}

// trackedAssign is a variable bound to the service-worker
// registration at a position in the snippet.
type trackedAssign struct {
	name string
	pos  int
}

// regTracker judges tracked-variable uses in one snippet:
// a use counts only after its binding and only while the
// variable has not been rebound in between.
type regTracker struct {
	code     string
	assigns  []trackedAssign
	reassign map[string]*regexp.Regexp
}

func (tr *regTracker) trackedAt(name string, use int) bool {
	for _, a := range tr.assigns {
		if a.name == name && a.pos <= use &&
			!tr.reassignedBetween(name, a.pos, use) {
			return true
		}
	}
	return false
}

// reassignedBetween reports whether name is rebound
// (assignment, compound assignment, ++/--, or a parameter/
// catch/for binding of the same name) between from and to.
// Comparisons (==, ===, >=) are not rebinding.
func (tr *regTracker) reassignedBetween(name string, from, to int) bool {
	re, ok := tr.reassign[name]
	if !ok {
		re = reviewRebindRe(name)
		tr.reassign[name] = re
	}
	for _, loc := range re.FindAllStringIndex(tr.code[from:to], -1) {
		match := tr.code[from+loc[0] : from+loc[1]]
		// A binding match (function/catch/for) rebinds even
		// when a default value follows the name with '='.
		if strings.HasSuffix(match, "=>") || reviewIsBindingMatch(match) {
			return true
		}
		after := from + loc[1]
		if after < to && (tr.code[after] == '=' || tr.code[after] == '>') {
			continue
		}
		return true
	}
	return false
}

// callbackName returns the captured callback parameter
// name from a readyThenRe/thenCallbackRe match.
func callbackName(code string, m []int) string {
	for g := 1; g < len(m)/2; g++ {
		if m[2*g] >= 0 {
			return code[m[2*g]:m[2*g+1]]
		}
	}
	return ""
}

// registrationReceiver reports whether a .sync.register
// receiver chain carries service-worker registration
// evidence: a tracked variable as the chain head (foo.r
// is a property, not the tracked r), a .registration
// segment, or a reg/registration-named receiver
// (regulator-style names do not qualify).
func registrationReceiver(chain string, use int, tr *regTracker) bool {
	parts := strings.Split(chain, ".")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
		if parts[i] == "registration" {
			return true
		}
	}
	if tr.trackedAt(parts[0], use) {
		return true
	}
	last := strings.ToLower(parts[len(parts)-1])
	return last == "reg" || last == "sw" ||
		strings.HasSuffix(last, "reg") && last != "xreg" ||
		strings.HasSuffix(last, "registration")
}

// globalQualifier is an optional global-object qualifier
// chain: window./globalThis./self./top./parent. and,
// since review 2026-12-28b, frame qualifiers
// (frames[0]., opener., window.top., top[0][1].), which
// reach the same navigator/manager on a frame. Bracket
// string access is normalised to dot form by lexJS
// before matching; a numeric frame index stays bracketed.
const globalQualifier = `(?:(?:window|globalThis|self|top|parent|frames|opener)` +
	`(?:\s*\.\s*(?:window|globalThis|self|top|parent|frames|opener)` +
	`|\s*\[\s*[0-9]+\s*\])*\s*\.\s*)?`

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

// normalizeLabel folds an identity label so padded or
// unicode-spaced spellings of one identity aggregate
// together and a label cannot inject lines into a
// rendered detail: control/format characters drop,
// every unicode space folds to one ASCII space.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, label)
	return strings.Join(strings.Fields(label), " ")
}

// normalizeMethod upper-cases a method and drops every
// whitespace/control/format character inside it, so
// padded spellings aggregate together.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) ||
			unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

// foldHost maps fullwidth ASCII and ideographic /
// fullwidth dots to ASCII, as browser host parsing
// (UTS-46) does before resolving: ｌocalhost and
// app。localhost are loopback spellings.
func foldHost(host string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '\uff01' && r <= '\uff5e':
			return r - 0xfee0
		case r == '\u3002' || r == '\uff61':
			return '.'
		}
		return r
	}, host)
}

// receiverEndsHere reports whether a feature-test
// receiver ending at i really ends there: a following
// member access ('x' in navigator.foo) tests a
// different object and stays inert.
func receiverEndsHere(code string, i int) bool {
	rest := strings.TrimSpace(code[i:])
	return !strings.HasPrefix(rest, ".") &&
		!strings.HasPrefix(rest, "[") &&
		(rest == "" || !isIdentByte(rest[0]))
}

// findCallEnd returns the index just past the ) matching
// the ( at open, or -1 when the call never closes.
func findCallEnd(code string, open int) int {
	depth := 0
	for i := open; i < len(code); i++ {
		switch code[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// memberAfterCall reports whether the call whose
// opening paren is at open is followed by a member
// access or index, so the assigned value is a member
// of the result, not the result itself.
func memberAfterCall(code string, open int) bool {
	end := findCallEnd(code, open)
	if end < 0 {
		return false
	}
	rest := strings.TrimSpace(code[end:])
	return strings.HasPrefix(rest, ".") ||
		strings.HasPrefix(rest, "[")
}

// snippetMayMatch is the keyword prefilter: a snippet
// with no keyword fragment and no unicode escape
// cannot contain a listed shape (every escape-spelled
// keyword carries a \u), so large benign bodies skip
// the lexer entirely.
func snippetMayMatch(snippet string, fragments ...string) bool {
	if strings.Contains(snippet, `\u`) || strings.Contains(snippet, `\x`) ||
		hasOctalEscape(snippet) ||
		strings.Contains(snippet, "'+") || strings.Contains(snippet, "+'") ||
		strings.Contains(snippet, `"+`) || strings.Contains(snippet, `+"`) {
		// Escape-spelled and literal-concatenated
		// keywords carry no plain fragment.
		return true
	}
	for _, fragment := range fragments {
		if strings.Contains(snippet, fragment) {
			return true
		}
	}
	return false
}

// isLoopbackHost reports whether the host is one
// browsers treat as a secure context even over http:
// localhost and *.localhost (trailing dot included),
// any loopback IP (the whole 127/8 range, ::1 in any
// spelling), and inet_aton spellings of 127/8
// (127.1, 0x7f000001, 2130706433) with browser
// bounds on each part. A public name that merely
// resolves to loopback is not loopback here.
// hasOctalEscape reports whether the snippet carries a
// backslash-digit escape, which can spell a keyword
// letter inside a string literal ('\123\171ncManager')
// with no plain fragment for the prefilter to see.
func hasOctalEscape(snippet string) bool {
	for i := 0; i+1 < len(snippet); i++ {
		if snippet[i] == '\\' && snippet[i+1] >= '0' &&
			snippet[i+1] <= '7' {
			return true
		}
	}
	return false
}

func isLoopbackHost(host string) bool {
	host = foldHost(host)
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
			if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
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
