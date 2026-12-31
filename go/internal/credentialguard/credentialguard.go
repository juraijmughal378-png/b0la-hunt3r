// Package credentialguard inventories Credential
// Management API shapes in recorded HTML/JS bodies:
// navigator.credentials.get and .store calls, and
// PasswordCredential / FederatedCredential constructions.
//
// Why it matters: this API is the browser's credential
// vault. A page that stores a password credential or
// asks the vault for one is handling the user's actual
// password, so the shape belongs on a reviewer's list
// beside the login form itself. A federated credential
// names an identity provider the browser will vouch
// through, so a cross-origin provider is a trust
// decision to approve consciously — an unexpected
// provider is an account-takeover foothold. Browsers
// gate the API behind secure contexts, so the same code
// served over plain http is the loud shape: the page
// can be rewritten in transit, and any deployment that
// makes it work there inherits that risk.
//
// Verdicts:
//   - credentialguard_insecure_context (loud): a listed
//     shape on a page served over http:// (loopback
//     hosts excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - credentialguard_password_credential (quiet): a
//     PasswordCredential stored via credentials.store
//     or constructed — the page handles a raw password.
//   - credentialguard_federated_cross_origin (quiet):
//     a federated credential/provider whose origin
//     differs from the page origin.
//   - credentialguard_federated_credential (quiet): a
//     federated credential with a same-origin or
//     unclassifiable provider.
//   - credentialguard_get (quiet): a credentials.get
//     request (password / public-key / federated /
//     generic shape).
//   - credentialguard_store (quiet): a credentials.store
//     call whose credential type this scan cannot
//     classify (dynamic value).
//
// Category shapes are recorded; credential values, ids,
// provider hosts/URLs and every other credential detail
// never are. Signals, not findings: storing after a
// successful login is the API working as designed — a
// human confirms the flow.
package credentialguard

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
	VerdictInsecureContext      = "credentialguard_insecure_context"
	VerdictPasswordCredential   = "credentialguard_password_credential"
	VerdictFederatedCrossOrigin = "credentialguard_federated_cross_origin"
	VerdictFederatedCredential  = "credentialguard_federated_credential"
	VerdictGet                  = "credentialguard_get"
	VerdictStore                = "credentialguard_store"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// keyShapeRe matches provider key shapes in any case,
// glued or standalone. It is a redaction check only: a
// key riding in a path segment, identity label or
// hand-built entry field must never print. (The
// central FoldPathSegment misses an all-letter key
// segment such as an AWS key ID with no digit.)
var keyShapeRe = regexp.MustCompile(`(?i)(?:akia|asia)[0-9a-z]{16}` +
	`|gh[pousr]_[a-z0-9]{36,}` +
	`|github_pat_[a-z0-9_]{22,}` +
	`|(?:glpat|glrt)-[a-z0-9_-]{20,}` +
	`|(?:xox[baprs]|xapp|xoxe)-[a-z0-9-]{10,}` +
	`|(?:[rs]k_live|whsec)_[a-z0-9]{16,}` +
	`|aiza[0-9a-z_-]{35}` +
	`|sk-(?:proj-)?[a-z0-9_-]{20,}` +
	`|gocspx-[a-z0-9_-]{20,}` +
	`|sg\.[a-z0-9_-]{22}\.[a-z0-9_-]{43}` +
	`|npm_[a-z0-9]{36}` +
	`|pypi-[a-z0-9_-]{32,}` +
	`|dop_v1_[a-f0-9]{64}` +
	`|shp(?:at|ca|pa|ss)_[a-f0-9]{32}` +
	`|hf_[a-z0-9]{34,}` +
	`|gsk_[a-z0-9]{40,}` +
	`|private[-_ ]key`)

func carriesKeyShape(s string) bool { return keyShapeRe.MatchString(s) }

// knownShape reports whether a shape string is one this
// package emits; anything else in a hand-built entry is
// redacted rather than printed.
func knownShape(shape string) bool {
	// Exact allowlist: a known prefix with an arbitrary
	// suffix could carry secret material into Detail
	// (2026-12-26).
	switch shape {
	case "credentials.get:federated-cross-origin",
		"credentials.get:federated",
		"credentials.get:public-key",
		"credentials.get:password",
		"credentials.get:generic",
		"credentials.store:password-credential",
		"credentials.store:federated-cross-origin",
		"credentials.store:federated-credential",
		"credentials.store:generic",
		"construct:password-credential",
		"construct:federated-cross-origin",
		"construct:federated-credential":
		return true
	}
	return false
}

// Entry is one aggregated credentialguard signal.
// Shapes carries category shapes only — never credential
// values, ids or hosts.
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
// Fields are scrubbed at render time so a hand-built
// entry cannot inject lines/control junk or fake a
// second identity; Analyze-produced entries render
// unchanged.
func (e Entry) Detail() string {
	method := normalizeMethod(e.Method)
	if carriesKeyShape(method) {
		method = "{redacted}"
	}
	template := cleanDetailField(e.Template)
	if carriesKeyShape(template) || strings.Contains(template, "://") {
		template = "{redacted}"
	}
	identities := []string{}
	for _, identity := range e.Identities {
		if identity = normalizeLabel(identity); identity != "" &&
			!carriesKeyShape(identity) {
			identities = append(identities, identity)
		}
	}
	ids := strings.Join(identities, ", ")
	cleanShapes := []string{}
	for _, shape := range e.Shapes {
		if shape = cleanDetailField(shape); shape != "" {
			if !knownShape(shape) {
				shape = "{redacted}"
			}
			cleanShapes = append(cleanShapes, shape)
		}
	}
	shapes := strings.Join(cleanShapes, ", ")
	switch e.Verdict {
	case VerdictInsecureContext:
		return fmt.Sprintf("%s %s uses the Credential Management API (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets credential handling run there inherits that risk; signal only: browsers normally block this API outside secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	case VerdictPasswordCredential:
		return fmt.Sprintf("%s %s handles a password credential (%s) — the page touches the user's raw password for the browser vault; signal only: storing after a successful login is the API working as designed; %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	case VerdictFederatedCrossOrigin:
		return fmt.Sprintf("%s %s names a cross-origin federated identity provider (%s) — a third party the browser vouches through for sign-in; signal only: this is usually the legitimate identity provider; fix if confirmed: remove any provider that is not the expected one; %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	case VerdictFederatedCredential:
		return fmt.Sprintf("%s %s handles a federated credential (%s) with a same-origin or unclassifiable provider — inventoried beside the cross-origin shape; %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	case VerdictGet:
		return fmt.Sprintf("%s %s asks the browser credential vault for a credential (%s) — inventoried beside the store shapes; %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s stores a credential (%s) whose type this offline scan cannot classify — a reviewer traces what is being put in the vault; %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories Credential Management API shapes
// in served HTML/JS responses, loud first, then method,
// template and verdict.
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
			method := normalizeMethod(ex.Method)
			// The template is path-only, so the origin
			// must join the group key or the same path
			// on different origins pools into one entry
			// (2026-12-26). Same-origin spellings fold
			// via canonicalHost/effectivePort.
			origin := strings.ToLower(page.Scheme) + "://" +
				canonicalHost(page.Hostname()) + ":" + effectivePort(page)
			key := strings.Join([]string{method, origin, template, verdict}, "\x00")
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
			if label := normalizeLabel(ex.IdentityLabel); label != "" &&
				!carriesKeyShape(label) {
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

// Patterns require a real global reference (optional
// window/globalThis/self qualifier, no identifier
// character or dot before it — a unicode letter counts,
// so αnavigator is a lookalike, not the global); bracket
// access and optional chaining are normalised by lexJS,
// and literals are placeholders. A parenthesised global
// ((navigator).credentials) is the same reference, a
// parenthesised or comma-indirect call
// ((navigator.credentials.get)({…})) still calls it,
// .call/.apply/.bind spellings name the same method, and
// a bare construction (new PasswordCredential, no
// parentheses) still constructs. Reflect.apply /
// Reflect.get / Reflect.construct reach the same API,
// and a simple same-snippet alias or destructure
// (const c = navigator.credentials; c.get(…),
// const {credentials} = navigator, const PC =
// PasswordCredential) names the same object until the
// alias is reassigned.
const globalPrefix = `(?:^|[^\w$.\p{L}])\(?\s*(?:(?:window|globalThis|self|top|parent|opener|document\s*\.\s*defaultView)\s*(?:\)\s*)?\.\s*)*`

const qualifier = `(?:(?:window|globalThis|self|top|parent|opener|document\s*\.\s*defaultView)\s*\.\s*)*`
const literalExpr = "(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)"

var (
	credentialsCallRe = regexp.MustCompile(globalPrefix + `navigator\s*\)?\s*\.\s*credentials\s*\.\s*(get|store)(?:\s*\.\s*(call|apply|bind))?\s*\)?\s*\(`)
	constructRe       = regexp.MustCompile(`(?:^|[^\w$.\p{L}])new(?:\s+|\s*\(\s*)` + qualifier + `(PasswordCredential|FederatedCredential)(?:\s*\))?\s*(\()?`)
	literalRe         = regexp.MustCompile(`["']([^"']*)["']|` + "`([^`]*)`")
	placeholderRe     = regexp.MustCompile("\x01([0-9]+)\x02")
	methodKeyRe       = regexp.MustCompile(`^(?:async\s+)?(?:get\s+|set\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)
	quotedMethodKeyRe = regexp.MustCompile("^(?:async\\s+)?(?:get\\s+|set\\s+)?\x01([0-9]+)\x02\\s*\\(")

	reflectApplyRe     = regexp.MustCompile(globalPrefix + `Reflect\s*\.\s*apply\s*\(\s*\(?\s*` + qualifier + `navigator\s*\)?\s*\.\s*credentials\s*\.\s*(get|store)\s*\)?\s*,`)
	reflectGetMethodRe = regexp.MustCompile(globalPrefix + `Reflect\s*\.\s*get\s*\(\s*\(?\s*` + qualifier + `navigator\s*\)?\s*\.\s*credentials\s*,\s*` + literalExpr + `\s*\)\s*(?:\.\s*(call|apply|bind))?\s*\(`)
	reflectGetCredsRe  = regexp.MustCompile(globalPrefix + `Reflect\s*\.\s*get\s*\(\s*\(?\s*` + qualifier + `navigator\s*,\s*` + literalExpr + `\s*\)\s*\.\s*(get|store)(?:\s*\.\s*(call|apply|bind))?\s*\(`)
	// Reflect.get(window, "navigator") names the same
	// navigator object (2026-12-29c).
	reflectGetNavRe    = regexp.MustCompile(globalPrefix + `Reflect\s*\.\s*get\s*\(\s*\(?\s*(?:window|globalThis|self)\s*,\s*` + literalExpr + `\s*\)\s*\.\s*credentials\s*\.\s*(get|store)(?:\s*\.\s*(call|apply|bind))?\s*\(`)
	reflectConstructRe = regexp.MustCompile(globalPrefix + `Reflect\s*\.\s*construct\s*\(\s*\(?\s*` + qualifier + `(PasswordCredential|FederatedCredential)\s*\)?\s*,`)

	credAliasDeclRe   = regexp.MustCompile(`(?:^|[^\w$.])(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*` + qualifier + `navigator\s*\)?\s*\.\s*credentials`)
	methodAliasDeclRe = regexp.MustCompile(`(?:^|[^\w$.])(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*` + qualifier + `navigator\s*\)?\s*\.\s*credentials\s*\.\s*(get|store)`)
	ctorAliasDeclRe   = regexp.MustCompile(`(?:^|[^\w$.])(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*` + qualifier + `(PasswordCredential|FederatedCredential)`)
	destructureRe     = regexp.MustCompile(`(?:^|[^\w$.])(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*\(?\s*` + qualifier + `(navigator|window|globalThis|self)(\s*\.\s*credentials)?`)
)

// scan inventories one body: executable snippets only,
// lexed so quoted/commented code is inert. On an
// insecure page every shape is loud instead of quiet —
// one judgement per category, shape preserved. A
// credential constructed inside a get/store call is
// classified by that call, not counted twice.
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
		// Encoded/indirect execution may carry no
		// credential word in the snippet itself
		// (eval(atob("…")), import("data:…")).
		if !snippetMayMatch(snippet, "redential", "avigator",
			"eval", "Function", "atob", "fromCharCode",
			"import", "document.write") {
			continue
		}
		code, literals := lexJS(snippet)
		scanCodeDepth(code, literals, page, emit, 0)
	}
}

func scanCodeDepth(code string, literals []string, page *url.URL, emit func(verdict, shape string), depth int) {
	code = review30Normalize(code, literals)
	code = review30StringVars(code, literals)
	code = review30RootAliases(code, literals)
	code = normalizeVariableMembers(code, literals)
	code = normalizeComputedMembers(code, literals)
	scanStringEval(code, literals, page, emit, depth)
	type span struct{ start, end int }
	var callSpans []span
	aliases := findAliases(code)
	// handleCall judges one get/store call in any
	// spelling. Only the options/credential argument is
	// what the call acts on — the first argument, the
	// second under .call/.apply (whose first is the
	// thisArg; apply's second is the argument array,
	// whose first object literal is the options), the
	// third under Reflect.apply, and under .bind the
	// bound second argument if present, else the first
	// argument of the call that follows the bind. A
	// construction in a later argument is evaluated but
	// inventories as a standalone construct below.
	handleCall := func(method string, start, argsStart int, mode string) {
		args, argsEnd := callArgs(code, argsStart)
		var effective string
		spanEnd := argsEnd
		switch mode {
		case "bind":
			effective, _ = argAt(args, 1)
			rest := code[argsEnd:]
			trimmed := strings.TrimLeft(rest, " \t\r\n")
			// Optional-chained bind call: .bind(…)?.({…})
			trimmed = strings.TrimPrefix(trimmed, "?.")
			if strings.HasPrefix(trimmed, "(") {
				second, secondEnd := callArgs(code,
					len(code)-len(trimmed)+1)
				spanEnd = secondEnd
				if strings.TrimSpace(effective) == "" {
					effective, _ = argAt(second, 0)
				}
			}
		case "reflectApply":
			effective, _ = argAt(args, 2)
		default:
			argIndex := 0
			if mode == "call" || mode == "apply" {
				argIndex = 1
			}
			var effectiveEnd int
			effective, effectiveEnd = argAt(args, argIndex)
			spanEnd = argsStart + effectiveEnd
		}
		callSpans = append(callSpans, span{start, spanEnd})
		var declStart, declEnd int
		effective, declStart, declEnd = expandSimpleVars(code, effective, start)
		if declStart >= 0 {
			// A credential constructed into a variable and
			// then stored is one flow, classified by the
			// store call, not counted again standalone.
			callSpans = append(callSpans, span{declStart, declEnd})
		}
		if method == "get" {
			scanGet(effective, literals, page, emit)
		} else {
			scanStore(effective, literals, page, emit, aliases.ctors)
		}
	}
	modeOf := func(m []int, group int) string {
		if m[group] < 0 {
			return ""
		}
		return code[m[group]:m[group+1]]
	}
	for _, m := range credentialsCallRe.FindAllStringSubmatchIndex(code, -1) {
		if laneEMatchShadowed(code, code[m[0]:m[1]], "navigator") {
			continue
		}
		handleCall(code[m[2]:m[3]], m[0], m[1], modeOf(m, 4))
	}
	var reflectApplyMatches, reflectGetMethodMatches, reflectGetCredsMatches, reflectGetNavMatches [][]int
	if strings.Contains(code, "Reflect") {
		reflectApplyMatches = reflectApplyRe.FindAllStringSubmatchIndex(code, -1)
		reflectGetMethodMatches = reflectGetMethodRe.FindAllStringSubmatchIndex(code, -1)
		reflectGetCredsMatches = reflectGetCredsRe.FindAllStringSubmatchIndex(code, -1)
		reflectGetNavMatches = reflectGetNavRe.FindAllStringSubmatchIndex(code, -1)
	}
	for _, m := range reflectApplyMatches {
		if laneEMatchShadowed(code, code[m[0]:m[1]], "navigator") {
			continue
		}
		paren := strings.Index(code[m[0]:m[1]], "apply")
		open := strings.IndexByte(code[m[0]+paren:m[1]], '(')
		handleCall(code[m[2]:m[3]], m[0], m[0]+paren+open+1, "reflectApply")
	}
	for _, m := range reflectGetMethodMatches {
		if laneEMatchShadowed(code, code[m[0]:m[1]], "navigator") {
			continue
		}
		method := literalExprValue(code[m[2]:m[3]], literals)
		if method != "get" && method != "store" {
			continue
		}
		handleCall(method, m[0], m[1], modeOf(m, 4))
	}
	for _, m := range reflectGetCredsMatches {
		if laneEMatchShadowed(code, code[m[0]:m[1]], "navigator") {
			continue
		}
		if literalExprValue(code[m[2]:m[3]], literals) != "credentials" {
			continue
		}
		handleCall(code[m[4]:m[5]], m[0], m[1], modeOf(m, 6))
	}
	for _, m := range reflectGetNavMatches {
		if laneEMatchShadowed(code, code[m[0]:m[1]], "credentials") {
			continue
		}
		if literalExprValue(code[m[2]:m[3]], literals) != "navigator" {
			continue
		}
		handleCall(code[m[4]:m[5]], m[0], m[1], modeOf(m, 6))
	}
	// Parenthesised alias calls keep their receiver
	// (2026-12-29): (c.get)(), (g.call)(...) and
	// new (P)() count like the plain spellings.
	for _, alias := range aliases.creds {
		useRe := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(alias.name) +
			`\s*\.\s*(get|store)(?:\s*\.\s*(call|apply|bind))?\s*(?:\s*\))*\s*\(`)
		for _, m := range useRe.FindAllStringSubmatchIndex(code, -1) {
			if m[0] < alias.declEnd || aliasInvalidated(code, alias.name, alias.declEnd, m[0]) {
				continue
			}
			handleCall(code[m[2]:m[3]], m[0], m[1], modeOf(m, 4))
		}
	}
	for _, alias := range aliases.methods {
		useRe := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(alias.name) +
			`(?:\s*\.\s*(call|apply|bind))?\s*(?:\s*\))*\s*\(`)
		for _, m := range useRe.FindAllStringSubmatchIndex(code, -1) {
			if m[0] < alias.declEnd || aliasInvalidated(code, alias.name, alias.declEnd, m[0]) {
				continue
			}
			handleCall(alias.kind, m[0], m[1], modeOf(m, 2))
		}
	}
	insideCall := func(pos int) bool {
		for _, s := range callSpans {
			if pos >= s.start && pos < s.end {
				return true
			}
		}
		return false
	}
	emitConstruct := func(name, args string) {
		if name == "PasswordCredential" {
			emit(VerdictPasswordCredential, "construct:password-credential")
		} else if providerCrossOriginMode(args, literals, page, true, false) {
			emit(VerdictFederatedCrossOrigin, "construct:federated-cross-origin")
		} else {
			emit(VerdictFederatedCredential, "construct:federated-credential")
		}
	}
	for _, m := range constructRe.FindAllStringSubmatchIndex(code, -1) {
		name, args, ok := constructAt(code, m)
		if !ok || insideCall(m[0]) ||
			laneEMatchShadowed(code, code[m[0]:m[1]], name) {
			continue
		}
		args, _, _ = expandSimpleVars(code, args, m[0])
		emitConstruct(name, args)
	}
	var reflectConstructMatches [][]int
	if strings.Contains(code, "Reflect") {
		reflectConstructMatches = reflectConstructRe.FindAllStringSubmatchIndex(code, -1)
	}
	for _, m := range reflectConstructMatches {
		if insideCall(m[0]) ||
			laneEMatchShadowed(code, code[m[0]:m[1]], code[m[2]:m[3]]) {
			continue
		}
		paren := strings.Index(code[m[0]:m[1]], "construct")
		open := strings.IndexByte(code[m[0]+paren:m[1]], '(')
		args, _ := callArgs(code, m[0]+paren+open+1)
		inner, _ := argAt(args, 1)
		inner, _, _ = expandSimpleVars(code, inner, m[0])
		emitConstruct(code[m[2]:m[3]], inner)
	}
	for _, alias := range aliases.ctorList {
		useRe := regexp.MustCompile(`(?:^|[^\w$.])new\s*\(?\s*` + regexp.QuoteMeta(alias.name) + `\s*(?:\s*\))?\s*(\()?`)
		for _, m := range useRe.FindAllStringSubmatchIndex(code, -1) {
			if m[0] < alias.declEnd || insideCall(m[0]) ||
				aliasInvalidated(code, alias.name, alias.declEnd, m[0]) {
				continue
			}
			if m[2] < 0 {
				rest := strings.TrimSpace(code[m[1]:])
				if strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "[") {
					continue
				}
				emitConstruct(alias.kind, "")
				continue
			}
			args, _ := callArgs(code, m[3])
			args, _, _ = expandSimpleVars(code, args, m[0])
			emitConstruct(alias.kind, args)
		}
	}
}

var (
	stringEvalRe = regexp.MustCompile(`(?:^|[^\w$.])` + qualifier +
		`(?:eval|setTimeout|setInterval)\s*\)?\s*\(\s*` + literalExpr)
	functionCtorRe = regexp.MustCompile(`(?:^|[^\w$.])new\s+` + qualifier +
		`Function\s*\(`)
)

// laneEFunctionParamPrelude binds Function-constructor
// parameter names to the invocation arguments as const
// declarations prepended to the body, so
// Function("c", "return c.get({…})")(navigator.credentials)
// inventories like the direct call (2026-12-31 lane E).
func laneEFunctionParamPrelude(code string, argsEnd int,
	parts []string, literals []string) string {
	if len(parts) < 2 {
		return ""
	}
	rest := strings.TrimLeft(code[argsEnd:], " \t\r\n")
	if !strings.HasPrefix(rest, "(") {
		return ""
	}
	invoked, _ := callArgs(code, len(code)-len(rest)+1)
	invokedArgs := splitTopLevel(invoked)
	var names []string
	for _, part := range parts[:len(parts)-1] {
		value, ok := literalConcatValue(part, literals)
		if !ok {
			return ""
		}
		for _, param := range strings.Split(value, ",") {
			names = append(names, strings.TrimSpace(param))
		}
	}
	var out strings.Builder
	for i, param := range names {
		if !identRe.MatchString(param) || i >= len(invokedArgs) {
			continue
		}
		expr := strings.TrimSpace(invokedArgs[i])
		if !laneEMemberFullRe.MatchString(expr) &&
			!laneESimpleFullRe.MatchString(expr) {
			expr = "0" // opaque fake argument
		}
		out.WriteString("const " + param + "=" + expr + ";")
	}
	return out.String()
}

// scanStringEval inventories code a page executes from
// a string literal — eval("..."), setTimeout("...", n)
// and new Function("...") — which the lexer otherwise
// treats as inert quoted text (2026-12-26). Depth is
// capped; a plain string naming the API stays inert.
func scanStringEval(code string, literals []string, page *url.URL,
	emit func(verdict, shape string), depth int) {
	if depth >= 3 {
		return
	}
	scanInner := func(inner string) {
		if !snippetMayMatch(inner, "redential", "avigator") {
			return
		}
		innerCode, innerLiterals := lexJS(inner)
		scanCodeDepth(innerCode, innerLiterals, page, emit, depth+1)
	}
	for _, m := range stringEvalRe.FindAllStringSubmatchIndex(code, -1) {
		inner := literalExprValue(code[m[2]:m[3]], literals)
		// Direct eval inherits the outer scope, so a
		// shadowed global stays shadowed inside it;
		// timer strings and qualified (indirect) eval
		// run in global scope (2026-12-31 lane E).
		match := code[m[0]:m[1]]
		if strings.Contains(match, "eval") &&
			!strings.Contains(match, "setTimeout") &&
			!strings.Contains(match, "setInterval") &&
			!strings.Contains(match, "window") &&
			!strings.Contains(match, "globalThis") &&
			!strings.Contains(match, "self") {
			inner = laneEShadowPrelude(code) + inner
		}
		scanInner(inner)
	}
	for _, m := range functionCtorRe.FindAllStringSubmatchIndex(code, -1) {
		args, argsEnd := callArgs(code, m[1])
		parts := splitTopLevel(args)
		if len(parts) == 0 {
			continue
		}
		// The last argument is the function body.
		if body, ok := literalConcatValue(parts[len(parts)-1], literals); ok {
			scanInner(laneEFunctionParamPrelude(code, argsEnd, parts, literals) + body)
		}
	}
	scanIndirectStringEval(code, literals, scanInner)
	scanIndirectStringEvalB(code, literals, scanInner)
}

// laneEShadowPrelude renders outer shadow bindings as
// declarations to prepend to direct-eval inner code.
func laneEShadowPrelude(code string) string {
	var out strings.Builder
	for _, name := range []string{
		"navigator", "window", "globalThis", "self",
		"PasswordCredential", "FederatedCredential",
	} {
		if review30Shadowed(code, name) &&
			!laneERealGlobalAlias(code, name) {
			out.WriteString("const " + name + "={};")
		}
	}
	return out.String()
}

// literalExprValue resolves a literal or literal
// concatenation placeholder expression to its value.
func literalExprValue(expr string, literals []string) string {
	var value strings.Builder
	for _, m := range placeholderRe.FindAllStringSubmatch(expr, -1) {
		value.WriteString(literalValue(literals, m[1]))
	}
	return value.String()
}

type aliasDecl struct {
	name    string
	kind    string // method or constructor name, where relevant
	declEnd int
}

type aliasSet struct {
	creds    []aliasDecl
	methods  []aliasDecl
	ctorList []aliasDecl
	ctors    map[string]string
}

var shadowNames = map[string]bool{
	"navigator": true, "window": true, "globalThis": true,
	"self": true, "Reflect": true,
	"PasswordCredential": true, "FederatedCredential": true,
}

// laneERealGlobalAlias reports whether name is locally
// bound to the real platform global of the same name
// (const navigator = window.navigator), so the binding
// is an alias, not a shadow.
func laneERealGlobalAlias(code, name string) bool {
	q := regexp.QuoteMeta(name)
	re := regexp.MustCompile(`\b(?:const|let|var)\s+` + q +
		`\s*=\s*(window|globalThis|self|top|parent|opener)\s*\.\s*` + q + `\b` +
		`|\b(?:const|let|var)\s*\{\s*` + q + `\s*(?::\s*` + q + `\s*)?\}\s*=\s*(window|globalThis|self)`)
	m := re.FindStringSubmatch(code)
	if m == nil {
		return false
	}
	qualifier := m[1]
	if qualifier == "" {
		qualifier = m[2]
	}
	return qualifier != "" && !review30Shadowed(code, qualifier)
}

// laneEMatchShadowed reports whether a match naming
// bare (navigator / a credential constructor) actually
// names a locally bound lookalike: a shadowed bare
// name, a shadowed global-object qualifier, or a
// shadowed Reflect (2026-12-31 lane E).
func laneEMatchShadowed(code, match, bare string) bool {
	if strings.Contains(match, "Reflect") &&
		review30Shadowed(code, "Reflect") {
		return true
	}
	idx := strings.Index(match, bare)
	if idx < 0 {
		return false
	}
	prefix := match[:idx]
	qualifier := ""
	for _, root := range []string{
		"window", "globalThis", "self", "top", "parent",
		"opener", "document",
	} {
		if strings.Contains(prefix, root) {
			qualifier = root
		}
	}
	if qualifier != "" {
		return review30Shadowed(code, qualifier) &&
			!laneERealGlobalAlias(code, qualifier)
	}
	return review30Shadowed(code, bare) &&
		!laneERealGlobalAlias(code, bare)
}

// findAliases collects simple same-snippet aliases and
// destructures of navigator.credentials, its get/store
// methods and the credential constructors. The RHS must
// end at the named object: const c =
// navigator.credentials.get is a method alias, not a
// credentials alias, and a member chain past the
// constructor names something else.
func findAliases(code string) aliasSet {
	set := aliasSet{ctors: map[string]string{}}
	if !strings.Contains(code, "const") && !strings.Contains(code, "let") &&
		!strings.Contains(code, "var") && !strings.Contains(code, "=") {
		return set
	}
	seen := map[string]bool{}
	add := func(list *[]aliasDecl, name, kind string, declEnd int) {
		if name == "" || shadowNames[name] || seen[name+"\x00"+kind] {
			return
		}
		seen[name+"\x00"+kind] = true
		*list = append(*list, aliasDecl{name, kind, declEnd})
	}
	rhsEnds := func(end int) bool {
		rest := strings.TrimLeft(code[end:], " \t\r\n")
		return rest == "" || (!strings.HasPrefix(rest, ".") &&
			!strings.HasPrefix(rest, "(") && !isIdentByte(rest[0]))
	}
	for _, m := range methodAliasDeclRe.FindAllStringSubmatchIndex(code, -1) {
		if laneEMatchShadowed(code, code[m[0]:m[1]], "navigator") {
			continue
		}
		if rhsEnds(m[1]) {
			add(&set.methods, code[m[2]:m[3]], code[m[4]:m[5]], m[1])
		}
	}
	for _, m := range credAliasDeclRe.FindAllStringSubmatchIndex(code, -1) {
		if laneEMatchShadowed(code, code[m[0]:m[1]], "navigator") {
			continue
		}
		if rhsEnds(m[1]) {
			add(&set.creds, code[m[2]:m[3]], "", m[1])
		}
	}
	for _, m := range ctorAliasDeclRe.FindAllStringSubmatchIndex(code, -1) {
		if laneEMatchShadowed(code, code[m[0]:m[1]], code[m[4]:m[5]]) {
			continue
		}
		if rhsEnds(m[1]) {
			name, kind := code[m[2]:m[3]], code[m[4]:m[5]]
			add(&set.ctorList, name, kind, m[1])
			if !shadowNames[name] {
				set.ctors[name] = kind
			}
		}
	}
	for _, m := range destructureRe.FindAllStringSubmatchIndex(code, -1) {
		rhs, viaCreds := code[m[4]:m[5]], m[6] >= 0
		if !rhsEnds(m[1]) {
			continue
		}
		if review30Shadowed(code, rhs) &&
			!laneERealGlobalAlias(code, rhs) {
			continue
		}
		for _, entry := range strings.Split(code[m[2]:m[3]], ",") {
			name, alias, _ := strings.Cut(entry, ":")
			// A computed key ({['credentials']:c}) arrives
			// as .credentials after bracket normalisation.
			name = strings.TrimPrefix(strings.TrimSpace(name), ".")
			alias = strings.TrimSpace(alias)
			if alias == "" {
				alias = name
			}
			if !identRe.MatchString(alias) {
				continue
			}
			switch {
			case rhs == "navigator" && !viaCreds && name == "credentials":
				add(&set.creds, alias, "", m[1])
			case rhs == "navigator" && viaCreds && (name == "get" || name == "store"):
				add(&set.methods, alias, name, m[1])
			case rhs != "navigator" && !viaCreds &&
				(name == "PasswordCredential" || name == "FederatedCredential"):
				add(&set.ctorList, alias, name, m[1])
				if !shadowNames[alias] {
					set.ctors[alias] = name
				}
			}
		}
	}
	extendAliases(code, &set)
	extendAliasesB(code, &set)
	return set
}

// aliasInvalidated reports whether the alias was
// reassigned or redeclared between its declaration and
// a use, so the use no longer names the credential
// object.
func aliasInvalidated(code, alias string, from, to int) bool {
	if to <= from {
		return false
	}
	// A container alias (a[0], o.c) is also invalidated
	// by reassigning its base container.
	if i := strings.IndexAny(alias, ".["); i > 0 &&
		aliasInvalidated(code, alias[:i], from, to) {
		return true
	}
	segment := code[from:to]
	assignRe := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(alias) +
		`\s*(?:\+\+|--|\+=|-=|\*=|/=|=(.))`)
	for _, m := range assignRe.FindAllStringSubmatch(segment, -1) {
		if m[1] != "=" && m[1] != ">" {
			return true
		}
	}
	redeclRe := regexp.MustCompile(`(?:const|let|var|function)\s+` +
		regexp.QuoteMeta(alias) + `(?:[^\w$]|$)`)
	return redeclRe.MatchString(segment)
}

// constructAt validates one constructRe match: a bare
// construction counts, but a member expression
// (new PasswordCredential.foo()) constructs the member,
// not the credential. Returns the constructor name and
// its argument text (empty for a bare construction).
func constructAt(code string, m []int) (string, string, bool) {
	name := code[m[2]:m[3]]
	if m[3] < len(code) && isIdentByte(code[m[3]]) {
		return "", "", false // PasswordCredentialx is a lookalike
	}
	if m[4] < 0 {
		rest := strings.TrimSpace(code[m[1]:])
		if strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "[") ||
			strings.HasPrefix(rest, "?.") {
			return "", "", false
		}
		return name, "", true
	}
	args, _ := callArgs(code, m[5])
	return name, args, true
}

// argAt returns the index-th top-level argument of a
// call argument list and the offset just past it (lexed
// code: literals are placeholders, so commas inside
// them cannot split). A missing argument is empty.
func argAt(args string, index int) (string, int) {
	depth := 0
	start := 0
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				if index == 0 {
					return args[start:i], i
				}
				index--
				start = i + 1
			}
		}
	}
	if index == 0 {
		return args[start:], len(args)
	}
	return "", len(args)
}

// scanGet classifies one credentials.get argument list by
// its top-level option keys. Each requested credential
// kind is its own hit; a string value or password:false
// requests nothing.
func scanGet(args string, literals []string, page *url.URL, emit func(verdict, shape string)) {
	keys := topLevelKeys(args, literals)
	hits := 0
	if value, ok := keys["federated"]; ok && !falsyValue(value, literals) {
		hits++
		if providerCrossOriginMode(args, literals, page, false, true) {
			emit(VerdictFederatedCrossOrigin, "credentials.get:federated-cross-origin")
		} else {
			emit(VerdictGet, "credentials.get:federated")
		}
	}
	if value, ok := keys["publicKey"]; ok && !falsyValue(value, literals) {
		hits++
		emit(VerdictGet, "credentials.get:public-key")
	}
	if value, ok := keys["password"]; ok && !falsyValue(value, literals) {
		hits++
		emit(VerdictGet, "credentials.get:password")
	}
	if hits == 0 {
		emit(VerdictGet, "credentials.get:generic")
	}
}

// scanStore classifies one credentials.store argument: a
// real PasswordCredential/FederatedCredential construction
// only (direct, Reflect.construct, or via a constructor
// alias) — a string or lookalike identifier naming one
// is a generic store.
func scanStore(args string, literals []string, page *url.URL,
	emit func(verdict, shape string), ctorAliases map[string]string) {
	classify := func(name string) {
		if name == "PasswordCredential" {
			emit(VerdictPasswordCredential, "credentials.store:password-credential")
		} else if providerCrossOriginMode(args, literals, page, true, false) {
			emit(VerdictFederatedCrossOrigin, "credentials.store:federated-cross-origin")
		} else {
			emit(VerdictFederatedCredential, "credentials.store:federated-credential")
		}
	}
	for _, m := range constructRe.FindAllStringSubmatchIndex(args, -1) {
		if name, _, ok := constructAt(args, m); ok {
			classify(name)
			return
		}
	}
	if m := reflectConstructRe.FindStringSubmatchIndex(args); m != nil {
		classify(args[m[2]:m[3]])
		return
	}
	for alias, name := range ctorAliases {
		useRe := regexp.MustCompile(`(?:^|[^\w$.])new\s*\(?\s*` + regexp.QuoteMeta(alias) + `\s*(?:\s*\))?\s*(\(|[^\w$.])`)
		if useRe.MatchString(args) {
			classify(name)
			return
		}
	}
	emit(VerdictStore, "credentials.store:generic")
}

// topLevelKeys returns the keys of the first object
// literal in args mapped to their value text. Identifier
// and quoted keys both count; nested keys do not. A
// spread of an object literal ({...{password:false}})
// merges in order, last wins, as does an
// Object.assign({}, {…}) options value.
func topLevelKeys(args string, literals []string) map[string]string {
	keys := map[string]string{}
	if trimmed := strings.TrimSpace(args); strings.HasPrefix(trimmed, "Object.assign(") {
		inner, _ := callArgs(trimmed, len("Object.assign("))
		for _, part := range splitTopLevel(inner) {
			for key, value := range topLevelKeys(part, literals) {
				keys[key] = value
			}
		}
		return keys
	}
	open := strings.Index(args, "{")
	if open < 0 {
		return keys
	}
	depth := 0
	entryStart := open + 1
	var entries []string
	for i := open; i < len(args); i++ {
		switch args[i] {
		case '{', '[', '(':
			depth++
		case '}', ']', ')':
			depth--
			if depth == 0 {
				entries = append(entries, args[entryStart:i])
				i = len(args)
			}
		case ',':
			if depth == 1 {
				entries = append(entries, args[entryStart:i])
				entryStart = i + 1
			}
		}
	}
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.HasPrefix(entry, "...") {
			// Spread of an object literal merges its keys
			// at this position; a dynamic spread is
			// unclassifiable and leaves earlier keys.
			for key, value := range topLevelKeys(entry[3:], literals) {
				keys[key] = value
			}
			continue
		}
		// Split key:value at the first top-level colon.
		colon := -1
		d := 0
		for i := 0; i < len(entry); i++ {
			switch entry[i] {
			case '{', '[', '(':
				d++
			case '}', ']', ')':
				d--
			case ':':
				if d == 0 {
					colon = i
					i = len(entry)
				}
			}
		}
		if colon < 0 {
			// Shorthand {password}: presence counts. A
			// computed shorthand arrives as .password
			// after bracket normalisation. A getter or
			// method shorthand ({get password(){…}},
			// {password(){…}}, {'password'(){…}}) also
			// supplies the option when the API reads it.
			if m := methodKeyRe.FindStringSubmatch(entry); m != nil {
				keys[m[1]] = ""
				continue
			}
			if m := quotedMethodKeyRe.FindStringSubmatch(entry); m != nil {
				keys[literalValue(literals, m[1])] = ""
				continue
			}
			entry = strings.TrimPrefix(entry, ".")
			if identRe.MatchString(entry) {
				keys[entry] = ""
			} else if m := placeholderRe.FindStringSubmatch(entry); m != nil &&
				strings.TrimSpace(placeholderRe.ReplaceAllString(entry, "")) == "" {
				keys[literalValue(literals, m[1])] = ""
			}
			continue
		}
		key := strings.TrimSpace(entry[:colon])
		// Quoted, literal-concat and computed keys
		// ({'pass'+'word':…}, {['password']:…} → .password)
		// name the same option. Duplicate keys resolve
		// last-wins, as in JS.
		if value, ok := literalConcatValue(key, literals); ok {
			key = value
		} else {
			key = strings.TrimPrefix(key, ".")
		}
		if key != "" {
			keys[key] = entry[colon+1:]
		}
	}
	return keys
}

// providerCrossOrigin reports whether a provider/providers
// literal in the fragment resolves to another origin. Only
// the provider field counts: a cross-origin iconURL (or any
// other literal) is not a federated provider.
func providerCrossOrigin(args string, literals []string, page *url.URL) bool {
	return providerCrossOriginMode(args, literals, page, true, true)
}

// providerCrossOriginMode checks the provider field where
// the API actually reads it: the top level of a
// FederatedCredential init object, and/or nested under the
// federated key of a credentials.get options object. A
// provider key anywhere else (a sibling option, an
// unrelated nested object) is not a federated provider.
// Duplicate keys resolve last-wins via topLevelKeys.
func providerCrossOriginMode(args string, literals []string, page *url.URL,
	topLevel, federated bool) bool {
	keys := topLevelKeys(args, literals)
	check := func(entries map[string]string) bool {
		for _, name := range []string{"provider", "providers"} {
			if value, ok := entries[name]; ok &&
				providerValueCrossOrigin(value, literals, page) {
				return true
			}
		}
		return false
	}
	if topLevel && check(keys) {
		return true
	}
	if federated {
		if value, ok := keys["federated"]; ok && check(topLevelKeys(value, literals)) {
			return true
		}
	}
	return false
}

// providerValueCrossOrigin resolves one provider field
// value: a string literal (or literal concatenation), or
// an array of them. The stringifying wrappers a page
// legitimately writes — new URL(…), String(…),
// <literal>.toString() — resolve to the literal inside.
// Other dynamic values are unclassifiable.
func providerValueCrossOrigin(value string, literals []string, page *url.URL) bool {
	value = strings.TrimSpace(value)
	for unwrap := 0; unwrap < 3; unwrap++ {
		switch {
		case strings.HasSuffix(value, ".toString()"):
			value = strings.TrimSpace(strings.TrimSuffix(value, ".toString()"))
		case strings.HasPrefix(value, "new URL("):
			inner, _ := callArgs(value, len("new URL("))
			value, _ = argAt(inner, 0)
			value = strings.TrimSpace(value)
		case strings.HasPrefix(value, "String("):
			inner, _ := callArgs(value, len("String("))
			value, _ = argAt(inner, 0)
			value = strings.TrimSpace(value)
		default:
			unwrap = 3
		}
	}
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		for _, element := range splitTopLevel(value[1 : len(value)-1]) {
			if providerValueCrossOrigin(element, literals, page) {
				return true
			}
		}
		return false
	}
	if literal, ok := literalConcatValue(value, literals); ok {
		return crossOriginProvider(literal, page)
	}
	return false
}

// splitTopLevel splits lexed code at top-level commas.
func splitTopLevel(args string) []string {
	var out []string
	depth := 0
	start := 0
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, args[start:i])
				start = i + 1
			}
		}
	}
	return append(out, args[start:])
}

// literalConcatValue resolves a value that is exactly one
// string literal or a concatenation of literals
// ('pass'+'word'), optionally parenthesised.
func literalConcatValue(value string, literals []string) (string, bool) {
	value = strings.TrimSpace(value)
	for len(value) >= 2 && value[0] == '(' && value[len(value)-1] == ')' {
		value = strings.TrimSpace(value[1 : len(value)-1])
	}
	parts := strings.Split(value, "+")
	var joined strings.Builder
	for _, part := range parts {
		m := placeholderRe.FindStringSubmatch(strings.TrimSpace(part))
		if m == nil || strings.TrimSpace(placeholderRe.ReplaceAllString(part, "")) != "" {
			return "", false
		}
		joined.WriteString(literalValue(literals, m[1]))
	}
	return joined.String(), true
}

// falsyValue reports whether an option value is a falsy
// literal (false, (false), !true, !!false, 0, 0.0, 0n,
// NaN, null, undefined, void(0), ”) — such a value
// requests/stores nothing. The empty text of a shorthand
// key ({password}) is presence, not falsy; !0 and !false
// are truthy and count.
func falsyValue(value string, literals []string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	if literal, ok := literalConcatValue(value, literals); ok {
		return literal == ""
	}
	for len(value) >= 2 && value[0] == '(' && value[len(value)-1] == ')' {
		value = strings.TrimSpace(value[1 : len(value)-1])
	}
	if strings.HasPrefix(value, "!!") {
		return falsyValue(value[2:], literals)
	}
	if strings.HasPrefix(value, "!") {
		inner := strings.TrimSpace(value[1:])
		return inner == "true" || inner == "1"
	}
	switch value {
	case "false", "0", "0.0", "0.00", ".0", "0e0", "0x0",
		"0b0", "0o0", "0n", "-0", "+0", "NaN",
		"null", "undefined", "void 0", "void(0)":
		return true
	}
	return false
}

// crossOriginProvider resolves a provider literal as a
// browser URL parser does against the page: tab/LF/CR
// stripped, leading C0/space trimmed, backslash authority
// read as slashes, protocol-relative inherits the scheme,
// relative stays same-origin. Default ports (leading
// zeros included) and a trailing-dot host are same-origin.
func crossOriginProvider(raw string, page *url.URL) bool {
	raw = strings.Trim(raw, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	raw = wsStripReplacer.Replace(raw)
	if raw == "" {
		return false
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:") ||
		strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, `\\`) ||
		strings.HasPrefix(raw, `/\`) || strings.HasPrefix(raw, `\/`) {
		raw = strings.ReplaceAll(raw, `\`, "/")
		// WHATWG special-scheme parsing: https:\\host,
		// https:/host and https:host all name host as
		// the authority.
		if i := strings.Index(raw, ":"); i > 0 {
			rest := strings.TrimLeft(raw[i+1:], "/")
			raw = raw[:i+1] + "//" + rest
		} else if strings.HasPrefix(raw, "/") {
			raw = "//" + strings.TrimLeft(raw, "/")
		}
	} else if strings.Contains(raw, ":") && !strings.HasPrefix(raw, "/") &&
		!strings.HasPrefix(raw, ".") {
		return false // non-http(s) scheme or opaque value
	} else {
		return false // relative provider: same origin
	}
	ref, err := url.Parse(raw)
	if err != nil || ref.Host == "" {
		return false
	}
	if port := ref.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n > 65535 {
			return false // browsers reject the provider URL
		}
	}
	if ref.Scheme == "" {
		ref.Scheme = strings.ToLower(page.Scheme)
	}
	return !sameOrigin(ref, page)
}

// hasCrossOriginURL reports whether a raw code fragment
// names a cross-origin federated provider. Kept for the
// direct coverage tests; the scan path uses lexed code.
func hasCrossOriginURL(fragment string, page *url.URL) bool {
	code, literals := lexJS(fragment)
	return providerCrossOrigin(code, literals, page)
}

// sameOrigin compares scheme, canonical host and
// effective port.
func sameOrigin(u, page *url.URL) bool {
	return strings.EqualFold(u.Scheme, page.Scheme) &&
		canonicalHost(u.Hostname()) == canonicalHost(page.Hostname()) &&
		effectivePort(u) == effectivePort(page)
}

// canonicalHost folds the spellings a browser host parser
// folds before comparing origins: fullwidth/ideographic
// characters, percent-encoding, case, a trailing dot,
// inet_aton IPv4 forms (127.1, 0x7f000001) and
// IPv4-mapped IPv6.
func canonicalHost(host string) string {
	host = foldHost(host)
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	// A punycode label and its unicode spelling are the
	// same host to a browser (xn--mnchen-3ya is
	// münchen): decode before comparing origins, or a
	// same-origin provider reads as cross-origin.
	if strings.Contains(host, "xn--") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := punycodeDecode(label[4:]); ok {
					labels[i] = decoded
				}
			}
		}
		host = strings.Join(labels, ".")
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
		return ip.String()
	}
	if value, ok := parseAton(host); ok {
		return net.IPv4(byte(value>>24), byte(value>>16),
			byte(value>>8), byte(value)).String()
	}
	return host
}

// punycodeDecode decodes one RFC 3492 punycode label
// (without the xn-- prefix). Invalid input reports
// not-ok and the label compares as written.
func punycodeDecode(input string) (string, bool) {
	const base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
	adapt := func(delta, numPoints int, first bool) int {
		if first {
			delta /= damp
		} else {
			delta /= 2
		}
		delta += delta / numPoints
		k := 0
		for delta > ((base-tmin)*tmax)/2 {
			delta /= base - tmin
			k += base
		}
		return k + (base-tmin+1)*delta/(delta+skew)
	}
	digit := func(c byte) (int, bool) {
		switch {
		case c >= 'a' && c <= 'z':
			return int(c - 'a'), true
		case c >= '0' && c <= '9':
			return int(c-'0') + 26, true
		}
		return 0, false
	}
	var output []rune
	rest := input
	if i := strings.LastIndex(input, "-"); i >= 0 {
		for _, r := range input[:i] {
			if r > 0x7f {
				return "", false
			}
			output = append(output, r)
		}
		rest = input[i+1:]
	}
	n, i, bias := 128, 0, 72
	for len(rest) > 0 {
		oldI, w := i, 1
		for k := base; ; k += base {
			if len(rest) == 0 {
				return "", false
			}
			d, ok := digit(rest[0])
			if !ok {
				return "", false
			}
			rest = rest[1:]
			i += d * w
			if i < 0 || i > 1<<30 {
				return "", false
			}
			t := tmin
			if k > bias {
				t = min(k-bias, tmax)
			}
			if d < t {
				break
			}
			w *= base - t
			if w > 1<<30 {
				return "", false
			}
		}
		bias = adapt(i-oldI, len(output)+1, oldI == 0)
		if i/(len(output)+1) > 0x10FFFF-n {
			return "", false
		}
		n += i / (len(output) + 1)
		i %= len(output) + 1
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return string(output), true
}

// foldHost maps fullwidth ASCII and ideographic /
// fullwidth dots to ASCII, as browser host parsing
// (UTS-46) does before resolving: ｌocalhost and
// app。localhost are loopback spellings.
func foldHost(host string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '！' && r <= '～':
			return r - 0xfee0
		case r == '。' || r == '｡':
			return '.'
		}
		return r
	}, host)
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

// isLoopbackHost reports whether the host is one
// browsers treat as a secure context even over http:
// localhost and *.localhost (trailing dot included),
// any loopback IP (the whole 127/8 range, ::1 in any
// spelling), and inet_aton spellings of 127/8
// (127.1, 0x7f000001, 2130706433) with browser
// bounds on each part. A public name that merely
// resolves to loopback is not loopback here.
func isLoopbackHost(host string) bool {
	host = canonicalHost(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// parseAton parses an inet_aton IPv4 spelling (1-4
// dot-separated parts, hex/octal/decimal) with browser
// bounds: non-final parts are single bytes, the final
// part fills the remaining bytes.
func parseAton(host string) (uint32, bool) {
	parsePart := func(part string) (uint64, bool) {
		base := 10
		lower := strings.ToLower(part)
		if strings.HasPrefix(lower, "0x") {
			base, part = 16, part[2:]
		} else if len(part) > 1 && part[0] == '0' {
			base = 8
		}
		if part == "" {
			return 0, false
		}
		n, err := strconv.ParseUint(part, base, 64)
		return n, err == nil
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return 0, false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		n, ok := parsePart(part)
		if !ok {
			return 0, false
		}
		limit := uint64(256)
		if i == len(parts)-1 {
			limit = 1 << (8 * (5 - len(parts)))
		}
		if n >= limit {
			return 0, false
		}
		values[i] = n
	}
	var value uint32
	for i, n := range values {
		if i == len(values)-1 {
			value |= uint32(n)
		} else {
			value |= uint32(n) << (8 * (3 - i))
		}
	}
	return value, true
}

// quotedLiterals returns the string literals in a code
// fragment; template interpolations are skipped.
func quotedLiterals(fragment string) []string {
	out := []string{}
	for _, m := range literalRe.FindAllStringSubmatch(fragment, -1) {
		lit := m[1]
		if lit == "" {
			lit = m[2]
		}
		if strings.Contains(lit, "${") {
			continue
		}
		out = append(out, lit)
	}
	return out
}

// callArgs returns the argument text of a call whose
// opening parenthesis ends at start, plus the index
// just past the closing parenthesis, honouring quotes
// and nesting; unterminated calls run to the body end.
func callArgs(body string, start int) (string, int) {
	depth := 1
	var quote byte
	for i := start; i < len(body); i++ {
		c := body[i]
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
				return body[start:i], i + 1
			}
		}
	}
	return body[start:], len(body)
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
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
		// A percent-decoded control/format character in a
		// segment must not inject lines into a Detail.
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		if len(parts) >= 24 {
			// Bound the template: a path with thousands
			// of segments must not print unbounded.
			parts = append(parts, "{id}")
			break
		}
		if carriesKeyShape(seg) {
			parts = append(parts, "{redacted}")
		} else if isIDShaped(seg) || len(seg) > 48 {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, models.FoldPathSegment(seg))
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

// cleanDetailField drops control/format runes from a
// string about to be printed in a detail line and
// collapses whitespace runs, so no field can inject a
// second line. A legit template space survives as one
// space.
func cleanDetailField(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// normalizeLabel folds an identity label so padded or
// unicode-spaced spellings of one identity aggregate
// together and a label cannot inject lines (or fake a
// second identity) into a rendered detail:
// control/format characters drop, commas and every
// unicode space fold to one ASCII space.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsSpace(r) || r == ',' {
			return ' '
		}
		return r
	}, label)
	label = strings.Join(strings.Fields(label), " ")
	// A secret-labelled identity (password=…, Bearer …,
	// token: …) is credential material, not a name
	// (2026-12-31 lane E).
	if laneESecretLabel(label) {
		return "{redacted}"
	}
	// A token-shaped or overlong label is credential
	// material, not an identity name (2026-12-26).
	if len(label) > 64 {
		return "{redacted}"
	}
	for _, field := range strings.Fields(label) {
		if tokenShapedLabel(field) {
			return "{redacted}"
		}
	}
	return label
}

// laneESecretLabel reports whether a label carries a
// secret key/value shape: a known secret key followed
// by = or :, or a Bearer/Authorization scheme phrase.
func laneESecretLabel(label string) bool {
	lower := strings.ToLower(label)
	if strings.Contains(lower, "bearer ") ||
		strings.Contains(lower, "authorization") {
		return true
	}
	for _, key := range []string{
		"password", "passwd", "pwd", "token", "secret",
		"api_key", "apikey", "session", "cookie", "otp",
		"client_secret", "refresh_token", "access_token",
	} {
		for _, sep := range []string{"=", ":", " = ", " : "} {
			if strings.Contains(lower, key+sep) {
				return true
			}
		}
	}
	return false
}

// tokenShapedLabel reports whether a label field is a
// long mixed-case alphanumeric token wearing a name's
// clothes (sibling jwtclaims rule).
func tokenShapedLabel(field string) bool {
	if len(field) < 20 {
		return false
	}
	var upper, lower, digit bool
	for _, r := range field {
		switch {
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			return false
		}
	}
	return upper && lower && digit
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
	method = strings.ToUpper(method)
	// Real methods are short letter/hyphen tokens; a
	// token-shaped value parked here must not print
	// (2026-12-26, sibling jwtalg rule).
	if len(method) > 16 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r == '-') {
			return "{redacted}"
		}
	}
	return method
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

// snippetMayMatch is the keyword prefilter: a snippet
// with no keyword fragment, no unicode escape and no
// literal concatenation cannot contain a listed shape
// (every escape/concat-spelled keyword carries a \u or
// a quoted fragment joined by +), so large benign
// bodies skip the lexer entirely.
func snippetMayMatch(snippet string, fragments ...string) bool {
	if strings.Contains(snippet, `\u`) ||
		strings.Contains(snippet, "+") &&
			strings.ContainsAny(snippet, "'\"`") {
		return true
	}
	for _, fragment := range fragments {
		if strings.Contains(snippet, fragment) {
			return true
		}
	}
	return false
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
