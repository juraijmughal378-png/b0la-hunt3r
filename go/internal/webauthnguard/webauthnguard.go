// Package webauthnguard inventories WebAuthn Create shapes in recorded
// HTML/JS bodies: navigator.credentials.create with publicKey.
//
// Why it matters: Passkey creation registers a credential bound to the
// relying party; an unexpected registration ceremony is an
// account-takeover foothold, gated behind secure contexts.
// Complements credential-guard's get/store shapes.
//
// Verdicts:
//   - webauthnguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - webauthnguard_create (quiet): credentials.create shape.
//   - webauthnguard_public_key_credential (quiet): PublicKeyCredential shape.
//   - webauthnguard_get_client_capabilities (quiet): PublicKeyCredential.getClientCapabilities shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package webauthnguard

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
)

const (
	VerdictInsecureContext       = "webauthnguard_insecure_context"
	VerdictCreate                = "webauthnguard_create"
	VerdictPublicKeyCredential   = "webauthnguard_public_key_credential"
	VerdictGetClientCapabilities = "webauthnguard_get_client_capabilities"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated webauthnguard signal. Shapes carries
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
	e.Method = reviewMethod(e.Method)
	e.Template = reviewScrubTemplate(e.Template)
	e.Hits = reviewClampNonNeg(e.Hits)
	e.Statuses = reviewCleanStatuses(e.Statuses)
	ids := strings.Join(reviewDedupeLabels(e.Identities), ", ")
	shapes := strings.Join(reviewShapes(e.Shapes, "credentials.create", "PublicKeyCredential", "PublicKeyCredential.getClientCapabilities"), ", ")
	if e.Verdict != VerdictInsecureContext && e.Verdict != VerdictCreate &&
		e.Verdict != VerdictPublicKeyCredential && e.Verdict != VerdictGetClientCapabilities {
		return fmt.Sprintf("%s %s webauthnguard shape could not be judged from the recording; signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	}
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses WebAuthn Create (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses WebAuthn Create (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories WebAuthn Create shapes in served responses,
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
			method := normalizeMethod(ex.Method)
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
	// A parenthesised receiver/source is the same object
	// (2026-12-29: a parenthesised method call,
	// (navigator.credentials.create)(), keeps its
	// receiver and counts like the plain call):
	// (navigator).credentials.create(), (navigator.credentials)
	// .create() and const c = (navigator.credentials) count
	// like the plain spellings. The opening parens are part
	// of the match, so foo(navigator).credentials… — a call
	// result, not navigator — fails boundaryBefore at the
	// paren glued to foo and stays inert.
	credDirectRe = regexp.MustCompile(
		`(?:` + parenOpen + navigatorQualifier + `\s*\.\s*credentials` + parenClose +
			`|` + parenOpen + navigatorQualifier + parenClose + `\s*\.\s*credentials(?:` + parenClose + `)?` +
			`|` + navigatorQualifier + `\s*\.\s*credentials)` +
			`\s*\.\s*create\s*(?:(?:\s*\))*\s*\(|\.\s*(?:call|apply|bind)\s*(?:\s*\))*\s*\()`)
	// credAliasRe tracks `const x = navigator.credentials` (or a
	// destructured spelling) so a later x.method() still
	// inventories, while an untracked receiver stays inert.
	credAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:` + parenOpen + navigatorQualifier + `\s*\.\s*credentials` + parenClose +
			`|` + parenOpen + navigatorQualifier + parenClose + `\s*\.\s*credentials(?:` + parenClose + `)?` +
			`|` + navigatorQualifier + `\s*\.\s*credentials\b)`)
	credDestructureRe = regexp.MustCompile(
		`\{\s*credentials(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^,}]*)?(?:,[^}]*)?\}\s*=\s*` + navigatorQualifier + `\b`)
	// assignRe matches a plain or compound assignment to a
	// bare identifier, capturing the operator; the caller
	// rejects == and => (RE2 has no lookahead, and the
	// operator must not consume the first RHS character —
	// that once made every alias copy-from read the wrong
	// identifier, so copies never tracked).
	assignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(\+=|-=|\*=|/=|%=|\*\*=|&&=|\|\|=|\?\?=|=)`)
	aliasUseRe = regexp.MustCompile(
		`(?:` + parenOpen + `([A-Za-z_$][A-Za-z0-9_$]*)` + parenClose +
			`|([A-Za-z_$][A-Za-z0-9_$]*))\s*\.\s*create\s*(?:(?:\s*\))*\s*\(|\.\s*(?:call|apply|bind)\s*(?:\s*\))*\s*\()`)
	// The create method as a value (review 2026-12-28d):
	// const cr = navigator.credentials.create, destructured
	// from credentials, or taken from a tracked credentials
	// alias. Only a receiver-supplying use (cr.call/apply/
	// bind) counts — a bare cr() throws Illegal invocation.
	createMethodAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:\(?\s*` + navigatorQualifier +
			`\s*\)?\s*\.\s*credentials\s*\)?\s*\.\s*create\b)`)
	createMethodDestructureRe = regexp.MustCompile(
		`\{\s*create(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^,}]*)?(?:,[^}]*)?\}\s*=\s*\(?\s*` +
			navigatorQualifier + `\s*\)?\s*\.\s*credentials\b`)
	createMethodFromCredRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)?\s*\.\s*create\b`)
	createMethodUseRe = regexp.MustCompile(
		`(?:([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(?:call|apply|bind)\s*(?:\s*\))*\s*\(` +
			`|Reflect\s*\.\s*apply\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*,)`)
	// Navigator / PublicKeyCredential aliases (wave 42):
	// const nav = navigator; nav.credentials.create() and
	// const P = PublicKeyCredential; P.getClientCapabilities()
	// are the same ceremonies through a tracked binding.
	// (A destructured create() is not tracked: calling it
	// unbound throws Illegal invocation, like the bare
	// reference the direct shape already leaves inert.)
	navAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:` + parenOpen + navigatorQualifier + parenClose +
			`|` + navigatorQualifier + `\b)`)
	navDestructureRe = regexp.MustCompile(
		`\{\s*navigator(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^,}]*)?(?:,[^}]*)?\}\s*=\s*(?:window|globalThis|self)\b`)
	navUseRe = regexp.MustCompile(
		`(?:` + parenOpen + `([A-Za-z_$][A-Za-z0-9_$]*)` + parenClose +
			`|([A-Za-z_$][A-Za-z0-9_$]*))\s*\.\s*credentials\s*\.\s*create\s*(?:(?:\s*\))*\s*\(|\.\s*(?:call|apply|bind)\s*(?:\s*\))*\s*\()`)
	credFromNavRe = regexp.MustCompile(
		`\{\s*credentials(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^,}]*)?(?:,[^}]*)?\}\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	pkcAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:` + parenOpen + globalQualifier + `PublicKeyCredential` + parenClose +
			`|` + globalQualifier + `PublicKeyCredential\b)`)
	pkcDestructureRe = regexp.MustCompile(
		`\{\s*PublicKeyCredential(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:=[^,}]*)?(?:,[^}]*)?\}\s*=\s*(?:window|globalThis|self)\b`)
	pkcUseRe = regexp.MustCompile(
		`(?:` + parenOpen + `([A-Za-z_$][A-Za-z0-9_$]*)` + parenClose +
			`\s*\.\s*(isUserVerifyingPlatformAuthenticatorAvailable|isConditionalMediationAvailable|getClientCapabilities)` +
			`|([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(isUserVerifyingPlatformAuthenticatorAvailable|isConditionalMediationAvailable|getClientCapabilities))` +
			`\s*(?:(?:\s*\))*\s*\(|\.\s*(?:call|apply|bind)\s*(?:\s*\))*\s*\()`)
	// Rebinding spellings that invalidate a tracked alias
	// without a plain assignment to the bare name.
	forRebindRe       = regexp.MustCompile(`\bfor\s*\(\s*(?:await\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s+(?:of|in)\b`)
	destructureRebind = regexp.MustCompile(`\(\s*\{([^{}]*)\}\s*=`)
	arrayRebindRe     = regexp.MustCompile(`\[([^\[\]]*)\]\s*=`)
	incDecRe          = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\+\+|--)|(?:\+\+|--)\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	identOnlyRe       = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
)

var (
	pkcStaticRe = regexp.MustCompile(
		`(?:` + parenOpen + globalQualifier + `PublicKeyCredential` + parenClose +
			`\s*\.\s*(isUserVerifyingPlatformAuthenticatorAvailable|isConditionalMediationAvailable|getClientCapabilities)` +
			`|` + globalQualifier + `PublicKeyCredential\s*\.\s*(isUserVerifyingPlatformAuthenticatorAvailable|isConditionalMediationAvailable|getClientCapabilities))` +
			`\s*(?:(?:\s*\))*\s*\(|\.\s*(?:call|apply|bind)\s*(?:\s*\))*\s*\()`)
	pkcFeatureRe = regexp.MustCompile(
		"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)" + `\s+in\s+\(?\s*(?:window|globalThis|self)\b`)
	pkcTypeofRe = regexp.MustCompile(
		`typeof\s*(?:\(\s*)?` + globalQualifier + `PublicKeyCredential`)
	pkcInstanceofRe = regexp.MustCompile(
		`instanceof\s+(?:\(\s*)?` + globalQualifier + `PublicKeyCredential`)
	pkcQualifiedRe = regexp.MustCompile(
		`(?:window|globalThis|self)\s*\.\s*PublicKeyCredential`)
	placeholderRe = regexp.MustCompile("\x01([0-9]+)\x02")
)

// Tracked-alias categories: which object a binding holds.
const (
	catCred   = iota // navigator.credentials
	catNav           // navigator
	catPKC           // PublicKeyCredential
	catCreate        // credentials.create method value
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
	emitMethod := func(method string) {
		switch method {
		case "create":
			emit(VerdictCreate, "credentials.create")
		}
	}
	for _, snippet := range extractJS(body) {
		// Keyword prefilter: every shape carries a
		// credentials/PublicKeyCredential fragment or a
		// \u escape spelling one.
		if !strings.Contains(snippet, "red") &&
			!strings.Contains(snippet, "ublic") &&
			!strings.Contains(snippet, `\u`) &&
			!strings.Contains(snippet, "atob") &&
			!strings.Contains(snippet, "fromCharCode") &&
			!strings.Contains(snippet, "decodeURI") {
			continue
		}
		code, literals := lexJS(snippet)
		// Encoded computed members and destructure
		// bindings in any entry position fold to the
		// plain spellings judged below (2026-12-29b).
		code = normalizeComputedMembersB(code, literals)
		code = normalizeDestructuresB(code, literals)
		// Reflect.get spellings fold to the plain
		// member forms judged below (2026-12-29c).
		code = normalizeReflectGetC(code, literals)
		navShadowed := shadowedGlobal(code, "navigator")
		pkcShadowed := shadowedGlobal(code, "PublicKeyCredential")
		qualified := func(match string) bool {
			match = strings.TrimLeft(match, "( \t\n\r")
			for _, q := range []string{"window", "globalThis", "self"} {
				if strings.HasPrefix(match, q) {
					return true
				}
			}
			return false
		}
		for _, m := range credDirectRe.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) &&
				!(navShadowed && !qualified(code[m[0]:m[1]])) {
				emitMethod("create")
			}
		}
		// Tracked-alias events in source order: a use
		// counts only while its binding still holds the
		// credentials object; reassignment (or assignment
		// from an untracked value) invalidates it, and a
		// copy of a tracked alias stays tracked.
		type aliasEvent struct {
			pos  int
			name string
			kind int    // 0 define, 1 invalidate, 2 use, 3 assign
			cat  int    // category defined/used (kind 0/2)
			from string // copy/conditional source, else ""
			// fromCat is the category from must hold for a
			// conditional define, or -1 for unconditional;
			// for kind 3, fromCredOf names an RHS of the
			// form fromCredOf.credentials instead.
			fromCat    int
			fromCredOf string
			method     string // PKC static for kind 2 catPKC
			op         string // assignment operator for kind 3
		}
		var events []aliasEvent
		defPositions := map[int]bool{}
		var destructureSpans [][2]int
		for _, m := range credAliasRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
				continue
			}
			if navShadowed && !strings.Contains(code[m[0]:m[1]], "window") &&
				!strings.Contains(code[m[0]:m[1]], "globalThis") &&
				!strings.Contains(code[m[0]:m[1]], "self") {
				continue
			}
			events = append(events, aliasEvent{pos: m[0], name: code[m[2]:m[3]], kind: 0, cat: catCred, fromCat: -1})
			defPositions[m[0]] = true
		}
		for _, m := range credDestructureRe.FindAllStringSubmatchIndex(code, -1) {
			nav := strings.LastIndex(code[m[0]:m[1]], "navigator")
			if nav < 0 {
				continue
			}
			start := m[0] + nav
			prefix := strings.TrimSpace(code[:start])
			isQualified := false
			for _, q := range []string{"window.", "globalThis.", "self."} {
				if strings.HasSuffix(prefix, q) {
					start = strings.LastIndex(code[:start], strings.TrimSuffix(q, "."))
					isQualified = true
				}
			}
			if !boundaryBefore(code, start) || (navShadowed && !isQualified) {
				continue
			}
			alias := "credentials"
			if m[2] >= 0 {
				alias = code[m[2]:m[3]]
			}
			events = append(events, aliasEvent{pos: m[0], name: alias, kind: 0, cat: catCred, fromCat: -1})
			destructureSpans = append(destructureSpans, [2]int{m[0], m[1]})
		}
		qualifiedNav := regexcache.MustCompile(`(?:window|globalThis|self)\s*\.\s*navigator\b`)
		for _, m := range navAliasRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
				continue // credentials/member alias, judged elsewhere
			}
			if navShadowed && !qualifiedNav.MatchString(code[m[0]:m[1]]) {
				continue
			}
			events = append(events, aliasEvent{pos: m[0], name: code[m[2]:m[3]], kind: 0, cat: catNav, fromCat: -1})
			defPositions[m[0]] = true
		}
		qualifiedPKC := regexcache.MustCompile(`(?:window|globalThis|self)\s*\.\s*PublicKeyCredential\b`)
		for _, m := range pkcAliasRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
				continue
			}
			if pkcShadowed && !qualifiedPKC.MatchString(code[m[0]:m[1]]) {
				continue
			}
			events = append(events, aliasEvent{pos: m[0], name: code[m[2]:m[3]], kind: 0, cat: catPKC, fromCat: -1})
			defPositions[m[0]] = true
		}
		for _, m := range navDestructureRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			alias := "navigator"
			if m[2] >= 0 {
				alias = code[m[2]:m[3]]
			}
			events = append(events, aliasEvent{pos: m[0], name: alias, kind: 0, cat: catNav, fromCat: -1})
			destructureSpans = append(destructureSpans, [2]int{m[0], m[1]})
		}
		for _, m := range pkcDestructureRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			alias := "PublicKeyCredential"
			if m[2] >= 0 {
				alias = code[m[2]:m[3]]
			}
			events = append(events, aliasEvent{pos: m[0], name: alias, kind: 0, cat: catPKC, fromCat: -1})
			destructureSpans = append(destructureSpans, [2]int{m[0], m[1]})
		}
		// const {credentials: c} = nav, where nav is a
		// tracked navigator alias: conditional define.
		for _, m := range credFromNavRe.FindAllStringSubmatchIndex(code, -1) {
			source := code[m[4]:m[5]]
			if source == "navigator" || source == "window" ||
				source == "globalThis" || source == "self" ||
				!boundaryBefore(code, m[0]) {
				continue
			}
			alias := "credentials"
			if m[2] >= 0 {
				alias = code[m[2]:m[3]]
			}
			events = append(events, aliasEvent{pos: m[0], name: alias,
				kind: 0, cat: catCred, from: source, fromCat: catNav})
			destructureSpans = append(destructureSpans, [2]int{m[0], m[1]})
		}
		for _, m := range createMethodAliasRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
				continue // .call/.bind result, not the method
			}
			if navShadowed && !strings.Contains(code[m[0]:m[1]], "window") &&
				!strings.Contains(code[m[0]:m[1]], "globalThis") &&
				!strings.Contains(code[m[0]:m[1]], "self") {
				continue
			}
			events = append(events, aliasEvent{pos: m[0], name: code[m[2]:m[3]], kind: 0, cat: catCreate, fromCat: -1})
			defPositions[m[0]] = true
		}
		for _, m := range createMethodDestructureRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if navShadowed && !strings.Contains(code[m[0]:m[1]], "window") &&
				!strings.Contains(code[m[0]:m[1]], "globalThis") &&
				!strings.Contains(code[m[0]:m[1]], "self") {
				continue
			}
			alias := "create"
			if m[2] >= 0 {
				alias = code[m[2]:m[3]]
			}
			events = append(events, aliasEvent{pos: m[0], name: alias, kind: 0, cat: catCreate, fromCat: -1})
			destructureSpans = append(destructureSpans, [2]int{m[0], m[1]})
		}
		for _, m := range createMethodFromCredRe.FindAllStringSubmatchIndex(code, -1) {
			source := code[m[4]:m[5]]
			if source == "navigator" || !boundaryBefore(code, m[0]) ||
				defPositions[m[0]] {
				continue
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
				continue
			}
			events = append(events, aliasEvent{pos: m[0],
				name: code[m[2]:m[3]], kind: 0, cat: catCreate,
				from: source, fromCat: catCred})
			defPositions[m[0]] = true
		}
		for _, m := range assignRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) || defPositions[m[0]] {
				continue
			}
			op := code[m[4]:m[5]]
			if op == "=" && m[1] < len(code) &&
				(code[m[1]] == '=' || code[m[1]] == '>') {
				continue // == comparison or => arrow
			}
			inDestructure := false
			for _, span := range destructureSpans {
				if m[0] >= span[0] && m[0] < span[1] {
					inDestructure = true
				}
			}
			if inDestructure {
				continue
			}
			// Only an exact copy (RHS is one bare or
			// parenthesised identifier, then a terminator)
			// carries the binding: d = c.create, d = c || x
			// and d = other.create are not the credentials
			// object, however they start.
			from, fromCredOf := "", ""
			if op == "=" {
				rhs := strings.TrimSpace(code[m[1]:])
				rhs = strings.TrimPrefix(rhs, "(")
				end := 0
				for end < len(rhs) && isIdentByte(rhs[end]) {
					end++
				}
				if end > 0 {
					rest := strings.TrimSpace(rhs[end:])
					// c = nav.credentials: credentials of a
					// (possibly tracked) navigator alias.
					if strings.HasPrefix(rest, ".") {
						member := strings.TrimSpace(rest[1:])
						mend := 0
						for mend < len(member) && isIdentByte(member[mend]) {
							mend++
						}
						tail := strings.TrimSpace(member[mend:])
						tail = strings.TrimPrefix(tail, ")")
						tail = strings.TrimSpace(tail)
						if member[:mend] == "credentials" &&
							(tail == "" || strings.ContainsRune(";,})]", rune(tail[0]))) {
							fromCredOf = rhs[:end]
						}
					}
					rest = strings.TrimPrefix(rest, ")")
					rest = strings.TrimSpace(rest)
					if rest == "" || strings.ContainsRune(";,})]", rune(rest[0])) {
						from = rhs[:end]
					}
				}
			}
			events = append(events, aliasEvent{pos: m[0],
				name: code[m[2]:m[3]], kind: 3, from: from,
				fromCredOf: fromCredOf, op: op})
		}
		// Rebindings without a bare assignment invalidate:
		// for (c of/in ...), ({c} = ...), [c] = ... at a
		// statement start, and c++/--c (the binding becomes
		// a number).
		invalidate := func(pos int, name string) {
			if identOnlyRe.MatchString(name) {
				events = append(events, aliasEvent{pos: pos, name: name, kind: 1})
			}
		}
		for _, m := range forRebindRe.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				invalidate(m[0], code[m[2]:m[3]])
			}
		}
		for _, m := range destructureRebind.FindAllStringSubmatchIndex(code, -1) {
			for _, part := range strings.Split(code[m[2]:m[3]], ",") {
				if i := strings.LastIndex(part, ":"); i >= 0 {
					part = part[i+1:]
				}
				part = strings.TrimSpace(strings.SplitN(part, "=", 2)[0])
				invalidate(m[0], strings.TrimPrefix(part, "..."))
			}
		}
		for _, m := range arrayRebindRe.FindAllStringSubmatchIndex(code, -1) {
			// A member assignment arr[c] = x rebinds
			// nothing; only a statement-start [c] = ...
			// destructures. The byte before, ignoring
			// space, must start a statement.
			before := strings.TrimSpace(code[:m[0]])
			if before != "" && !strings.ContainsRune(";{}(", rune(before[len(before)-1])) {
				continue
			}
			if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') {
				continue
			}
			for _, part := range strings.Split(code[m[2]:m[3]], ",") {
				part = strings.TrimSpace(strings.SplitN(part, "=", 2)[0])
				invalidate(m[0], strings.TrimPrefix(part, "..."))
			}
		}
		for _, m := range incDecRe.FindAllStringSubmatchIndex(code, -1) {
			if m[2] >= 0 && boundaryBefore(code, m[0]) {
				invalidate(m[0], code[m[2]:m[3]])
			} else if m[4] >= 0 && boundaryBefore(code, m[0]) {
				invalidate(m[0], code[m[4]:m[5]])
			}
		}
		for _, m := range aliasUseRe.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				events = append(events, aliasEvent{pos: m[0],
					name: firstCapture(code, m, 1, 2), kind: 2, cat: catCred})
			}
		}
		for _, m := range navUseRe.FindAllStringSubmatchIndex(code, -1) {
			if name := firstCapture(code, m, 1, 2); name != "navigator" &&
				boundaryBefore(code, m[0]) {
				events = append(events, aliasEvent{pos: m[0],
					name: name, kind: 2, cat: catNav})
			}
		}
		for _, m := range pkcUseRe.FindAllStringSubmatchIndex(code, -1) {
			if name := firstCapture(code, m, 1, 3); name != "PublicKeyCredential" &&
				boundaryBefore(code, m[0]) {
				events = append(events, aliasEvent{pos: m[0],
					name: name, kind: 2, cat: catPKC,
					method: firstCapture(code, m, 2, 4)})
			}
		}
		for _, m := range createMethodUseRe.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				events = append(events, aliasEvent{pos: m[0],
					name: firstCapture(code, m, 1, 2), kind: 2, cat: catCreate})
			}
		}
		sort.SliceStable(events, func(i, j int) bool {
			if events[i].pos != events[j].pos {
				return events[i].pos < events[j].pos
			}
			return events[i].kind < events[j].kind
		})
		tracked := map[string][4]bool{}
		for _, ev := range events {
			switch ev.kind {
			case 0:
				// A define assignment replaces the
				// binding's value: c = c.create leaves
				// c holding the method, not credentials.
				var cats [4]bool
				cats[ev.cat] = ev.fromCat < 0 ||
					tracked[ev.from][ev.fromCat]
				tracked[ev.name] = cats
			case 1:
				tracked[ev.name] = [4]bool{}
			case 3:
				switch {
				case ev.op == "&&=" || ev.op == "||=" || ev.op == "??=":
					// Logical assignment keeps a truthy /
					// non-nullish tracked object; it
					// never proves an untracked binding.
				case ev.op != "=":
					// Arithmetic compound assignment
					// (c += c included) destroys the
					// object binding.
					tracked[ev.name] = [4]bool{}
				case ev.fromCredOf != "":
					var cats [4]bool
					cats[catCred] = tracked[ev.fromCredOf][catNav]
					tracked[ev.name] = cats
				case ev.from != "":
					// Exact copy carries every category
					// the source held (none if untracked).
					tracked[ev.name] = tracked[ev.from]
				default:
					tracked[ev.name] = [4]bool{}
				}
			case 2:
				if tracked[ev.name][ev.cat] {
					if ev.cat == catPKC {
						if ev.method == "getClientCapabilities" {
							emit(VerdictGetClientCapabilities, "PublicKeyCredential.getClientCapabilities")
						} else {
							emit(VerdictPublicKeyCredential, "PublicKeyCredential")
						}
					} else {
						emitMethod("create")
					}
				}
			}
		}

		for _, m := range pkcStaticRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) ||
				(pkcShadowed && !qualified(code[m[0]:m[1]])) {
				continue
			}
			if firstCapture(code, m, 1, 2) == "getClientCapabilities" {
				emit(VerdictGetClientCapabilities, "PublicKeyCredential.getClientCapabilities")
			} else {
				emit(VerdictPublicKeyCredential, "PublicKeyCredential")
			}
		}
		for _, m := range pkcFeatureRe.FindAllStringSubmatchIndex(code, -1) {
			// 'X' in window.foo tests the member, not the
			// global.
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") {
				continue
			}
			if literalName(literals, code[m[2]:m[3]]) == "PublicKeyCredential" {
				emit(VerdictPublicKeyCredential, "PublicKeyCredential")
			}
		}
		for _, re := range []*regexp.Regexp{pkcTypeofRe, pkcInstanceofRe} {
			for _, m := range re.FindAllStringIndex(code, -1) {
				if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) &&
					!(pkcShadowed && !strings.Contains(code[m[0]:m[1]], "window") &&
						!strings.Contains(code[m[0]:m[1]], "globalThis") &&
						!strings.Contains(code[m[0]:m[1]], "self")) {
					emit(VerdictPublicKeyCredential, "PublicKeyCredential")
				}
			}
		}
		for _, m := range pkcQualifiedRe.FindAllStringIndex(code, -1) {
			before := strings.TrimSpace(code[:m[0]])
			if strings.HasSuffix(before, "typeof") ||
				strings.HasSuffix(before, "instanceof") {
				continue
			}
			rest := strings.TrimSpace(code[m[1]:])
			rest = strings.TrimSpace(strings.TrimLeft(rest, ")"))
			if strings.HasPrefix(rest, ".") {
				continue
			}
			if boundaryBefore(code, m[0]) &&
				(m[1] >= len(code) || !isIdentByte(code[m[1]])) {
				emit(VerdictPublicKeyCredential, "PublicKeyCredential")
			}
		}
	}
}

// literalName resolves a literal or literal-concatenated
// placeholder expression to its decoded value.
func literalName(literals []string, expr string) string {
	name := ""
	for _, p := range placeholderRe.FindAllStringSubmatch(expr, -1) {
		name += literalValue(literals, p[1])
	}
	return name
}

// navigatorQualifier is navigator, optionally qualified
// by the global object (window., globalThis. or self.);
// bracket access is normalised to dot form by lexJS.
const navigatorQualifier = `(?:(?:window|globalThis|self)\s*\.\s*)?navigator`

// parenOpen/parenClose spell a parenthesised receiver or
// source (one or more parens each side).
const (
	parenOpen  = `(?:\(\s*)+`
	parenClose = `(?:\s*\))+`
)

// globalQualifier is an optional global-object qualifier
// (window., globalThis. or self.); bracket access is
// normalised to dot form by lexJS before matching.
const globalQualifier = `(?:(?:window|globalThis|self)\s*\.\s*)?`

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

// firstCapture returns the first of the named capture
// groups that participated in the match (parenthesised
// and plain alternatives capture in different slots).
func firstCapture(code string, m []int, groups ...int) string {
	for _, g := range groups {
		if m[2*g] >= 0 {
			return code[m[2*g]:m[2*g+1]]
		}
	}
	return ""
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

// isFormatRune reports invisible format characters
// (zero-width, BOM, bidi controls, word joiner) that
// must not split one identity/method or spoof a detail.
func isFormatRune(r rune) bool {
	return r >= 0x200b && r <= 0x200d || r == 0xfeff ||
		r >= 0x202a && r <= 0x202e ||
		r >= 0x2066 && r <= 0x2069 || r == 0x2060
}

// normalizeLabel trims an identity label and drops
// control characters, so padded spellings of one
// identity aggregate together and a label cannot
// inject lines into a rendered detail.
func normalizeLabel(label string) string { return reviewLabel(label) }

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string { return reviewMethod(method) }

// shadowedGlobal reports whether the snippet declares a
// local binding with the global's name (class/function/
// var/parameter/import/destructure from a non-global), so
// bare uses of the name are the local, not the API. A
// binding taken from the global object itself
// (const X = window.X, const {X} = window) is not a
// shadow. Snippet-wide and scope-blind by design: the
// FP-killer stance prefers quiet over guessing scopes.
func shadowedGlobal(code, name string) bool {
	q := regexp.QuoteMeta(name)
	decls := []string{
		`\b(?:class|function)\s*\*?\s*` + q + `\b`,
		`\bimport\s+(?:\{\s*` + q + `\s*(?:,|\})|` + q + `\b)`,
		// import {x as X}, import * as X, import d, {x as X}
		`\bimport\b[^;\n]*\bas\s+` + q + `\b`,
		`\bcatch\s*\(\s*` + q + `\b`,
		// catch ({x: navigator}) / catch ([navigator]):
		// a destructured catch binding shadows too; the
		// name followed by ":" is a property, not a binding.
		`\bcatch\s*\(\s*[\{\[][^}\]]*\b` + q + `\s*(?:[,}\]=])`,
		`\bfunction\s*\*?\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\b` + q + `\b[^)]*\)`,
		`\([^)]*\b` + q + `\b[^)]*\)\s*=>`,
		`\b` + q + `\s*=>`,
		// let/var with no initialiser (the initialised
		// spelling is judged below, so let X = window.X
		// stays the global), including a later declarator.
		`\b(?:let|var)\s+` + q + `\s*(?:;|,|\)|\bin\b|\bof\b|$)`,
		`\b(?:let|var)\s+[^;=]*,\s*` + q + `\s*(?:;|,|\)|$)`,
		// for (const X of/in ...), destructured included.
		`\bfor\s*\(\s*(?:const|let|var)\b[^)]*\b` + q + `\b[^)]*\b(?:of|in)\b`,
	}
	for _, pat := range decls {
		if regexcache.MustCompile(pat).MatchString(code) {
			return true
		}
	}
	// Method parameters: class/object m(X) { ... }. A call
	// followed by a block is not a method, and control-flow
	// heads (if (navigator) { ... }) use the global, so
	// those names never shadow.
	methodRe := regexcache.MustCompile(
		`(?:^|[{\s,;])(?:async\s+)?\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\b` + q + `\b[^)]*\)\s*\{`)
	for _, m := range methodRe.FindAllStringSubmatch(code, -1) {
		switch m[1] {
		case "if", "while", "for", "switch", "with", "catch", "function":
		default:
			return true
		}
	}
	assignRe := regexcache.MustCompile(`\b(?:const|let|var)\s+` + q + `\s*=`)
	selfRe := regexcache.MustCompile(`^\s*\(?\s*(?:window|globalThis|self)\s*\.\s*` + q + `\b`)
	for _, m := range assignRe.FindAllStringIndex(code, -1) {
		if !selfRe.MatchString(code[m[1]:]) {
			return true
		}
	}
	destructureRe := regexcache.MustCompile(
		`\{[^{}]*\b` + q + `\s*(?:=[^,}]*)?(?:,|\})\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	for _, m := range destructureRe.FindAllStringSubmatch(code, -1) {
		if m[1] != "window" && m[1] != "globalThis" && m[1] != "self" {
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
func isLoopbackHost(host string) bool {
	// Fullwidth ASCII and ideographic/fullwidth dots are
	// folded by browsers' host parser.
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3002 || r == 0xff61:
			return '.'
		}
		return r
	}, host)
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
			if r < 0x20 || r == 0x7f || isFormatRune(r) {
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
