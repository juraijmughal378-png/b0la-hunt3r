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
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictInsecureContext:
		return fmt.Sprintf("%s %s uses the Credential Management API (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets credential handling run there inherits that risk; signal only: browsers normally block this API outside secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictPasswordCredential:
		return fmt.Sprintf("%s %s handles a password credential (%s) — the page touches the user's raw password for the browser vault; signal only: storing after a successful login is the API working as designed; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictFederatedCrossOrigin:
		return fmt.Sprintf("%s %s names a cross-origin federated identity provider (%s) — a third party the browser vouches through for sign-in; signal only: this is usually the legitimate identity provider; fix if confirmed: remove any provider that is not the expected one; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictFederatedCredential:
		return fmt.Sprintf("%s %s handles a federated credential (%s) with a same-origin or unclassifiable provider — inventoried beside the cross-origin shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictGet:
		return fmt.Sprintf("%s %s asks the browser credential vault for a credential (%s) — inventoried beside the store shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s stores a credential (%s) whose type this offline scan cannot classify — a reviewer traces what is being put in the vault; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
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

// Patterns require a real global reference (optional
// window/globalThis/self qualifier, no identifier
// character or dot before it); bracket access and
// optional chaining are normalised by lexJS, and
// literals are placeholders. A parenthesised global
// ((navigator).credentials) is the same reference, and
// a bare construction (new PasswordCredential, no
// parentheses) still constructs.
const globalPrefix = `(?:^|[^\w$.])\(?\s*(?:(?:window|globalThis|self)\s*(?:\)\s*)?\.\s*)?`

var (
	credentialsCallRe = regexp.MustCompile(globalPrefix + `navigator\s*\)?\s*\.\s*credentials\s*\.\s*(get|store)\s*\(`)
	constructRe       = regexp.MustCompile(`(?:^|[^\w$.])new(?:\s+|\s*\(\s*)(?:(?:window|globalThis|self)\s*\.\s*)?(PasswordCredential|FederatedCredential)(?:\s*\))?\s*(\()?`)
	literalRe         = regexp.MustCompile(`["']([^"']*)["']|` + "`([^`]*)`")
	placeholderRe     = regexp.MustCompile("\x01([0-9]+)\x02")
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
		if !snippetMayMatch(snippet, "redential", "avigator") {
			continue
		}
		code, literals := lexJS(snippet)
		scanCode(code, literals, page, emit)
	}
}

func scanCode(code string, literals []string, page *url.URL, emit func(verdict, shape string)) {
	type span struct{ start, end int }
	var callSpans []span
	for _, m := range credentialsCallRe.FindAllStringSubmatchIndex(code, -1) {
		args, _ := callArgs(code, m[1])
		// Only the first argument is the options/credential
		// argument; a construction in a later argument is
		// evaluated but is not what the call acts on, so it
		// inventories as a standalone construct below.
		first := firstArg(args)
		callSpans = append(callSpans, span{m[0], m[1] + len(first)})
		if code[m[2]:m[3]] == "get" {
			scanGet(first, literals, page, emit)
		} else {
			scanStore(first, literals, page, emit)
		}
	}
	for _, m := range constructRe.FindAllStringSubmatchIndex(code, -1) {
		name, args, ok := constructAt(code, m)
		if !ok {
			continue
		}
		inside := false
		for _, s := range callSpans {
			if m[0] >= s.start && m[0] < s.end {
				inside = true
				break
			}
		}
		if inside {
			continue
		}
		if name == "PasswordCredential" {
			emit(VerdictPasswordCredential, "construct:password-credential")
		} else if providerCrossOriginMode(args, literals, page, true, false) {
			emit(VerdictFederatedCrossOrigin, "construct:federated-cross-origin")
		} else {
			emit(VerdictFederatedCredential, "construct:federated-credential")
		}
	}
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

// firstArg returns the first top-level argument of a
// call argument list (lexed code: literals are
// placeholders, so commas inside them cannot split).
func firstArg(args string) string {
	depth := 0
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				return args[:i]
			}
		}
	}
	return args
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
// only — a string or lookalike identifier naming one is a
// generic store.
func scanStore(args string, literals []string, page *url.URL, emit func(verdict, shape string)) {
	for _, m := range constructRe.FindAllStringSubmatchIndex(args, -1) {
		name, _, ok := constructAt(args, m)
		if !ok {
			continue
		}
		if name == "PasswordCredential" {
			emit(VerdictPasswordCredential, "credentials.store:password-credential")
			return
		}
		if providerCrossOriginMode(args, literals, page, true, false) {
			emit(VerdictFederatedCrossOrigin, "credentials.store:federated-cross-origin")
		} else {
			emit(VerdictFederatedCredential, "credentials.store:federated-credential")
		}
		return
	}
	emit(VerdictStore, "credentials.store:generic")
}

// topLevelKeys returns the keys of the first object
// literal in args mapped to their value text. Identifier
// and quoted keys both count; nested keys do not.
func topLevelKeys(args string, literals []string) map[string]string {
	keys := map[string]string{}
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
			// after bracket normalisation.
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
// an array of them. Dynamic values are unclassifiable.
func providerValueCrossOrigin(value string, literals []string, page *url.URL) bool {
	value = strings.TrimSpace(value)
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
// literal (false, (false), !true, 0, null, undefined, ”)
// — such a value requests/stores nothing. The empty text
// of a shorthand key ({password}) is presence, not falsy.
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
	switch value {
	case "false", "!true", "0", "null", "undefined", "void 0":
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
	raw = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(raw)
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
		if isIDShaped(seg) {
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
