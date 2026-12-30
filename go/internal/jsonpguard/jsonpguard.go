// Package jsonpguard inventories JSONP shapes in
// recorded traffic: callback parameters
// (callback/jsonp/cb/_callback/jsoncallback) and whether the
// response honours them as executable script.
//
// Why it matters: JSONP is a pre-CORS cross-origin data
// channel with no origin check at all — any website can
// load the response as a script and read the data the
// callback receives, authenticated by the victim's
// cookies. On account/profile/order/invoice/user/admin
// endpoints that is a straight cross-origin data leak
// (the classic JSONP hijacking shape). A callback value
// reflected at the body start without a JavaScript
// content type is the same leak waiting for a sniffing
// or content-type confusion step.
//
// Only served (2xx) responses are judged. The callback
// parameter NAME is recorded; its value (a function
// name chosen by the caller) is compared internally
// for the reflection check and never printed.
//
// Verdicts:
//   - jsonpguard_callback_javascript (loud): callback
//     parameter present and the response is served as
//     JavaScript (content-type javascript/ecmascript).
//   - jsonpguard_callback_reflected (loud): callback
//     value reflected at the body start as a call,
//     without a JavaScript content type. (When both
//     shapes hold, callback_javascript is reported —
//     one loud verdict per piece of evidence.)
//   - jsonpguard_callback_json (quiet): callback
//     parameter present but the response is plain JSON,
//     not reflected — the parameter is ignored, the
//     good shape.
//   - jsonpguard_callback_sensitive (loud): callback
//     parameter on a sensitive path (account, profile,
//     order, invoice, user, admin, me, settings),
//     served — co-fires with the shape verdicts above.
//
// Signals, not findings: a public, unauthenticated
// JSONP feed may be a deliberate legacy API; the
// question is whether authenticated data rides it.
package jsonpguard

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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
	VerdictCallbackJavaScript = "jsonpguard_callback_javascript"
	VerdictCallbackReflected  = "jsonpguard_callback_reflected"
	VerdictCallbackJSON       = "jsonpguard_callback_json"
	VerdictCallbackSensitive  = "jsonpguard_callback_sensitive"
	VerdictCallbackHTML       = "jsonpguard_callback_html_content_type"
)

// maxBodyScan bounds the body inspected per response.
const maxBodyScan = 256 * 1024

var callbackParams = map[string]bool{
	"callback": true, "jsonp": true, "cb": true,
	"_callback": true,
	// jsoncallback is the legacy jQuery-era name
	// (wave45).
	"jsoncallback": true,
	// 2026-12-28: camelCase / underscored spellings
	// real JSONP endpoints honour (keys lower-cased).
	"jsonpcallback": true, "jsonp_callback": true,
	"callbackfunction": true,
	// 2026-12-28b: further spellings (lower-cased).
	"callbackfn": true, "cbk": true, "jsonpcb": true,
}

var sensitiveSegments = map[string]bool{
	"account": true, "profile": true, "order": true,
	"invoice": true, "user": true, "admin": true,
	"settings": true,
	// Plural REST routes are the norm, and wallet/
	// billing/payment carry the same authenticated data
	// (hardening 2026-12-19).
	"accounts": true, "profiles": true, "orders": true,
	"invoices": true, "users": true, "wallet": true,
	"billing": true, "payment": true, "payments": true,
	// Customer/member/session routes and remaining
	// plurals carry the same authenticated data (wave14).
	"customer": true, "customers": true, "member": true,
	"members": true, "session": true, "sessions": true,
	"wallets": true, "admins": true,
	"administrator": true, "administrators": true,
	// Dashboard/inbox/documents carry the same
	// authenticated data (2026-12-29 second pass).
	"dashboard": true, "inbox": true, "message": true,
	"messages": true, "document": true, "documents": true,
	// Notifications/preferences/subscriptions/security/
	// export/credentials carry the same authenticated
	// data (2026-12-29 third pass).
	"notification": true, "notifications": true,
	"preference": true, "preferences": true,
	"subscription": true, "subscriptions": true,
	"security": true, "export": true, "exports": true,
	"credential": true, "credentials": true,
}

// callbackNameRe is the identifier shape a reflected
// JSONP callback must have to count as a call shape.
// Unicode identifiers are valid JS callback names
// (café); dot segments must each be an identifier, so
// cb1. and cb1..x are not call shapes (hardening
// 2026-12-16).
var callbackNameRe = regexp.MustCompile(
	`^[\p{L}_$][\p{L}\p{N}\p{Mn}\p{Mc}\p{Pc}_$\x{200c}\x{200d}]*(?:\.[\p{L}_$][\p{L}\p{N}\p{Mn}\p{Mc}\p{Pc}_$\x{200c}\x{200d}]*)*$`)

// Entry is one aggregated jsonpguard signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	// Params holds callback parameter names seen (names
	// only, never callback values).
	Params []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	// Hand-built entries get the same scrubbing Analyze
	// applies, so Detail can never print a secret-shaped
	// method, template segment, identity or parameter
	// (hardening 2026-12-19).
	e.Method = cleanMethod(e.Method)
	e.Template = scrubTemplate(e.Template)
	if e.Hits < 0 {
		e.Hits = 0
	}
	seenStatus := map[int]bool{}
	cleanStatuses := []int{}
	for _, st := range e.Statuses {
		if st < 100 || st > 599 || seenStatus[st] {
			continue
		}
		seenStatus[st] = true
		cleanStatuses = append(cleanStatuses, st)
		if len(cleanStatuses) == 64 {
			break
		}
	}
	sort.Ints(cleanStatuses)
	e.Statuses = cleanStatuses
	cleanIDs := make([]string, 0, len(e.Identities))
	seenID := map[string]bool{}
	for _, id := range e.Identities {
		if c := cleanIdentity(id); c != "" && !seenID[c] {
			seenID[c] = true
			cleanIDs = append(cleanIDs, c)
		}
	}
	cleanParams := make([]string, 0, len(e.Params))
	seenParam := map[string]bool{}
	for _, param := range e.Params {
		clean := "{redacted}"
		if callbackParams[strings.ToLower(param)] {
			clean = strings.ToLower(param)
		}
		if !seenParam[clean] {
			seenParam[clean] = true
			cleanParams = append(cleanParams, clean)
		}
	}
	ids := strings.Join(cleanIDs, ", ")
	params := strings.Join(cleanParams, ", ")
	switch e.Verdict {
	case VerdictCallbackJavaScript:
		return fmt.Sprintf("%s %s honours a JSONP callback parameter (%s) with a JavaScript response — any site can load it as a script and read the data with the victim's cookies; %d hit(s), identities %s, statuses %v — signal only: a public unauthenticated feed may be deliberate; fix if authenticated data rides it: drop JSONP for CORS-checked JSON",
			e.Method, e.Template, params, e.Hits, ids, e.Statuses)
	case VerdictCallbackHTML:
		return fmt.Sprintf("%s %s answers a JSONP callback parameter (%s) as text/html — the browser renders/executes it as a page, breaking the data-only contract; %d hit(s), identities %s, statuses %v — signal only: confirm the endpoint is meant to serve data; fix if so: drop JSONP, serve application/json with nosniff",
			e.Method, e.Template, params, e.Hits, ids, e.Statuses)
	case VerdictCallbackReflected:
		return fmt.Sprintf("%s %s reflects the JSONP callback parameter (%s) as a call at the body start without a JavaScript content type — the JSONP leak shape behind a sniffing/confusion step; %d hit(s), identities %s, statuses %v — signal only: confirm the data is public; fix if not: ignore the callback parameter and serve plain JSON with nosniff",
			e.Method, e.Template, params, e.Hits, ids, e.Statuses)
	case VerdictCallbackSensitive:
		return fmt.Sprintf("%s %s accepts a JSONP callback parameter (%s) on a sensitive path — cross-origin script inclusion reads authenticated data here; %d hit(s), identities %s, statuses %v — signal only: confirm no private data is in the payload; fix if there is: remove JSONP from sensitive endpoints entirely",
			e.Method, e.Template, params, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s ignores the JSONP callback parameter (%s) and serves plain JSON — the good shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, params, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories JSONP shapes in served (2xx)
// responses, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		params     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, params []string) {
		method := cleanMethod(ex.Method)
		// Origin-scoped grouping: the same path on two
		// hosts is two endpoints, not one merged signal
		// (hardening 2026-12-19). Template stays path-only.
		origin := ""
		if u, err := url.Parse(ex.URL); err == nil {
			origin = originOf(u)
		}
		key := strings.Join([]string{origin, method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				params:     map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if id := cleanIdentity(ex.IdentityLabel); id != "" {
			g.identities[id] = true
		}
		g.statuses[ex.Status] = true
		for _, param := range params {
			if param != "" {
				g.params[param] = true
			}
		}
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		u, err := url.Parse(ex.URL)
		if err != nil {
			continue
		}
		params := callbackParamsOf(u)
		if len(params) == 0 {
			continue
		}
		template := templateOf(ex.URL)
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		// The media-type essence decides: a parameter
		// mentioning javascript/html/json, text/htmlx or
		// application/jsonp must not invent a verdict
		// (hardening 2026-12-16). Every recorded
		// content-type header is judged, comma-joined
		// duplicates included: which one a browser
		// honours varies, the loudest shape wins
		// (wave45).
		jsCT, jsonCT, htmlCT := false, false, false
		for _, ct := range models.HeaderValues(
			ex.ResponseHeaders, "content-type") {
			for _, part := range strings.Split(ct, ",") {
				essence, _, _ := strings.Cut(part, ";")
				essence = strings.ToLower(
					strings.TrimSpace(essence))
				switch essence {
				case "text/javascript",
					"application/javascript",
					"text/ecmascript",
					"application/ecmascript",
					"application/x-javascript",
					"text/x-javascript",
					"application/x-ecmascript",
					"text/x-ecmascript",
					"text/jscript":
					jsCT = true
				case "application/json", "text/json",
					"application/x-json", "text/x-json":
					jsonCT = true
				case "text/html", "application/xhtml+xml":
					htmlCT = true
				default:
					if strings.HasSuffix(essence, "+json") {
						jsonCT = true
					}
				}
			}
		}

		reflected := false
		for _, p := range params {
			// Duplicate parameters: last-wins frameworks
			// reflect a later value, so every recorded
			// value is judged (hardening 2026-12-19).
			for _, value := range p.values {
				if reflectsCallback(body, value) {
					reflected = true
				}
			}
		}

		// One hit per distinct parameter name, and
		// reflection by any parameter marks the response
		// reflected (coverage review 2026-12-13).
		for _, p := range params {
			switch {
			case htmlCT:
				// Panel 2026-12-13: callback answered
				// as HTML executes as a page.
				add(ex, template, VerdictCallbackHTML,
					true, []string{p.name})
			case jsCT:
				add(ex, template,
					VerdictCallbackJavaScript,
					true, []string{p.name})
			case reflected:
				add(ex, template,
					VerdictCallbackReflected,
					true, []string{p.name})
			case jsonCT || looksJSON(body):
				add(ex, template, VerdictCallbackJSON,
					false, []string{p.name})
			}
			if pathSensitive(u.Path) {
				add(ex, template,
					VerdictCallbackSensitive,
					true, []string{p.name})
			}
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Params = sortedKeys(g.params)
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
		if out[i].Verdict != out[j].Verdict {
			return out[i].Verdict < out[j].Verdict
		}
		// Origin-scoped groups can tie on every key
		// above; break ties on content so output order
		// never depends on map iteration (wave45).
		if out[i].Hits != out[j].Hits {
			return out[i].Hits > out[j].Hits
		}
		if a, b := strings.Join(out[i].Identities, ","),
			strings.Join(out[j].Identities, ","); a != b {
			return a < b
		}
		if a, b := strings.Join(out[i].Params, ","),
			strings.Join(out[j].Params, ","); a != b {
			return a < b
		}
		return fmt.Sprint(out[i].Statuses) <
			fmt.Sprint(out[j].Statuses)
	})
	return out
}

type callbackParam struct {
	name   string
	values []string
}

// callbackParamsOf returns the callback parameters in
// the query, names lower-cased, sorted by name for
// determinism. Values stay internal.
func callbackParamsOf(u *url.URL) []callbackParam {
	seen := map[string]bool{}
	out := []callbackParam{}
	// Deterministic key order (coverage review
	// 2026-12-13): map iteration made ?callback=real&
	// CALLBACK=fake keep a random spelling's value, so
	// the reflected verdict could flip run to run. The
	// exact lower-case spelling wins; other spellings
	// follow in sorted order.
	// Semicolon is a parameter separator to many
	// servers; url.Values drops such pairs, so the raw
	// query is split by hand (wave 40).
	query := map[string][]string{}
	for _, pair := range strings.FieldsFunc(u.RawQuery,
		func(r rune) bool { return r == '&' || r == ';' }) {
		rawName, rawValue, _ := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(rawName)
		if err != nil {
			name = rawName
		}
		value, err := url.QueryUnescape(rawValue)
		if err != nil {
			value = rawValue
		}
		query[name] = append(query[name], value)
	}
	keys := make([]string, 0, len(query))
	for key := range query {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		iExact := keys[i] == strings.ToLower(keys[i])
		jExact := keys[j] == strings.ToLower(keys[j])
		if iExact != jExact {
			return iExact
		}
		return keys[i] < keys[j]
	})
	for _, key := range keys {
		values := query[key]
		// Bracket carriers (callback[], callback[0],
		// data[callback]) are how PHP/Rails-style parsers
		// deliver the parameter (hardening 2026-12-19).
		name := callbackNameOf(key)
		if name == "" {
			continue
		}
		if seen[name] {
			for i := range out {
				if out[i].name == name {
					out[i].values = append(out[i].values, values...)
				}
			}
			continue
		}
		seen[name] = true
		out = append(out, callbackParam{name, append([]string{}, values...)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// reflectsCallback reports whether the body starts with a
// call to the callback value, allowing the guard shapes
// servers actually emit: block/line comments, leading
// semicolons, a BOM, whitespace, a comment between the
// name and the opening parenthesis, and unicode-escaped
// identifier spellings (\u0063b1 is cb1 to a JS engine).
// A semicolon after the name ends the statement —
// cb1;({}) is not a call (wave 40).
// jsKeywords cannot be a bare callback name: a reflected
// typeof({...}) is an operator expression, not a call.
var jsKeywords = map[string]bool{
	"typeof": true, "void": true, "delete": true,
	"new": true, "in": true, "instanceof": true,
	"return": true, "throw": true, "case": true,
	"do": true, "else": true, "yield": true,
	"await": true, "function": true, "var": true,
	"let": true, "const": true, "if": true,
	"for": true, "while": true, "switch": true,
	"class": true, "extends": true, "super": true,
	"this": true, "null": true, "true": true,
	"false": true,
}

func reflectsCallback(body, value string) bool {
	if !callbackNameRe.MatchString(value) {
		return false
	}
	if !strings.Contains(value, ".") && jsKeywords[value] {
		return false
	}
	rest := stripJSGuards(body, true)
	// A leading --> is a legacy line comment only at
	// the start of the script (wave45); mid-expression
	// it is decrement/greater-than, so it is stripped
	// here and nowhere else.
	if strings.HasPrefix(rest, "-->") {
		if end := strings.IndexAny(rest, "\n\r\u2028\u2029"); end >= 0 {
			rest = stripJSGuards(rest[end:], true)
		} else {
			return false
		}
	}
	// Prefix operators still call the callback:
	// !cb1({...}), void cb1({...}), typeof cb1({...}).
	for {
		switch {
		case strings.HasPrefix(rest, "!"),
			strings.HasPrefix(rest, "~"),
			strings.HasPrefix(rest, "+"),
			strings.HasPrefix(rest, "-"):
			rest = stripJSGuards(rest[1:], false)
		case strings.HasPrefix(rest, "void "),
			strings.HasPrefix(rest, "void\t"),
			strings.HasPrefix(rest, "void("),
			strings.HasPrefix(rest, "typeof "),
			strings.HasPrefix(rest, "typeof\t"),
			strings.HasPrefix(rest, "typeof("):
			rest = stripJSGuards(
				strings.TrimPrefix(
					strings.TrimPrefix(rest, "void"),
					"typeof"), false)
		default:
			goto prefixed
		}
	}
prefixed:
	// Parenthesised callee: (cb1)({...}), ((cb1))({...}).
	opens := 0
	for strings.HasPrefix(rest, "(") {
		opens++
		rest = stripJSGuards(rest[1:], false)
	}
	name, rest, ok := parseJSIdentifier(rest)
	if !ok {
		return false
	}
	for {
		// The built name only ever needs to match the
		// value, optionally behind a global prefix;
		// past that length it cannot match, and growing
		// it segment by segment is quadratic on a body
		// of a.a.a... (wave45).
		if len(name) > len(value)+len("globalThis.") {
			return false
		}
		r := stripJSGuards(rest, false)
		switch {
		case strings.HasPrefix(r, "["):
			seg, after, ok := parseBracketSegment(r)
			if !ok {
				return false
			}
			name += "." + seg
			rest = after
		case strings.HasPrefix(r, ".") ||
			strings.HasPrefix(r, "?.") &&
				!strings.HasPrefix(stripJSGuards(r[2:], false), "("):
			prefix := 1
			if strings.HasPrefix(r, "?.") {
				prefix = 2
			}
			seg, after, ok := parseJSIdentifier(
				stripJSGuards(r[prefix:], false))
			if !ok {
				return false
			}
			name += "." + seg
			rest = after
		default:
			rest = r
			goto named
		}
	}
named:
	if name != value {
		// window.cb1 / globalThis["cb1"] call the same
		// global callback (wave14 AK); foo.cb1 does not.
		matched := false
		for _, prefix := range []string{
			"window.", "self.", "globalThis.", "top.",
			"parent.", "frames.", "opener.",
		} {
			if strings.HasPrefix(name, prefix) &&
				name[len(prefix):] == value {
				matched = true
			}
		}
		if !matched {
			return false
		}
	}
	rest = stripJSGuards(rest, false)
	for opens > 0 {
		if !strings.HasPrefix(rest, ")") {
			return false
		}
		opens--
		rest = stripJSGuards(rest[1:], false)
	}
	// Optional call: cb1?.({...}).
	if strings.HasPrefix(rest, "?.") {
		rest = stripJSGuards(rest[2:], false)
	}
	return strings.HasPrefix(rest, "(")
}

// parseBracketSegment reads a ["name"] / ['name'] member
// segment at the start of s, decoding simple escapes.
func parseBracketSegment(s string) (string, string, bool) {
	rest := stripJSGuards(s[1:], false)
	if rest == "" || rest[0] != '"' && rest[0] != '\'' {
		return "", s, false
	}
	quote := rest[0]
	rest = rest[1:]
	var name strings.Builder
	for len(rest) > 0 {
		c := rest[0]
		if c == quote {
			rest = stripJSGuards(rest[1:], false)
			if !strings.HasPrefix(rest, "]") {
				return "", s, false
			}
			seg := name.String()
			if !callbackNameRe.MatchString(seg) ||
				strings.Contains(seg, ".") {
				return "", s, false
			}
			return seg, rest[1:], true
		}
		if c == '\\' && len(rest) > 1 {
			if r, size := decodeJSIdentRune(rest); r >= 0 {
				name.WriteRune(r)
				rest = rest[size:]
				continue
			}
			name.WriteByte(rest[1])
			rest = rest[2:]
			continue
		}
		name.WriteByte(c)
		rest = rest[1:]
	}
	return "", s, false
}

// stripJSGuards removes leading whitespace, BOMs and
// block/line comments in any mixture, plus semicolons
// when allowSemicolon (only before the call, never
// between the name and its parenthesis). An unterminated
// comment swallows the rest, as in a JS engine.
func stripJSGuards(s string, allowSemicolon bool) string {
	for {
		s = strings.TrimSpace(strings.TrimPrefix(s, "\ufeff"))
		switch {
		case strings.HasPrefix(s, "/*"):
			end := strings.Index(s[2:], "*/")
			if end < 0 {
				return ""
			}
			s = s[2+end+2:]
		case strings.HasPrefix(s, "//") ||
			strings.HasPrefix(s, "<!--"):
			// JS line terminators are LF, CR, U+2028
			// and U+2029; <!-- is a legacy line comment
			// in script code (wave14 AK).
			end := strings.IndexAny(s, "\n\r\u2028\u2029")
			if end < 0 {
				return ""
			}
			s = s[end:]
		case allowSemicolon && strings.HasPrefix(s, ";"):
			s = s[1:]
		default:
			return s
		}
	}
}

// parseJSIdentifier reads one JS identifier at the start
// of s, decoding \uXXXX and \u{...} escapes, and returns
// the decoded name and the remainder.
func parseJSIdentifier(s string) (string, string, bool) {
	var name strings.Builder
	rest := s
	first := true
	for len(rest) > 0 {
		r, size := decodeJSIdentRune(rest)
		if r < 0 {
			break
		}
		if first {
			if !unicode.IsLetter(r) && r != '_' && r != '$' {
				return "", s, false
			}
			first = false
		} else if !unicode.IsLetter(r) && !unicode.IsDigit(r) &&
			!unicode.In(r, unicode.Mn, unicode.Mc, unicode.Pc) &&
			r != '_' && r != '$' && r != '\u200c' && r != '\u200d' {
			break
		}
		name.WriteRune(r)
		rest = rest[size:]
	}
	if first {
		return "", s, false
	}
	return name.String(), rest, true
}

// decodeJSIdentRune decodes the first rune of s, where a
// \u escape counts as the rune it spells. It returns
// -1 when s starts with neither a rune nor a valid
// escape.
func decodeJSIdentRune(s string) (rune, int) {
	if strings.HasPrefix(s, `\u`) {
		rest := s[2:]
		if strings.HasPrefix(rest, "{") {
			end := strings.IndexByte(rest, '}')
			if end < 0 || end > 8 {
				return -1, 0
			}
			n, err := strconv.ParseInt(rest[1:end], 16, 32)
			if err != nil || n > 0x10FFFF {
				return -1, 0
			}
			return rune(n), 2 + end + 1
		}
		if len(rest) < 4 {
			return -1, 0
		}
		n, err := strconv.ParseInt(rest[:4], 16, 32)
		if err != nil {
			return -1, 0
		}
		return rune(n), 6
	}
	r, size := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError && size <= 1 {
		return -1, 0
	}
	return r, size
}

// looksJSON reports whether the body starts as a JSON
// object or array (used when no content-type was
// captured).
func looksJSON(body string) bool {
	// The XSSI prefixes servers put in front of JSON
	// ()]}', while(1);) do not change what the payload
	// is (wave45). Comment/semicolon guards are JS
	// shapes, not plain JSON, and stay unjudged.
	trimmed := body
	for {
		trimmed = strings.TrimSpace(trimmed)
		if !strings.HasPrefix(trimmed, "\ufeff") {
			break
		}
		trimmed = trimmed[len("\ufeff"):]
	}
	for _, prefix := range []string{
		")]}'", "while(1);", "while (1);", "for(;;);",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			trimmed = strings.TrimSpace(strings.TrimPrefix(
				trimmed[len(prefix):], ","))
			break
		}
	}
	return strings.HasPrefix(trimmed, "{") ||
		strings.HasPrefix(trimmed, "[")
}

// pathSensitive matches whole segments, or
// hyphen/underscore/dot/camelCase sub-segments, against the sensitive
// set; "me" matches only as a whole segment or behind a
// format suffix (me.json). A format suffix or matrix
// parameter does not rename the resource: account.json and
// account;jsessionid=... are still the account resource
// (hardening 2026-12-16).
func pathSensitive(path string) bool {
	for _, seg := range strings.FieldsFunc(path,
		func(r rune) bool { return r == '/' || r == '\\' }) {
		// Case survives until the word split: camelCase
		// segments (userProfile) carry the same
		// sensitive words as hyphen/underscore spellings
		// (2026-12-29).
		seg = foldLookalikes(seg)
		seg, _, _ = strings.Cut(seg, ";")
		parts := strings.Split(seg, ".")
		for i, part := range parts {
			lower := strings.ToLower(part)
			if lower == "me" && i == 0 {
				return true
			}
			if sensitiveSegments[lower] {
				return true
			}
			for _, sub := range splitRouteWords(part) {
				if sensitiveSegments[strings.ToLower(sub)] {
					return true
				}
			}
		}
	}
	return false
}

// splitRouteWords splits a path segment part on
// hyphen/underscore and camelCase boundaries, acronym
// runs included (userIDProfile -> user, ID, Profile).
func splitRouteWords(part string) []string {
	runes := []rune(part)
	words := []string{}
	start := 0
	flush := func(end int) {
		if end > start {
			words = append(words, string(runes[start:end]))
		}
	}
	for i, r := range runes {
		if r == '-' || r == '_' {
			flush(i)
			start = i + 1
			continue
		}
		if i == start || !unicode.IsUpper(r) {
			continue
		}
		prev := runes[i-1]
		acronymEnd := unicode.IsUpper(prev) &&
			i+1 < len(runes) && unicode.IsLower(runes[i+1])
		if unicode.IsLower(prev) || unicode.IsDigit(prev) || acronymEnd {
			flush(i)
			start = i
		}
	}
	flush(len(runes))
	return words
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.FieldsFunc(u.Path,
		func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == "" {
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, cleanSegment(scrubSegment(models.FoldPathSegment(seg))))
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

// cleanIdentity normalises an identity label for
// aggregation and Detail: lookalikes fold, whitespace
// collapses, and secret/email-shaped or over-long labels
// render redacted with a hash suffix so distinct labels
// stay distinct (hardening 2026-12-19).
func cleanIdentity(label string) string {
	label = strings.Join(strings.Fields(foldExtraString(foldLookalikes(label))), " ")
	if label == "" {
		return ""
	}
	if containsSecretShape(label) || strings.ContainsAny(label, ",;") {
		return "{redacted}~" + shortHash(label)
	}
	if utf8.RuneCountInString(label) > 128 {
		return string([]rune(label)[:128]) + "~" + shortHash(label)
	}
	return label
}

// cleanMethod normalises a recorded method: lookalikes
// fold, control bytes vanish, upper case. A credential
// recorded as the method, an over-long method, or one
// with non-method characters renders {redacted}
// (hardening 2026-12-19).
func cleanMethod(method string) string {
	method = foldExtraString(foldLookalikes(method))
	method = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	method = strings.ToUpper(strings.Join(strings.Fields(method), " "))
	if method == "" {
		return ""
	}
	if containsSecretShape(method) || len(method) > 16 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

// cleanSegment percent-encodes control bytes in a path
// segment so a decoded %0A cannot inject a detail line.
func cleanSegment(seg string) string {
	var b strings.Builder
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if c < 0x20 || c == 0x7f {
			const hex = "0123456789ABCDEF"
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xf])
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// callbackNameOf returns the canonical callback parameter
// name for a query key, unwrapping bracket carriers
// (callback[], data[callback]); "" when no component is a
// callback name.
func callbackNameOf(key string) string {
	parts := []string{}
	rest := key
	for {
		open := strings.Index(rest, "[")
		if open < 0 {
			parts = append(parts, rest)
			break
		}
		parts = append(parts, rest[:open])
		close := strings.Index(rest[open:], "]")
		if close < 0 {
			parts = append(parts, rest[open+1:])
			break
		}
		parts = append(parts, rest[open+1:open+close])
		rest = rest[open+close+1:]
		if rest == "" {
			break
		}
	}
	for _, part := range parts {
		if name := strings.ToLower(strings.TrimSpace(part)); callbackParams[name] {
			return name
		}
	}
	return ""
}

// originOf canonicalises scheme+authority for grouping:
// case, trailing dots, loopback spellings and numeric
// ports fold; the default port drops.
func originOf(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(foldLookalikes(u.Hostname()))
	// One trailing dot folds; two are a distinct host.
	// Only a numeric 127.* IPv4 spelling is loopback:
	// 127.evil.example.test is an ordinary DNS name and
	// must not pool with localhost (wave9 BQ).
	host = strings.TrimSuffix(host, ".")
	if host == "localhost" || host == "::1" ||
		isNumericLoopback(host) {
		host = "localhost"
	}
	port := u.Port()
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			if (scheme == "http" && n == 80) ||
				(scheme == "https" && n == 443) {
				port = ""
			} else {
				port = strconv.Itoa(n)
			}
		}
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host
}

// isNumericLoopback reports a dotted-numeric 127.*
// IPv4 spelling (127.0.0.1, 127.1); every label must be
// decimal digits, so 127.evil… never qualifies.
func isNumericLoopback(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) < 2 || len(parts) > 4 || parts[0] != "127" {
		return false
	}
	for _, part := range parts {
		if !isAllDigits(part) {
			return false
		}
	}
	return true
}

// scrubTemplate scrubs each segment of a rendered
// template (hand-built Detail path).
func scrubTemplate(template string) string {
	parts := strings.Split(template, "/")
	for i, part := range parts {
		if part != "" && part != "{id}" && part != "{redacted}" {
			parts[i] = cleanSegment(scrubSegment(models.FoldPathSegment(part)))
		}
	}
	return strings.Join(parts, "/")
}

var credentialPairNames = map[string]bool{
	"password": true, "passwd": true, "pwd": true,
	"secret": true, "token": true, "api_key": true,
	"apikey": true, "auth": true, "session": true,
	"cookie": true, "credential": true, "private": true,
	"user": true, "username": true, "root": true,
}

// scrubSegment folds lookalikes and redacts credential
// name=value / name:value pairs, param-wrapped secrets
// and over-long segments (hardening 2026-12-19). Plain
// word pairs (en:us) and route words (password-reset)
// stay structure.
func scrubSegment(seg string) string {
	seg = foldExtraString(foldLookalikes(seg))
	if utf8.RuneCountInString(seg) > 128 {
		return "{redacted}"
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(seg, "{"), "}")
	if inner != seg && containsSecretShape(inner) {
		return "{id}"
	}
	for _, sep := range []string{"=", ":"} {
		if name, _, ok := strings.Cut(seg, sep); ok &&
			credentialPairNames[strings.ToLower(name)] {
			if sep == "=" {
				return strings.ToLower(name) + "={redacted}"
			}
			return "{redacted}"
		}
	}
	if containsSecretShape(seg) {
		return "{redacted}"
	}
	return foldSegmentReview(seg)
}

var secretPrefixes = []string{
	"whsec_", "npm_", "hf_", "pypi-", "xoxe-", "sk_live", "rk_live",
	"password=", "passwd=", "token=", "secret=", "api_key=",
	"sk-live-", "sk-proj-", "ghp_", "gho_", "github_pat_",
	"glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxs-",
	"-----begin", "akia", "asia", "aiza",
}

// containsSecretShape reports whether s carries a
// credential shape anywhere: a known provider prefix, an
// email, or a token-shaped field.
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '/' || r == ':' || r == '|' ||
			r == ';' || r == ',' || r == '\t'
	}) {
		if at := strings.Index(field, "@"); at > 0 && at < len(field)-1 {
			return true // email-shaped, dotless included
		}
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c',
	'х': 'x', 'у': 'y', 'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
	'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'ο': 'o', 'κ': 'k', 'ι': 'i', 'ν': 'v',
	'ω': 'w',
}

// foldLookalikes folds fullwidth ASCII and Cyrillic/Greek
// homoglyphs to the Latin letter they imitate and drops
// format/bidi/variation characters, so lookalike
// spellings aggregate with the plain spelling and never
// ride into output.
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			return r - 0xFEE0
		case r == 0x3000:
			return ' '
		case r == 0x00AD || r == 0x061C || r == 0x180E ||
			(r >= 0x200B && r <= 0x200F) ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2060 && r <= 0x2064) ||
			(r >= 0x2066 && r <= 0x206F) ||
			r == 0xFEFF || (r >= 0xFE00 && r <= 0xFE0F):
			return -1
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		return r
	}, s)
}
