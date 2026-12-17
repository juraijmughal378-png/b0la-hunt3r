// Package jsonpguard inventories JSONP shapes in
// recorded traffic: callback parameters
// (callback/jsonp/cb/_callback) and whether the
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
}

var sensitiveSegments = map[string]bool{
	"account": true, "profile": true, "order": true,
	"invoice": true, "user": true, "admin": true,
	"settings": true,
}

// callbackNameRe is the identifier shape a reflected
// JSONP callback must have to count as a call shape.
// Unicode identifiers are valid JS callback names
// (café); dot segments must each be an identifier, so
// cb1. and cb1..x are not call shapes (hardening
// 2026-12-16).
var callbackNameRe = regexp.MustCompile(
	`^[\p{L}_$][\p{L}\p{N}_$]*(?:\.[\p{L}_$][\p{L}\p{N}_$]*)*$`)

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
	ids := strings.Join(e.Identities, ", ")
	params := strings.Join(e.Params, ", ")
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
	add := func(ex models.Exchange, template, verdict string, loud bool, param string) {
		method := cleanMethod(ex.Method)
		key := strings.Join([]string{method, template, verdict}, "\x00")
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
		if param != "" {
			g.params[param] = true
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
		ct, _ := models.HeaderValue(ex.ResponseHeaders, "content-type")
		// The media-type essence decides: a parameter
		// mentioning javascript/html/json, text/htmlx or
		// application/jsonp must not invent a verdict
		// (hardening 2026-12-16).
		essence, _, _ := strings.Cut(ct, ";")
		essence = strings.ToLower(strings.TrimSpace(essence))
		jsCT := essence == "text/javascript" ||
			essence == "application/javascript" ||
			essence == "text/ecmascript" ||
			essence == "application/ecmascript" ||
			essence == "application/x-javascript" ||
			essence == "text/x-javascript"
		jsonCT := essence == "application/json" ||
			essence == "text/json" ||
			strings.HasSuffix(essence, "+json")
		htmlCT := essence == "text/html"

		reflected := false
		for _, p := range params {
			if reflectsCallback(body, p.value) {
				reflected = true
			}
		}

		for _, p := range params {
			switch {
			case htmlCT:
				// Panel 2026-12-13: callback answered
				// as HTML executes as a page.
				add(ex, template, VerdictCallbackHTML, true, p.name)
			case jsCT:
				add(ex, template, VerdictCallbackJavaScript, true, p.name)
			case reflected:
				add(ex, template, VerdictCallbackReflected, true, p.name)
			case jsonCT || looksJSON(body):
				add(ex, template, VerdictCallbackJSON, false, p.name)
			}
			if pathSensitive(u.Path) {
				add(ex, template, VerdictCallbackSensitive, true, p.name)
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
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

type callbackParam struct {
	name  string
	value string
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
		name := strings.ToLower(key)
		if !callbackParams[name] || seen[name] {
			continue
		}
		seen[name] = true
		value := ""
		if len(values) > 0 {
			value = values[0]
		}
		out = append(out, callbackParam{name, value})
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
func reflectsCallback(body, value string) bool {
	if !callbackNameRe.MatchString(value) {
		return false
	}
	rest := stripJSGuards(body, true)
	name, rest, ok := parseJSIdentifier(rest)
	if !ok {
		return false
	}
	for {
		rest = stripJSGuards(rest, false)
		if !strings.HasPrefix(rest, ".") {
			break
		}
		seg, after, ok := parseJSIdentifier(
			stripJSGuards(rest[1:], false))
		if !ok {
			return false
		}
		name += "." + seg
		rest = after
	}
	if name != value {
		return false
	}
	return strings.HasPrefix(stripJSGuards(rest, false), "(")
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
		case strings.HasPrefix(s, "//"):
			end := strings.IndexByte(s, '\n')
			if end < 0 {
				return ""
			}
			s = s[end+1:]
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
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	return strings.HasPrefix(trimmed, "{") ||
		strings.HasPrefix(trimmed, "[")
}

// pathSensitive matches whole segments, or
// hyphen/underscore/dot sub-segments, against the sensitive
// set; "me" matches only as a whole segment or behind a
// format suffix (me.json). A format suffix or matrix
// parameter does not rename the resource: account.json and
// account;jsessionid=... are still the account resource
// (hardening 2026-12-16).
func pathSensitive(path string) bool {
	for _, seg := range strings.FieldsFunc(path,
		func(r rune) bool { return r == '/' || r == '\\' }) {
		seg = strings.ToLower(seg)
		seg, _, _ = strings.Cut(seg, ";")
		parts := strings.Split(seg, ".")
		for i, part := range parts {
			if part == "me" && i == 0 {
				return true
			}
			if sensitiveSegments[part] {
				return true
			}
			for _, sub := range strings.FieldsFunc(part, func(r rune) bool {
				return r == '-' || r == '_'
			}) {
				if sensitiveSegments[sub] {
					return true
				}
			}
		}
	}
	return false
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
			parts = append(parts, cleanSegment(models.FoldPathSegment(seg)))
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
// aggregation and Detail: whitespace (including
// newlines) collapses, so padding cannot split one
// identity or inject a fake detail line.
func cleanIdentity(label string) string {
	return strings.Join(strings.Fields(label), " ")
}

// cleanMethod normalises a recorded method: control
// bytes vanish, whitespace collapses, upper case.
func cleanMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(strings.Join(strings.Fields(method), " "))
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
