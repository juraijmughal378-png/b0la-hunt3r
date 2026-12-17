// Package sessionfix is the session-fixation / rotation
// inventory over recorded traffic: when a login succeeds,
// does the server issue a fresh session cookie, or does a
// session issued before authentication survive the
// privilege change?
//
// Session fixation needs two ingredients: a session ID the
// attacker can plant before the victim logs in, and a
// server that keeps that same ID after login instead of
// rotating it. Cookie values are never recorded (presence
// and attribute flags only — see recorder header capture),
// so this module cannot compare IDs directly. What it can
// judge is the structural telltale:
//
//   - a session-like cookie is set on pre-authentication
//     responses (the login page, anonymous browsing) on a
//     host, and
//   - the login success response on that host sets no
//     session-like cookie at all.
//
// That pairing means whatever session the client held
// before login is the one it keeps after — the fixation
// shape. The reverse pairing (login success sets a fresh
// session-like cookie) is rotation observed, inventoried
// quiet as the good shape.
//
// Sibling shapes in the same family:
//
//   - session IDs carried in the URL (jsessionid,
//     PHPSESSID, sessionid, sid parameters, or the
//     ;jsessionid= path parameter): URLs land in logs,
//     history and Referer headers, and a URL session ID
//     is trivially plantable by link — fixation by
//     construction. Parameter names only are recorded,
//     never values.
//   - logout responses that set no cookie at all: the
//     client-side session is never cleared, so the old ID
//     may remain usable after "logout". A logout that
//     does set a cookie (the clearing shape) is
//     inventoried quiet.
//
// Verdicts, per (method, template, verdict):
//   - sessionfix_no_rotation (loud): login success served
//     with headers captured, no session-like Set-Cookie on
//     the login response, and a pre-auth session-like
//     cookie observed on the same host.
//   - sessionfix_id_in_url (loud): a served exchange whose
//     URL carries a session-ID parameter.
//   - sessionfix_logout_no_clear (loud on cookie-session
//     hosts, quiet otherwise): logout served with headers
//     captured and no Set-Cookie on the response. Loud
//     only where a session-like cookie was observed set
//     on the host — on a token-auth host a cookie-less
//     logout is the expected shape, not a flaw (panel
//     review 2026-12-12).
//   - sessionfix_rotation_observed (quiet): login success
//     sets a session-like cookie.
//   - sessionfix_token_login (quiet): login success sets
//     no session cookie and no pre-auth session cookie was
//     observed on the host either — token authentication
//     is the likely shape, inventoried so the blind spot
//     is sized.
//   - sessionfix_logout_clears (quiet): logout sets a
//     session-like cookie — the clearing shape (an
//     analytics cookie clears nothing).
//   - sessionfix_unjudgeable (quiet): login/logout
//     exchanges served without header capture, so cookie
//     behaviour cannot be judged. Counted per template,
//     never silently treated as "rotated fine".
//
// Login-shaped means a POST whose template carries a
// login/signin/authenticate segment; logout-shaped means
// any method whose template carries a logout/signout
// segment. A login "success" is a 2xx or 3xx response —
// recordings do not say whether credentials were accepted,
// so a served login POST that actually failed validation
// can look like a success here; that is exactly why this
// is a signal, not a finding. Confirmation is a live,
// authorised fixation probe and the Week 4 oracle.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, no cookie or
// parameter value is ever recorded.
package sessionfix

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictNoRotation  = "sessionfix_no_rotation"
	VerdictIDInURL     = "sessionfix_id_in_url"
	VerdictLogoutNoClr = "sessionfix_logout_no_clear"
	VerdictRotation    = "sessionfix_rotation_observed"
	VerdictTokenLogin  = "sessionfix_token_login"
	VerdictLogoutClear = "sessionfix_logout_clears"
	VerdictUnjudgeable = "sessionfix_unjudgeable"
)

// Entry is one (method, template, verdict) inventory row.
// Shapes names the structural evidence (parameter names,
// "pre-auth-cookie", "no-set-cookie"); values are never
// recorded.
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

// Detail explains the entry in one sentence. It is
// value-free: shapes and counts only.
func (e Entry) Detail() string {
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictNoRotation:
		return fmt.Sprintf("%s %s login success set no session cookie while a pre-auth session cookie was observed on this host (%s) — signal only: a planted pre-auth session ID may survive login (fixation shape); fix if confirmed: rotate the session ID on every privilege change and invalidate the pre-auth session",
			e.Method, e.Template, seen)
	case VerdictIDInURL:
		return fmt.Sprintf("%s %s carried a session ID in the URL (%s; parameters %s) — signal only: URL session IDs land in logs, history and Referer headers and are plantable by link; fix if confirmed: carry the session in a Secure, HttpOnly cookie only and reject URL session IDs",
			e.Method, e.Template, seen, strings.Join(e.Shapes, ", "))
	case VerdictLogoutNoClr:
		return fmt.Sprintf("%s %s logout was served with no Set-Cookie on the response (%s) — signal only: the client session is never cleared and the old ID may stay usable; fix if confirmed: expire the session cookie on logout and invalidate the session server-side",
			e.Method, e.Template, seen)
	case VerdictRotation:
		return fmt.Sprintf("%s %s login success set a fresh session cookie (%s) — rotation observed, inventoried quiet",
			e.Method, e.Template, seen)
	case VerdictTokenLogin:
		return fmt.Sprintf("%s %s login success set no session cookie and no pre-auth session cookie was observed on this host (%s) — token authentication is the likely shape, inventoried quiet",
			e.Method, e.Template, seen)
	case VerdictLogoutClear:
		return fmt.Sprintf("%s %s logout set a cookie on the response (%s) — clearing shape observed, inventoried quiet",
			e.Method, e.Template, seen)
	default:
		return fmt.Sprintf("%s %s login/logout behaviour could not be judged — headers were not captured (%s), inventoried quiet",
			e.Method, e.Template, seen)
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, s := range statuses {
		parts = append(parts, fmt.Sprintf("%d", s))
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories session-fixation shapes in recorded
// traffic, loud verdicts first, then method, template and
// verdict for a stable order.
func Analyze(exchanges []models.Exchange) []Entry {
	// Templates are computed once per exchange; login and
	// logout judgement reuse them instead of re-parsing
	// the URL per check (scale: 10k-exchange roll-ups).
	templates := make([]string, len(exchanges))
	for i, ex := range exchanges {
		templates[i] = templateOf(ex.URL)
	}
	// Hosts where a session-like cookie was set by an
	// EARLIER exchange (recordings are in order): outside
	// a login success for the pre-auth supply, anywhere
	// for the logout judgement. A cookie first set after
	// the login is the deferred rotation, not pre-auth
	// evidence, and one first set after logout does not
	// make that logout loud.
	preAuthHosts := map[string]bool{}
	sessionHosts := map[string]bool{}

	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shapes []string) {
		method := normalizeMethod(ex.Method)
		key := strings.Join([]string{method, template, verdict, fmt.Sprint(loud)}, "\x00")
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
		for _, s := range shapes {
			g.shapes[s] = true
		}
	}

	for i, ex := range exchanges {
		template := templates[i]
		served := ex.Status >= 200 && ex.Status < 400
		// Session ID in URL is judged from the URL alone;
		// header capture is irrelevant.
		if params := sessionIDParams(ex.URL); len(params) > 0 && served {
			add(ex, template, VerdictIDInURL, true, params)
		}
		if isLoginSuccess(ex, template) {
			switch {
			case ex.ResponseHeaders == nil:
				add(ex, template, VerdictUnjudgeable, false, []string{"headers-not-captured"})
			case setsSessionCookie(ex):
				add(ex, template, VerdictRotation, false, []string{"session-cookie-set"})
			case hostOf(ex.URL) != "" && preAuthHosts[hostOf(ex.URL)]:
				add(ex, template, VerdictNoRotation, true, []string{"pre-auth-cookie", "no-session-cookie-on-login"})
			default:
				add(ex, template, VerdictTokenLogin, false, []string{"no-session-cookie-anywhere"})
			}
		} else if isLogout(ex, template) && served {
			switch {
			case ex.ResponseHeaders == nil:
				add(ex, template, VerdictUnjudgeable, false, []string{"headers-not-captured"})
			case setsSessionCookie(ex):
				add(ex, template, VerdictLogoutClear, false, []string{"session-cookie-on-logout"})
			default:
				if hostOf(ex.URL) != "" && sessionHosts[hostOf(ex.URL)] {
					add(ex, template, VerdictLogoutNoClr, true, []string{"no-set-cookie", "session-cookie-host"})
				} else {
					add(ex, template, VerdictLogoutNoClr, false, []string{"no-set-cookie", "no-session-cookie-host"})
				}
			}
		}
		if setsSessionCookie(ex) {
			if host := hostOf(ex.URL); host != "" {
				sessionHosts[host] = true
				if !isLoginSuccess(ex, template) {
					preAuthHosts[host] = true
				}
			}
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

// isLoginSuccess reports whether the exchange is a served
// login POST (2xx or 3xx — recordings cannot tell a
// validation failure from an accepted login).
func isLoginSuccess(ex models.Exchange, template string) bool {
	if !strings.EqualFold(strings.TrimSpace(ex.Method), "POST") {
		return false
	}
	if ex.Status < 200 || ex.Status >= 400 {
		return false
	}
	if hasSegment(template, "login", "signin", "authenticate") {
		return true
	}
	// POST /session(s) and POST /auth create a session in
	// common framework shapes.
	switch lastSegment(template) {
	case "auth", "session", "sessions":
		return true
	}
	return false
}

func lastSegment(template string) string {
	parts := strings.Split(strings.Trim(template, "/"), "/")
	return strings.ToLower(parts[len(parts)-1])
}

// isLogout reports whether the exchange is logout-shaped:
// a logout/signout segment, or DELETE on a session
// resource.
func isLogout(ex models.Exchange, template string) bool {
	if hasSegment(template, "logout", "signout") {
		return true
	}
	if !strings.EqualFold(strings.TrimSpace(ex.Method), "DELETE") {
		return false
	}
	switch lastSegment(template) {
	case "session", "sessions":
		return true
	}
	// DELETE /sessions/{id} is the REST logout shape
	// (wave 43).
	parts := strings.Split(strings.Trim(template, "/"), "/")
	if len(parts) >= 2 && parts[len(parts)-1] == "{id}" {
		switch strings.ToLower(parts[len(parts)-2]) {
		case "session", "sessions":
			return true
		}
	}
	return false
}

// hasSegment reports whether any template segment, split
// on - _ . (or with those separators removed, so
// "sign-in" reads as "signin"), equals one of the wanted
// tokens.
func hasSegment(template string, wants ...string) bool {
	for _, seg := range strings.Split(strings.ToLower(template), "/") {
		joined := strings.NewReplacer("-", "", "_", "", ".", "").Replace(seg)
		for _, want := range wants {
			if joined == want {
				return true
			}
		}
		for _, tok := range strings.FieldsFunc(seg, func(r rune) bool {
			return r == '-' || r == '_' || r == '.'
		}) {
			for _, want := range wants {
				if tok == want {
					return true
				}
			}
		}
	}
	return false
}

// setsSessionCookie reports whether the response set a
// session-like cookie (flags recorded at capture time;
// the cookie name and value are never stored).
func setsSessionCookie(ex models.Exchange) bool {
	for _, h := range ex.ResponseHeaders {
		if !h.Present || !strings.EqualFold(h.Name, "set-cookie") {
			continue
		}
		for _, c := range h.Cookies {
			if c.SessionLike {
				return true
			}
		}
	}
	return false
}

// sessionIDParams names the session-ID parameters a URL
// carries with a non-empty value, in query ("&" and ";"
// separators) or matrix path form (;jsessionid=… and
// kin). Names only; values are never read into the
// inventory. A fragment parameter is not sent to a
// server and does not count.
func sessionIDParams(rawURL string) []string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	found := map[string]bool{}
	for _, pair := range strings.FieldsFunc(parsed.RawQuery, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, _ := strings.Cut(pair, "=")
		if decoded, err := url.QueryUnescape(name); err == nil {
			name = decoded
		}
		if value != "" && isSessionIDName(name) {
			found[strings.ToLower(name)] = true
		}
	}
	for _, seg := range strings.Split(parsed.Path, "/") {
		for _, matrix := range strings.Split(seg, ";")[1:] {
			name, value, _ := strings.Cut(matrix, "=")
			if value != "" && isSessionIDName(name) {
				found[";"+strings.ToLower(name)] = true
			}
		}
	}
	return sortedKeys(found)
}

// isSessionIDName matches session-ID parameter names with
// separators dropped (session-id, connect.sid,
// ASP.NET_SessionId are the names frameworks use).
func isSessionIDName(name string) bool {
	norm := strings.NewReplacer("_", "", "-", "", ".", "").
		Replace(strings.ToLower(name))
	switch norm {
	case "jsessionid", "phpsessid", "sessionid", "sid",
		"sessid", "connectsid", "aspnetsessionid",
		"cfid", "cftoken":
		return true
	}
	return false
}

// hostOf canonicalises the host for pairing: lower case,
// trailing dot dropped, an explicit default port folded
// away (a non-default port stays). An unknown host is "".
func hostOf(rawURL string) string {
	parsed, err := parseURLLoose(rawURL)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	// Loopback spellings and percent-encoded hosts name
	// the same authority for pairing (wave 43).
	host := canonicalHostname(parsed.Hostname())
	port := strings.TrimLeft(parsed.Port(), "0")
	if port == "" ||
		strings.EqualFold(parsed.Scheme, "https") && port == "443" ||
		strings.EqualFold(parsed.Scheme, "http") && port == "80" {
		return host
	}
	return host + ":" + port
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, so one entry
// covers every object of an endpoint. Path parameters
// (;jsessionid=…) are stripped first so the value never
// reaches the template.
func templateOf(rawURL string) string {
	parsed, err := parseURLLoose(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	// EscapedPath, decoded per segment: an encoded slash
	// or control (%2F, %0A) is one segment's data, never
	// template structure, a forged login segment or a
	// Detail line (wave 43).
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, escapeSegment(models.FoldPathSegment(seg)))
		}
	}
	return "/" + strings.Join(segments, "/")
}

func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg)
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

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
	for s := range m {
		out = append(out, s)
	}
	sort.Ints(out)
	return out
}

// normalizeLabel folds an identity label to its first
// field with controls blanked and zero-width characters
// dropped, so padding spellings aggregate and a label
// cannot inject report lines (wave 43, sibling pattern).
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		if r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// isLoopbackHost reports whether a hostname (no port, no
// brackets) names this machine in any spelling a browser
// resolves to loopback: localhost and *.localhost, the
// 127/8 range in dotted, inet_aton (127.1, 2130706433,
// 0x7f000001, 0177.0.0.1) forms, ::1 and the
// IPv4-mapped form. Percent-encoded spellings decode
// first. Wave 43, sibling-guard pattern.
func isLoopbackHost(host string) bool {
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return false
	}
	values := make([]uint64, 0, len(parts))
	for _, part := range parts {
		v, ok := parseAtonPart(part)
		if !ok {
			return false
		}
		values = append(values, v)
	}
	// inet_aton: the first part is the high byte in every
	// form except the single-number form, where it is the
	// whole 32-bit address.
	if len(values) == 1 {
		return values[0]>>24 == 127 && values[0] <= 0xffffffff
	}
	return values[0] == 127
}

func parseAtonPart(part string) (uint64, bool) {
	if part == "" {
		return 0, false
	}
	base := 10
	digits := part
	switch {
	case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
		base, digits = 16, part[2:]
	case len(part) > 1 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	v, err := strconv.ParseUint(digits, base, 64)
	return v, err == nil
}

// canonicalHostname folds host spellings of one authority:
// percent-decoded, lower-cased, trailing root dot dropped,
// loopback spellings folded to "localhost".
func canonicalHostname(host string) string {
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if isLoopbackHost(host) {
		return "localhost"
	}
	return host
}

// parseURLLoose parses a URL, retrying with a
// percent-decoded authority so a browser-resolved
// percent-encoded host still parses (wave 43).
func parseURLLoose(rawURL string) (*url.URL, error) {
	parsed, err := url.Parse(rawURL)
	if err == nil {
		return parsed, nil
	}
	i := strings.Index(rawURL, "://")
	if i < 0 {
		return nil, err
	}
	rest := rawURL[i+3:]
	end := strings.IndexAny(rest, "/?#")
	authority, tail := rest, ""
	if end >= 0 {
		authority, tail = rest[:end], rest[end:]
	}
	decoded, derr := url.PathUnescape(authority)
	if derr != nil || decoded == authority {
		return nil, err
	}
	return url.Parse(rawURL[:i+3] + decoded + tail)
}

// escapeSegment percent-escapes a rendered segment
// carrying characters that would change the template's
// shape (decoded slash, control, space, ?/#/%).
func escapeSegment(seg string) string {
	if seg == "{id}" || seg == "{redacted}" {
		return seg
	}
	for _, r := range seg {
		if r <= ' ' || r == 0x7f || strings.ContainsRune(`/?#%\`, r) {
			return url.PathEscape(seg)
		}
	}
	return seg
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}
