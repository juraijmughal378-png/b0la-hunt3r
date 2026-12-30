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
//   - logout responses that set no session-like cookie:
//     the client-side session is never cleared, so the
//     old ID may remain usable after "logout" (an
//     analytics cookie clears nothing). A logout that
//     does set a session-like cookie (the clearing
//     shape) is inventoried quiet.
//
// Verdicts, per (host, method, template, verdict) — the
// host scopes grouping (never rendered) so the same route
// on two hosts is two pieces of evidence (wave5A):
//   - sessionfix_no_rotation (loud): login success served
//     with headers captured, no session-like Set-Cookie on
//     the login response, and a pre-auth session-like
//     cookie observed on the same host.
//   - sessionfix_id_in_url (loud): a served exchange whose
//     URL carries a session-ID parameter.
//   - sessionfix_logout_no_clear (loud on cookie-session
//     hosts, quiet otherwise): logout served with headers
//     captured and no session-like Set-Cookie. Loud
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
// login/signin/logon/sign-on/authenticate segment, or a
// POST/PUT/PATCH creating a session resource (auth,
// session(s), auth/token, oauth/token, oauth2/token);
// logout-shaped means any method whose template carries
// a logout/signout/logoff/sign-off segment. A login
// "success" is a 2xx or 3xx response —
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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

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
	// Scrub even hand-built entries: Detail must never
	// print a secret-shaped method, template segment or
	// identity (2026-12-19).
	e.Method = normalizeMethod(e.Method)
	e.Template = scrubTemplate(e.Template)
	ids := make([]string, 0, len(e.Identities))
	seenID := map[string]bool{}
	for _, id := range e.Identities {
		if label := normalizeLabel(id); label != "" && !seenID[label] {
			seenID[label] = true
			ids = append(ids, label)
		}
		if len(ids) >= 32 {
			break
		}
	}
	e.Identities = ids
	if e.Hits < 0 {
		e.Hits = 0
	}
	statuses := make([]int, 0, len(e.Statuses))
	seenStatus := map[int]bool{}
	for _, s := range e.Statuses {
		if !seenStatus[s] {
			seenStatus[s] = true
			statuses = append(statuses, s)
			if len(statuses) == 32 {
				break
			}
		}
	}
	e.Statuses = statuses
	shapes := make([]string, 0, len(e.Shapes))
	seenShape := map[string]bool{}
	for _, shape := range e.Shapes {
		if shape = scrubShape(shape); !seenShape[shape] {
			seenShape[shape] = true
			shapes = append(shapes, shape)
		}
		if len(shapes) >= 32 {
			break
		}
	}
	e.Shapes = shapes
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
		return fmt.Sprintf("%s %s logout was served with no session cookie set on the response (%s) — signal only: the client session is never cleared and the old ID may stay usable; fix if confirmed: expire the session cookie on logout and invalidate the session server-side",
			e.Method, e.Template, seen)
	case VerdictRotation:
		return fmt.Sprintf("%s %s login success set a fresh session cookie (%s) — rotation observed, inventoried quiet",
			e.Method, e.Template, seen)
	case VerdictTokenLogin:
		return fmt.Sprintf("%s %s login success set no session cookie and no pre-auth session cookie was observed on this host (%s) — token authentication is the likely shape, inventoried quiet",
			e.Method, e.Template, seen)
	case VerdictLogoutClear:
		return fmt.Sprintf("%s %s logout set a session cookie on the response (%s) — clearing shape observed, inventoried quiet",
			e.Method, e.Template, seen)
	default:
		return fmt.Sprintf("%s %s login/logout behaviour could not be judged — headers were not captured (%s), inventoried quiet",
			e.Method, e.Template, seen)
	}
}

// scrubShape folds one evidence shape for display: only
// the parameter-name / fixed-shape vocabulary Analyze
// emits may print; anything else is {redacted} (wave5-K).
func scrubShape(shape string) string {
	shape = strings.ToLower(strings.TrimSpace(foldLookalikes(shape)))
	if shape == "" || len(shape) > 64 || containsSecretShape(shape) {
		return "{redacted}"
	}
	for _, r := range shape {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' ||
			r == '_' || r == '.' || r == '-' || r == ';') {
			return "{redacted}"
		}
	}
	return shape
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
	hosts := make([]string, len(exchanges))
	for i, ex := range exchanges {
		templates[i] = templateOf(ex.URL)
		hosts[i] = hostOf(ex.URL)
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
		origin     string
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, origin, template, verdict string, loud bool, shapes []string) {
		method := normalizeMethod(ex.Method)
		key := strings.Join([]string{origin, method, template, verdict, fmt.Sprint(loud)}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				origin:     origin,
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
			add(ex, hosts[i], template, VerdictIDInURL, true, params)
		}
		if ex.Status == 0 && (isLoginShaped(ex, template) || isLogout(ex, template)) {
			// No recorded status: served-ness is unknown,
			// counted unjudgeable, never silently dropped.
			add(ex, hosts[i], template, VerdictUnjudgeable, false, []string{"status-not-recorded"})
		} else if isLoginSuccess(ex, template) {
			switch {
			case ex.ResponseHeaders == nil:
				add(ex, hosts[i], template, VerdictUnjudgeable, false, []string{"headers-not-captured"})
			case setsSessionCookie(ex):
				add(ex, hosts[i], template, VerdictRotation, false, []string{"session-cookie-set"})
			case hosts[i] != "" && preAuthHosts[hosts[i]]:
				add(ex, hosts[i], template, VerdictNoRotation, true, []string{"pre-auth-cookie", "no-session-cookie-on-login"})
			default:
				add(ex, hosts[i], template, VerdictTokenLogin, false, []string{"no-session-cookie-anywhere"})
			}
		} else if isLogout(ex, template) && served {
			switch {
			case ex.ResponseHeaders == nil:
				add(ex, hosts[i], template, VerdictUnjudgeable, false, []string{"headers-not-captured"})
			case setsSessionCookie(ex):
				add(ex, hosts[i], template, VerdictLogoutClear, false, []string{"session-cookie-on-logout"})
			default:
				if hosts[i] != "" && sessionHosts[hosts[i]] {
					add(ex, hosts[i], template, VerdictLogoutNoClr, true, []string{"no-session-cookie-on-logout", "session-cookie-host"})
				} else {
					add(ex, hosts[i], template, VerdictLogoutNoClr, false, []string{"no-session-cookie-on-logout", "no-session-cookie-host"})
				}
			}
		}
		if setsSessionCookie(ex) {
			if host := hosts[i]; host != "" {
				sessionHosts[host] = true
				// A logout's session cookie is the clearing
				// shape, not a plantable pre-auth session
				// supply for the next login (2026-12-23) —
				// and it expires the client session, so an
				// earlier pre-auth supply is consumed too:
				// a later cookie-less login with no fresh
				// pre-auth cookie between must not be
				// convicted on stale evidence
				// (review 2026-12-28b). A logout that sets
				// no session cookie clears nothing and
				// leaves the supply in place.
				// A rotating login consumes the pre-auth
				// supply the same way: the session kept
				// afterwards is the post-auth one it
				// issued, so a later cookie-less login
				// must not be convicted on the stale
				// pre-auth cookie (lane AK 2026-12-30).
				if isLogout(ex, template) || isLoginSuccess(ex, template) {
					delete(preAuthHosts, host)
				} else {
					preAuthHosts[host] = true
				}
			}
		}
	}

	type row struct {
		entry  Entry
		origin string
	}
	rows := []row{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		rows = append(rows, row{g.entry, g.origin})
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i].entry, rows[j].entry
		if a.Loud != b.Loud {
			return a.Loud
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.Template != b.Template {
			return a.Template < b.Template
		}
		if a.Verdict != b.Verdict {
			return a.Verdict < b.Verdict
		}
		return rows[i].origin < rows[j].origin
	})
	out := make([]Entry, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.entry)
	}
	return out
}

// isLoginSuccess reports whether the exchange is a served
// login POST (2xx or 3xx — recordings cannot tell a
// validation failure from an accepted login).
func isLoginSuccess(ex models.Exchange, template string) bool {
	if ex.Status < 200 || ex.Status >= 400 {
		return false
	}
	return isLoginShaped(ex, template)
}

// isLoginShaped is the status-free login shape.
func isLoginShaped(ex models.Exchange, template string) bool {
	method := normalizeMethod(ex.Method)
	if method == "POST" &&
		hasSegment(template, "login", "signin", "logon", "signon", "authenticate") {
		return true
	}
	// An OAuth/OIDC/SAML callback is where the privilege
	// change lands — code exchange, session issued — on a
	// GET as often as a POST (review 2026-12-28). A
	// payment/webhook callback is not a login: the segment
	// before callback must name the auth flow.
	if method == "GET" || method == "POST" {
		parts := strings.Split(strings.Trim(template, "/"), "/")
		if len(parts) >= 2 {
			last := strings.ToLower(parts[len(parts)-1])
			for _, ext := range []string{".json", ".php", ".html"} {
				last = strings.TrimSuffix(last, ext)
			}
			if last == "callback" {
				switch strings.ToLower(parts[len(parts)-2]) {
				case "auth", "oauth", "oauth2", "oidc", "saml",
					"sso", "login", "signin":
					return true
				}
			}
		}
	}
	// Session-creation resources: POST /session(s),
	// POST /auth and the token pairs auth/token,
	// oauth/token, oauth2/token (the loginthrottle
	// sibling list). PUT/PATCH on the same resources is
	// the unknown-verb spelling of the same creation in
	// several frameworks, so it counts too — a rotation
	// judgement must not be evadable by verb choice
	// (2026-12-25). The login segment itself stays
	// POST-only: PUT /login is a profile update shape,
	// and GET /login is the login page, not a success.
	switch method {
	case "POST", "PUT", "PATCH":
	default:
		return false
	}
	switch lastSegment(template) {
	case "auth", "session", "sessions":
		return true
	}
	parts := strings.Split(strings.Trim(template, "/"), "/")
	if len(parts) >= 2 && strings.EqualFold(parts[len(parts)-1], "token") {
		switch strings.ToLower(parts[len(parts)-2]) {
		case "auth", "oauth", "oauth2":
			return true
		}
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
	if hasSegment(template, "logout", "signout", "logoff", "signoff") {
		return true
	}
	if normalizeMethod(ex.Method) != "DELETE" {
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
	for _, seg := range strings.Split(foldLookalikes(template), "/") {
		tokens := segmentTokens(seg)
		// Drop trailing file extensions, repeatedly:
		// login.php, login.json and login.php.json are
		// login routes (wave31-BZ).
		for len(tokens) > 1 {
			switch tokens[len(tokens)-1] {
			case "php", "json", "html", "htm", "aspx", "jsp", "do":
				tokens = tokens[:len(tokens)-1]
			default:
				goto extensionsDone
			}
		}
	extensionsDone:
		// The wanted word must end the segment, allowing
		// only generic route suffixes after it:
		// user-login, sign-in and loginUser count,
		// login-history and loginAttempts do not
		// (2026-12-19, wave31-BZ).
		for i := range tokens {
			for k := i + 1; k <= len(tokens); k++ {
				joined := strings.Join(tokens[i:k], "")
				for _, want := range wants {
					if joined != want {
						continue
					}
					generic := true
					for _, suffix := range tokens[k:] {
						switch suffix {
						case "user", "users", "account", "page",
							"form", "handler", "endpoint", "api",
							"action", "request", "submit":
						default:
							generic = false
						}
					}
					if generic {
						return true
					}
				}
			}
		}
	}
	return false
}

// segmentTokens splits a segment on - _ . and camelCase
// humps, lower-cased: userLogin -> [user login].
func segmentTokens(seg string) []string {
	var tokens []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	runes := []rune(seg)
	for i, r := range runes {
		if r == '-' || r == '_' || r == '.' {
			flush()
			continue
		}
		if r >= 'A' && r <= 'Z' && len(cur) > 0 &&
			(runes[i-1] >= 'a' && runes[i-1] <= 'z' ||
				i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z' &&
					runes[i-1] >= 'A' && runes[i-1] <= 'Z') {
			flush()
		}
		cur = append(cur, r)
	}
	flush()
	return tokens
}

// setsSessionCookie reports whether the response set a
// session-like cookie (flags recorded at capture time;
// the cookie name and value are never stored).
func setsSessionCookie(ex models.Exchange) bool {
	for _, h := range ex.ResponseHeaders {
		if !h.Present || !strings.EqualFold(
			strings.TrimSpace(foldLookalikes(h.Name)), "set-cookie") {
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
	parsed, err := parseURLLoose(rawURL)
	if err != nil {
		return nil
	}
	found := map[string]bool{}
	scanQuery := func(query string, decodePairs bool) {
		for _, pair := range strings.FieldsFunc(query, func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			name, value, hasEq := strings.Cut(pair, "=")
			if !hasEq && decodePairs {
				// An encoded equals (?jsessionid%3D…) is
				// the same carrier to a stack that decodes
				// before splitting (2026-12-29b); a
				// double-encoded one still has no "=".
				if decoded, err := url.QueryUnescape(pair); err == nil {
					name, value, _ = strings.Cut(decoded, "=")
				}
			} else if hasEq && decodePairs {
				if decoded, err := url.QueryUnescape(name); err == nil {
					name = decoded
				}
			}
			if value != "" {
				if carrier, ok := sessionParamName(name); ok {
					found[carrier] = true
				}
			}
		}
	}
	scanQuery(parsed.RawQuery, true)
	// An encoded separator (?theme=dark%26jsessionid=…)
	// glues the carrier behind the same
	// decode-before-splitting stack (2026-12-29c); one
	// decode only, so a double-encoded separator stays
	// glued and quiet, and the decoded scan does not
	// decode pairs a second time.
	if decoded, err := url.QueryUnescape(parsed.RawQuery); err == nil &&
		decoded != parsed.RawQuery {
		scanQuery(decoded, false)
	}
	for _, seg := range strings.Split(parsed.Path, "/") {
		for _, matrix := range strings.Split(seg, ";")[1:] {
			name, value, _ := strings.Cut(matrix, "=")
			if decoded, err := url.PathUnescape(name); err == nil {
				name = decoded
			}
			if value != "" {
				if carrier, ok := sessionParamName(name); ok {
					found[";"+carrier] = true
				}
			}
		}
	}
	return sortedKeys(found)
}

// isSessionIDName matches session-ID parameter names with
// separators dropped (session-id, connect.sid,
// ASP.NET_SessionId are the names frameworks use).
func isSessionIDName(name string) bool {
	// PHP folds dots/spaces in parameter names to
	// underscores, so "session id" is session_id there.
	norm := perfReplacer1.
		Replace(strings.ToLower(foldLookalikes(name)))
	switch norm {
	case "jsessionid", "phpsessid", "sessionid", "sid",
		"sessid", "session", "connectsid", "aspnetsessionid",
		"cfid", "cftoken", "laravelsession",
		// Framework session carriers (wave31-BZ):
		// CodeIgniter ci_session, Rack rack.session,
		// Koa koa:sess, Sails sails.sid, CakePHP CAKEPHP.
		"cisession", "racksession", "koasess", "sailssid",
		"cakephp", "sessionkey",
		// 2026-12-29: session_token / auth_session /
		// sess name the same URL session carrier.
		"sessiontoken", "authsession", "sess":
		return true
	}
	// Classic ASP appends a random suffix to the name:
	// ASPSESSIONIDQQQQ... is the session cookie/parameter.
	return strings.HasPrefix(norm, "aspsessionid")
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
	rawPort := parsed.Port()
	if rawPort == "" {
		return host
	}
	portNum, err := strconv.Atoi(rawPort)
	if err != nil || portNum > 65535 {
		// Malformed authority: never pairs (2026-12-19).
		return ""
	}
	// Port 0 is its own authority, never the default.
	if strings.EqualFold(parsed.Scheme, "https") && portNum == 443 ||
		strings.EqualFold(parsed.Scheme, "http") && portNum == 80 {
		return host
	}
	return host + ":" + strconv.Itoa(portNum)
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
		seg = foldLookalikes(seg)
		// Backslash is a separator in browser-resolved
		// spellings and dot segments resolve lexically,
		// so /api\login and /x/../login template and
		// judge as the login route they are (2026-12-23,
		// sibling decodedSegments convention).
		for _, part := range strings.Split(seg, "\\") {
			switch part {
			case "", ".":
				continue
			case "..":
				if len(segments) > 0 {
					segments = segments[:len(segments)-1]
				}
			default:
				if isIDShaped(part) {
					segments = append(segments, "{id}")
				} else {
					segments = append(segments, escapeSegment(scrubSegment(part)))
				}
			}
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

// normalizeLabel folds an identity label: lookalikes and
// format characters fold so spelling twins aggregate,
// case folds, and a secret/email-shaped or oversized
// label renders {redacted}~hash so distinct labels stay
// distinct without printing (2026-12-19).
func normalizeLabel(label string) string {
	// Commas/semicolons would let one label forge a
	// multi-identity list in Detail (2026-12-26).
	label = strings.NewReplacer(",", " ", ";", " ").Replace(label)
	label = foldLookalikes(label)
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	label = strings.ToLower(fields[0])
	if containsSecretShape(label) || strings.Contains(label, "@") ||
		utf8.RuneCountInString(label) > 64 {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return label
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
	host = strings.TrimRight(strings.ToLower(host), ".")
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
	host = strings.TrimRight(strings.ToLower(foldHost(host)), ".")
	if isLoopbackHost(host) {
		return "localhost"
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if strings.Contains(host, "xn--") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeLabel(label[4:]); ok {
					labels[i] = decoded
				}
			}
		}
		host = strings.Join(labels, ".")
	}
	return host
}

// wsStripReplacer strips tab/newline; hoisted so the
// replacer trie is built once, not per URL.
var wsStripReplacer = strings.NewReplacer("\t", "", "\r", "", "\n", "")

// parseURLLoose parses a URL the way a browser resolves
// it first: leading/trailing C0-or-space padding trimmed,
// tab/newline stripped anywhere, and backslashes read as
// separators in the scheme/authority/path head of a
// special-scheme or protocol-relative URL
// (https:\\host\\login, //host\\login — wave5A), then
// retrying with a percent-decoded authority so a
// browser-resolved percent-encoded host still parses
// (wave 43).
func parseURLLoose(rawURL string) (*url.URL, error) {
	rawURL = strings.Trim(rawURL, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	rawURL = wsStripReplacer.Replace(rawURL)
	if i := strings.Index(rawURL, ":"); i > 0 && isSchemeSpelling(rawURL[:i]) ||
		strings.HasPrefix(rawURL, "//") || strings.HasPrefix(rawURL, "\\\\") {
		head, tail := rawURL, ""
		if j := strings.IndexAny(rawURL, "?#"); j >= 0 {
			head, tail = rawURL[:j], rawURL[j:]
		}
		rawURL = strings.ReplaceAll(head, "\\", "/") + tail
	}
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

func isSchemeSpelling(s string) bool {
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
		case i > 0 && (r >= '0' && r <= '9' || r == '+' || r == '-' || r == '.'):
		default:
			return false
		}
	}
	return s != ""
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

// normalizeMethod folds a recorded method: fullwidth
// spellings aggregate with the plain verb, and a
// secret-shaped, oversized or non-method-shaped value
// renders {redacted} instead of printing (2026-12-19).
func normalizeMethod(method string) string {
	method = strings.ToUpper(strings.TrimSpace(foldLookalikes(method)))
	if method == "" {
		return ""
	}
	if containsSecretShape(method) || len(method) > 32 {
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
// drops format/bidi characters, so spelling twins
// aggregate and cannot spoof reports (sibling pattern).
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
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
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		if folded, ok := smallCapLatin[r]; ok {
			return folded
		}
		if folded, ok := foldMathCircled(r); ok {
			return folded
		}
		return r
	}, s)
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
		"sk-live-", "sk_live_", "sk-proj-", "ghp_", "gho_", "github_pat_",
		"glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xoxe-",
		"dop_v1_", "npm_", "pypi-", "shpat_", "whsec_",
		"rk_live_", "hf_",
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

// sessionParamName resolves a sent parameter name to the
// session-ID carrier it delivers, including bracket and
// dotted binding paths a binder unwraps: sid[], sid[0],
// sid[foo], data[sid][x], data.sid and sid.value all carry
// sid (wave5A). Whole-name framework spellings
// (connect.sid, ASP.NET_SessionId) match first, so their
// recorded shape is unchanged.
func sessionParamName(name string) (string, bool) {
	if isSessionIDName(name) {
		return strings.ToLower(foldLookalikes(name)), true
	}
	for _, part := range strings.FieldsFunc(name, func(r rune) bool {
		return r == '.' || r == '[' || r == ']'
	}) {
		if isSessionIDName(part) {
			return strings.ToLower(foldLookalikes(part)), true
		}
	}
	return "", false
}

// scrubSegment folds one template segment for display:
// oversized, secret-shaped and credential-pair segments
// never print verbatim.
func scrubSegment(seg string) string {
	if utf8.RuneCountInString(seg) > 128 {
		return "{redacted}"
	}
	inner := strings.Trim(seg, "{}")
	if containsSecretShape(inner) {
		return "{redacted}"
	}
	if name, _, ok := strings.Cut(seg, "="); ok && isCredentialName(name) {
		return strings.ToLower(foldLookalikes(name)) + "={redacted}"
	}
	if name, _, ok := strings.Cut(seg, ":"); ok && isCredentialName(name) {
		return "{redacted}"
	}
	return models.FoldPathSegment(seg)
}

func isCredentialName(name string) bool {
	// Every session-ID carrier name is a credential name
	// in pair form too: jsessionid=…, PHPSESSID=… and
	// laravel_session=… carry the session value itself
	// (2026-12-23).
	if isSessionIDName(name) {
		return true
	}
	norm := perfReplacer2.
		Replace(strings.ToLower(foldLookalikes(name)))
	switch norm {
	case "password", "passwd", "pwd", "token", "secret",
		"apikey", "auth", "authtoken", "accesstoken",
		"refreshtoken", "bearer", "jwt", "otp", "passcode",
		"privatekey", "clientsecret",
		"credential", "credentials", "authorization":
		return true
	}
	return false
}

// scrubTemplate applies segment hygiene to a whole
// template (hand-built entries included).
func scrubTemplate(template string) string {
	// A template is a path: a hand-built query/fragment
	// suffix carries values and never prints (wave5A).
	if i := strings.IndexAny(template, "?#"); i >= 0 {
		template = template[:i]
	}
	parts := strings.Split(foldLookalikes(template), "/")
	for i, part := range parts {
		if part == "" || part == "{id}" || part == "{redacted}" {
			continue
		}
		parts[i] = escapeSegment(scrubSegment(part))
	}
	out := strings.Join(parts, "/")
	if out == "" {
		return "/"
	}
	return out
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492). Bounded and total: malformed input
// reports false and the label compares as spelled.
func decodePunycodeLabel(input string) (string, bool) {
	if input == "" || len(input) > 59 {
		return "", false
	}
	var output []rune
	idx := 0
	if delim := strings.LastIndex(input, "-"); delim >= 0 {
		for _, r := range input[:delim] {
			if r > 0x7f {
				return "", false
			}
			output = append(output, r)
		}
		idx = delim + 1
	}
	const base, tmin, tmax = 36, 1, 26
	n, i, bias := 128, 0, 72
	for idx < len(input) {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(input) {
				return "", false
			}
			c := input[idx]
			idx++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int(c - 'A')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", false
			}
			i += digit * w
			if i > 1<<20 {
				return "", false
			}
			t := tmin
			if k > bias {
				t = k - bias
				if t > tmax {
					t = tmax
				}
			}
			if digit < t {
				break
			}
			w *= base - t
			if w > 1<<20 {
				return "", false
			}
		}
		outLen := len(output) + 1
		d := i - oldi
		if oldi == 0 {
			d /= 700
		} else {
			d /= 2
		}
		d += d / outLen
		k := 0
		for d > (base-tmin)*tmax/2 {
			d /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*d/(d+38)
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff || len(output) >= 64 {
			return "", false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return strings.ToLower(string(output)), true
}

// smallCapLatin folds small-cap and modifier capital
// letters to the Latin letter they imitate (2026-12-26):
// a small-cap method/header/identity rendered as the
// plain spelling but evaded judgement or split twins.
var smallCapLatin = map[rune]rune{
	'\u1d00': 'a', '\u0299': 'b', '\u1d04': 'c', '\u1d05': 'd',
	'\u1d07': 'e', '\ua730': 'f', '\u0262': 'g', '\u029c': 'h',
	'\u026a': 'i', '\u1d0a': 'j', '\u1d0b': 'k', '\u029f': 'l',
	'\u1d0d': 'm', '\u0274': 'n', '\u1d0f': 'o', '\u1d18': 'p',
	'\u0280': 'r', '\ua731': 's', '\u1d1b': 't', '\u1d1c': 'u',
	'\u1d20': 'v', '\u1d21': 'w', '\u028f': 'y', '\u1d22': 'z',
	'\u1d2c': 'A', '\u1d2e': 'B', '\u1d30': 'D', '\u1d31': 'E',
	'\u1d33': 'G', '\u1d34': 'H', '\u1d35': 'I', '\u1d36': 'J',
	'\u1d37': 'K', '\u1d38': 'L', '\u1d39': 'M', '\u1d3a': 'N',
	'\u1d3c': 'O', '\u1d3e': 'P', '\u1d3f': 'R', '\u1d40': 'T',
	'\u1d41': 'U', '\u2c7d': 'V', '\u1d42': 'W',
}

// foldMathCircled folds mathematical alphanumeric and
// circled/parenthesised letters to the ASCII letter they
// imitate (2026-12-26, csrfguard parity).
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

// foldHost folds only the host spellings a browser's
// IDNA mapping folds (fullwidth ASCII, unicode dots,
// format bytes). A Cyrillic/Greek homograph host is a
// DIFFERENT origin and must never pool with the Latin
// host it imitates (2026-12-26).
func foldHost(host string) string {
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3002 || r == 0xff61 || r == 0xff0e:
			return '.'
		case r == 0x200b || r == 0x200c || r == 0x200d ||
			r == 0x200e || r == 0x200f || r == 0x2060 ||
			r == 0xfeff || r == 0x00ad:
			return -1
		}
		return r
	}, host)
	return host
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("_", "", "-", "", ".", "",
	" ", "", "\t", "", ":", "")
var perfReplacer2 = strings.NewReplacer("_", "", "-", "", ".", "", " ", "", "\t", "")
