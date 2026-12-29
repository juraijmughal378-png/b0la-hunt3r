// Package csrfguard is the CSRF-defence inventory over
// recorded traffic: for every state-changing request the
// recording shows being served, was any anti-CSRF defence
// visible alongside it?
//
// CSRF only bites where the browser attaches the
// credential by itself. A state-changing request
// (POST/PUT/PATCH/DELETE) served 2xx with a Cookie
// header is cookie-authenticated as far as the recording
// can tell, so a cross-site form could in principle ride
// the same ambient credential; that is the population
// this module judges. A request carrying Authorization
// and no Cookie is bearer-authenticated — a cross-site
// form cannot set that header — so it is skipped
// entirely, as is a request with neither header (no
// ambient credential to ride). Cookie plus Authorization
// together still counts as cookie-authenticated: the
// recording cannot tell which one the server honoured,
// and the cookie alone is enough for the attack shape.
//
// Defences visible in a recording, by name:
//   - origin / referer: the request carried an Origin or
//     Referer header. Presence in legitimate traffic is
//     only a hint the server may validate it — a browser
//     sends Origin on cross-site POSTs too, so this is
//     the weakest of the defences named here.
//   - token-header: an anti-CSRF token header was
//     present (x-csrf-token, x-xsrf-token, csrf-token,
//     x-csrf, x-requested-with). A cross-site form cannot
//     set custom headers, so its presence in the
//     legitimate flow means a forged form request would
//     not look like this one.
//   - custom-header: any other x-* request header. Same
//     reasoning as token-header, weaker: the header may
//     be incidental (tracing, versioning) rather than a
//     deliberate CSRF control, but a cross-site form
//     still cannot reproduce it without a CORS preflight.
//   - samesite: a session-like cookie was set with
//     SameSite=Lax or Strict on some response for the
//     same template. SameSite is a property of the
//     cookie, not of one request, so it is collected
//     per template across every recorded response for
//     that template, whatever the method or status.
//
// Verdicts, per (method, template, verdict):
//   - csrf_no_defence_observed (loud): cookie-authenticated
//     state-changing requests were served 2xx with
//     headers captured and no defence of any kind
//     visible — no Origin/Referer, no token or custom
//     header, and no SameSite=Lax/Strict session cookie
//     seen on that template's responses. Hits counts the
//     undefended exchanges; defended exchanges on the
//     same endpoint land in their own entry, so a mixed
//     endpoint shows both.
//   - csrf_weak_cookie (loud): a session-like cookie was
//     set on the template with SameSite=None without
//     Secure, or with an invalid SameSite value, and the
//     template serves cookie-authenticated state-changing
//     requests. Hits counts those state-changing
//     exchanges (the exposed surface), WeakShapes names
//     the weak shapes seen. This is deliberately narrower
//     than headerpolicy, which flags session-cookie
//     flags on every template: here the cookie verdict
//     is scoped to templates where CSRF is actually in
//     play, so the two modules answer different
//     questions and may both fire on one template.
//   - csrf_defence_observed (quiet): cookie-authenticated
//     state-changing requests were served with at least
//     one defence visible. Defences lists the union seen
//     across the entry's hits.
//   - csrf_unjudgeable (quiet): state-changing requests
//     were served but request headers were not captured
//     (nil), so the auth shape — and therefore CSRF
//     relevance — cannot be judged. Counted per template
//     so the blind spot is sized, never silently treated
//     as "no cookie, no problem".
//
// SameSite edge shapes, stated plainly: SameSite=None
// with Secure is a deliberate cross-site cookie — not a
// weak-cookie verdict, but also not a defence, so an
// otherwise undefended endpoint still draws
// csrf_no_defence_observed. An absent SameSite attribute
// is likewise neither: modern browsers default to Lax,
// so it is not flagged weak here (headerpolicy reports
// the missing attribute generally), but the policy is
// not explicit in the recording, so it does not count as
// an observed defence either. Non-session-like cookies
// are ignored throughout — a preference cookie's flags
// say nothing about the session.
//
// Limits, because a verdict here is a signal, never a
// finding: the SameSite attribute may have been set on
// a login response for a different template that the
// recording does not tie to this one; an anti-CSRF token
// may travel in the request body or a form field, where
// this inventory does not look; the Cookie header may
// carry only non-session cookies while real auth is a
// bearer token; and Origin/Referer presence does not
// prove the server validates either. Confirmation needs
// replay — the same request without the defence, or
// with a foreign Origin — against the live target under
// the usual guardrails, which is oracle work, not
// inventory work. State-changing GETs are out of scope:
// only POST/PUT/PATCH/DELETE are judged.
//
// Only served successes (2xx) count: a refused
// state-changing request is evidence a control worked.
// Header values are never read — presence only, via the
// recorder's allowlist model — and no cookie name or
// value, body text or token ever reaches an entry.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated.
package csrfguard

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

// Verdicts emitted by Analyze.
const (
	VerdictNoDefence   = "csrf_no_defence_observed"
	VerdictWeakCookie  = "csrf_weak_cookie"
	VerdictDefence     = "csrf_defence_observed"
	VerdictUnjudgeable = "csrf_unjudgeable"
)

// Defence names recorded in Entry.Defences.
const (
	DefenceOrigin       = "origin"
	DefenceReferer      = "referer"
	DefenceTokenHeader  = "token-header"
	DefenceCustomHeader = "custom-header"
	DefenceSameSite     = "samesite"
)

// Weak-cookie shapes recorded in Entry.WeakShapes.
const (
	WeakNoneWithoutSecure = "samesite-none-without-secure"
	WeakInvalid           = "samesite-invalid"
)

// tokenHeaders are the request header names that mark an
// anti-CSRF token (or, for x-requested-with, the classic
// AJAX-only header) in the legitimate flow.
var tokenHeaders = map[string]bool{
	"x-csrf-token":     true,
	"x-xsrf-token":     true,
	"csrf-token":       true,
	"x-csrf":           true,
	"x-requested-with": true,
	"xsrf-token":       true,
	"x-csrftoken":      true,
	"x-xsrf":           true,
	// ASP.NET anti-forgery header spelling (2026-12-19).
	"requestverificationtoken": true,
	// Wave7: hyphenated / dunder ASP.NET spellings and the
	// generic anti-forgery name.
	"x-request-verification-token": true,
	"--requestverificationtoken":   true,
	"x-anti-forgery-token":         true,
	// Wave35: token spellings without the x- prefix are
	// still a token defence, not no defence at all.
	"anti-forgery-token":        true,
	"antiforgery-token":         true,
	"x-antiforgery-token":       true,
	"authenticity-token":        true,
	"csrf":                      true,
	"xsrf":                      true,
	"-requestverificationtoken": true,
}

// Entry is one CSRF-defence signal for one (method,
// template) pair. Hits counts the exchanges behind the
// verdict: undefended exchanges for
// csrf_no_defence_observed, defended ones for
// csrf_defence_observed, headerless ones for
// csrf_unjudgeable, and the cookie-authenticated
// state-changing exchanges exposed by the weak cookie
// for csrf_weak_cookie. Defences is the sorted union of
// defence names seen across those exchanges (empty when
// none was seen); WeakShapes is set only on
// csrf_weak_cookie entries.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Defences   []string
	WeakShapes []string
}

// Detail explains the entry in one sentence, value-free:
// counts, identities, statuses and defence names only.
// Identities and defence names are scrubbed again here so
// a hand-built entry cannot leak through Detail either
// (2026-12-19).
func (e Entry) Detail() string {
	// Cap, de-duplicate and clamp, so a hand-built entry
	// cannot mint an unbounded or negative Detail line
	// (2026-12-25; corspreflight/cookieprefix parity).
	identities := make([]string, 0, len(e.Identities))
	seenIDs := map[string]bool{}
	for _, id := range e.Identities {
		if cleaned := cleanIdentity(id); cleaned != "" && !seenIDs[cleaned] {
			seenIDs[cleaned] = true
			identities = append(identities, cleaned)
			if len(identities) == 64 {
				break
			}
		}
	}
	statuses := make([]int, 0, len(e.Statuses))
	seenStatus := map[int]bool{}
	for _, s := range e.Statuses {
		if !seenStatus[s] {
			seenStatus[s] = true
			statuses = append(statuses, s)
			if len(statuses) == 64 {
				break
			}
		}
	}
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		hits, strings.Join(identities, ", "), joinStatuses(statuses))
	switch e.Verdict {
	case VerdictNoDefence:
		return fmt.Sprintf("cookie-authenticated state-changing request served 2xx with no Origin/Referer, token or custom header and no SameSite=Lax/Strict session cookie observed; %s", seen)
	case VerdictWeakCookie:
		return fmt.Sprintf("session-like cookie set with %s on a template serving cookie-authenticated state-changing requests; defences observed: %s; %s",
			weakShapeText(e.WeakShapes), defenceText(e.Defences), seen)
	case VerdictDefence:
		return fmt.Sprintf("cookie-authenticated state-changing request served 2xx with defences observed: %s; %s",
			defenceText(e.Defences), seen)
	case VerdictUnjudgeable:
		return fmt.Sprintf("state-changing request served 2xx but request headers were not captured, so the auth shape cannot be judged; %s", seen)
	}
	return seen
}

func defenceText(defences []string) string {
	known := map[string]bool{
		DefenceOrigin: true, DefenceReferer: true,
		DefenceTokenHeader: true, DefenceCustomHeader: true,
		DefenceSameSite: true, "low-risk-path": true,
	}
	parts := []string{}
	seenParts := map[string]bool{}
	unrecognised := false
	for _, d := range defences {
		if known[d] {
			if !seenParts[d] {
				seenParts[d] = true
				parts = append(parts, d)
			}
		} else {
			unrecognised = true
		}
	}
	if unrecognised {
		parts = append(parts, "unrecognised")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func weakShapeText(shapes []string) string {
	if len(shapes) == 0 {
		return "a weak SameSite shape"
	}
	parts := []string{}
	seenShapes := map[string]bool{}
	for _, s := range shapes {
		var text string
		switch s {
		case WeakNoneWithoutSecure:
			text = "SameSite=None without Secure"
		case WeakInvalid:
			text = "an invalid SameSite value"
		default:
			text = "a weak SameSite shape"
		}
		if !seenShapes[text] {
			seenShapes[text] = true
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, " and ")
}

func joinStatuses(statuses []int) string {
	parts := make([]string, len(statuses))
	for i, s := range statuses {
		parts[i] = strconv.Itoa(s)
	}
	return strings.Join(parts, ",")
}

// cookiePosture is what a template's recorded responses
// say about its session-like cookies: whether a
// SameSite=Lax/Strict defence was seen, and which weak
// shapes were seen.
type cookiePosture struct {
	strongSameSite bool
	weakShapes     map[string]bool
}

// sameSiteValue normalises a recorded SameSite value:
// case and surrounding space fold, and one matched pair
// of quotes (a recorder artefact, wave7) is stripped.
// Doubly-quoted or mismatched-quote spellings stay as
// they are and judge invalid, as a browser would
// (wave35).
func sameSiteValue(raw string) string {
	v := strings.ToLower(strings.TrimSpace(foldLookalikes(raw)))
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		v = v[1 : len(v)-1]
	}
	return v
}

// Analyze inventories CSRF defences in exchanges.
func Analyze(exchanges []models.Exchange) []Entry {
	// Pass 1: session-cookie posture per template, from
	// every recorded response for that template. A cookie
	// set on a GET of the same template governs the POST
	// to it, so method and status do not filter here.
	postures := map[string]*cookiePosture{}
	for _, e := range exchanges {
		if e.ResponseHeaders == nil {
			continue
		}
		template := hostTemplateKey(e.URL)
		for _, h := range e.ResponseHeaders {
			if name, ok := normaliseHeaderName(h.Name); !h.Present || !ok ||
				name != "set-cookie" {
				continue
			}
			for _, c := range h.Cookies {
				if !c.SessionLike {
					continue
				}
				p, ok := postures[template]
				if !ok {
					p = &cookiePosture{weakShapes: map[string]bool{}}
					postures[template] = p
				}
				switch sameSiteValue(c.SameSite) {
				case "lax", "strict":
					p.strongSameSite = true
				case "none":
					if !c.Secure {
						p.weakShapes[WeakNoneWithoutSecure] = true
					}
				case "":
					// Absent: neither defence nor weak.
				default:
					// "invalid" or any unrecognised value a
					// foreign record carries (2026-12-19).
					p.weakShapes[WeakInvalid] = true
				}
				// SameSite=None with Secure and an absent
				// SameSite are neither defence nor weak
				// verdict; see the package comment.
			}
		}
	}

	type key struct {
		method, template, verdict, host string
	}
	byKey := map[key]*Entry{}
	add := func(method, template, verdict string, loud bool, defences, weakShapes []string, e models.Exchange) {
		k := key{method, template, verdict, hostOf(e.URL)}
		en, ok := byKey[k]
		if !ok {
			en = &Entry{Template: template, Method: method, Verdict: verdict, Loud: loud}
			byKey[k] = en
		}
		en.Hits++
		for _, d := range defences {
			if !contains(en.Defences, d) {
				en.Defences = append(en.Defences, d)
			}
		}
		for _, w := range weakShapes {
			if !contains(en.WeakShapes, w) {
				en.WeakShapes = append(en.WeakShapes, w)
			}
		}
		if label := cleanIdentity(e.IdentityLabel); label != "" && !contains(en.Identities, label) {
			en.Identities = append(en.Identities, label)
		}
		if !containsInt(en.Statuses, e.Status) {
			en.Statuses = append(en.Statuses, e.Status)
		}
	}

	// Pass 2: judge each served state-changing request.
	for _, e := range exchanges {
		method := cleanMethod(e.Method)
		if !isStateChanging(method) {
			continue
		}
		if e.Status < 200 || e.Status > 299 {
			continue
		}
		template := templateOf(e.URL)
		if e.RequestHeaders == nil {
			// Nil means not captured, never "absent": the
			// auth shape is unjudgeable, counted as such.
			add(method, template, VerdictUnjudgeable, false, nil, nil, e)
			continue
		}
		if !hasCookieHeader(e.RequestHeaders) {
			// Bearer-only or unauthenticated: no ambient
			// credential for a cross-site form to ride.
			continue
		}
		defences := requestDefences(e.RequestHeaders)
		var weakShapes []string
		if p := postures[hostTemplateKey(e.URL)]; p != nil {
			if p.strongSameSite {
				defences = append(defences, DefenceSameSite)
			}
			for w := range p.weakShapes {
				weakShapes = append(weakShapes, w)
			}
			sort.Strings(weakShapes)
		}
		// Panel review 2026-12-12: logout/telemetry
		// beacons are state-changing in form only;
		// flagging them loud floods triage. They count
		// as a named low-risk surface, not a defence
		// the server enforced.
		if len(defences) == 0 && isLowRiskPath(template, e.URL) {
			defences = append(defences, "low-risk-path")
		}
		sort.Strings(defences)
		if len(defences) == 0 {
			add(method, template, VerdictNoDefence, true, nil, nil, e)
		} else {
			add(method, template, VerdictDefence, false, defences, nil, e)
		}
		if len(weakShapes) > 0 {
			add(method, template, VerdictWeakCookie, true, defences, weakShapes, e)
		}
	}

	// The host is part of the aggregation key but not of
	// the entry; carry it through the sort so two hosts
	// with identical template/method/verdict order
	// deterministically instead of by map iteration
	// (2026-12-19).
	type ranked struct {
		entry Entry
		host  string
	}
	rankedOut := make([]ranked, 0, len(byKey))
	for k, en := range byKey {
		sort.Strings(en.Identities)
		sort.Ints(en.Statuses)
		sort.Strings(en.Defences)
		sort.Strings(en.WeakShapes)
		rankedOut = append(rankedOut, ranked{*en, k.host})
	}
	sort.Slice(rankedOut, func(i, j int) bool {
		a, b := rankedOut[i], rankedOut[j]
		if a.entry.Loud != b.entry.Loud {
			return a.entry.Loud
		}
		if a.entry.Template != b.entry.Template {
			return a.entry.Template < b.entry.Template
		}
		if a.entry.Method != b.entry.Method {
			return a.entry.Method < b.entry.Method
		}
		if a.entry.Verdict != b.entry.Verdict {
			return a.entry.Verdict < b.entry.Verdict
		}
		return a.host < b.host
	})
	out := make([]Entry, 0, len(rankedOut))
	for _, r := range rankedOut {
		out = append(out, r.entry)
	}
	return out
}

func isStateChanging(method string) bool {
	switch method {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

// requestDefences names the defences visible in one
// request's captured headers, presence only. A token
// header is not also counted as a custom header.
func requestDefences(headers []models.HeaderRecord) []string {
	seen := map[string]bool{}
	for _, h := range headers {
		name, ok := normaliseHeaderName(h.Name)
		if !h.Present || !ok {
			continue
		}
		switch {
		case name == "origin" || name == "sec-fetch-site":
			seen[DefenceOrigin] = true
		case name == "referer" || name == "referrer":
			seen[DefenceReferer] = true
		case tokenHeaders[name]:
			seen[DefenceTokenHeader] = true
		case strings.HasPrefix(name, "x-") && len(name) > 2 && !isInfraHeader(name):
			seen[DefenceCustomHeader] = true
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	return out
}

// parseURL parses a recorded URL, treating backslashes
// as the path separators browsers treat them as in
// special-scheme URLs: https://host\v1\transfer is the
// /v1/transfer route, not an unparseable recording
// (2026-12-19). Percent-encoded plain host characters
// decode first, as browsers do: Go's url.Parse rejects
// https://api%2eexample.test outright, which used to
// collapse the template to "/" (wave35).
func parseURL(rawURL string) (*url.URL, error) {
	raw := strings.ReplaceAll(rawURL, `\`, "/")
	// Browsers read a special-scheme URL with missing or
	// extra slashes as scheme://host: https:host/path,
	// https:/host/path and https:///host/path are one
	// URL. Left as spelled, the slashless form collapsed
	// to template "/" with an empty host and SameSite
	// posture pooled across origins (2026-12-29).
	lower := strings.ToLower(raw)
	for _, scheme := range []string{"https", "http"} {
		if !strings.HasPrefix(lower, scheme+":") {
			continue
		}
		rest := strings.TrimLeft(raw[len(scheme)+1:], "/")
		if rest != "" && rest[0] != '?' && rest[0] != '#' {
			raw = raw[:len(scheme)+1] + "//" + rest
		}
		break
	}
	return url.Parse(decodePercentHost(raw))
}

// decodePercentHost percent-decodes plain host
// characters in the authority of a raw URL (scheme://
// or scheme-relative // form).
func decodePercentHost(raw string) string {
	start := 0
	if i := strings.Index(raw, "://"); i >= 0 {
		start = i + 3
	} else if strings.HasPrefix(raw, "//") {
		start = 2
	} else {
		return raw
	}
	rest := raw[start:]
	end := len(rest)
	for j := 0; j < len(rest); j++ {
		if rest[j] == '/' || rest[j] == '?' || rest[j] == '#' {
			end = j
			break
		}
	}
	authority := rest[:end]
	at := strings.LastIndex(authority, "@")
	hostport := authority[at+1:]
	// WriteByte, not string(byte): the latter re-encodes
	// bytes >= 0x80 as runes and mangles a multibyte host
	// (unicode-dot spellings) even with no % present.
	var decoded strings.Builder
	for j := 0; j < len(hostport); j++ {
		if hostport[j] == '%' && j+2 < len(hostport) {
			if n, err := strconv.ParseUint(hostport[j+1:j+3], 16, 8); err == nil &&
				(n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z' ||
					n >= '0' && n <= '9' || n == '-' || n == '.') {
				decoded.WriteByte(byte(n))
				j += 2
				continue
			}
		}
		decoded.WriteByte(hostport[j])
	}
	if decoded.String() == hostport {
		return raw
	}
	return raw[:start] + authority[:at+1] + decoded.String() + rest[end:]
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, so one entry
// covers every object of an endpoint.
func templateOf(rawURL string) string {
	parsed, err := parseURL(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(strings.ReplaceAll(parsed.Path, `\`, "/"), "/") {
		// Lookalike spellings aggregate with the plain
		// route and format/bidi bytes never print.
		seg = foldLookalikes(seg)
		// Matrix parameters are not route structure and
		// may carry a session id: drop them (wave 40).
		seg, _, _ = strings.Cut(seg, ";")
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		switch {
		case models.IsTokenPathSegment(seg):
			segments = append(segments, "{redacted}")
		case isIDShaped(seg) || shortIDSegment(seg):
			segments = append(segments, "{id}")
		case isCredentialPairSegment(seg):
			segments = append(segments, "{redacted}")
		case utf8.RuneCountInString(seg) > 128:
			segments = append(segments, "{redacted}")
		default:
			segments = append(segments, cleanSegment(models.FoldPathSegment(seg)))
		}
	}
	return "/" + strings.Join(segments, "/")
}

// isCredentialPairSegment reports whether a segment is a
// credential name=value / name:value pair whose value
// must not print (user:huntersecret, password=…). The
// name judges separator-insensitively, so api_key,
// access-token and client_secret count too (wave35).
func isCredentialPairSegment(seg string) bool {
	i := strings.IndexAny(seg, ":=")
	if i <= 0 {
		return false
	}
	name := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, strings.ToLower(seg[:i]))
	switch name {
	case "user", "username", "password", "passwd", "pwd",
		"pass", "passphrase", "root", "token", "secret",
		"auth", "authtoken", "session", "sessionid", "sid",
		"apikey", "accesstoken", "refreshtoken",
		"clientsecret", "privatekey", "credential",
		"credentials", "key", "jwt", "bearer", "cookie",
		"otp", "pin":
		return true
	}
	return false
}

// isIDShaped reports whether a segment looks like an
// object identifier: a UUID, a 24-hex ObjectId, or a
// plain number. Token-shaped segments are not IDs.
func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg)
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func containsInt(list []int, want int) bool {
	for _, n := range list {
		if n == want {
			return true
		}
	}
	return false
}

// isLowRiskPath reports whether a template is a logout
// or telemetry/beacon surface whose CSRF impact is
// negligible (forced logout is a nuisance, not account
// takeover; beacons carry no authority). A dangerous
// action named in an action/op/operation/do query
// parameter defeats the reading just as one in the path
// does: /analytics/events?action=delete-user is not a
// beacon (wave35).
func isLowRiskPath(template, rawURL string) bool {
	if parsed, err := parseURL(rawURL); err == nil {
		if query, _ := url.ParseQuery(
			strings.ReplaceAll(parsed.RawQuery, ";", "&")); query != nil {
			for name, vals := range query {
				switch strings.ToLower(name) {
				case "action", "op", "operation", "do", "cmd", "command":
				default:
					continue
				}
				for _, v := range vals {
					for _, tok := range pathTokens(v) {
						if isDangerousToken(tok) {
							return false
						}
					}
				}
			}
		}
		// A dangerous action in a matrix parameter
		// (;action=delete-user) defeats the low-risk
		// reading too: matrix parameters are dropped
		// from the template, so without this scan the
		// action was invisible here (lane AP
		// 2026-12-29). Duplicate matrix keys are all
		// judged, like duplicate query keys.
		for _, seg := range strings.Split(parsed.Path, "/") {
			parts := strings.Split(seg, ";")
			for _, param := range parts[1:] {
				name, value, _ := strings.Cut(param, "=")
				switch strings.ToLower(strings.TrimSpace(name)) {
				case "action", "op", "operation", "do", "cmd", "command":
				default:
					continue
				}
				for _, tok := range pathTokens(value) {
					if isDangerousToken(tok) {
						return false
					}
				}
			}
		}
	}
	segments := []string{}
	for _, seg := range strings.Split(template, "/") {
		if seg != "" {
			segments = append(segments, seg)
		}
	}
	if len(segments) == 0 {
		return false
	}
	// A dangerous action anywhere in the path defeats
	// the low-risk reading: /analytics/transfer and
	// /account/logout/delete-user are not beacons.
	// CamelCase and glued spellings count too:
	// /telemetry/deleteAccount and /beacon/deleteuser
	// are not beacons either (2026-12-19).
	for _, seg := range segments {
		for _, tok := range pathTokens(seg) {
			if isDangerousToken(tok) {
				return false
			}
		}
	}
	// Low-risk token in any segment counts, provided no
	// dangerous action token appears anywhere (above).
	for _, seg := range segments {
		for _, tok := range pathTokens(seg) {
			switch tok {
			case "telemetry", "analytics", "beacon", "tracking", "metrics", "ping":
				return true
			}
		}
	}
	last := strings.ToLower(segments[len(segments)-1])
	base := last
	if i := strings.Index(base, "."); i >= 0 {
		base = base[:i]
	}
	normalised := perfReplacer1.Replace(base)
	switch normalised {
	case "logout", "signout", "userlogout", "usersignout":
		return true
	}
	return false
}

// pathTokens splits one template segment into lowercase
// word tokens on separators and camelCase humps, so
// deleteAccount, delete-account and delete_account all
// tokenise alike.
func pathTokens(seg string) []string {
	var tokens []string
	var cur strings.Builder
	runes := []rune(seg)
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	for i, r := range runes {
		switch {
		case r == '-' || r == '_' || r == '.':
			flush()
		case r >= 'A' && r <= 'Z' && i > 0 &&
			((runes[i-1] >= 'a' && runes[i-1] <= 'z') ||
				(runes[i-1] >= '0' && runes[i-1] <= '9')):
			flush()
			cur.WriteRune(r)
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return tokens
}

// isDangerousToken reports whether one path token names
// a dangerous action, glued spellings included
// (deleteuser, changepassword). Short verbs are
// exact-only so address, sender and banner stay words,
// not actions (wave35).
func isDangerousToken(tok string) bool {
	switch tok {
	case "pay", "add", "edit", "send", "ban", "block",
		"unblock", "charge", "assign", "promote", "demote",
		"disable", "enable", "activate", "deactivate",
		"cancel", "close", "reject", "suspend", "terminate",
		"lock", "unlock", "unlink", "change", "modify":
		return true
	}
	for _, word := range []string{"wipe", "purge", "erase"} {
		if strings.HasPrefix(tok, word) {
			return true
		}
	}
	for _, word := range []string{
		"transfer", "delete", "withdraw", "payment",
		"refund", "password", "admin", "settings", "email",
		"remove", "create", "update", "grant", "revoke",
		"checkout", "purchase", "reset", "invite", "upload",
		"destroy", "approve",
	} {
		if tok == word || strings.HasPrefix(tok, word) ||
			strings.HasSuffix(tok, word) {
			return true
		}
	}
	return false
}

// isInfraHeader reports whether an x-* header is added
// by proxies / load balancers / tracing infrastructure
// on any request, forged or not, so its presence is not
// a CSRF defence (wave 15; tracing and method-override
// shapes added 2026-12-19).
func isInfraHeader(name string) bool {
	switch name {
	case "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
		"x-forwarded-port", "x-forwarded-server", "x-real-ip",
		"x-original-forwarded-for", "x-original-url", "x-rewrite-url",
		"x-original-host", "x-client-ip", "x-cluster-client-ip",
		"x-request-id", "x-correlation-id",
		"x-cloud-trace-context",
		"x-http-method-override", "x-method-override",
		// Wave35: CDN/cache and browser-added headers.
		"x-cache", "x-served-by", "x-client-data",
		"x-request-start", "x-queue-start":
		return true
	}
	for _, prefix := range []string{
		"x-forwarded-", "x-envoy-", "x-b3-", "x-datadog-", "x-amzn-",
		// Wave7: CDN/cloud proxies add these to the origin
		// request on any request, forged or not.
		"x-amz-", "x-azure-", "x-fd-", "x-goog-", "x-ms-",
		// Wave35: more CDN/hosting proxies, same reasoning.
		"x-vercel-", "x-netlify-", "x-akamai-", "x-fastly-",
		"x-railway-", "x-cache-",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// hostOf is the origin key for posture and aggregation:
// scheme plus hostname lower-cased with trailing dots
// dropped and a default port (https :443, http :80,
// leading zeros included) folded away, so spellings of
// one origin group together — while a different scheme
// or a non-default port stays a different origin whose
// cookie posture must not leak across (wave 40; scheme
// added wave35, so http posture no longer defends the
// https endpoint).
func hostOf(rawURL string) string {
	parsed, err := parseURL(rawURL)
	if err != nil {
		return ""
	}
	host := strings.TrimRight(strings.ToLower(foldHost(parsed.Hostname())), ".")
	// IP literals canonicalise (expanded IPv6, IPv4-mapped
	// forms, and the inet_aton spellings browsers accept:
	// 127.1, 0x7f.0.0.1, 0177.0.0.1, 2130706433) and every
	// loopback spelling is one origin, so posture recorded
	// on [::1] governs localhost and 127.0.0.1 alike
	// (2026-12-19; inet_aton forms wave35).
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	} else if ip, ok := parseBrowserIPv4(host); ok {
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	}
	port := strings.TrimLeft(parsed.Port(), "0")
	if parsed.Port() != "" && port == "" {
		port = "0"
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		if port == "443" {
			port = ""
		}
	case "http":
		if port == "80" {
			port = ""
		}
	}
	if port != "" {
		host += "|" + port
	}
	return strings.ToLower(parsed.Scheme) + "|" + host
}

// parseBrowserIPv4 parses the inet_aton IPv4 spellings
// browsers accept in a host (1-4 parts, decimal, octal
// with a leading zero, or hex with 0x; the last part
// fills the remaining bytes). Ordinary hostnames and
// out-of-range parts do not parse.
func parseBrowserIPv4(host string) (net.IP, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil, false
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil, false
		}
		base := 10
		digits := part
		switch {
		case strings.HasPrefix(part, "0x"):
			base, digits = 16, part[2:]
		case len(part) > 1 && part[0] == '0':
			base = 8
		}
		if digits == "" {
			return nil, false
		}
		v, err := strconv.ParseUint(digits, base, 32)
		if err != nil {
			return nil, false
		}
		vals[i] = v
	}
	for _, v := range vals[:len(vals)-1] {
		if v > 255 {
			return nil, false
		}
	}
	last := vals[len(vals)-1]
	if last >= uint64(1)<<(8*(5-len(vals))) {
		return nil, false
	}
	ip := make(net.IP, 4)
	for i, v := range vals[:len(vals)-1] {
		ip[i] = byte(v)
	}
	for i := 3; i >= len(vals)-1; i-- {
		ip[i] = byte(last)
		last >>= 8
	}
	return ip, true
}

func hostTemplateKey(rawURL string) string {
	return hostOf(rawURL) + "\x00" + templateOf(rawURL)
}

func shortIDSegment(seg string) bool {
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		}
	}
	if !hasDigit {
		return false
	}
	if strings.HasPrefix(seg, "-") {
		return true
	}
	return hasLetter && len(seg) >= 5
}

func hasCookieHeader(headers []models.HeaderRecord) bool {
	for _, h := range headers {
		if name, ok := normaliseHeaderName(h.Name); h.Present && ok &&
			name == "cookie" {
			return true
		}
	}
	return false
}

// normaliseHeaderName folds lookalike spellings
// (fullwidth, zero-width, homoglyph) of a recorded header
// name to the plain name they render as, lower-cases it
// and canonicalises underscores to hyphens
// (x_csrf_token is the PHP-era spelling of x-csrf-token).
// A name that is still not a legal RFC 9110 token after
// folding is not a header a browser sent (wave 40).
func normaliseHeaderName(name string) (string, bool) {
	folded := strings.ToLower(strings.TrimSpace(foldLookalikes(name)))
	if !validHeaderName(folded) {
		return "", false
	}
	return strings.ReplaceAll(folded, "_", "-"), true
}

// validHeaderName reports whether a recorded header name
// is a legal field name (RFC 9110 token, surrounding
// whitespace tolerated). A name with a space, colon or
// control byte is not a header a browser sent, so it is
// neither a defence nor a cookie (wave 40).
func validHeaderName(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)):
		default:
			return false
		}
	}
	return true
}

// cleanIdentity normalises an identity label for
// aggregation and Detail: lookalike spellings fold,
// whitespace (including newlines) collapses, so padding
// cannot split one identity or inject a fake detail
// line. A secret- or email-shaped label renders as
// {redacted}~hash — distinct labels stay distinct
// records, the value never prints — and long labels cap
// at 128 runes with a hash suffix (2026-12-19).
func cleanIdentity(label string) string {
	// Commas/semicolons would let one label forge a
	// multi-identity list in Detail (wave35).
	label = perfReplacer2.Replace(label)
	cleaned := strings.ToLower(strings.Join(strings.Fields(foldLookalikes(label)), " "))
	if cleaned == "" {
		return ""
	}
	if containsSecretShape(cleaned) {
		return "{redacted}~" + shortHash(cleaned)
	}
	if utf8.RuneCountInString(cleaned) > 128 {
		return string([]rune(cleaned)[:128]) + "~" + shortHash(cleaned)
	}
	return cleaned
}

// cleanMethod normalises a recorded method: lookalike
// spellings fold (fullwidth ＰＯＳＴ is POST), control
// bytes vanish, whitespace collapses, upper case.
func cleanMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, foldLookalikes(method))
	return strings.ToUpper(strings.Join(strings.Fields(method), " "))
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// containsSecretShape reports whether a label carries a
// credential shape anywhere in it: a known credential
// prefix glued to other text, an email shape, or a
// token-shaped field.
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-live-", "sk_live_", "rk_live_", "whsec_", "npm_",
		"hf_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
		"github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-",
		// Review 2026-12-28 (wave X): sibling guard lanes
		// already carried this family; this list was stale
		// and echoed such labels verbatim.
		"sk-proj-", "sk_test_", "xoxs-", "xoxe-", "dop_v1_",
		"pypi-", "shpat_", "ya29.",
		"-----begin",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == ':' || r == '/' || r == '\\' ||
			r == '|' || r == ',' || r == ';'
	}) {
		// Prefix-shaped keys count at a field start only,
		// so task-force and Sakia stay readable labels.
		lf := strings.ToLower(field)
		if (strings.HasPrefix(lf, "sk-") && len(field) >= 12) ||
			strings.HasPrefix(lf, "akia") || strings.HasPrefix(lf, "asia") ||
			strings.HasPrefix(lf, "aiza") {
			return true
		}
		if models.IsTokenPathSegment(field) {
			return true
		}
		if at := strings.Index(field, "@"); at > 0 &&
			strings.Contains(field[at+1:], ".") {
			return true
		}
	}
	return false
}

// foldLookalikes maps fullwidth, zero-width/bidi-spliced,
// unicode-dot and common confusable spellings to the
// plain ASCII text they render as, so recorder artefacts
// aggregate with the plain spelling and format bytes
// never print.
func foldLookalikes(s string) string {
	changed := false
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 0xff01 && r <= 0xff5e: // fullwidth ASCII
			r -= 0xfee0
			changed = true
		case r == 0x3000: // ideographic space
			r = ' '
			changed = true
		case r == 0x3002 || r == 0xff61: // unicode full stops
			r = '.'
			changed = true
		case r == 0x200b || r == 0x200c || r == 0x200d ||
			r == 0x200e || r == 0x200f || r == 0x2060 ||
			r == 0xfeff || r == 0x00ad || r == 0x061c ||
			r == 0x180e ||
			(r >= 0x202a && r <= 0x202e) ||
			(r >= 0x2066 && r <= 0x2069):
			changed = true
			continue // zero-width / bidi / soft hyphen
		default:
			if mapped, ok := confusableLatin[r]; ok {
				r = mapped
				changed = true
			} else if mapped, ok := smallCapLatin[r]; ok {
				r = mapped
				changed = true
			} else if mapped, ok := foldMathCircled(r); ok {
				r = mapped
				changed = true
			}
		}
		b.WriteRune(r)
	}
	if !changed {
		return s
	}
	return b.String()
}

// foldMathCircled folds mathematical alphanumeric and
// circled/parenthesised letters to the ASCII letter they
// imitate (2026-12-25, cookieprefix wave-41 parity): a
// math-bold identity twin fabricated a multi-identity
// verdict, a math-bold credential label printed readable,
// and a math-bold method/header evaded judgement.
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

// confusableLatin maps Cyrillic/Greek letters that render
// as Latin letters to the Latin letter they imitate.
var confusableLatin = map[rune]rune{
	'\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041d': 'H',
	'\u041a': 'K', '\u041c': 'M', '\u041e': 'O', '\u0420': 'P',
	'\u0421': 'C', '\u0422': 'T', '\u0425': 'X',
	'\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
	'\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
	'\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0397': 'H',
	'\u0399': 'I', '\u039a': 'K', '\u039c': 'M', '\u039d': 'N',
	'\u039f': 'O', '\u03a1': 'P', '\u03a4': 'T', '\u03a7': 'X',
	'\u03b1': 'a', '\u03b5': 'e', '\u03b9': 'i', '\u03bf': 'o',
	'\u03c1': 'p', '\u03c4': 't', '\u03c7': 'x',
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

// foldHost folds only the host spellings a browser's
// IDNA mapping folds (fullwidth ASCII, unicode dots,
// format bytes). A Cyrillic/Greek homograph host is a
// DIFFERENT origin and must never pool with the Latin
// host it imitates (2026-12-26). Punycode labels decode
// so xn-- and unicode spellings of one host group.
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
	if strings.Contains(host, "xn--") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(strings.ToLower(label), "xn--") {
				if decoded, ok := decodePunycodeLabel(strings.ToLower(label[4:])); ok {
					labels[i] = decoded
				}
			}
		}
		host = strings.Join(labels, ".")
	}
	return host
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

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("-", "", "_", "")
var perfReplacer2 = strings.NewReplacer(",", " ", ";", " ")
