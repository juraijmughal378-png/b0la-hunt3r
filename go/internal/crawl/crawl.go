// Package crawl is the identity engine, part 3: the per-identity
// crawl driver (Week 2).
//
// The recorder captures one identity's traffic and the session
// manager holds every identity's live session; this package joins
// them. Given a list of seed URLs, it visits each one as each
// identity (a plain GET, no body) and returns the recorded exchanges
// per identity, ready for the ownership map — the "per-identity
// crawl/record" step of the Week 2 plan.
//
// Every request runs through the recorder's scope check, so an
// out-of-scope seed URL is refused before any traffic is sent and
// aborts the crawl for that identity. A non-2xx status is recorded,
// not an error: a 401 from an expired session is data (the session
// manager's EnsureFresh exists for callers that want to retry after
// a refresh), and a 404 seed is the operator's mistake to see, not
// to hide. A transport error aborts the crawl for that identity.
//
// Sessions are never mixed: each identity gets its own Recorder
// bound to its own live Identity, and the returned exchanges carry
// that identity's label.
package crawl

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/session"
)

// Crawler visits seed URLs as each provisioned identity.
type Crawler struct {
	client  *http.Client
	scope   *scope.Scope
	manager *session.SessionManager
	// refreshMu serialises 401 refreshes inside RecordParallel: two
	// workers expiring at once must not each burn a login, and the
	// retry must use the freshest session, not a stale one.
	refreshMu sync.Mutex
	// captureHeaders opts every recorder this crawler
	// creates into sanitised header capture (recorder
	// headers.go). Default off. Atomic: toggling it while
	// a crawl runs must not race the recorder builders.
	captureHeaders atomic.Bool
}

// SetHeaderCapture opts the crawl into header capture for
// every identity/worker recorder. Call before recording;
// toggling mid-crawl is race-free but only affects
// recorders built after the toggle. A nil Crawler is a
// no-op rather than a panic.
func (c *Crawler) SetHeaderCapture(on bool) {
	if c == nil {
		return
	}
	c.captureHeaders.Store(on)
}

// newRecorder builds a recorder honouring the crawler's
// header-capture setting.
func (c *Crawler) newRecorder(id models.Identity) *recorder.Recorder {
	rec := recorder.NewRecorderWithClient(id, c.scope, c.client)
	rec.SetHeaderCapture(c.captureHeaders.Load())
	// The seed gate judges the seed, not where it bounces:
	// a 302 to a write-shaped target must not turn the
	// plain-GET crawl into that write (lane W 2026-12-29).
	rec.SetRedirectGuard(writeShapedRedirectTarget)
	return rec
}

// NewCrawler returns a Crawler over the given session manager. The
// client is cloned and normalised so a caller-supplied client
// cannot break the crawl's invariants: the cookie jar is dropped
// (a shared jar would carry one identity's server-set cookies
// into another identity's requests — sessions must never mix),
// CheckRedirect is dropped (the recorder installs the
// scope-checked policy per identity), a zero/negative timeout
// becomes 30s like the session package's login client so a
// hanging seed cannot hang the crawl forever, and a nil transport
// becomes direct (no-proxy) instead of the environment-proxy
// default. The caller's client is left unmutated, and a
// *http.Transport is cloned so later caller mutation
// (proxy, TLS, dialer) cannot rewire a live crawler. A nil
// scope refuses every seed: it must not silently widen to
// the recorder's localhost default, which would send
// traffic the operator never allowlisted; a non-nil scope
// is copied, so adding a host to the caller's allowlist
// map afterwards cannot widen this crawler (or race its
// scope checks). A nil manager is stored as-is; every
// entry point then fails closed with an error instead of
// panicking.
func NewCrawler(client *http.Client, s *scope.Scope, manager *session.SessionManager) *Crawler {
	if client == nil {
		client = &http.Client{}
	}
	clone := *client
	clone.Jar = nil
	clone.CheckRedirect = nil
	if clone.Timeout <= 0 || clone.Timeout > 2*time.Minute {
		// Cap like the recorder (review 2026-12-26): a
		// day-long caller timeout would hang the crawl
		// on one seed despite the recorder's own cap
		// being the only thing that saved it.
		clone.Timeout = 30 * time.Second
	}
	if clone.Transport == nil {
		clone.Transport = &http.Transport{Proxy: nil}
	} else if transport, ok := clone.Transport.(*http.Transport); ok {
		direct := transport.Clone()
		// A preset Proxy would route authenticated crawl
		// traffic through a proxy outside the allowlist
		// (lane E 2026-12-30); replay already drops it,
		// the crawler kept it on the cloned transport.
		direct.Proxy = nil
		clone.Transport = direct
	}
	client = &clone
	if s == nil {
		s = scope.NewScope() // empty allowlist: refuse all
	} else {
		// Clone, not a verbatim map copy (review
		// 2026-12-26): the crawler's scope must carry
		// the same normalised entries the recorder's
		// snapshot does — a wildcard or percent entry
		// must not survive in one copy while the other
		// drops it.
		s = s.Clone()
	}
	return &Crawler{client: client, scope: s, manager: manager}
}

// guard fails closed on a nil Crawler, nil session
// manager, or a partially constructed Crawler (nil client
// or scope), so malformed construction is an error at the
// entry point, never a panic mid-crawl — and never the
// recorder's localhost-default scope or unbounded client
// quietly substituted for the missing pieces.
func (c *Crawler) guard() error {
	if c == nil || c.manager == nil {
		return fmt.Errorf("crawler has no session manager: log in first")
	}
	if c.client == nil || c.scope == nil {
		return fmt.Errorf("crawler is not fully constructed: use NewCrawler")
	}
	return nil
}

// safeLabel renders a known identity label for an error
// message: control/format characters stripped and length
// bounded, so a label can never inject log lines or
// bloat an error. Unknown labels are never echoed at
// all (see Record): the supplied string is untrusted
// and could be a pasted secret.
func safeLabel(label string) string {
	var b strings.Builder
	n := 0
	for _, r := range label {
		// C0/C1 controls (NEL included), every Unicode
		// format character, and the line/paragraph
		// separators: none may inject a log line.
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) ||
			r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r) {
			continue
		}
		if n >= 64 {
			break
		}
		b.WriteRune(r)
		n++
	}
	if b.Len() == 0 {
		return "?"
	}
	return b.String()
}

// scrubErrorText removes URL secrets from error text:
// double-quoted spans (Go quotes the server-controlled
// redirect Location and the URL it failed to parse — both
// can carry tokens), the raw seed/redirect URLs, and their
// path, query (whole and per-value), fragment and userinfo
// parts, in case a transport embeds any of them unquoted.
func scrubErrorText(msg string, rawURLs ...string) string {
	var b strings.Builder
	for i := 0; i < len(msg); {
		// Single-quoted and backtick-quoted spans are
		// the same server-controlled echo in another
		// spelling (review 2026-12-26); only a
		// space-free span of token length counts, so
		// ordinary apostrophes stay readable.
		if msg[i] == '\'' || msg[i] == '`' {
			if j := strings.IndexByte(msg[i+1:], msg[i]); j >= 8 &&
				!strings.ContainsAny(msg[i+1:i+1+j], " \t\r\n") {
				b.WriteString("<redacted>")
				i += j + 2
				continue
			}
			b.WriteByte(msg[i])
			i++
			continue
		}
		if msg[i] != '"' {
			b.WriteByte(msg[i])
			i++
			continue
		}
		b.WriteString("<redacted>")
		i++
		for i < len(msg) {
			if msg[i] == '\\' {
				i += 2
				continue
			}
			if msg[i] == '"' {
				i++
				break
			}
			i++
		}
	}
	msg = b.String()
	for _, raw := range rawURLs {
		if raw == "" {
			continue
		}
		msg = strings.ReplaceAll(msg, raw, "<redacted>")
		parsed, perr := url.Parse(raw)
		if perr != nil {
			continue
		}
		// Every spelling of each secret part: decoded,
		// query-escaped (+ for space) and path-escaped
		// (%20) — a transport may embed any of them.
		sensitive := []string{
			parsed.RawQuery, parsed.Fragment, parsed.EscapedFragment(),
			parsed.RawFragment,
			url.QueryEscape(parsed.Fragment), url.PathEscape(parsed.Fragment),
			parsed.EscapedPath(),
		}
		// The raw (as-written) query value spelling,
		// which neither escape function necessarily
		// reproduces (%2B for + with %20 for space).
		for _, pair := range strings.Split(parsed.RawQuery, "&") {
			if _, rawValue, ok := strings.Cut(pair, "="); ok && len(rawValue) >= 8 {
				sensitive = append(sensitive, rawValue)
			}
		}
		if parsed.Path != parsed.EscapedPath() {
			sensitive = append(sensitive, parsed.Path)
		}
		// Individual long path/fragment segments: a
		// reset-token segment (/reset/<token>, or the
		// same inside a hash route) embedded alone in
		// an error must not survive just because the
		// whole path did not appear. Short segments
		// (api, users) stay, so diagnostics keep
		// their ordinary words; the bound matches
		// the query-value bound below.
		segments := strings.Split(parsed.EscapedPath(), "/")
		segments = append(segments,
			strings.FieldsFunc(parsed.EscapedFragment(), func(r rune) bool {
				return r == '/' || r == '&' || r == '=' || r == '?'
			})...)
		for _, segment := range segments {
			if len(segment) < 8 {
				continue
			}
			sensitive = append(sensitive, segment)
			if decoded, derr := url.PathUnescape(segment); derr == nil &&
				decoded != segment {
				sensitive = append(sensitive, decoded,
					url.QueryEscape(decoded), url.PathEscape(decoded))
			}
		}
		if parsed.User != nil {
			sensitive = append(sensitive, parsed.User.String(),
				parsed.User.Username(),
				url.QueryEscape(parsed.User.Username()),
				url.PathEscape(parsed.User.Username()))
			if password, ok := parsed.User.Password(); ok {
				sensitive = append(sensitive, password,
					url.QueryEscape(password), url.PathEscape(password))
			}
		}
		if values, qerr := url.ParseQuery(parsed.RawQuery); qerr == nil {
			for _, vs := range values {
				for _, v := range vs {
					if len(v) >= 8 {
						sensitive = append(sensitive, v,
							url.QueryEscape(v), url.PathEscape(v))
					}
				}
			}
		}
		for _, part := range sensitive {
			if len(part) > 1 {
				msg = strings.ReplaceAll(msg, part, "<redacted>")
			}
		}
	}
	return msg
}

// seedError wraps a per-seed failure for label without
// leaking seed-URL secrets into the error text. A
// *url.Error carries the full seed URL — path segments,
// query and fragment can all hold tokens — so it is
// reduced to operation + host + underlying cause, with
// the cause scrubbed (a malformed redirect Location is
// quoted verbatim into it, token and all). Other errors
// (scope refusals, oversized bodies) keep their chain
// for errors.As/Is, unless scrubbing changed their text.
func seedError(label, seed string, err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		host := ""
		if parsed, perr := url.Parse(urlErr.URL); perr == nil {
			host = parsed.Host
		}
		cause := urlErr.Err.Error()
		if scrubbed := scrubErrorText(cause, seed, urlErr.URL); scrubbed != cause {
			if host != "" {
				return fmt.Errorf("identity '%s': %s %s: %s",
					safeLabel(label), urlErr.Op, host, scrubbed)
			}
			return fmt.Errorf("identity '%s': %s: %s",
				safeLabel(label), urlErr.Op, scrubbed)
		}
		if host != "" {
			return fmt.Errorf("identity '%s': %s %s: %w",
				safeLabel(label), urlErr.Op, host, urlErr.Err)
		}
		return fmt.Errorf("identity '%s': %s: %w",
			safeLabel(label), urlErr.Op, urlErr.Err)
	}
	// A scope refusal names only the refused host —
	// the operator's diagnostic — and carries no seed
	// path/query secret, so its quoted host is not
	// scrubbed like a server-controlled echo.
	var scopeErr *scope.OutOfScopeError
	if errors.As(err, &scopeErr) {
		return fmt.Errorf("identity '%s': %w", safeLabel(label), err)
	}
	msg := err.Error()
	if scrubbed := scrubErrorText(msg, seed); scrubbed != msg {
		return fmt.Errorf("identity '%s': %s", safeLabel(label), scrubbed)
	}
	return fmt.Errorf("identity '%s': %w", safeLabel(label), err)
}

// seedCarrierUnsafe reports whether a seed URL turns the
// plain-GET crawl into a write on a server honouring
// method override or GraphQL-over-HTTP carriers (review
// 2026-12-26): replay gates both shapes, crawl gated
// neither, so a discovered _method=DELETE or
// query=mutation{...} link would execute as the crawling
// identity. The fragment is never sent and is ignored.
// Every occurrence is judged — duplicate carriers refuse,
// as servers disagree on first-vs-last wins. A single
// GraphQL document is judged by the same strict envelope
// gate replay uses.
func seedCarrierUnsafe(seed string) bool {
	// Destructive-action GET seeds (2026-12-27).
	if replay.DestructiveActionShape(seed) || impersonationShape(seed) {
		return true
	}
	// Credential-carrier seeds (review 2026-12-28): a
	// seed URL carrying api_key/auth_token/jsessionid
	// would be visited as every identity, so the seed's
	// credential — not each identity's session — decides
	// whose data returns under each identity's label.
	// Replay already refuses the recorded shape.
	if replay.RecordedCredentialCarrier(seed, "") || purposeCredentialParam(seed) {
		return true
	}
	// Every tunnel spelling replay gates (2026-12-29):
	// method_override/http_method_override/x-*-override
	// and a bare method=<write verb> in query or matrix
	// parameters, not only _method.
	if v := replay.MethodTunnelVerb(seed, ""); v != "" &&
		!replay.NonDestructive(v) {
		return true
	}
	// The GraphQL carrier shape is judged by the shared
	// replay gate (lane W 2026-12-29): crawl's private copy
	// decoded percent-encoding once, so a double-encoded
	// query carrier seed was visited while replay refused
	// the same spelling — one gate, one judgement.
	return replay.GraphQLCarrierUnsafe(seed, "")
}

// writeShapedRedirectTarget reports whether a redirect
// hop target names a write a plain read must not execute:
// destructive-action path, method-override tunnel, or
// GraphQL mutation carrier — the seed gate's write shapes.
// A credential carrier hop is refused too (lane L
// 2026-12-31): the seed gate refuses credential-carrier
// seeds because the URL credential, not the identity
// session, would decide whose data returns under the
// identity's label, and a server-chosen hop is no safer.
func writeShapedRedirectTarget(target string) bool {
	if replay.DestructiveActionShape(target) ||
		impersonationShape(target) ||
		replay.GraphQLCarrierUnsafe(target, "") ||
		replay.RecordedCredentialCarrier(target, "") ||
		purposeCredentialParam(target) {
		return true
	}
	v := replay.MethodTunnelVerb(target, "")
	return v != "" && !replay.NonDestructive(v)
}

// paramNameSegments returns every name a bracket-nested
// or dotted parameter spelling carries
// (user[profile[api_key]], user.api_key): each segment
// names the carrier to nested-parameter parsers exactly
// as the bare spelling does (wave3 lane B; replay judges
// the same segments in its carrier gates).
func paramNameSegments(name string) []string {
	name = strings.TrimSpace(name)
	segs := []string{name}
	base := name
	if i := strings.IndexByte(base, '['); i >= 0 {
		base = base[:i]
	}
	if base != name {
		segs = append(segs, base)
	}
	for rest := name; ; {
		open := strings.IndexByte(rest, '[')
		if open < 0 {
			break
		}
		close := strings.IndexByte(rest[open:], ']')
		if close < 0 {
			break
		}
		if inner := strings.TrimSpace(rest[open+1 : open+close]); inner != "" {
			segs = append(segs, inner)
		}
		rest = rest[open+close+1:]
	}
	for _, part := range strings.Split(base, ".") {
		if part != "" && part != base {
			segs = append(segs, part)
		}
	}
	// Every bracket-boundary part too: in
	// user[profile[api_key]] the first ']' closes the
	// inner bracket, so the pair scan above reads
	// "profile[api_key" whole and never sees api_key.
	for _, part := range strings.FieldsFunc(name, func(r rune) bool {
		return r == '[' || r == ']' || r == '.'
	}) {
		if part != "" {
			segs = append(segs, part)
		}
	}
	return segs
}

// purposeCredentialParam reports whether a URL query or
// matrix parameter names a one-time purpose credential
// (lane L wave 4): ?magic= / ?invite= values authenticate
// or consume as their owner, like ?api_key= does.
func purposeCredentialParam(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	lists := []string{parsed.RawQuery}
	for _, segment := range strings.Split(parsed.EscapedPath(), "/") {
		if i := strings.IndexByte(segment, ';'); i >= 0 {
			lists = append(lists, segment[i+1:])
		}
	}
	for _, list := range lists {
		// Name/value split carrier (lane L wave 17).
		carrierName, hasValue := false, false
		for _, pair := range strings.FieldsFunc(list,
			func(r rune) bool { return r == '&' || r == ';' }) {
			name, value, ok := strings.Cut(pair, "=")
			if !ok || value == "" {
				continue
			}
			for i := 0; i < 3; i++ {
				decoded, err := url.QueryUnescape(value)
				if err != nil || decoded == value {
					break
				}
				value = decoded
			}
			switch strings.ToLower(name) {
			case "name", "key", "field":
				switch strings.ToLower(value) {
				case "api_key", "api-key", "apikey", "token",
					"access_token", "auth_token", "password",
					"secret", "session", "session_id", "auth",
					"authorization", "cookie", "private_key",
					"reset", "magic", "invite", "share":
					carrierName = true
				}
			case "value", "data", "content":
				hasValue = true
			}
		}
		if carrierName && hasValue {
			return true
		}
		for _, pair := range strings.FieldsFunc(list,
			func(r rune) bool { return r == '&' || r == ';' }) {
			name, value, ok := strings.Cut(pair, "=")
			if !ok || value == "" {
				continue
			}
			for i := 0; i < 3; i++ {
				decoded, err := url.QueryUnescape(name)
				if err != nil || decoded == name {
					break
				}
				name = decoded
			}
			// Bracket-nested and dotted spellings:
			// user[api_key], user[profile[api_key]] and
			// user.api_key name the inner carrier
			// (lane L wave 5; deeper nesting and dots
			// wave3 lane B).
			for _, seg := range paramNameSegments(name) {
				switch strings.ToLower(strings.TrimSpace(seg)) {
				case "reset", "magic", "invite", "share",
					"verification", "activate", "redeem",
					"claim", "join",
					"api_key", "api-key", "apikey", "token",
					"access_token", "auth_token", "password",
					"secret", "session", "session_id", "auth",
					"authorization", "cookie", "private_key",
					"code", "ticket", "assertion", "pin":
					return true
				}
			}
		}
	}
	return false
}

// impersonationShape reports whether a URL path names an
// impersonation route (lane L wave 2): switch-user and
// act-as execute as another principal on a plain GET, the
// same write login-as already gates. Ordinary account
// pages carry none of these words.
func impersonationShape(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	// Dispatch parameter spelling: ?action=impersonate,
	// ?op=switch-user (lane L wave 3).
	for _, pair := range strings.FieldsFunc(parsed.RawQuery,
		func(r rune) bool { return r == '&' || r == ';' }) {
		name, value, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		if decoded, err := url.QueryUnescape(name); err == nil {
			name = decoded
		}
		isDispatch := false
		for _, seg := range paramNameSegments(name) {
			switch strings.ToLower(strings.TrimSpace(seg)) {
			case "action", "op", "operation", "cmd", "do",
				"verb", "task", "event", "command", "intent":
				isDispatch = true
			}
		}
		if isDispatch {
			v := strings.ToLower(value)
			for i := 0; i < 3; i++ {
				decoded, err := url.QueryUnescape(v)
				if err != nil || decoded == v {
					break
				}
				v = decoded
			}
			switch v {
			case "impersonate", "impersonation",
				"switch-user", "switch_user", "switchuser",
				"act-as", "act_as", "actas",
				"login-as", "login_as":
				return true
			}
		}
	}
	for _, segment := range strings.Split(parsed.Path, "/") {
		// A matrix-parameter tail (/switch-user;foo=bar)
		// is not part of the route word (wave3 lane B).
		if i := strings.IndexByte(segment, ';'); i >= 0 {
			segment = segment[:i]
		}
		// CamelCase/squashed spellings (lane L wave 10).
		squashed := strings.NewReplacer("-", "", "_", "", ".", "").
			Replace(strings.ToLower(segment))
		switch squashed {
		case "switchuser", "switchaccount", "actas",
			"loginas", "impersonateuser":
			return true
		}
		words := strings.FieldsFunc(strings.ToLower(segment),
			func(r rune) bool { return r == '-' || r == '_' || r == '.' })
		for i, word := range words {
			switch word {
			case "impersonate", "impersonation", "sudo":
				return true
			}
			if i+1 < len(words) {
				switch word + " " + words[i+1] {
				case "switch user", "switch account",
					"act as", "login as", "sign in":
					if word != "sign" || i+2 < len(words) && words[i+2] == "as" {
						return true
					}
				}
			}
		}
	}
	return false
}

// checkSeeds validates every seed's plain-GET carrier
// guard before any traffic (review 2026-12-26): one
// mutation-carrier seed late in the list must not let
// the earlier seeds send first, and the carrier seed
// itself must never send from any worker. Scope stays
// per-seed in the recorder, as before.
func (c *Crawler) checkSeeds(label string, urls []string) error {
	if len(urls) > 10000 {
		// Bounded crawl (wave3 lane B): every seed's
		// exchange is retained, so an unbounded seed
		// list is unbounded retained response bodies
		// (and, in RecordAll, multiplied per identity).
		return seedError(label, "", errors.New(
			"seed list exceeds the 10000 cap: refusing an unbounded crawl"))
	}
	for _, seed := range urls {
		if seedCarrierUnsafe(seed) {
			return seedError(label, seed, errors.New(
				"seed carries a method-override, GraphQL mutation, destructive-action or credential carrier: refusing plain-GET crawl"))
		}
	}
	return nil
}

// Record visits every URL as label's live session and returns the
// recorded exchanges, in visit order. An unknown label or a label
// with no live session is an error, as is any transport or
// scope failure on a seed URL.
//
// A 401 mid-crawl means the session expired: the session is
// refreshed exactly once for that URL and the URL is retried with
// the fresh session. Both the 401 and the retry stay in the
// recording — the log is faithful about what was actually sent.
// A second 401 (the refresh did not fix it) is recorded as-is and
// the crawl moves on to the next URL; a failed refresh aborts the
// crawl for this identity.
func (c *Crawler) Record(label string, urls []string) ([]models.Exchange, error) {
	if err := c.guard(); err != nil {
		return nil, err
	}
	id, ok := c.manager.Identity(label)
	if !ok {
		// The supplied label is untrusted (padding/case
		// lookalikes land here too): never echo it, it
		// could be a pasted secret or carry log-injection
		// newlines. Exact-match lookup fails closed.
		return nil, fmt.Errorf("no live session for identity: log in first")
	}
	if err := c.checkSeeds(label, urls); err != nil {
		return nil, err
	}
	rec := c.newRecorder(id)
	recorded := make([]models.Exchange, 0, len(urls))
	for _, url := range urls {
		ex, err := rec.Request(http.MethodGet, url, nil, "")
		if err != nil {
			return nil, seedError(label, url, err)
		}
		recorded = append(recorded, ex)
		if ex.Status != http.StatusUnauthorized {
			continue
		}
		fresh, err := c.manager.Refresh(label)
		if err != nil {
			return nil, fmt.Errorf("identity '%s': refresh failed: %w", safeLabel(label), err)
		}
		rec = c.newRecorder(fresh)
		retry, err := rec.Request(http.MethodGet, url, nil, "")
		if err != nil {
			return nil, seedError(label, url, err)
		}
		recorded = append(recorded, retry)
	}
	return recorded, nil
}

// parallelSession is the shared live identity for one
// RecordParallel call. Workers snapshot it per seed; a
// 401 refresh replaces it and bumps the generation, so
// seeds started afterwards use the fresh session (as
// sequential Record does) and simultaneous 401s from
// the same generation share exactly one refresh instead
// of each rotating the token past the others' retries.
// It is per-call state, never stored on the Crawler:
// RecordAllParallel runs identities concurrently and
// one identity's fresh session must never serve another.
type parallelSession struct {
	mu        sync.Mutex
	id        models.Identity
	gen       int
	failedGen int
	failedErr error
}

func (ps *parallelSession) snapshot() (models.Identity, int) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.id, ps.gen
}

// refreshFor returns a session fresher than gen: the
// already-refreshed one when another worker beat this
// 401 to it, a cached failure when this generation's
// refresh already failed (no login storm against a
// broken login endpoint), or one new refresh.
func (c *Crawler) refreshFor(label string, ps *parallelSession, gen int) (models.Identity, error) {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	ps.mu.Lock()
	if ps.gen != gen {
		id := ps.id
		ps.mu.Unlock()
		return id, nil
	}
	if ps.failedErr != nil && ps.failedGen == gen {
		err := ps.failedErr
		ps.mu.Unlock()
		return models.Identity{}, err
	}
	ps.mu.Unlock()
	fresh, err := c.manager.Refresh(label)
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if err != nil {
		ps.failedGen, ps.failedErr = gen, err
		return models.Identity{}, err
	}
	ps.id, ps.gen = fresh, gen+1
	ps.failedErr = nil
	return fresh, nil
}

// RecordParallel visits the seed URLs as label's live session
// with up to workers concurrent requests, and returns the recorded
// exchanges in seed order — the same order Record returns, so the
// ownership map sees identical input either way.
//
// Parallelism is the speed requirement made concrete: a crawl is
// mostly network wait, so N workers finish a seed list roughly N
// times faster until the target (or the loopback lab) saturates.
// workers <= 1 is exactly Record, sequential, so the default path
// is unchanged.
//
// Each worker owns its own Recorder bound to the shared live
// identity (parallelSession): the HTTP client is safe for
// concurrent use, and a Recorder's exchange slice is never shared
// between workers. A 401 is handled like Record — refresh once and
// retry — but the refresh is shared across workers, so simultaneous
// expiries cost one login, not one per worker, and every retry
// (and every seed started after the refresh) uses the fresh
// session. A retry's exchange sits directly after its 401 in the
// returned order, as in Record. A transport or scope failure
// aborts the crawl for this identity (nil exchanges, the error),
// matching Record; seeds already in flight finish, seeds not yet
// started are skipped, and the error returned is deterministically
// the lowest failing seed index — scheduling must not decide
// which failure the operator sees.
func (c *Crawler) RecordParallel(label string, urls []string, workers int) ([]models.Exchange, error) {
	if workers <= 1 {
		return c.Record(label, urls)
	}
	if err := c.guard(); err != nil {
		return nil, err
	}
	id, ok := c.manager.Identity(label)
	if !ok {
		return nil, fmt.Errorf("no live session for identity: log in first")
	}
	if err := c.checkSeeds(label, urls); err != nil {
		return nil, err
	}
	// Cap concurrency (review 2026-12-26): workers is
	// caller input, and 500 workers over 500 seeds was
	// 500 simultaneous authenticated requests — a
	// self-DoS against the lab and unbounded goroutine/
	// socket work. 64 already saturates a local target.
	if workers > 64 {
		workers = 64
	}
	if workers > len(urls) {
		workers = len(urls)
	}
	ps := &parallelSession{id: id, failedGen: -1}
	// firstErrIndex is the lowest failing seed index seen
	// so far (MaxInt64 = none). Workers skip a seed only
	// when a lower-index seed has already failed: every
	// seed below the first failure was dispatched before
	// it (jobs are fed in seed order), so those still run
	// and the lowest-index error is exact, not whichever
	// worker happened to finish first.
	var firstErrIndex atomic.Int64
	firstErrIndex.Store(math.MaxInt64)
	type outcome struct {
		index     int
		exchanges []models.Exchange
		err       error
	}
	jobs := make(chan int)
	results := make(chan outcome, len(urls))
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				if int64(index) > firstErrIndex.Load() {
					continue
				}
				exchanges, err := c.recordOne(label, ps, urls[index])
				// Buffered to the full job count: this
				// send can never block.
				results <- outcome{index: index, exchanges: exchanges, err: err}
			}
		}()
	}
	go func() {
		for i := range urls {
			jobs <- i
		}
		close(jobs)
	}()
	go func() {
		wg.Wait()
		close(results)
	}()
	collected := make([][]models.Exchange, len(urls))
	errs := make([]error, len(urls))
	for r := range results {
		if r.err != nil {
			errs[r.index] = r.err
			for {
				cur := firstErrIndex.Load()
				if int64(r.index) >= cur ||
					firstErrIndex.CompareAndSwap(cur, int64(r.index)) {
					break
				}
			}
			continue
		}
		collected[r.index] = r.exchanges
	}
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	ordered := make([]models.Exchange, 0, len(urls)*2)
	for _, exchanges := range collected {
		ordered = append(ordered, exchanges...)
	}
	return ordered, nil
}

// recordOne visits a single seed URL as the shared
// parallel session's current identity and returns the
// recorded exchange(s): one normally, two when a 401
// triggers a refresh and retry. A transport or scope
// failure is an error.
func (c *Crawler) recordOne(label string, ps *parallelSession, url string) ([]models.Exchange, error) {
	id, gen := ps.snapshot()
	rec := c.newRecorder(id)
	ex, err := rec.Request(http.MethodGet, url, nil, "")
	if err != nil {
		return nil, seedError(label, url, err)
	}
	if ex.Status != http.StatusUnauthorized {
		return []models.Exchange{ex}, nil
	}
	fresh, err := c.refreshFor(label, ps, gen)
	if err != nil {
		return nil, fmt.Errorf("identity '%s': refresh failed: %w", safeLabel(label), err)
	}
	rec = c.newRecorder(fresh)
	retry, err := rec.Request(http.MethodGet, url, nil, "")
	if err != nil {
		return nil, seedError(label, url, err)
	}
	return []models.Exchange{ex, retry}, nil
}

// RecordAllParallel is RecordAll with the per-identity crawl
// parallelised: each identity still runs on its own goroutine, and
// within an identity up to workers requests run concurrently (see
// RecordParallel). workers <= 1 is exactly RecordAll.
func (c *Crawler) RecordAllParallel(urls []string, workers int) (map[string][]models.Exchange, error) {
	if workers <= 1 {
		return c.RecordAll(urls)
	}
	return c.recordAll(func(label string) ([]models.Exchange, error) {
		return c.RecordParallel(label, urls, workers)
	})
}

// RecordAll visits every URL as every logged-in identity and
// returns the exchanges per label. Identities run concurrently —
// one goroutine each, since their sessions and recorders are fully
// separate (speed is an official requirement since the 2026-12-05
// scope expansion); the requests within one identity stay
// sequential, because the recording order matters. The first
// failure in label order is returned; identities recorded before
// the failure stay in the returned map. No registered identities
// is an error, not a vacuous success: an empty recording must
// never be mistaken for a complete one.
func (c *Crawler) RecordAll(urls []string) (map[string][]models.Exchange, error) {
	return c.recordAll(func(label string) ([]models.Exchange, error) {
		return c.Record(label, urls)
	})
}

func (c *Crawler) recordAll(perIdentity func(string) ([]models.Exchange, error)) (map[string][]models.Exchange, error) {
	if err := c.guard(); err != nil {
		return map[string][]models.Exchange{}, err
	}
	labels := c.manager.Labels()
	if len(labels) > 256 {
		// One goroutine per identity: bound the fan-out
		// like the identities loader bounds the matrix
		// (wave3 lane B).
		return map[string][]models.Exchange{},
			fmt.Errorf("too many identities registered (%d, over the 256 cap)", len(labels))
	}
	if len(labels) == 0 {
		return map[string][]models.Exchange{},
			fmt.Errorf("no identities registered: log in first")
	}
	type result struct {
		label     string
		exchanges []models.Exchange
		err       error
	}
	done := make(chan result, len(labels))
	for _, label := range labels {
		go func(label string) {
			exchanges, err := perIdentity(label)
			done <- result{label: label, exchanges: exchanges, err: err}
		}(label)
	}
	recorded := make(map[string][]models.Exchange, len(labels))
	errs := make(map[string]error, len(labels))
	for range labels {
		r := <-done
		if r.err != nil {
			errs[r.label] = r.err
			continue
		}
		recorded[r.label] = r.exchanges
	}
	for _, label := range labels {
		if err, ok := errs[label]; ok {
			return recorded, err
		}
	}
	return recorded, nil
}
