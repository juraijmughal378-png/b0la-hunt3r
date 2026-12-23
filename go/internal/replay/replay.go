// Package replay is the Week 3 cross-identity replay
// engine: it takes a request recorded as identity A and
// replays it as identity B, so the oracle can judge
// whether B received A's private data.
//
// Safety defaults (non-negotiable, see DESIGN.md):
//   - scope allowlist checked before any traffic
//     (default: localhost labs only);
//   - non-destructive methods only (GET/HEAD/OPTIONS)
//     unless the operator explicitly opts into
//     state-changing replay;
//   - redirects are captured, never followed — a redirect
//     out of scope can never be chased;
//   - rate limiting between replays;
//   - auth swap is total: recorded exchanges carry no
//     usable auth (the recorder never exports it), and
//     replay applies the replaying identity's headers and
//     cookies fresh, stripping any auth-shaped header a
//     recording might somehow carry;
//   - capture is redacted: the returned Exchange stores
//     no auth values, and the Trace masks auth material
//     and canary markers (hash only).
package replay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/readbody"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// DefaultMinInterval is the default minimum spacing
// between replays from one engine.
const DefaultMinInterval = 250 * time.Millisecond

// MaxResponseBytes caps a captured response body so a
// hostile or broken lab endpoint cannot exhaust memory.
const MaxResponseBytes = 4 << 20

// ErrMethodNotAllowed is returned when a replay's method
// is state-changing and the engine was not opted in.
var ErrMethodNotAllowed = errors.New("method not allowed for replay")

// ErrSameIdentity is returned when owner and replaying
// identity are the same: that proves nothing.
var ErrSameIdentity = errors.New("replaying identity must differ from the recorded identity")

// Options configures an Engine. The zero value is the
// safe default: localhost scope, non-destructive methods
// only, rate-limited, redirects not followed.
type Options struct {
	Scope *scope.Scope
	// AllowStateChanging opts into POST/PUT/PATCH/DELETE
	// replays. Off by default; enabling it is an explicit
	// operator decision (DESIGN.md verb-first note).
	AllowStateChanging bool
	// MinInterval is the minimum spacing between replays.
	// Zero means DefaultMinInterval; negative disables.
	MinInterval time.Duration
	// Client overrides the HTTP client (tests). Redirect
	// policy is always overridden to not-follow, the jar
	// is dropped, and traffic always goes direct: a
	// supplied *http.Transport is cloned with its Proxy
	// cleared and a nil Transport becomes a direct one,
	// never the environment-proxy default (wave 14A).
	Client *http.Client
	// Now/Sleep are injectable for deterministic tests.
	// The engine is safe for concurrent use, so injected
	// Now/Sleep must be too (they are called from every
	// replay goroutine, outside the throttle lock). The
	// Scope allowlist is snapshotted at construction, so
	// later mutation of the caller's map can neither
	// widen the engine nor race its checks (wave 14A).
	Now   func() time.Time
	Sleep func(time.Duration)
}

// Engine replays recorded requests across identities.
// Safe for concurrent use; rate limiting is global to
// the engine.
type Engine struct {
	scope       *scope.Scope
	allowWrites bool
	minInterval time.Duration
	client      *http.Client
	now         func() time.Time
	sleep       func(time.Duration)
	customSleep bool

	mu       sync.Mutex
	lastSent time.Time
	hasSent  bool
	reserved bool
	freshSeq atomic.Uint64
}

// NewEngine builds an Engine from opts.
func NewEngine(opts Options) *Engine {
	e := &Engine{
		// Snapshot the allowlist: the engine owns its
		// copy, so widening the caller's Scope after
		// construction cannot widen a live engine
		// (wave 14A).
		scope:       opts.Scope.Clone(),
		allowWrites: opts.AllowStateChanging,
		minInterval: opts.MinInterval,
		now:         opts.Now,
		sleep:       opts.Sleep,
		customSleep: opts.Sleep != nil,
	}
	if e.scope == nil {
		e.scope = scope.DefaultScope()
	}
	if e.minInterval == 0 {
		e.minInterval = DefaultMinInterval
	}
	if e.now == nil {
		e.now = time.Now
	}
	if e.sleep == nil {
		e.sleep = time.Sleep
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Transport: &http.Transport{Proxy: nil}}
	}
	clone := *client
	// A caller jar could carry the owner's cookies into
	// B's replay (and store B's response cookies); the
	// auth swap must be total, so the engine never jars.
	clone.Jar = nil
	if clone.Timeout <= 0 {
		// A hung lab target must not hang the audit:
		// transport failure is an honest inconclusive,
		// an infinite wait is not.
		clone.Timeout = 30 * time.Second
	}
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	// Direct traffic only (wave 14A): a nil Transport
	// would fall back to http.DefaultTransport and its
	// environment proxy, routing B's auth through a
	// proxy outside the allowlist; a supplied
	// *http.Transport is cloned so a preset Proxy is
	// dropped and later caller mutation (proxy, TLS,
	// dialer) cannot rewire a live engine. The crawl
	// package already owns its transport this way.
	switch transport := clone.Transport.(type) {
	case nil:
		clone.Transport = &http.Transport{Proxy: nil}
	case *http.Transport:
		direct := transport.Clone()
		direct.Proxy = nil
		clone.Transport = direct
	}
	// Send-time allowlist guard: whatever path a
	// request takes to the wire, its URL is re-checked
	// against the snapshot scope at the transport seam.
	clone.Transport = &scopeGuardTransport{scope: e.scope, next: clone.Transport}
	e.client = &clone
	return e
}

// scopeGuardTransport re-checks every request URL
// against the engine's allowlist snapshot immediately
// before it goes on the wire (wave 14A). The replay
// path already checks before building the request and
// redirects are never followed; this is the last word
// if a request URL is ever rewritten or a redirect
// hop ever reaches the transport. Errors name no URL,
// so a credential query cannot leak through them.
type scopeGuardTransport struct {
	scope *scope.Scope
	next  http.RoundTripper
}

func (g *scopeGuardTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("replay: request has no URL")
	}
	// Only an absolute http/https URL may go on the
	// wire: the scope guard's bare-host form is an
	// operator-typing convenience, not a sendable
	// target, and other schemes are never testable.
	switch strings.ToLower(req.URL.Scheme) {
	case "http", "https":
	default:
		return nil, &scope.OutOfScopeError{Host: strings.ToLower(req.URL.Hostname())}
	}
	if _, err := g.scope.Check(req.URL.String()); err != nil {
		return nil, err
	}
	// A Host override would route the in-scope
	// connection to a different vhost than the one
	// allowlist-checked; replay never sets one.
	if req.Host != "" && !strings.EqualFold(req.Host, req.URL.Host) {
		return nil, &scope.OutOfScopeError{Host: strings.ToLower(req.Host)}
	}
	return g.next.RoundTrip(req)
}

// CloseIdleConnections forwards to the wrapped
// transport so http.Client.CloseIdleConnections keeps
// working through the guard.
func (g *scopeGuardTransport) CloseIdleConnections() {
	if closer, ok := g.next.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// NonDestructive reports whether method is safe to replay
// by default.
func NonDestructive(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions, "QUERY":
		// QUERY (WSTG APIT-02) is safe/idempotent by
		// specification and carries its object request
		// in the body; _method tunnels and override
		// headers are still gated below.
		return true
	}
	return false
}

// stateChangingVerb reports whether method is one of
// the four known write verbs the AllowStateChanging
// opt-in covers.
func stateChangingVerb(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// methodTunnelVerb returns a state-changing verb named by
// any _method override parameter in the recorded URL query
// or form body, or the first safe verb, or "" when there is
// none. Every occurrence is judged: frameworks disagree on
// first-vs-last duplicate wins and on query-vs-body
// precedence, so a safe first spelling must not hide a
// later write. ';' separates pairs on some servers, and
// the parameter name is case-insensitive.
func methodTunnelVerb(rawURL, body string) string {
	var verbs []string
	// Matrix parameters in the path (/x;_method=DELETE)
	// are the same tunnel as the query spelling on
	// frameworks that parse them (wave 9A).
	path := rawURL
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	for _, seg := range strings.Split(path, "/") {
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			verbs = append(verbs, tunnelVerbsIn(seg[i+1:])...)
		}
	}
	if i := strings.IndexByte(rawURL, '?'); i >= 0 {
		q := rawURL[i+1:]
		if j := strings.IndexByte(q, '#'); j >= 0 {
			q = q[:j]
		}
		verbs = append(verbs, tunnelVerbsIn(q)...)
	}
	verbs = append(verbs, tunnelVerbsIn(body)...)
	// JSON bodies carry the override as a field on
	// frameworks that read it from parsed input.
	for _, m := range jsonMethodOverrideRe.FindAllStringSubmatch(body, -1) {
		if v := strings.ToUpper(strings.TrimSpace(m[1])); v != "" {
			verbs = append(verbs, v)
		}
	}
	for _, v := range verbs {
		if !NonDestructive(v) {
			return v
		}
	}
	if len(verbs) > 0 {
		return verbs[0]
	}
	return ""
}

var jsonMethodOverrideRe = regexp.MustCompile(`(?i)["']_method["']\s*:\s*["']([^"']+)["']`)

func tunnelVerbsIn(pairs string) []string {
	var out []string
	for _, pair := range strings.FieldsFunc(pairs, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, _ := strings.Cut(pair, "=")
		if un, err := url.QueryUnescape(name); err == nil {
			name = un
		}
		name = strings.TrimSpace(name)
		// Bracketed spellings (_method[], _method[verb])
		// name the same override parameter (wave 9A).
		if i := strings.IndexByte(name, '['); i >= 0 {
			name = name[:i]
		}
		if !strings.EqualFold(name, "_method") {
			continue
		}
		if un, err := url.QueryUnescape(value); err == nil {
			value = un
		}
		if v := strings.ToUpper(strings.TrimSpace(value)); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// Result is one replay: the captured exchange (labelled
// with the replaying identity), who owned the original
// request, and a redacted trace safe for logs/evidence.
type Result struct {
	OwnerLabel    string
	AccessedAs    string
	Exchange      models.Exchange
	Trace         Trace
	TransportErr  string // non-empty when no response was received
	DurationNanos int64
}

// Trace is the redacted, log-safe record of a replay:
// auth values are masked, canary markers appear only as
// hashes.
type Trace struct {
	Method          string
	URL             string
	Status          int
	RequestHeaders  map[string]string // values masked for auth-shaped names
	ResponseHeaders map[string]string
	RequestBody     string // canary markers masked to hashes
	ResponseBody    string
}

// Replay replays recorded (identity A's request) as
// identity B and captures the outcome. It refuses —
// before any traffic — when B is A, the URL is out of
// scope, or the method is state-changing without opt-in.
// AllowsWrites reports whether the engine was opted
// into state-changing replay. Orchestration layers must
// check this before planning any write test.
func (e *Engine) AllowsWrites() bool { return e.allowWrites }

// CheckScope reports whether url is inside the engine's
// scope allowlist, without sending any traffic.
// Orchestration layers that plan several legs (action,
// verify read-back, restore) must pre-check every leg
// URL so an out-of-scope later leg is refused before
// the first leg's traffic, not discovered after it.
func (e *Engine) CheckScope(url string) error {
	_, err := e.scope.Check(url)
	return err
}

// ReplayFresh replays with cache-defeating conditions: a
// unique cache-buster query parameter and no-cache
// headers, so a shared cache cannot serve identity A's
// representation to identity B. Comparing Replay vs
// ReplayFresh separates cache leaks from missing
// ownership checks (oracle.ClassifyCache).
func (e *Engine) ReplayFresh(ctx context.Context, recorded models.Exchange, as models.Identity) (Result, error) {
	fresh := recorded
	// The buster belongs in the query the server sees:
	// insert it before any fragment (appended after '#'
	// it would never be sent).
	base, fragment := fresh.URL, ""
	if i := strings.IndexByte(base, '#'); i >= 0 {
		base, fragment = base[:i], base[i:]
	}
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
		if strings.HasSuffix(base, "?") || strings.HasSuffix(base, "&") {
			sep = ""
		}
	}
	buster := fmt.Sprintf("%d-%d", e.now().UnixNano(), e.freshSeq.Add(1))
	if replaced, ok := replaceCacheBuster(base, buster); ok {
		// A stale buster already present would win on
		// first-value servers; replace it in place.
		fresh.URL = replaced + fragment
	} else {
		fresh.URL = base + sep + "b0la_cache_buster=" + buster + fragment
	}
	return e.replay(ctx, fresh, as, map[string]string{
		"Cache-Control": "no-cache, no-store",
		"Pragma":        "no-cache",
	})
}

// replaceCacheBuster rewrites every existing
// b0la_cache_buster parameter in base to the fresh
// buster, in every spelling a server might read first:
// any case, percent-encoded underscores, array form
// (b0la_cache_buster[]=stale) and the bare flag form
// with no value (lane V). A ';'-separated (matrix/query)
// stale buster is replaced like the '&' spelling
// (wave 9A).
func replaceCacheBuster(base, buster string) (string, bool) {
	names := []string{
		"b0la_cache_buster", "b0la%5fcache_buster",
		"b0la_cache%5fbuster", "b0la%5fcache%5fbuster",
	}
	found := false
	for search := 0; search < len(base); {
		lower := strings.ToLower(base[search:])
		i, nameLen := -1, 0
		for _, name := range names {
			if j := strings.Index(lower, name); j >= 0 && (i < 0 || j < i) {
				i, nameLen = j, len(name)
			}
		}
		if i < 0 {
			break
		}
		i += search
		if i == 0 || (base[i-1] != '?' && base[i-1] != '&' && base[i-1] != ';') {
			search = i + nameLen
			continue
		}
		end := i + nameLen
		// Array spelling: b0la_cache_buster[...]...
		if end < len(base) && base[end] == '[' {
			if close := strings.IndexByte(base[end:], ']'); close >= 0 {
				end += close + 1
			}
		}
		if end < len(base) && base[end] == '=' {
			end++
			for end < len(base) && base[end] != '&' && base[end] != ';' {
				end++
			}
		} else if end < len(base) && base[end] != '&' && base[end] != ';' {
			// A longer parameter name that merely starts
			// with the buster name is not a buster.
			search = i + nameLen
			continue
		}
		replacement := "b0la_cache_buster=" + buster
		base = base[:i] + replacement + base[end:]
		found = true
		search = i + len(replacement)
	}
	return base, found
}

func (e *Engine) Replay(ctx context.Context, recorded models.Exchange, as models.Identity) (Result, error) {
	return e.replay(ctx, recorded, as, nil)
}

func (e *Engine) replay(ctx context.Context, recorded models.Exchange, as models.Identity, extraHeaders map[string]string) (Result, error) {
	// Padding must not split one identity into two: a
	// replay as " alice " of alice's own recording
	// proves nothing and is refused like the exact
	// spelling.
	as.Label = normalizeLabel(as.Label)
	recorded.IdentityLabel = normalizeLabel(recorded.IdentityLabel)
	if as.Label == "" {
		return Result{}, errors.New("replaying identity label is required")
	}
	if recorded.IdentityLabel != "" && strings.EqualFold(recorded.IdentityLabel, as.Label) {
		return Result{}, fmt.Errorf("%w: %q", ErrSameIdentity, as.Label)
	}
	if err := validateIdentityMaterial(as); err != nil {
		return Result{}, err
	}
	method := strings.ToUpper(strings.TrimSpace(recorded.Method))
	if method == "" {
		method = http.MethodGet
	}
	if !NonDestructive(method) && (!stateChangingVerb(method) || !e.allowWrites) {
		// Unknown verbs (TRACE, CONNECT, PURGE, custom)
		// stay refused even under the write opt-in: the
		// opt-in covers the four known write verbs only.
		return Result{}, fmt.Errorf("%w: %s (opt in with AllowStateChanging)", ErrMethodNotAllowed, method)
	}
	// A safe outer verb carrying _method=<write>
	// (query or form body) is a write on servers
	// honouring method override; gate it like one.
	// Unknown tunnelled verbs stay refused even under
	// the write opt-in, like unknown outer verbs.
	if v := methodTunnelVerb(recorded.URL, recorded.RequestBody); v != "" && !NonDestructive(v) &&
		(!stateChangingVerb(v) || !e.allowWrites) {
		return Result{}, fmt.Errorf("%w: %s tunnelled via _method (opt in with AllowStateChanging)", ErrMethodNotAllowed, v)
	}
	// Read-body gate at the engine (2026-12-21 reviewer):
	// QUERY/GET/HEAD are non-destructive verbs, but their
	// BODY can carry a GraphQL mutation or a tunnelled
	// write. Without the write opt-in, a read leg may
	// carry only a safe read body (empty, single GraphQL
	// query, or QUERY mutation-free JSON filter) — for
	// every caller, not just matrix/stateverify.
	if !e.allowWrites && NonDestructive(method) &&
		strings.TrimSpace(recorded.RequestBody) != "" &&
		(method == "QUERY" || readbody.IsGraphQLShaped(recorded.RequestBody)) &&
		!readbody.IsSafeReadBody(method, recorded.RequestBody) {
		return Result{}, fmt.Errorf("%w: %s read leg carries a mutation-shaped body (opt in with AllowStateChanging)", ErrMethodNotAllowed, method)
	}
	// A method-override header smuggled in the identity
	// material would turn a safe replay into a write
	// without the opt-in; and even under the opt-in, an
	// override naming an unknown verb (TRACE, PURGE, ...)
	// stays refused, exactly like an unknown outer or
	// tunnelled verb — the opt-in covers the four known
	// write verbs only (wave 2B).
	for name, value := range as.AuthHeaders {
		if !methodOverrideHeader(name) {
			continue
		}
		if !e.allowWrites {
			return Result{}, fmt.Errorf("%w: %s header in identity material (opt in with AllowStateChanging)", ErrMethodNotAllowed, name)
		}
		if v := strings.ToUpper(strings.TrimSpace(value)); v != "" &&
			!NonDestructive(v) && !stateChangingVerb(v) {
			return Result{}, fmt.Errorf("%w: %s tunnelled via %s header", ErrMethodNotAllowed, v, name)
		}
	}
	if _, err := e.scope.Check(recorded.URL); err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	var body io.Reader
	if recorded.RequestBody != "" {
		body = strings.NewReader(recorded.RequestBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, recorded.URL, body)
	if err != nil {
		return Result{}, err
	}
	// Auth swap: only B's material goes on the wire. Any
	// recorded header records are presence-only (values
	// were never exported), so nothing of A's can leak
	// into the replay; allowlisted non-auth values such
	// as Content-Type are carried over.
	for _, h := range recorded.RequestHeaders {
		if h.Present && h.Value != "" && !authShaped(h.Name) && !replayUnsafeHeader(h.Name) &&
			validHeaderName(h.Name) && validHeaderValue(h.Value) {
			req.Header.Set(h.Name, h.Value)
		}
	}
	for name, value := range as.AuthHeaders {
		req.Header.Set(name, value)
	}
	for _, name := range sortedKeys(extraHeaders) {
		req.Header.Set(name, extraHeaders[name])
	}
	for _, name := range sortedKeys(as.Cookies) {
		req.AddCookie(&http.Cookie{Name: name, Value: as.Cookies[name]})
	}

	if err := e.throttle(ctx); err != nil {
		return Result{}, err
	}
	start := e.now()
	resp, err := e.client.Do(req)
	dur := e.now().Sub(start).Nanoseconds()
	if dur < 0 {
		dur = 0 // clock stepped backwards mid-replay
	}
	res := Result{OwnerLabel: recorded.IdentityLabel, AccessedAs: as.Label, DurationNanos: dur}
	if err != nil {
		res.TransportErr = scrubErr(err, recorded.URL)
		res.Exchange = models.Exchange{
			IdentityLabel: as.Label, Method: method, URL: recorded.URL,
			RequestBody: recorded.RequestBody,
		}
		res.Trace = traceOf(req, 0, nil, recorded.RequestBody, "", as)
		return res, nil
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		res.TransportErr = scrubErr(err, recorded.URL)
	} else if len(respBody) > MaxResponseBytes {
		// A silently truncated body could be judged as
		// a complete representation. Report it as a
		// transport error (oracle: inconclusive) and
		// keep only the capped prefix for context.
		respBody = respBody[:MaxResponseBytes]
		res.TransportErr = fmt.Sprintf("response body exceeds %d bytes; refusing to judge a truncated capture", MaxResponseBytes)
	}
	res.Exchange = models.Exchange{
		IdentityLabel:   as.Label,
		Method:          method,
		URL:             recorded.URL,
		Status:          resp.StatusCode,
		RequestBody:     recorded.RequestBody,
		ResponseBody:    string(respBody),
		ResponseHeaders: allowlistedResponseHeaders(resp.Header),
	}
	res.Trace = traceOf(req, resp.StatusCode, resp.Header, recorded.RequestBody, string(respBody), as)
	return res, nil
}

// throttle enforces the minimum interval between sends.
// Concurrent callers each reserve their own slot, so a
// queue of replays spaces out instead of collapsing
// onto one slot; cancelling ctx abandons the wait
// (an injected Sleep cannot be interrupted, so with one
// the cancellation is honoured when it returns).
func (e *Engine) throttle(ctx context.Context) error {
	if e.minInterval < 0 {
		return ctx.Err()
	}
	e.mu.Lock()
	now := e.now()
	if !e.hasSent {
		e.hasSent = true
		e.lastSent = now
		e.mu.Unlock()
		return ctx.Err()
	}
	wait := e.minInterval - now.Sub(e.lastSent)
	if wait <= 0 {
		e.lastSent = now
		e.reserved = false
		e.mu.Unlock()
		return ctx.Err()
	}
	var slot time.Time
	if e.reserved {
		// Queue behind the previously reserved slot.
		slot = e.lastSent.Add(e.minInterval)
		wait = slot.Sub(now)
	} else {
		if wait > e.minInterval {
			// The clock stepped backwards past lastSent;
			// a full interval is the most spacing owed.
			wait = e.minInterval
		}
		slot = now.Add(wait)
	}
	e.lastSent = slot
	e.reserved = true
	e.mu.Unlock()
	if e.customSleep {
		e.sleep(wait)
		return ctx.Err()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// authShaped reports whether a header name carries auth
// material and must never be carried over from a
// recording or shown unmasked in a trace. Matching is
// by whole name segment (split on '-'/'_') so
// X-Credential, X-Signature and X-Api_Key count while
// ordinary names stay carryable.
// nameWords splits a header/parameter name into words on
// separators, digit runs and camelCase transitions,
// lower-cased, so AuthToken, sessionId, Session2Id and
// cookie2 judge like auth-token / session-id / cookie.
// Cyrillic/Greek lookalikes fold to their Latin twins so
// a homoglyph spelling cannot slip past the word lists.
func nameWords(name string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, string(cur))
			cur = nil
		}
	}
	prevLower := false
	for _, r := range name {
		if folded, ok := confusableFold[r]; ok {
			r = folded
		}
		switch {
		case r >= 'A' && r <= 'Z':
			if prevLower {
				flush()
			}
			cur = append(cur, r-'A'+'a')
			prevLower = false
		case r >= 'a' && r <= 'z':
			cur = append(cur, r)
			prevLower = true
		default:
			flush()
			prevLower = false
		}
	}
	flush()
	return words
}

var confusableFold = map[rune]rune{
	'а': 'a', 'А': 'A', 'е': 'e', 'Е': 'E', 'о': 'o', 'О': 'O',
	'р': 'p', 'Р': 'P', 'с': 'c', 'С': 'C', 'у': 'y', 'х': 'x',
	'Х': 'X', 'і': 'i', 'І': 'I', 'ј': 'j', 'ѕ': 's', 'һ': 'h',
	'α': 'a', 'ο': 'o', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v',
	'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
}

func authShaped(name string) bool {
	if normalizedHeaderName(name) == "x-access" {
		// A custom access credential under a bare name
		// (lane V); "access" alone is not a word above
		// so Access-Control-* headers stay carryable.
		return true
	}
	words := nameWords(name)
	for _, w := range words {
		switch w {
		case "authorization", "cookie", "token", "secret",
			"session", "auth", "credential", "credentials",
			"signature", "password", "passwd", "bearer",
			"jwt", "otp", "apikey", "private", "key",
			"csrf", "xsrf", "pwd", "passphrase", "authenticate",
			"authentication", "authorisation", "oauth", "oidc",
			"openid", "saml", "assertion", "hmac", "sid", "sig",
			"sess", "sessid", "pass", "digest", "totp", "mfa",
			"code", "passcode", "authcode",
			// Proxy-asserted identity spellings (GCP IAP /
			// Cloudflare Access authenticated-user, Azure
			// EasyAuth client-principal) and DPoP proofs
			// (lane V).
			"authenticated", "principal", "dpop", "identity":
			return true
		}
	}
	return fusedAuthName(strings.Join(words, ""))
}

// fusedAuthName catches fused spellings (CSRFToken,
// APIToken, Secretkey) that word-splitting cannot
// separate; over-stripping a "Tokenize" header is the
// safe direction.
func fusedAuthName(joined string) bool {
	for _, frag := range []string{"apikey", "token", "sessionid",
		"authkey", "secretkey", "privatekey", "sessionkey",
		"accesskey", "authentication", "authorisation",
		"sessid", "oauth", "saml", "authcode", "hmac",
		"passcode", "verificationcode", "resetcode", "magiclink"} {
		if strings.Contains(joined, frag) {
			return true
		}
	}
	return false
}

// sensitiveParam reports whether a query/matrix
// parameter name names credential material.
func sensitiveParam(name string) bool {
	for _, w := range nameWords(name) {
		switch w {
		case "token", "auth", "password", "passwd", "secret",
			"session", "cookie", "credential", "credentials",
			"signature", "sig", "jwt", "bearer", "otp",
			"apikey", "key", "private", "sid", "pwd",
			"csrf", "xsrf", "code", "passphrase", "authentication",
			"authorisation", "oauth", "oidc", "openid", "saml",
			"assertion", "hmac", "pass", "digest", "totp", "mfa",
			"passcode", "authcode", "refresh", "access",
			"authenticated", "principal", "dpop":
			return true
		}
	}
	joined := strings.Join(nameWords(name), "")
	return fusedAuthName(joined) ||
		strings.Contains(joined, "sessid") ||
		strings.Contains(joined, "clientsecret")
}

// scrubTraceURL makes a recorded URL safe for the trace:
// canary markers hashed, userinfo and the fragment
// dropped, credential-shaped query/matrix values
// redacted. The object reference stays readable.
func scrubTraceURL(raw string) string {
	raw = MaskCanaries(raw)
	u, err := url.Parse(raw)
	if err != nil {
		// An unparseable URL still must not keep its
		// userinfo or credential query (wave 2B).
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			raw = raw[:i]
		}
		raw = scrubURLPathPairs(raw)
		return headerUserinfoRe.ReplaceAllString(raw, "${1}REDACTED@")
	}
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	// Query pairs are scrubbed in their raw spelling
	// (wave 9A): url.Parse puts an encoded-separator pair
	// (token%3dSECRET) wholly in the query key, where
	// redacting the value would leave the secret in the
	// name, and a double-encoded name (tok%2565n=…) is
	// not recognised after one decode. Benign pairs stay
	// verbatim.
	u.RawQuery = scrubURLPairs(u.RawQuery)
	// Path segments carry the same pairs as matrix
	// parameters (;token=…), ampersand parameters
	// stranded in the path (x&token=…) and bare credential
	// segments (token=…/x); all are scrubbed, not only
	// the matrix spelling.
	u.Path = scrubURLPathPairs(u.Path)
	u.RawPath = ""
	if u.Opaque != "" {
		u.Opaque = scrubURLPathPairs(u.Opaque)
	}
	// URL parsing decodes percent-encoded spellings
	// (%2d -> '-'), which can reconstitute a marker the
	// first mask could not see in encoded form; mask the
	// rebuilt string again (wave 2B).
	return MaskCanaries(u.String())
}

// splitURLPair splits a name=value pair at its first
// separator, which may itself be percent-encoded once or
// twice (token%3d…, token%253d…) or a colon
// (token:…). It returns the name, the separator spelling
// and the value.
func splitURLPair(pair string) (name, sep, value string, ok bool) {
	lower := strings.ToLower(pair)
	best, bestSep := -1, ""
	for _, cand := range []string{"=", "%3d", "%253d", ":"} {
		if i := strings.Index(lower, cand); i >= 0 &&
			(best < 0 || i < best || (i == best && len(cand) > len(bestSep))) {
			best, bestSep = i, cand
		}
	}
	if best < 0 {
		return pair, "", "", false
	}
	return pair[:best], pair[best : best+len(bestSep)], pair[best+len(bestSep):], true
}

// sensitiveURLName reports whether a pair name names
// credential material after peeling bounded percent-
// encoding layers off it (tok%2565n is "token" to a
// double-decoding reader).
func sensitiveURLName(name string) bool {
	for i := 0; i < 3; i++ {
		if sensitiveParam(name) {
			return true
		}
		un, err := url.QueryUnescape(name)
		if err != nil || un == name {
			return false
		}
		name = un
	}
	return sensitiveParam(name)
}

// scrubURLPair redacts one pair's value when its name is
// credential-shaped; a benign pair keeps its spelling,
// with any credential pair nested in its value
// (next=/y?token=…, next=%2Fy%3Ftoken%3D…) redacted.
func scrubURLPair(pair string) string {
	name, sep, value, ok := splitURLPair(pair)
	if !ok {
		return pair
	}
	if sensitiveURLName(name) {
		return name + sep + "REDACTED"
	}
	return name + sep + scrubNestedURLValue(value)
}

// scrubNestedURLValue redacts credential pairs nested
// inside a benign pair's value, peeling bounded percent-
// encoding layers to see them. A value with no nested
// credential pair is returned verbatim.
func scrubNestedURLValue(value string) string {
	layer := value
	for i := 0; i < 3; i++ {
		if scrubbed, changed := scrubNestedLayer(layer); changed {
			return scrubbed
		}
		un, err := url.QueryUnescape(layer)
		if err != nil || un == layer {
			return value
		}
		layer = un
	}
	return value
}

func scrubNestedLayer(layer string) (string, bool) {
	parts := splitKeeping(layer, "&;?#")
	changed := false
	for i, part := range parts {
		if i%2 == 1 {
			continue // separator
		}
		if scrubbed := scrubURLPairShallow(part); scrubbed != part {
			parts[i] = scrubbed
			changed = true
		}
	}
	return strings.Join(parts, ""), changed
}

// scrubURLPairShallow is scrubURLPair without the nested
// recursion, for one layer of a nested value.
func scrubURLPairShallow(pair string) string {
	name, sep, _, ok := splitURLPair(pair)
	if !ok || !sensitiveURLName(name) {
		return pair
	}
	return name + sep + "REDACTED"
}

// splitKeeping splits s on any byte in seps, keeping the
// separators as their own elements (odd indices).
func splitKeeping(s, seps string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(seps, s[i]) >= 0 {
			parts = append(parts, s[start:i], s[i:i+1])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// scrubURLPairs scrubs every &- or ;-separated pair in a
// raw query string, preserving separators and benign
// pair spellings.
func scrubURLPairs(rawQuery string) string {
	parts := splitKeeping(rawQuery, "&;")
	for i, part := range parts {
		if i%2 == 0 {
			parts[i] = scrubURLPair(part)
		}
	}
	return strings.Join(parts, "")
}

// scrubURLPathPairs scrubs credential pairs carried in
// path segments: matrix (;token=…), ampersand
// (x&token=…) and bare (token=…/x) spellings.
func scrubURLPathPairs(path string) string {
	segs := strings.Split(path, "/")
	for i, seg := range segs {
		parts := splitKeeping(seg, ";&")
		for j, part := range parts {
			if j%2 == 0 {
				parts[j] = scrubURLPair(part)
			}
		}
		segs[i] = strings.Join(parts, "")
	}
	return strings.Join(segs, "/")
}

var errURLRe = regexp.MustCompile(`(?i)https?://[^\s"']+`)

// scrubErr renders a transport error without the raw
// recorded URL (which may carry credential query values).
func scrubErr(err error, recordedURL string) string {
	msg := strings.ReplaceAll(err.Error(), recordedURL, scrubTraceURL(recordedURL))
	if i := strings.IndexByte(recordedURL, '#'); i >= 0 {
		// The transport error carries the URL without
		// its fragment, so the exact-match replace
		// above can miss.
		msg = strings.ReplaceAll(msg, recordedURL[:i], scrubTraceURL(recordedURL))
	}
	// The transport also normalises the URL it echoes
	// (scheme/host case, percent-encoding), so scrub every
	// URL-shaped substring on its own terms, then any
	// credential pair left standing (wave 2B).
	msg = errURLRe.ReplaceAllStringFunc(msg, scrubTraceURL)
	return maskBodySecrets(scrubHeaderValueSecrets(MaskCanaries(msg)))
}

// allowlistedResponseHeaders captures only the response
// headers the oracle needs (ETag for state snapshots,
// content type / last-modified for context). Everything
// else — above all Set-Cookie — stays presence-only in
// the trace and never enters the exchange.
func allowlistedResponseHeaders(h http.Header) []models.HeaderRecord {
	var out []models.HeaderRecord
	for _, name := range []string{"ETag", "Last-Modified", "Content-Type"} {
		if v := h.Get(name); v != "" {
			out = append(out, models.HeaderRecord{Name: name, Present: true, Value: v})
		}
	}
	return out
}

// replayUnsafeHeader names recorded headers that must
// never be replayed verbatim: an idempotency key or
// request ID from the owner's recording would make the
// server treat B's replay as a duplicate of A's
// request (cached response, no state change) and hide
// a real write BOLA.
// identityAssertionHeader names headers a trusting
// proxy uses to assert who the caller is. The owner's
// recorded values must never ride into B's replay (the
// server would attribute it to A), and the values must
// not show in a trace.
// normalizedHeaderName folds the separator spellings
// servers treat as one header: CGI-style environments
// turn X.Forwarded.User and X_Forwarded_User into the
// same HTTP_X_FORWARDED_USER as X-Forwarded-User, so
// every name judgement below sees the hyphen form
// (wave 14A).
func normalizedHeaderName(name string) string {
	return strings.NewReplacer("_", "-", ".", "-").
		Replace(strings.ToLower(name))
}

func identityAssertionHeader(name string) bool {
	switch normalizedHeaderName(name) {
	case "x-forwarded-user", "x-remote-user", "remote-user",
		"x-user", "x-user-id", "x-user-email",
		"x-authenticated-user", "x-original-user",
		"x-forwarded-email", "x-forwarded-preferred-username",
		"x-forwarded-groups", "x-forwarded-roles",
		"x-remote-groups", "x-remote-email", "remote-groups",
		"remote-email", "x-groups", "x-roles",
		"x-tenant-id", "x-account-id", "x-org-id",
		"x-organization-id", "x-auth-request-user",
		"x-auth-request-email", "x-auth-request-groups",
		// Singular/bare tenancy and actor spellings
		// scope the server to A's tenant/role exactly
		// as the X-…-Id forms do (wave 14A).
		"x-role", "role", "x-group", "group",
		"tenant-id", "x-tenant", "tenant",
		"customer-id", "x-customer-id", "account-id",
		"org-id", "organization-id",
		"workspace-id", "x-workspace-id",
		"company-id", "x-company-id",
		"project-id", "x-project-id",
		"user-id", "actor-id", "x-actor-id", "x-actor",
		"principal-id", "x-principal", "principal",
		"username", "x-username", "x-login", "x-email",
		"x-admin", "is-admin", "x-is-admin",
		"permissions", "x-permissions", "x-scope", "x-scopes",
		// Real auth-proxy spellings (lane V): Authelia
		// Remote-Name, oauth2-proxy preferred-username,
		// authenticated-user id/email variants.
		"remote-name", "x-remote-name",
		"x-auth-request-preferred-username",
		"x-authenticated-user-id", "x-authenticated-user-email",
		"x-goog-authenticated-user-email",
		"x-goog-authenticated-user-id",
		"cf-access-authenticated-user-email",
		"x-ms-client-principal", "x-ms-client-principal-id",
		"x-ms-client-principal-name":
		return true
	}
	return false
}

// methodOverrideHeader names headers that turn a safe
// outer verb into a write on servers honouring them.
func methodOverrideHeader(name string) bool {
	switch normalizedHeaderName(name) {
	case "x-http-method-override", "x-method-override",
		"x-original-method", "x-http-method", "x-method",
		"-method":
		return true
	}
	return false
}

func replayUnsafeHeader(name string) bool {
	if identityAssertionHeader(name) {
		return true
	}
	// Underscore/dot spellings (X_HTTP_METHOD_OVERRIDE,
	// X.Http.Method.Override) are normalised to hyphens
	// by some servers/proxies, so judge them as the
	// hyphenated name (wave 14A).
	switch normalizedHeaderName(name) {
	case "idempotency-key", "x-idempotency-key", "x-request-id",
		"x-correlation-id", "if-match", "if-none-match",
		"if-modified-since", "if-unmodified-since",
		// A method-override header would turn a
		// non-destructive replay into a write on servers
		// honouring it; Range/If-Range would fetch a
		// partial representation the oracle misreads.
		"x-http-method-override", "x-method-override",
		"x-original-method", "x-http-method", "x-method",
		"range", "if-range",
		// Routing/identity spoofing headers from the
		// owner's recording must not steer B's replay
		// or attribute it to A.
		"x-original-url", "x-rewrite-url", "x-forwarded-for",
		"x-forwarded-host", "x-forwarded-proto", "forwarded",
		"origin", "referer", "-method",
		// A recorded Accept-Encoding (e.g. br) disables
		// the transport's own gzip negotiation and
		// decompression, so the oracle would judge a
		// compressed body as the representation.
		"accept-encoding",
		// Hop-by-hop headers describe A's connection,
		// not the resource.
		"connection", "keep-alive", "te", "trailer",
		"upgrade", "proxy-connection", "expect",
		"host", "content-length", "transfer-encoding",
		// Client-IP / proxy routing assertions from the
		// owner's recording must not attribute B's replay
		// to A's address or steer it to A's vhost.
		"cf-connecting-ip", "x-real-ip", "x-client-ip",
		"true-client-ip", "x-forwarded-port",
		"x-forwarded-path", "x-forwarded-prefix",
		"x-forwarded-server", "x-original-host", "via",
		// A recorded Content-Encoding/Digest describes
		// A's wire bytes, not the plain recorded body;
		// carrying it corrupts or misjudges the replay.
		"content-encoding", "content-md5",
		"content-digest", "repr-digest",
		// WebDAV conditionals/destinations from A's
		// recording must not gate or redirect B's replay.
		"if", "destination", "overwrite", "depth":
		return true
	}
	return false
}

func traceOf(req *http.Request, status int, respHeader http.Header, reqBody, respBody string, as models.Identity) Trace {
	// B's auth headers are redacted by name as supplied,
	// whatever shape the name has: a custom X-Access
	// credential is still a credential in a log.
	authNames := make(map[string]bool, len(as.AuthHeaders))
	for name := range as.AuthHeaders {
		authNames[strings.ToLower(name)] = true
	}
	return Trace{
		Method:          req.Method,
		URL:             scrubTraceURL(req.URL.String()),
		Status:          status,
		RequestHeaders:  maskedHeaders(req.Header, authNames),
		ResponseHeaders: maskedHeaders(respHeader, nil),
		RequestBody:     maskBodySecrets(MaskCanaries(reqBody)),
		ResponseBody:    maskBodySecrets(MaskCanaries(respBody)),
	}
}

func maskedHeaders(h http.Header, authNames map[string]bool) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for name, values := range h {
		switch {
		case authNames[strings.ToLower(name)] || authShaped(name) ||
			identityAssertionHeader(name) || replayUnsafeHeader(name):
			out[name] = "<redacted>"
		case urlBearingHeader(name):
			// Location/Refresh values are URLs and can
			// carry userinfo or credential query values;
			// scrub each like the trace URL.
			scrubbed := make([]string, len(values))
			for i, v := range values {
				scrubbed[i] = scrubHeaderURL(v)
			}
			out[name] = strings.Join(scrubbed, ", ")
		default:
			out[name] = scrubHeaderValueSecrets(MaskCanaries(strings.Join(values, ", ")))
		}
	}
	return out
}

// Credential-shaped fragments inside an otherwise
// ordinary header value (Link targets, CSP report-uri,
// custom redirect headers): URL userinfo and
// name=value credential pairs.
var (
	headerUserinfoRe = regexp.MustCompile(`(://)[^/@\s"'<>]+@`)
	// Compound names count: refresh_token/csrf_token carry
	// the credential word after a separator, where a \b
	// anchor missed it (wave 2B).
	headerCredPairRe = regexp.MustCompile(`(?i)\b([a-z0-9_-]*(?:token|secret|password|passwd|passphrase|passcode|authcode|auth|oauth|session|cookie|signature|hmac|api[_-]?key|sid|jwt|otp|code|credential|private[_-]?key|access[_-]?key|pwd|sid|csrf|xsrf|bearer|refresh|access)[a-z0-9_-]*)=(?:"[^"]*"|'[^']*'|[^&\s;,>"']+)`)
	// Colon-shaped credential text ("password: …",
	// "token: …") in an ordinary header value or body,
	// with no '=' pair to key on (wave 9A). The
	// credential word must be a whole name segment, so
	// prose like "author: …" or "tokenize: …" stays
	// readable.
	credColonRe = regexp.MustCompile(`(?i)\b((?:[a-z0-9]+[-_])*(?:password|passwd|passphrase|passcode|authcode|token|secret|api[_-]?key|authorization|authentication|auth|oauth|session|cookie|signature|hmac|saml|jwt|otp|credential|private[_-]?key|access[_-]?key|pwd|sid|csrf|xsrf|bearer|refresh|access)(?:[-_][a-z0-9]+)*)\s*:\s*(?:"[^"]*"|'[^']*'|[^\s;,>"']+)`)
	// Bearer/Basic material standing in an ordinary header
	// value or body, with no credential name to key on.
	bearerMaterialRe = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
)

func scrubHeaderValueSecrets(v string) string {
	v = headerUserinfoRe.ReplaceAllString(v, "${1}REDACTED@")
	v = bearerMaterialRe.ReplaceAllString(v, "$1 REDACTED")
	v = headerCredPairRe.ReplaceAllString(v, "$1=REDACTED")
	return credColonRe.ReplaceAllString(v, "$1: REDACTED")
}

// Credential fields inside trace bodies (JSON, XML or
// form): the exchange body stays raw for the oracle, the
// trace copy must not carry passwords or tokens into logs.
// Dotted keys, numeric/array/object values and XML
// elements are the same field in another shape (wave 2B).
var (
	bodyJSONSecretRe    = regexp.MustCompile(`(?i)(["'](?:[a-z0-9_.-]*(?:password|passwd|passphrase|passcode|token|secret|api[_-]?key|authorization|auth|session|cookie|signature|hmac|oauth|saml|jwt|otp|credential|auth[_-]?code|verification[_-]?code|reset[_-]?code|magic[_-]?link|private[_-]?key|access[_-]?key|pwd|sid|csrf|xsrf|bearer|refresh|access)[a-z0-9_.-]*)["']\s*:\s*")(?:\\.|[^"\\])*(")`)
	bodyJSONNonStringRe = regexp.MustCompile(`(?i)(["'](?:[a-z0-9_.-]*(?:password|passwd|passphrase|passcode|token|secret|api[_-]?key|authorization|auth|session|cookie|signature|hmac|oauth|saml|jwt|otp|credential|auth[_-]?code|verification[_-]?code|reset[_-]?code|magic[_-]?link|private[_-]?key|access[_-]?key|pwd|sid|csrf|xsrf|bearer|refresh|access)[a-z0-9_.-]*)["']\s*:\s*)(?:-?\d[\d.eE+-]*|true|false|\[[^\]]*\]|\{[^}]*\})`)
	bodyXMLSecretRe     = regexp.MustCompile(`(?i)<((?:[a-z0-9_-]+:)?(?:password|passwd|passphrase|passcode|token|secret|api[_-]?key|authorization|auth|session|cookie|signature|credential|private[_-]?key|access[_-]?key|pwd|sid|csrf|xsrf|bearer|refresh|access)[a-z0-9_-]*)(\s[^>]*)?>[^<]*</[a-z0-9_:-]+>`)
	bodyFormSecretRe    = regexp.MustCompile(`(?i)\b([a-z0-9_-]*(?:password|passwd|passphrase|passcode|token|secret|api[_-]?key|authorization|auth|session|cookie|signature|hmac|oauth|saml|jwt|otp|credential|private[_-]?key|access[_-]?key|pwd|sid|csrf|xsrf|bearer|refresh|access)[a-z0-9_-]*)=(?:"[^"]*"|'[^']*'|[^&\s;>"']+)`)
)

// A JSON key spelled with a unicode escape
// ("pass\u0077ord") decodes to a credential field no
// name pattern can see; any escaped key's value is
// redacted in the trace (over-redaction is trace-only,
// the exchange body stays raw for the oracle) (lane V).
var bodyJSONEscapedKeyRe = regexp.MustCompile(`(?i)(["'][^"']*\\u[0-9a-f]{4}[^"']*["']\s*:\s*")(?:\\.|[^"\\])*(")`)

func maskBodySecrets(s string) string {
	s = bearerMaterialRe.ReplaceAllString(s, "$1 REDACTED")
	s = bodyJSONEscapedKeyRe.ReplaceAllString(s, "${1}REDACTED${2}")
	s = bodyJSONSecretRe.ReplaceAllString(s, "${1}REDACTED${2}")
	s = bodyJSONNonStringRe.ReplaceAllString(s, `${1}"REDACTED"`)
	s = bodyXMLSecretRe.ReplaceAllString(s, "<$1$2>REDACTED</$1>")
	s = credColonRe.ReplaceAllString(s, "$1: REDACTED")
	return bodyFormSecretRe.ReplaceAllString(s, "$1=REDACTED")
}

func urlBearingHeader(name string) bool {
	switch strings.ToLower(name) {
	case "location", "content-location", "refresh",
		"x-redirect", "x-redirect-to", "redirect":
		return true
	}
	return false
}

// scrubHeaderURL scrubs a URL-bearing header value. Only a
// Refresh delay prefix ("0; url=...") is preserved; a
// Location that merely contains "url=" in its query is
// scrubbed whole, prefix included.
func scrubHeaderURL(value string) string {
	trimmed := strings.TrimSpace(value)
	if semi := strings.IndexByte(trimmed, ';'); semi >= 0 {
		delay := strings.TrimSpace(trimmed[:semi])
		rest := strings.TrimSpace(trimmed[semi+1:])
		digits := delay != ""
		for i := 0; i < len(delay); i++ {
			if delay[i] < '0' || delay[i] > '9' {
				digits = false
			}
		}
		if digits && len(rest) > 4 && strings.EqualFold(rest[:4], "url=") {
			return trimmed[:semi+1] + " url=" + scrubTraceURL(strings.TrimSpace(rest[4:]))
		}
	}
	return scrubTraceURL(value)
}

// MaskCanaries replaces every canary marker in s with
// its hash form, so traces and evidence never carry a
// raw marker. Any case or percent-encoded spelling masks
// to the same hash (canary.MaskMarkers, wave 2B).
func MaskCanaries(s string) string {
	return canary.MaskMarkers(s)
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// normalizeLabel folds an identity label to its first
// field, dropping format characters (sibling pattern).
func normalizeLabel(label string) string {
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x200b && r <= 0x200f) ||
			(r >= 0x202a && r <= 0x202e) || r == 0xfeff {
			return -1
		}
		if r >= 0xff01 && r <= 0xff5e {
			// Fullwidth ASCII ("ａlice") is the same
			// label in another spelling.
			return r - 0xfee0
		}
		if folded, ok := confusableFold[r]; ok {
			// A homoglyph spelling ("аlice" with a
			// Cyrillic а) is visually the same identity;
			// replaying as it proves nothing (wave 9A).
			return folded
		}
		return r
	}, fields[0])
}

// validHeaderName reports whether name is an RFC 9110
// token.
func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
			('0' <= c && c <= '9') ||
			strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !ok {
			return false
		}
	}
	return true
}

// validateIdentityMaterial refuses auth headers/cookies
// that cannot go on the wire safely (CRLF injection, a
// cookie value that would smuggle a second cookie),
// before any traffic. Errors name the field only, never
// the value.
// validHeaderValue reports whether value can go on the
// wire: no control bytes except tab (the transport rejects
// the whole request over one, so a poisoned recorded value
// is dropped instead of killing the replay).
func validHeaderValue(value string) bool {
	for i := 0; i < len(value); i++ {
		if (value[i] < 0x20 && value[i] != '\t') || value[i] == 0x7f {
			return false
		}
	}
	return true
}

func validateIdentityMaterial(as models.Identity) error {
	seen := map[string]bool{}
	for name, value := range as.AuthHeaders {
		if !validHeaderName(name) || !validHeaderValue(value) ||
			value != strings.TrimSpace(value) {
			// Edge padding is trimmed by the transport,
			// so the credential sent would differ from
			// the one configured (wave 9A).
			return fmt.Errorf("identity auth header %q is not safe to send", name)
		}
		// Case-, underscore- or dot-duplicate names
		// would race (map iteration, or a server
		// normalising '_' and '.' to '-') for which
		// value it honours (wave 14A).
		key := normalizedHeaderName(name)
		if seen[key] {
			return fmt.Errorf("identity auth header %q is duplicated in another spelling", name)
		}
		seen[key] = true
		// Framing/hop-by-hop names cannot go on the wire
		// as configured: Go silently drops a Header-map
		// Host/Content-Length/Transfer-Encoding and
		// rewrites Connection, so material under those
		// names would send a different request than the
		// operator configured (lane V).
		switch key {
		case "host", "content-length", "transfer-encoding",
			"connection", "keep-alive", "te", "trailer",
			"upgrade", "proxy-connection", "expect":
			return fmt.Errorf("identity auth header %q cannot be sent as configured", name)
		}
	}
	seenCookies := map[string]bool{}
	for name, value := range as.Cookies {
		if !validHeaderName(name) || !validCookieValue(value) {
			return fmt.Errorf("identity cookie %q is not safe to send", name)
		}
		if seenCookies[strings.ToLower(name)] {
			return fmt.Errorf("identity cookie %q is duplicated in another case", name)
		}
		seenCookies[strings.ToLower(name)] = true
	}
	// A Cookie auth header plus a Cookies map naming the
	// same cookie sends both values; servers disagree on
	// first-vs-last wins, so which credential was tested
	// would be ambiguous (lane V). The same applies to a
	// name repeated inside the Cookie header itself.
	for name, value := range as.AuthHeaders {
		if normalizedHeaderName(name) != "cookie" {
			continue
		}
		inHeader := map[string]bool{}
		for _, pair := range strings.Split(value, ";") {
			cookieName, _, _ := strings.Cut(strings.TrimSpace(pair), "=")
			cookieName = strings.ToLower(strings.TrimSpace(cookieName))
			if cookieName == "" {
				continue
			}
			if inHeader[cookieName] || seenCookies[cookieName] {
				return fmt.Errorf("identity cookie %q is duplicated between the Cookie header and the cookie map", cookieName)
			}
			inHeader[cookieName] = true
		}
	}
	return nil
}

// validCookieValue reports whether value survives
// http.Cookie encoding byte-for-byte: the transport
// silently drops '"', '\\', ';', control and non-ASCII
// bytes and re-quotes values containing space or comma,
// which would send a different credential than the
// operator configured (wave 9A).
func validCookieValue(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c <= 0x20 || c >= 0x7f || c == '"' || c == '\\' ||
			c == ';' || c == ',' {
			return false
		}
	}
	return true
}
