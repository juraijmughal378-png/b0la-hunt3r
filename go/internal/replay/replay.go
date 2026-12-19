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
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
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
	// policy is always overridden to not-follow.
	Client *http.Client
	// Now/Sleep are injectable for deterministic tests.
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

	mu       sync.Mutex
	lastSent time.Time
}

// NewEngine builds an Engine from opts.
func NewEngine(opts Options) *Engine {
	e := &Engine{
		scope:       opts.Scope,
		allowWrites: opts.AllowStateChanging,
		minInterval: opts.MinInterval,
		now:         opts.Now,
		sleep:       opts.Sleep,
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
	if clone.Timeout == 0 {
		// A hung lab target must not hang the audit:
		// transport failure is an honest inconclusive,
		// an infinite wait is not.
		clone.Timeout = 30 * time.Second
	}
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	e.client = &clone
	return e
}

// NonDestructive reports whether method is safe to replay
// by default.
func NonDestructive(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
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

// methodTunnelVerb returns the verb named by a _method
// override parameter in the recorded URL query or form
// body, or "" when there is none.
func methodTunnelVerb(rawURL, body string) string {
	if u, err := url.Parse(rawURL); err == nil {
		for name, values := range u.Query() {
			if strings.EqualFold(name, "_method") && len(values) > 0 {
				return strings.ToUpper(strings.TrimSpace(values[0]))
			}
		}
	}
	if strings.Contains(body, "_method") {
		if form, err := url.ParseQuery(body); err == nil {
			for name, values := range form {
				if strings.EqualFold(name, "_method") && len(values) > 0 {
					return strings.ToUpper(strings.TrimSpace(values[0]))
				}
			}
		}
	}
	return ""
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
	fresh.URL = base + sep + "b0la_cache_buster=" + fmt.Sprintf("%d", e.now().UnixNano()) + fragment
	return e.replay(ctx, fresh, as, map[string]string{
		"Cache-Control": "no-cache, no-store",
		"Pragma":        "no-cache",
	})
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
	if !e.allowWrites {
		// A safe outer verb carrying _method=<write>
		// (query or form body) is a write on servers
		// honouring method override; gate it like one.
		if v := methodTunnelVerb(recorded.URL, recorded.RequestBody); v != "" && !NonDestructive(v) {
			return Result{}, fmt.Errorf("%w: %s tunnelled via _method (opt in with AllowStateChanging)", ErrMethodNotAllowed, v)
		}
	}
	if _, err := e.scope.Check(recorded.URL); err != nil {
		return Result{}, err
	}

	e.throttle()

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
			validHeaderName(h.Name) && !strings.ContainsAny(h.Value, "\r\n\x00") {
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

	start := e.now()
	resp, err := e.client.Do(req)
	dur := e.now().Sub(start).Nanoseconds()
	res := Result{OwnerLabel: recorded.IdentityLabel, AccessedAs: as.Label, DurationNanos: dur}
	if err != nil {
		res.TransportErr = scrubErr(err, recorded.URL)
		res.Exchange = models.Exchange{
			IdentityLabel: as.Label, Method: method, URL: recorded.URL,
			RequestBody: recorded.RequestBody,
		}
		res.Trace = traceOf(req, 0, nil, recorded.RequestBody, "")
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
	res.Trace = traceOf(req, resp.StatusCode, resp.Header, recorded.RequestBody, string(respBody))
	return res, nil
}

// throttle enforces the minimum interval between sends.
func (e *Engine) throttle() {
	if e.minInterval < 0 {
		return
	}
	e.mu.Lock()
	now := e.now()
	wait := e.minInterval - now.Sub(e.lastSent)
	if !e.lastSent.IsZero() && wait > 0 {
		e.lastSent = now.Add(wait)
		e.mu.Unlock()
		e.sleep(wait)
		return
	}
	e.lastSent = now
	e.mu.Unlock()
}

// authShaped reports whether a header name carries auth
// material and must never be carried over from a
// recording or shown unmasked in a trace. Matching is
// by whole name segment (split on '-'/'_') so
// X-Credential, X-Signature and X-Api_Key count while
// ordinary names stay carryable.
// nameWords splits a header/parameter name into words on
// separators and camelCase transitions, lower-cased with
// trailing digits dropped, so AuthToken, sessionId and
// cookie2 judge like auth-token / session-id / cookie.
func nameWords(name string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.TrimRight(string(cur), "0123456789"))
			cur = nil
		}
	}
	prevLower := false
	for _, r := range name {
		switch {
		case r == '-' || r == '_' || r == '.':
			flush()
			prevLower = false
		case r >= 'A' && r <= 'Z':
			if prevLower {
				flush()
			}
			cur = append(cur, r-'A'+'a')
			prevLower = false
		default:
			cur = append(cur, r)
			prevLower = r >= 'a' && r <= 'z'
		}
	}
	flush()
	return words
}

func authShaped(name string) bool {
	words := nameWords(name)
	for _, w := range words {
		switch w {
		case "authorization", "cookie", "token", "secret",
			"session", "auth", "credential", "credentials",
			"signature", "password", "passwd", "bearer",
			"jwt", "otp", "apikey", "private", "key",
			"csrf", "xsrf", "pwd", "passphrase", "authenticate":
			return true
		}
	}
	joined := strings.Join(words, "")
	// "token" as a substring catches fused spellings
	// (CSRFToken, APIToken) that word-splitting cannot
	// separate; over-stripping a "Tokenize" header is
	// the safe direction.
	return strings.Contains(joined, "apikey") ||
		strings.Contains(joined, "token") ||
		strings.Contains(joined, "sessionid")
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
			"csrf", "xsrf", "code", "passphrase":
			return true
		}
	}
	joined := strings.Join(nameWords(name), "")
	return strings.Contains(joined, "apikey") ||
		strings.Contains(joined, "token") ||
		strings.Contains(joined, "sessionid") ||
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
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			return raw[:i]
		}
		return raw
	}
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	if q := u.Query(); len(q) > 0 {
		for name := range q {
			if sensitiveParam(name) {
				q.Set(name, "REDACTED")
			}
		}
		u.RawQuery = q.Encode()
	}
	if strings.Contains(u.Path, ";") {
		segs := strings.Split(u.Path, "/")
		for i, seg := range segs {
			parts := strings.Split(seg, ";")
			for j, param := range parts[1:] {
				name, _, _ := strings.Cut(param, "=")
				if sensitiveParam(name) {
					parts[j+1] = name + "=REDACTED"
				}
			}
			segs[i] = strings.Join(parts, ";")
		}
		u.Path = strings.Join(segs, "/")
	}
	return u.String()
}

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
	return MaskCanaries(msg)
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
func identityAssertionHeader(name string) bool {
	switch strings.ReplaceAll(strings.ToLower(name), "_", "-") {
	case "x-forwarded-user", "x-remote-user", "remote-user",
		"x-user", "x-user-id", "x-user-email",
		"x-authenticated-user", "x-original-user",
		"x-forwarded-email":
		return true
	}
	return false
}

func replayUnsafeHeader(name string) bool {
	if identityAssertionHeader(name) {
		return true
	}
	// Underscore spellings (X_HTTP_METHOD_OVERRIDE) are
	// normalised to hyphens by some servers/proxies, so
	// judge them as the hyphenated name.
	switch strings.ReplaceAll(strings.ToLower(name), "_", "-") {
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
		"host", "content-length", "transfer-encoding":
		return true
	}
	return false
}

func traceOf(req *http.Request, status int, respHeader http.Header, reqBody, respBody string) Trace {
	return Trace{
		Method:          req.Method,
		URL:             scrubTraceURL(req.URL.String()),
		Status:          status,
		RequestHeaders:  maskedHeaders(req.Header),
		ResponseHeaders: maskedHeaders(respHeader),
		RequestBody:     MaskCanaries(reqBody),
		ResponseBody:    MaskCanaries(respBody),
	}
}

func maskedHeaders(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for name, values := range h {
		switch {
		case authShaped(name) || identityAssertionHeader(name):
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
			out[name] = MaskCanaries(strings.Join(values, ", "))
		}
	}
	return out
}

func urlBearingHeader(name string) bool {
	switch strings.ToLower(name) {
	case "location", "content-location", "refresh":
		return true
	}
	return false
}

// scrubHeaderURL scrubs a URL-bearing header value,
// preserving a Refresh header's "delay; url=" prefix.
func scrubHeaderURL(value string) string {
	if i := strings.Index(strings.ToLower(value), "url="); i >= 0 {
		return value[:i+4] + scrubTraceURL(strings.TrimSpace(value[i+4:]))
	}
	return scrubTraceURL(value)
}

// MaskCanaries replaces every canary marker in s with
// its hash form, so traces and evidence never carry a
// raw marker.
func MaskCanaries(s string) string {
	for _, m := range canary.FindMarkers(s) {
		s = strings.ReplaceAll(s, m, "canary-sha256:"+canary.Hash(m))
	}
	return s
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
func validateIdentityMaterial(as models.Identity) error {
	for name, value := range as.AuthHeaders {
		if !validHeaderName(name) || strings.ContainsAny(value, "\r\n\x00") {
			return fmt.Errorf("identity auth header %q is not safe to send", name)
		}
	}
	for name, value := range as.Cookies {
		if name == "" || strings.ContainsAny(name, "=; \t\r\n\x00") ||
			strings.ContainsAny(value, ";\r\n\x00") {
			return fmt.Errorf("identity cookie %q is not safe to send", name)
		}
	}
	return nil
}
