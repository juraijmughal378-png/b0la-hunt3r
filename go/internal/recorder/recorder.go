// Package recorder is the per-identity traffic capture (Go port).
//
// One Recorder is bound to one Identity. It owns an HTTP client
// pre-loaded with that identity's auth headers and cookies; sessions
// of different identities are never mixed, and every recorded
// Exchange carries the label of the identity that produced it.
//
// Every request is scope-checked through scope.Scope *before* any
// traffic is sent — an out-of-scope URL returns an
// *OutOfScopeError and nothing is recorded. The recording can be
// exported as HAR-like JSON for offline ownership building and
// benchmarking; auth material (headers, cookies) is never written
// to the export. Header capture is opt-in (SetHeaderCapture):
// names + presence for every header, values only for a small
// allowlist of policy headers — see headers.go. Traffic captured
// elsewhere (a real browser, Burp, mitmproxy) enters through
// LoadHar, which converts a HAR 1.2 file into the same Exchange
// shape — headers and cookies from the capture are dropped by
// construction unless LoadHarWithHeaders opts in, and even then
// only sanitised records are imported.
//
// Mirrors b0la_hunt3r/recorder.py.
package recorder

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// exchangeFields is the required field set an export carries.
// request_headers/response_headers are optional (opt-in header
// capture, omitempty) so pre-capture recordings still parse and
// default recordings stay byte-for-byte the old format.
var exchangeFields = []string{
	"identity_label",
	"method",
	"url",
	"status",
	"request_body",
	"response_body",
}

// MaxResponseBytes caps a recorded response body so a
// hostile or broken endpoint cannot exhaust memory; an
// oversized response is an error, never recorded whole
// or silently truncated.
const MaxResponseBytes = 4 << 20

// Recorder records one identity's HTTP traffic as
// Exchange values. Safe for concurrent use.
type Recorder struct {
	identity models.Identity
	scope    *scope.Scope
	client   *http.Client

	mu             sync.Mutex
	exchanges      []models.Exchange
	captureHeaders bool
	redirectGuard  func(target string) bool
}

// SetRedirectGuard installs a predicate judged on every
// redirect hop target: a target it refuses is recorded as
// the 3xx, never followed. Callers whose requests promise
// a plain read (crawl seeds, massassign re-reads) install
// the write-shape gate here, because a redirect hop is
// server-chosen — an in-scope seed answering 302 to a
// destructive-action path would otherwise execute the
// write its seed gate refused to visit directly
// (lane W 2026-12-29). The guard lives behind a hook
// because the shape predicates sit in replay, which this
// package cannot import (replay's tests build on the
// recorder). Safe to call while requests are in flight;
// hops already judged keep their verdict.
func (r *Recorder) SetRedirectGuard(guard func(target string) bool) {
	r.mu.Lock()
	r.redirectGuard = guard
	r.mu.Unlock()
}

func (r *Recorder) guardRedirect(target string) bool {
	r.mu.Lock()
	guard := r.redirectGuard
	r.mu.Unlock()
	return guard != nil && guard(target)
}

// SetHeaderCapture opts this recorder into header capture
// (names + presence, allowlisted values only; headers.go).
// Default off: recordings carry no header records at all.
func (r *Recorder) SetHeaderCapture(on bool) {
	r.mu.Lock()
	r.captureHeaders = on
	r.mu.Unlock()
}

// HeaderCapture reports whether header capture is on.
func (r *Recorder) HeaderCapture() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.captureHeaders
}

// NewRecorder returns a Recorder bound to identity, scope-checked
// by s, with a default HTTP client that never uses an environment
// proxy (lab traffic must go direct).
func NewRecorder(identity models.Identity, s *scope.Scope) *Recorder {
	return NewRecorderWithClient(identity, s, &http.Client{
		Transport: &http.Transport{Proxy: nil},
	})
}

// NewRecorderWithClient is NewRecorder with an explicit HTTP client
// (tests inject a client backed by a local test server).
func NewRecorderWithClient(identity models.Identity, s *scope.Scope, client *http.Client) *Recorder {
	if s == nil {
		s = scope.DefaultScope() // localhost labs only, never unrestricted
	}
	// Snapshot the allowlist: mutating the caller's map
	// after construction must neither widen this recorder
	// nor race its checks (2026-12-23, crawl precedent).
	s = s.Clone()
	if client == nil {
		client = &http.Client{Transport: &http.Transport{Proxy: nil}}
	}
	// Clone the client and scope-check every redirect
	// hop: Go's default follows redirects unchecked, so
	// an in-scope URL could bounce traffic (with this
	// identity's auth) to an out-of-scope host and
	// record the outside response under the seed URL.
	// Out-of-scope hops are not followed; the 3xx is
	// recorded as-is. (Bug found by crawl hardening
	// tests 2026-12-15.)
	clone := *client
	// A shared cookie jar would carry one identity's
	// server-set cookies into another identity's requests
	// through the same client; identity cookies are planted
	// explicitly per request, so the jar goes (session.Login
	// precedent). Clone a concrete transport so rewiring
	// the caller's (proxy/dialer/TLS) cannot reroute a live
	// recorder, and cap an unbounded timeout.
	clone.Jar = nil
	// Direct traffic only (lane J 2026-12-25, the
	// replay precedent): a nil Transport would fall
	// back to http.DefaultTransport and its environment
	// proxy, and a supplied *http.Transport kept its
	// preset Proxy — either routes this identity's auth
	// through a proxy outside the allowlist while the
	// scope check judged only the target URL.
	switch transport := clone.Transport.(type) {
	case nil:
		clone.Transport = &http.Transport{Proxy: nil}
	case *http.Transport:
		direct := transport.Clone()
		direct.Proxy = nil
		clone.Transport = direct
	}
	if clone.Timeout <= 0 || clone.Timeout > 2*time.Minute {
		clone.Timeout = 30 * time.Second
	}
	rec := &Recorder{scope: s}
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		if _, err := s.Check(req.URL.String()); err != nil {
			return http.ErrUseLastResponse
		}
		// Server-chosen hop, write-shaped target: the
		// installed guard's refusal records the 3xx
		// instead of following it (lane W 2026-12-29,
		// see SetRedirectGuard).
		if rec.guardRedirect(req.URL.String()) {
			return http.ErrUseLastResponse
		}
		// Auth material must not ride a redirect to a
		// different host (a different port is a different
		// origin) or down from https to http. Go strips
		// only its own sensitive-header list, and only
		// across domains — a custom X-Api-Key, and even
		// Authorization/Cookie across ports on one host,
		// would otherwise be forwarded to whatever the
		// in-scope seed URL bounces to. Keep only safe
		// negotiation headers on such hops.
		first := via[0].URL
		if !strings.EqualFold(req.URL.Host, first.Host) ||
			(strings.EqualFold(first.Scheme, "https") &&
				strings.EqualFold(req.URL.Scheme, "http")) {
			for name := range req.Header {
				switch http.CanonicalHeaderKey(name) {
				case "Accept", "Accept-Language", "User-Agent":
				default:
					delete(req.Header, name)
				}
			}
			// A 307/308 hop would also forward the request
			// body to the server-chosen host (lane L
			// 2026-12-31): credential material and planted
			// writes ride in bodies, so the body drops with
			// the auth headers. Same-host hops keep it.
			req.Body = nil
			req.GetBody = nil
			req.ContentLength = 0
			req.TransferEncoding = nil
		}
		return nil
	}
	identity.Label = normalizeLabel(identity.Label)
	// Own the auth material: the caller's maps may be
	// mutated or reused for another identity after
	// construction, and that must not change (or race
	// with) what this recorder sends.
	identity.AuthHeaders = copyStringMap(identity.AuthHeaders)
	identity.Cookies = copyStringMap(identity.Cookies)
	rec.identity = identity
	rec.client = &clone
	return rec
}

// IdentityLabel is the label of the identity this recorder is bound to.
func (r *Recorder) IdentityLabel() string { return r.identity.Label }

// Request sends one request as this recorder's identity and records it.
//
// The scope check runs first: an out-of-scope URL returns an
// *OutOfScopeError before any traffic is sent and nothing is
// recorded. Per-request headers are merged over the session headers.
// Exactly one Exchange is appended to the recording and returned.
func (r *Recorder) Request(method, url string, headers map[string]string, body string) (models.Exchange, error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodGet
	}
	// Known verbs only (lane J 2026-12-25): the write
	// verbs stay available because this call is the
	// operator's own seeding/probe action (massassign),
	// but TRACE/CONNECT/PURGE/custom verbs — refused
	// by replay even under its write opt-in — must not
	// go on the wire from here either.
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions,
		"QUERY", http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete:
	default:
		// Never echo the method: a credential recorded
		// as the method must not reach logs (wave-7).
		return models.Exchange{}, errors.New(
			"method is not allowed for recording")
	}
	if _, err := r.scope.Check(url); err != nil {
		return models.Exchange{}, err
	}
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		return models.Exchange{}, scrubURLError(err)
	}
	// Sorted application: case-duplicate header names in a
	// map ("Authorization" + "authorization") must resolve
	// deterministically, never by map iteration order — the
	// credential a labelled identity sends must not flip
	// between runs (2026-12-23).
	for _, name := range sortedKeys(r.identity.AuthHeaders) {
		req.Header.Set(name, r.identity.AuthHeaders[name])
	}
	// Normalised identity auth names: a case, underscore
	// or dot variant of the identity's own header
	// (x-api-key for X-Api-Key) canonicalises onto the
	// same wire header and must not replace it (review
	// 2026-12-28: the exact-name check let it through).
	identityAuth := map[string]bool{}
	for name := range r.identity.AuthHeaders {
		identityAuth[normalizeHeaderName(name)] = true
	}
	for _, name := range sortedKeys(headers) {
		// Per-request headers must not override the
		// identity's auth or routing (review
		// 2026-12-27): recorded evidence is labelled
		// with this identity, so another credential
		// riding under it manufactures cross-identity
		// proof. Auth-shaped names are refused even
		// when this identity does not use them: a
		// second credential under its label is the
		// same manufactured proof (2026-12-28). The
		// named list alone missed other well-known
		// carriers (X-Goog-Api-Key, X-Amz-Security-
		// Token, X-Session, forwarded/original
		// Authorization), so any credential-shaped
		// name is refused too, digit suffix and all
		// (lane N 2026-12-30).
		if credentialHeaderName(name) {
			continue
		}
		switch strings.TrimRight(normalizeHeaderName(name),
			"0123456789-_.") {
		case "authorization", "cookie", "proxy-authorization",
			"x-api-key", "api-key", "x-auth-token", "auth-token",
			"x-access-token", "access-token", "x-session-token",
			"x-session-id", "session-id", "x-auth",
			"x-original-url", "x-rewrite-url", "x-forwarded-host",
			"x-forwarded-for", "forwarded", "x-http-method-override",
			"x-method-override", "x-original-method", "host",
			// Every override spelling replay refuses
			// (2026-12-29), not only the three above.
			"x-http-method", "x-original-http-method", "x-method",
			"method-override", "http-method-override",
			"x-override-method", "override-method", "-method",
			// Identity-assertion and context-switching
			// headers (lane L 2026-12-31): identities
			// already treats these as principal material,
			// so a per-request copy asserts a second
			// principal beside this identity's session.
			"auth", "x-user-id", "x-userid", "user-id", "userid",
			"x-user", "x-forwarded-user", "forwarded-user",
			"x-remote-user", "remote-user",
			"x-authenticated-user", "authenticated-user",
			"x-on-behalf-of", "on-behalf-of",
			"x-impersonate", "x-impersonate-user",
			"impersonate-user", "x-account-id", "account-id",
			"x-switch-user", "switch-user", "x-act-as", "act-as",
			"x-tenant-id", "tenant-id", "x-actor-id", "actor-id",
			"x-principal-id", "principal-id",
			"x-subject-id", "subject-id",
			"x-org-id", "x-organization-id", "x-workspace-id",
			"x-tenant", "tenant", "x-workspace", "workspace-id",
			"x-org", "org-id", "organization-id", "x-organization",
			// Forwarded/routing spoof headers (lane L
			// wave 2): origin, scheme and client IP are
			// authorisation inputs on proxied apps.
			"x-original-host", "x-host", "x-forwarded-proto",
			"x-forwarded-port", "x-forwarded-scheme",
			"x-forwarded-server", "x-real-ip", "true-client-ip",
			"cf-connecting-ip", "x-client-ip", "x-cluster-client-ip",
			// Hop-by-hop headers (lane L wave 3): they
			// describe this connection, not the request,
			// and a spoofed set breaks/smuggles framing.
			"connection", "proxy-connection", "keep-alive",
			"te", "trailer", "transfer-encoding", "upgrade",
			"expect", "proxy-authenticate":
			continue
		}
		if identityAuth[normalizeHeaderName(name)] {
			continue
		}
		req.Header.Set(name, headers[name])
	}
	for _, name := range sortedKeys(r.identity.Cookies) {
		req.AddCookie(&http.Cookie{Name: name, Value: r.identity.Cookies[name]})
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return models.Exchange{}, scrubURLError(err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		return models.Exchange{}, scrubURLError(err)
	}
	if len(respBody) > MaxResponseBytes {
		return models.Exchange{}, fmt.Errorf(
			"response body exceeds %d bytes; refusing to record", MaxResponseBytes)
	}
	// The fragment is never sent to the server and can
	// carry tokens (OAuth implicit flow); embedded
	// credentials likewise. Neither reaches the
	// recording or the export.
	recordedURL := scrubRecordedURL(url)
	exchange := models.Exchange{
		IdentityLabel: r.identity.Label,
		Method:        method,
		URL:           recordedURL,
		Status:        resp.StatusCode,
		RequestBody:   body,
		ResponseBody:  string(respBody),
	}
	if r.HeaderCapture() {
		// Snapshot after auth headers/cookies are set, so
		// their presence is recorded; their values are
		// dropped inside captureHTTPHeaders.
		exchange.RequestHeaders = captureHTTPHeaders(req.Header)
		exchange.ResponseHeaders = captureHTTPHeaders(resp.Header)
	}
	r.mu.Lock()
	r.exchanges = append(r.exchanges, exchange)
	r.mu.Unlock()
	return exchange, nil
}

// Exchanges returns a copy of this identity's recorded exchanges,
// in the order made.
func (r *Recorder) Exchanges() []models.Exchange {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]models.Exchange, len(r.exchanges))
	for i, e := range r.exchanges {
		e.RequestHeaders = copyHeaderRecords(e.RequestHeaders)
		e.ResponseHeaders = copyHeaderRecords(e.ResponseHeaders)
		out[i] = e
	}
	return out
}

// copyHeaderRecords deep-copies header records (cookie
// flag slices included), preserving nil vs empty.
func copyHeaderRecords(in []models.HeaderRecord) []models.HeaderRecord {
	if in == nil {
		return nil
	}
	out := make([]models.HeaderRecord, len(in))
	for i, h := range in {
		if h.Cookies != nil {
			h.Cookies = append([]models.CookieFlags(nil), h.Cookies...)
		}
		if h.CSP != nil {
			shape := *h.CSP
			h.CSP = &shape
		}
		out[i] = h
	}
	return out
}

// Export writes the recording as HAR-like JSON.
//
// The file is a list of objects with the Exchange fields. Auth
// material is never exported; header records appear only when
// capture was opted into, and only in sanitised form.
func (r *Recorder) Export(path string) error {
	return DumpExchanges(r.Exchanges(), path)
}

// Close releases idle connections held by the underlying HTTP client.
func (r *Recorder) Close() {
	r.client.CloseIdleConnections()
}

// exchangeRecord is the on-disk shape of one Exchange: exactly the
// exported fields, snake_case, in the Python field order.
// cookieRecord is the on-disk cookie-flags shape: booleans
// and SameSite/prefix categories only — no name, no value, ever.
type cookieRecord struct {
	SessionLike   bool   `json:"session_like,omitempty"`
	Secure        bool   `json:"secure,omitempty"`
	HTTPOnly      bool   `json:"httponly,omitempty"`
	SameSite      string `json:"samesite,omitempty"`
	PathPresent   bool   `json:"path_present,omitempty"`
	Prefix        string `json:"prefix,omitempty"`
	DomainPresent bool   `json:"domain_present,omitempty"`
	PathRoot      bool   `json:"path_root,omitempty"`
}

// cspRecord is the on-disk CSP-shape form: boolean
// directive categories only — no nonce, no host list,
// no policy text, ever (2026-12-13).
type cspRecord struct {
	ScriptSrcSet        bool `json:"script_src_set,omitempty"`
	DefaultSrcSet       bool `json:"default_src_set,omitempty"`
	ScriptUnsafeInline  bool `json:"script_unsafe_inline,omitempty"`
	ScriptUnsafeEval    bool `json:"script_unsafe_eval,omitempty"`
	ScriptWildcard      bool `json:"script_wildcard,omitempty"`
	ScriptDataBlob      bool `json:"script_data_blob,omitempty"`
	ScriptNonceOrHash   bool `json:"script_nonce_or_hash,omitempty"`
	ScriptStrictDynamic bool `json:"script_strict_dynamic,omitempty"`
	StyleUnsafeInline   bool `json:"style_unsafe_inline,omitempty"`
	ObjectSrcNone       bool `json:"object_src_none,omitempty"`
	BaseURISet          bool `json:"base_uri_set,omitempty"`
	FrameAncestorsSet   bool `json:"frame_ancestors_set,omitempty"`
	FormActionSet       bool `json:"form_action_set,omitempty"`
	UpgradeInsecure     bool `json:"upgrade_insecure,omitempty"`
	TrustedTypes        bool `json:"trusted_types,omitempty"`
}

type headerRecord struct {
	Name    string         `json:"name"`
	Present bool           `json:"present"`
	Value   string         `json:"value,omitempty"`
	Cookies []cookieRecord `json:"cookies,omitempty"`
	CSP     *cspRecord     `json:"csp,omitempty"`
}

type exchangeRecord struct {
	IdentityLabel   string         `json:"identity_label"`
	Method          string         `json:"method"`
	URL             string         `json:"url"`
	Status          int            `json:"status"`
	RequestBody     string         `json:"request_body"`
	ResponseBody    string         `json:"response_body"`
	RequestHeaders  []headerRecord `json:"request_headers,omitempty"`
	ResponseHeaders []headerRecord `json:"response_headers,omitempty"`
}

func toHeaderRecords(in []models.HeaderRecord) []headerRecord {
	// Re-sanitise at the export boundary: an Exchange built
	// by hand (or loaded from a foreign file) must not be
	// able to smuggle a secret header value into an export.
	clean := SanitizeHeaders(in)
	if len(clean) == 0 {
		return nil
	}
	out := make([]headerRecord, 0, len(clean))
	for _, h := range clean {
		rec := headerRecord{Name: h.Name, Present: h.Present, Value: h.Value}
		for _, c := range h.Cookies {
			rec.Cookies = append(rec.Cookies, cookieRecord{
				SessionLike: c.SessionLike, Secure: c.Secure,
				HTTPOnly: c.HTTPOnly, SameSite: c.SameSite,
				PathPresent: c.PathPresent, Prefix: c.Prefix,
				DomainPresent: c.DomainPresent, PathRoot: c.PathRoot,
			})
		}
		if h.CSP != nil {
			rec.CSP = &cspRecord{
				ScriptSrcSet: h.CSP.ScriptSrcSet, DefaultSrcSet: h.CSP.DefaultSrcSet,
				ScriptUnsafeInline: h.CSP.ScriptUnsafeInline, ScriptUnsafeEval: h.CSP.ScriptUnsafeEval,
				ScriptWildcard: h.CSP.ScriptWildcard, ScriptDataBlob: h.CSP.ScriptDataBlob,
				ScriptNonceOrHash: h.CSP.ScriptNonceOrHash, ScriptStrictDynamic: h.CSP.ScriptStrictDynamic,
				StyleUnsafeInline: h.CSP.StyleUnsafeInline, ObjectSrcNone: h.CSP.ObjectSrcNone,
				BaseURISet: h.CSP.BaseURISet, FrameAncestorsSet: h.CSP.FrameAncestorsSet,
				FormActionSet: h.CSP.FormActionSet, UpgradeInsecure: h.CSP.UpgradeInsecure,
				TrustedTypes: h.CSP.TrustedTypes,
			}
		}
		out = append(out, rec)
	}
	return out
}

func toRecord(e models.Exchange) exchangeRecord {
	return exchangeRecord{
		// Same normalisation as record/load, so a hand-built
		// exchange cannot smuggle a second label field or a
		// newline into the export.
		IdentityLabel: normalizeLabel(e.IdentityLabel),
		Method:        exportMethod(e.Method),
		URL:           scrubRecordedURL(e.URL),
		Status:        e.Status,
		// Bodies are ownership evidence (canary markers
		// survive), but credential-shaped fields in them —
		// a recorded login request/response — must not reach
		// the export file (2026-12-23).
		RequestBody:     scrubBodyForExport(e.RequestBody),
		ResponseBody:    scrubBodyForExport(e.ResponseBody),
		RequestHeaders:  toHeaderRecords(e.RequestHeaders),
		ResponseHeaders: toHeaderRecords(e.ResponseHeaders),
	}
}

// exportMethod keeps a real method token and
// neutralises anything else (review 2026-12-28 wave
// AB): a hand-built exchange's method was exported
// verbatim, so a secret-shaped or newline-carrying
// method leaked into the export file and then failed
// LoadExchanges' own token check on round-trip.
func exportMethod(method string) string {
	method = strings.TrimSpace(method)
	if !validMethodToken(method) || len(method) > 32 {
		return "INVALID"
	}
	lower := strings.ToLower(foldNameLookalikes(method))
	for _, prefix := range []string{"whsec_", "sk-", "sk_live", "rk_live",
		"ghp_", "github_pat_", "glpat-", "npm_", "hf_", "xoxb-", "xoxe-"} {
		if strings.Contains(lower, prefix) {
			return "INVALID"
		}
	}
	return method
}

// credentialKey reports whether a body field or URL
// parameter name is credential-shaped. Matching is by
// name segment (snake/kebab/camel split), so "accessToken"
// and "access_token" match but "author" and "footprint"
// do not; long joined spellings ("accesstoken") match by
// substring.
func credentialKey(name string) bool {
	name = foldNameLookalikes(name)
	var segments []string
	var cur strings.Builder
	runes := []rune(name)
	for i, r := range runes {
		switch {
		case r == '_' || r == '-' || r == '.' || r == ' ' ||
			r == '[' || r == ']' || r == '(' || r == ')':
			if cur.Len() > 0 {
				segments = append(segments, strings.ToLower(cur.String()))
				cur.Reset()
			}
		case r >= 'A' && r <= 'Z' && cur.Len() > 0 &&
			!(runes[i-1] >= 'A' && runes[i-1] <= 'Z'):
			segments = append(segments, strings.ToLower(cur.String()))
			cur.Reset()
			cur.WriteRune(r)
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		segments = append(segments, strings.ToLower(cur.String()))
	}
	for _, seg := range segments {
		switch seg {
		case "password", "passwd", "pwd", "passphrase", "passcode",
			"pass", "pin",
			"token", "secret", "authorization", "auth", "cookie",
			"session", "credential", "credentials", "signature",
			"authentication", "csrf", "xsrf",
			// The bare refresh/access pair (lane CC
			// 2026-12-30): the SimpleJWT login shape
			// names its two tokens exactly this, so
			// both exported verbatim.
			"refresh", "access",
			"sig", "otp", "totp", "mfa", "jwt", "bearer", "hmac", "sid", "key":
			// A bare "key" segment counts only beside api/
			// private/access, handled below; skip it here.
			if seg != "key" {
				return true
			}
		}
	}
	joined := strings.Join(segments, "")
	for _, marker := range []string{
		"password", "passphrase", "token", "secret",
		"apikey", "privatekey", "accesskey", "sessionid",
		// Lane J 2026-12-25: magic_link /
		// verification_code / reset_code exported
		// their values verbatim.
		"magiclink", "verificationcode", "resetcode",
		"invitecode", "securitycode", "recoverycode",
		// Wave-7 review: joined spellings with no
		// credential segment of their own.
		"authcode", "backupcode", "signingkey",
		"encryptionkey", "masterkey", "sshkey",
	} {
		if strings.Contains(joined, marker) {
			return true
		}
	}
	return false
}

// scrubBodyForExport redacts credential-shaped fields in a
// body bound for an export file. A JSON body is walked
// structurally (escaped/camelCase keys included) and only
// re-marshalled when something was redacted, so clean
// bodies stay byte-for-byte; other bodies get textual
// redaction of credential pairs and Bearer/Basic material.
// Canary markers and ordinary fields are untouched. A bare
// unlabelled secret remains indistinguishable from data —
// stated limit, as with header values.
func scrubBodyForExport(body string) string {
	if body == "" {
		return body
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err == nil {
		if err := dec.Decode(&struct{}{}); err == io.EOF {
			if str, isStr := doc.(string); isStr {
				// A JSON string document never reached the
				// textual scrubber (2026-12-28).
				if scrubbed := scrubTextCredentials(str); scrubbed != str {
					raw, merr := json.Marshal(scrubbed)
					if merr == nil {
						return string(raw)
					}
				}
				return body
			}
			if scrubJSONCredentials(doc) {
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				if err := enc.Encode(doc); err == nil {
					return strings.TrimRight(buf.String(), "\n")
				}
			}
			return body
		}
	}
	return scrubTextCredentials(body)
}

// scrubJSONCredentials redacts credential-keyed values in
// place, reporting whether anything changed. String values
// elsewhere still get textual redaction (a nested
// "Authorization: Bearer …" echo); booleans/null under a
// credential key carry no secret and keep their shape.
func scrubJSONCredentials(v any) bool {
	changed := false
	switch node := v.(type) {
	case map[string]any:
		// Name/value carrier (lane L wave 15):
		// {"name":"password","value":"…"} names the
		// credential in a sibling member.
		for _, nameKey := range []string{"name", "key", "field"} {
			if name, ok := node[nameKey].(string); ok &&
				credentialKey(name) {
				for _, valueKey := range []string{"value", "data", "content"} {
					if value, ok := node[valueKey]; ok {
						switch value.(type) {
						case bool, nil:
						default:
							if value != "REDACTED" {
								node[valueKey] = "REDACTED"
								changed = true
							}
						}
					}
				}
			}
		}
		for key, value := range node {
			if credentialKey(key) {
				// An "authentication" object is a container
				// (Juice Shop: {token, umail, bid}); recurse
				// so its token is redacted but identity
				// evidence survives. Other credential-keyed
				// containers are redacted whole: a nested
				// {"value": …} must not dress past the check.
				if strings.EqualFold(key, "authentication") {
					if obj, isObj := value.(map[string]any); isObj {
						if scrubJSONCredentials(value) {
							changed = true
						}
						// A generic value/data member inside
						// an authentication container is the
						// credential itself (2026-12-28).
						for _, k := range []string{"value", "data", "key"} {
							if v, ok := obj[k]; ok {
								switch v.(type) {
								case bool, nil:
								default:
									if v != "REDACTED" {
										obj[k] = "REDACTED"
										changed = true
									}
								}
							}
						}
						continue
					}
				}
				switch value.(type) {
				case bool, nil:
				default:
					if value != "REDACTED" {
						node[key] = "REDACTED"
						changed = true
					}
				}
				continue
			}
			if s, ok := value.(string); ok {
				if scrubbed := scrubTextCredentials(s); scrubbed != s {
					node[key] = scrubbed
					changed = true
				}
				continue
			}
			if scrubJSONCredentials(value) {
				changed = true
			}
		}
	case []any:
		for i, value := range node {
			if s, ok := value.(string); ok {
				if scrubbed := scrubTextCredentials(s); scrubbed != s {
					node[i] = scrubbed
					changed = true
				}
				continue
			}
			if scrubJSONCredentials(value) {
				changed = true
			}
		}
	}
	return changed
}

var (
	// "password": "…" / 'token': '…' in non-JSON text.
	bodyJSONPairRe = regexp.MustCompile(
		`(?i)(["'][a-z0-9_-]*(?:token|secret|password|passwd|passphrase|passcode|pass|pin|auth|session|cookie|signature|credential|api[_-]?key|jwt|otp|refresh|access|magic[_-]?link|verification[_-]?code|reset[_-]?code)[a-z0-9_-]*["']\s*:\s*)["'][^"']*["']`)
	// password: … plain-text form (Bearer handled below).
	bodyColonPairRe = regexp.MustCompile(
		`(?i)\b([a-z0-9_-]*(?:token|secret|password|passwd|passphrase|passcode|pass|pin|api[_-]?key|refresh|access|magic[_-]?link|verification[_-]?code|reset[_-]?code)[a-z0-9_-]*\s*:\s*)[^\s,;]+`)
)

var (
	// XML element form: <password>…</password> (wave-7),
	// namespace prefix, CDATA content and one generic
	// nested value element included (lane L 2026-12-31:
	// <ns:access_token>, <![CDATA[…]]> and
	// <credentials><value>…</value></credentials> all
	// exported verbatim).
	bodyXMLElementRe = regexp.MustCompile(
		`(?is)(<(?:[a-z0-9_-]+:)?[a-z0-9_-]*(?:token|secret|password|passwd|passphrase|passcode|authcode|auth|session|cookie|signature|credential|api[_-]?key|jwt|otp|refresh|access|magic[_-]?link|verification[_-]?code|reset[_-]?code)[a-z0-9_-]*(?:\s[^>]*)?>)(?:<!\[CDATA\[.*?\]\]>|<(?:[a-z0-9_-]+:)?(?:value|data|key)(?:\s[^>]*)?>[^<]*</(?:[a-z0-9_-]+:)?(?:value|data|key)>|[^<]*)(</(?:[a-z0-9_-]+:)?[a-z0-9_-]+>)`)
	// XML/HTML attribute form: <user password="…"/> and
	// the form-field spelling name="password" value="…"
	// in either attribute order (lane L).
	bodyXMLAttrRe = regexp.MustCompile(
		`(?i)(\b[a-z0-9_-]*(?:token|secret|password|passwd|passphrase|passcode|authcode|auth|session|cookie|signature|credential|api[_-]?key|private[_-]?key|signing[_-]?key|jwt|otp|refresh|access|magic[_-]?link|verification[_-]?code|reset[_-]?code)[a-z0-9_-]*\s*=\s*)(?:"[^"]*"|'[^']*')`)
	bodyHTMLFormValueRe = regexp.MustCompile(
		`(?is)(\bname\s*=\s*["'][a-z0-9_-]*(?:token|secret|password|passwd|passphrase|passcode|auth|session|cookie|credential|api[_-]?key)[a-z0-9_-]*["'][^>]*?\b(?:value|content)\s*=\s*)(?:"[^"]*"|'[^']*')`)
	bodyHTMLFormValueFirstRe = regexp.MustCompile(
		`(?is)(\b(?:value|content)\s*=\s*)(?:"[^"]*"|'[^']*')(\s[^>]*?\bname\s*=\s*["'][a-z0-9_-]*(?:token|secret|password|passwd|passphrase|passcode|auth|session|cookie|credential|api[_-]?key)[a-z0-9_-]*["'])`)
	// Multipart field form: name="password" blank-line value.
	// Password-input value in either attribute order
	// (lane L wave 12).
	bodyPasswordInputRe = regexp.MustCompile(
		`(?is)(\btype\s*=\s*["']password["'][^>]*?\bvalue\s*=\s*)(?:"[^"]*"|'[^']*')`)
	bodyPasswordInputFirstRe = regexp.MustCompile(
		`(?is)(\bvalue\s*=\s*)(?:"[^"]*"|'[^']*')(\s[^>]*?\btype\s*=\s*["']password["'])`)
	bodyMultipartRe = regexp.MustCompile(
		`(?is)(name\s*=\s*["'][a-z0-9_-]*(?:token|secret|password|passwd|passphrase|passcode|authcode|auth|session|cookie|signature|credential|api[_-]?key|jwt|otp|refresh|access|magic[_-]?link|verification[_-]?code|reset[_-]?code)[a-z0-9_-]*["'][^\r\n]*(?:\r\n|\n)(?:[A-Za-z-]+:[^\r\n]*(?:\r\n|\n))*(?:\r\n|\n))(?:[^\r\n]*(?:\r\n|\n))*?(--[^\r\n]*)`)
	bodyMultipartLineRe = regexp.MustCompile(
		`(?is)(name\s*=\s*["'][a-z0-9_-]*(?:token|secret|password|passwd|passphrase|passcode|authcode|auth|session|cookie|signature|credential|api[_-]?key|jwt|otp|refresh|access|magic[_-]?link|verification[_-]?code|reset[_-]?code)[a-z0-9_-]*["'][^\r\n]*(?:\r\n|\n)(?:[A-Za-z-]+:[^\r\n]*(?:\r\n|\n))*(?:\r\n|\n))[^\r\n]+`)
	// YAML block scalar: the credential is the indented
	// lines under "password: |", not the "|" itself.
	bodyYAMLBlockRe = regexp.MustCompile(
		`(?im)^([ \t]*["']?[a-z0-9_-]*(?:token|secret|password|passwd|passphrase|passcode|auth|session|cookie|signature|credential|api[_-]?key|private[_-]?key|signing[_-]?key)[a-z0-9_-]*["']?[ \t]*:[ \t]*[|>][+-]?[ \t]*\r?\n)(?:[ \t]+[^\r\n]*(?:\r?\n|$))+`)
	// Quoted-key colon form with an unquoted value
	// ("session": … in YAML), and the whole-line
	// authorization/cookie colon form whose value is a
	// scheme plus credential ("authorization: Token …").
	bodyQuotedColonRe = regexp.MustCompile(
		`(?i)(["'][a-z0-9_-]*(?:token|secret|password|passwd|passphrase|passcode|auth|session|cookie|signature|credential|api[_-]?key|private[_-]?key|signing[_-]?key|csrf|xsrf)[a-z0-9_-]*["']\s*:\s*)(?:"[^"]*"|'[^']*'|[^\s,;\]}]+)`)
	// Bracket-nested form carriers: user[password]=…
	// (lane L wave 5).
	bodyBracketPairRe = regexp.MustCompile(
		`(?i)([a-z0-9_-]*\[[a-z0-9_-]*(?:token|secret|password|passwd|passphrase|passcode|auth|session|cookie|signature|credential|api[_-]?key|private[_-]?key)[a-z0-9_-]*\]\s*=\s*)[^\s&;,]+`)
	// YAML name/value carrier across two lines.
	bodyYAMLNameValueRe = regexp.MustCompile(
		`(?im)^([ \t]*-?[ \t]*name[ \t]*:[ \t]*["']?[a-z0-9_-]*(?:token|secret|password|passwd|auth|session|cookie|credential|api[_-]?key)[a-z0-9_-]*["']?[ \t]*\r?\n[ \t]*value[ \t]*:[ \t]*)[^\r\n]+`)
	// XML entry key carrier: <entry key="password">…
	bodyXMLEntryRe = regexp.MustCompile(
		`(?is)(<[^>]*\b(?:key|name|field)\s*=\s*["'][a-z0-9_-]*(?:token|secret|password|passwd|auth|session|cookie|credential|api[_-]?key)[a-z0-9_-]*["'][^>]*>)(?:<!\[CDATA\[.*?\]\]>|[^<]*)(</[^>]+>)`)
	bodyAuthColonRe = regexp.MustCompile(
		`(?im)\b((?:proxy-)?authorization|auth|cookie)(\s*:\s*)[^\r\n]+`)
)

func scrubTextCredentials(s string) string {
	s = bodyYAMLNameValueRe.ReplaceAllString(s, "${1}REDACTED")
	s = bodyYAMLBlockRe.ReplaceAllString(s, "${1}  REDACTED\n")
	s = bodyXMLEntryRe.ReplaceAllString(s, "${1}REDACTED${2}")
	s = bodyXMLElementRe.ReplaceAllString(s, "${1}REDACTED${2}")
	s = bodyHTMLFormValueRe.ReplaceAllString(s, `${1}"REDACTED"`)
	s = bodyHTMLFormValueFirstRe.ReplaceAllString(s, `${1}"REDACTED"${2}`)
	s = bodyPasswordInputRe.ReplaceAllString(s, `${1}"REDACTED"`)
	s = bodyPasswordInputFirstRe.ReplaceAllString(s, `${1}"REDACTED"${2}`)
	s = bodyXMLAttrRe.ReplaceAllString(s, `${1}"REDACTED"`)
	// Multiline value up to the next boundary, then the
	// single-line form for a truncated part (lane L wave 3).
	s = bodyMultipartRe.ReplaceAllString(s, "${1}REDACTED\r\n${2}")
	s = bodyMultipartLineRe.ReplaceAllString(s, "${1}REDACTED")
	s = allowlistedBearerRe.ReplaceAllString(s, "$1 REDACTED")
	s = allowlistedPassPinPairRe.ReplaceAllString(s, "$1=REDACTED")
	s = bodyJSONPairRe.ReplaceAllString(s, `${1}"REDACTED"`)
	s = bodyBracketPairRe.ReplaceAllString(s, "${1}REDACTED")
	s = bodyQuotedColonRe.ReplaceAllString(s, "${1}REDACTED")
	s = bodyAuthColonRe.ReplaceAllString(s, "${1}${2}REDACTED")
	// Segment-bounded colon form (the allowlisted-value
	// pattern): the older substring pattern missed
	// authorization/session/private_key entirely and
	// matched inside unrelated words.
	s = allowlistedCredColonRe.ReplaceAllString(s, "$1: REDACTED")
	s = allowlistedCredPairRe.ReplaceAllString(s, "$1=REDACTED")
	return scrubEncodedPairs(s)
}

// scrubEncodedPairs redacts form pairs whose credential
// name is percent-encoded (lane L wave 6):
// user%5Bpassword%5D=… and pass%77ord=… decode to the
// same carrier a form parser reads. The recorded name
// spelling and ordinary pairs are preserved.
func scrubEncodedPairs(s string) string {
	if !strings.Contains(s, "=") {
		return s
	}
	// Name/value split carrier (lane L wave 31).
	carrierValue := false
	for _, pair := range strings.FieldsFunc(s,
		func(r rune) bool { return r == '&' || r == ';' }) {
		name, value, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(decodePercentLayers(name)) {
		case "name", "key", "field":
			if credentialKey(decodePercentLayers(value)) {
				carrierValue = true
			}
		}
	}
	var out strings.Builder
	start := 0
	flush := func(end int) {
		chunk := s[start:end]
		name, _, hasValue := strings.Cut(chunk, "=")
		if hasValue {
			decoded := decodePercentLayers(name)
			judged := decoded
			if open := strings.IndexByte(decoded, '['); open >= 0 &&
				strings.HasSuffix(decoded, "]") && len(decoded) > open+2 {
				judged = decoded[open+1 : len(decoded)-1]
			}
			if carrierValue {
				switch strings.ToLower(decoded) {
				case "value", "data", "content":
					chunk = name + "=REDACTED"
				}
			}
			if credentialKey(judged) || urlCodeParam(judged) {
				chunk = name + "=REDACTED"
			}
		}
		out.WriteString(chunk)
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '&' || s[i] == ';' {
			flush(i)
			out.WriteByte(s[i])
			start = i + 1
		}
	}
	flush(len(s))
	return out.String()
}

// DumpExchanges writes exchanges in the Recorder.Export format: a
// JSON list of objects with the Exchange fields. Header records
// are written only when present on the Exchange, re-sanitised so
// no non-allowlisted value can be exported; cookies and auth
// material are never written.
//
// The write is atomic and never follows a planted link
// (wave 20B): a destination that already exists as
// anything but a regular file — symlink (dangling
// included), directory, FIFO, device — is refused with
// its target untouched, and a regular file is replaced
// via a same-directory temp file + fsync + rename at
// 0600, never truncated in place. Rename replaces the
// directory entry itself, so even a symlink swapped in
// after the check (TOCTOU) is replaced rather than
// followed, a hard-link sibling keeps its content, a
// crash or write failure leaves the previous recording
// whole, and concurrent dumps land whole, last one
// wins. The parent directory is the operator's chosen
// path and is neither created nor second-guessed; only
// the final component is guarded. The refusal error
// deliberately does not echo path, which can itself
// carry a secret.
func DumpExchanges(exchanges []models.Exchange, path string) error {
	if path == "" {
		return errors.New("recording output path is required")
	}
	records := make([]exchangeRecord, 0, len(exchanges))
	for _, e := range exchanges {
		records = append(records, toRecord(e))
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New(
				"recording output path exists and is not a regular file; refusing to follow it")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".b0la-recording-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	// On any failure below the temp must not linger
	// holding private bodies; after a successful rename
	// this remove is a harmless no-op.
	defer os.Remove(tmpName)
	// A recording carries private response bodies and
	// canary markers: owner-only, like a marker file.
	// CreateTemp already creates 0600; chmod explicitly
	// so the guarantee does not depend on that detail,
	// and a pre-existing world-readable file's mode
	// never carries over (the inode is new).
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	syncRecordingDir(dir)
	return nil
}

// syncRecordingDir best-effort fsyncs the destination
// directory so the rename itself is durable. Failure is
// not fatal: the recording is already in place, and
// some filesystems do not support directory sync.
func syncRecordingDir(dir string) {
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	defer f.Close()
	_ = f.Sync()
}

// LoadExchanges reads a file written by Recorder.Export back into
// Exchanges.
//
// Returns an error if the file is not a list of exchange objects
// with the exported fields.
// maxRecordingFileBytes bounds LoadExchanges/LoadHar so a
// hostile or corrupt capture cannot exhaust memory. It is
// a var so tests can lower it.
var maxRecordingFileBytes int64 = 512 << 20

func readRecordingFile(path string) ([]byte, error) {
	// A FIFO/device path would block or stream forever
	// (wave-7 review); recordings are regular files.
	if info, err := os.Stat(path); err != nil {
		return nil, err
	} else if !info.Mode().IsRegular() {
		return nil, errors.New("recording path is not a regular file; refusing to load it")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxRecordingFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxRecordingFileBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes; refusing to load it", path, maxRecordingFileBytes)
	}
	return raw, nil
}

func LoadExchanges(path string) ([]models.Exchange, error) {
	raw, err := readRecordingFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var items []map[string]any
	if err := dec.Decode(&items); err != nil {
		return nil, fmt.Errorf("%s does not contain an exchange list", path)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("%s does not contain an exchange list", path)
	}
	if items == nil {
		return nil, fmt.Errorf("%s does not contain an exchange list", path)
	}
	exchanges := make([]models.Exchange, 0, len(items))
	for i, item := range items {
		e, ok := recordToExchange(item)
		if !ok {
			return nil, fmt.Errorf("%s[%d] is not an exported exchange", path, i)
		}
		exchanges = append(exchanges, e)
	}
	return exchanges, nil
}

// recordToExchange converts one decoded export record to an
// Exchange, reporting false when a field is missing or mistyped.
func recordToExchange(item map[string]any) (models.Exchange, bool) {
	for _, field := range exchangeFields {
		if _, ok := item[field]; !ok {
			return models.Exchange{}, false
		}
	}
	label, ok := item["identity_label"].(string)
	if !ok {
		return models.Exchange{}, false
	}
	// Same normalisation as Request/HAR import: padding
	// or a newline in a foreign label must not split one
	// identity into two or inject report lines.
	label = normalizeLabel(label)
	method, ok := item["method"].(string)
	method = strings.ToUpper(strings.TrimSpace(method))
	if !ok || !validMethodToken(method) {
		return models.Exchange{}, false
	}
	url, ok := item["url"].(string)
	url = strings.TrimSpace(url)
	if !ok || url == "" || hasURLControl(url) {
		return models.Exchange{}, false
	}
	url = scrubLoadedURL(url)
	status, ok := numberToInt(item["status"])
	if !ok || status < 100 || status > 599 {
		return models.Exchange{}, false
	}
	reqBody, ok := item["request_body"].(string)
	if !ok {
		return models.Exchange{}, false
	}
	respBody, ok := item["response_body"].(string)
	if !ok {
		return models.Exchange{}, false
	}
	reqHeaders, ok := parseHeaderRecords(item, "request_headers")
	if !ok {
		return models.Exchange{}, false
	}
	respHeaders, ok := parseHeaderRecords(item, "response_headers")
	if !ok {
		return models.Exchange{}, false
	}
	return models.Exchange{
		IdentityLabel:   label,
		Method:          method,
		URL:             url,
		Status:          status,
		RequestBody:     reqBody,
		ResponseBody:    respBody,
		RequestHeaders:  reqHeaders,
		ResponseHeaders: respHeaders,
	}, true
}

// parseHeaderRecords reads one optional header-record list.
// Absent means not captured (nil, ok). A present but
// malformed list rejects the record. Values are sanitised
// on load, so a foreign export carrying a secret value for
// a non-allowlisted header loses it here.
func parseHeaderRecords(item map[string]any, field string) ([]models.HeaderRecord, bool) {
	raw, present := item[field]
	if !present || raw == nil {
		return nil, true
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	out := make([]models.HeaderRecord, 0, len(list))
	for _, entry := range list {
		m, ok := entry.(map[string]any)
		if !ok {
			return nil, false
		}
		name, ok := m["name"].(string)
		if !ok || name == "" {
			return nil, false
		}
		presentFlag, _ := m["present"].(bool)
		value, _ := m["value"].(string)
		cookies, ok := parseCookieRecords(m)
		if !ok {
			return nil, false
		}
		csp, ok := parseCSPRecord(m)
		if !ok {
			return nil, false
		}
		out = append(out, models.HeaderRecord{
			Name: name, Present: presentFlag, Value: value, Cookies: cookies, CSP: csp,
		})
	}
	return SanitizeHeaders(out), true
}

// parseCookieRecords reads the optional cookie-flags list
// of one header record. Only the known boolean/category
// fields are read — a foreign "name"/"value" field inside
// a cookie entry is ignored here and can never re-export.
// A present but malformed list rejects the record.
// Sanitisation (SanitizeHeaders, called by the caller)
// then drops flags on non-set-cookie records and coerces
// SameSite/prefix to categories.
func parseCookieRecords(m map[string]any) ([]models.CookieFlags, bool) {
	raw, present := m["cookies"]
	if !present || raw == nil {
		return nil, true
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	out := make([]models.CookieFlags, 0, len(list))
	for _, entry := range list {
		cm, ok := entry.(map[string]any)
		if !ok {
			return nil, false
		}
		var flags models.CookieFlags
		for field, dst := range map[string]*bool{
			"session_like":   &flags.SessionLike,
			"secure":         &flags.Secure,
			"httponly":       &flags.HTTPOnly,
			"path_present":   &flags.PathPresent,
			"domain_present": &flags.DomainPresent,
			"path_root":      &flags.PathRoot,
		} {
			if v, present := cm[field]; present {
				b, ok := v.(bool)
				if !ok {
					return nil, false
				}
				*dst = b
			}
		}
		if v, present := cm["samesite"]; present {
			sv, ok := v.(string)
			if !ok {
				return nil, false
			}
			flags.SameSite = sv
		}
		if v, present := cm["prefix"]; present {
			sv, ok := v.(string)
			if !ok {
				return nil, false
			}
			flags.Prefix = sv
		}
		out = append(out, flags)
	}
	return out, true
}

// parseCSPRecord reads the optional CSP-shape object of
// one header record. Only the known boolean category
// fields are read — a foreign "value"/"nonce" field
// inside the shape is ignored here and can never
// re-export. Sanitisation (SanitizeHeaders, called by
// the caller) drops the shape on non-CSP records.
func parseCSPRecord(m map[string]any) (*models.CSPShape, bool) {
	raw, present := m["csp"]
	if !present || raw == nil {
		return nil, true
	}
	cm, ok := raw.(map[string]any)
	if !ok {
		return nil, false
	}
	var shape models.CSPShape
	for field, dst := range map[string]*bool{
		"script_src_set":        &shape.ScriptSrcSet,
		"default_src_set":       &shape.DefaultSrcSet,
		"script_unsafe_inline":  &shape.ScriptUnsafeInline,
		"script_unsafe_eval":    &shape.ScriptUnsafeEval,
		"script_wildcard":       &shape.ScriptWildcard,
		"script_data_blob":      &shape.ScriptDataBlob,
		"script_nonce_or_hash":  &shape.ScriptNonceOrHash,
		"script_strict_dynamic": &shape.ScriptStrictDynamic,
		"style_unsafe_inline":   &shape.StyleUnsafeInline,
		"object_src_none":       &shape.ObjectSrcNone,
		"base_uri_set":          &shape.BaseURISet,
		"frame_ancestors_set":   &shape.FrameAncestorsSet,
		"form_action_set":       &shape.FormActionSet,
		"upgrade_insecure":      &shape.UpgradeInsecure,
		"trusted_types":         &shape.TrustedTypes,
	} {
		if v, present := cm[field]; present {
			b, ok := v.(bool)
			if !ok {
				return nil, false
			}
			*dst = b
		}
	}
	return &shape, true
}

// numberToInt converts a JSON number (decoded with UseNumber) to an
// int, reporting false for non-numbers and non-integers.
func numberToInt(v any) (int, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := strconv.Atoi(n.String())
	if err != nil {
		return 0, false
	}
	return i, true
}

// LoadHar reads a HAR 1.2 capture (Chrome DevTools, Burp,
// mitmproxy, …) into Exchange values labelled identityLabel.
//
// HAR has no identity concept: the caller asserts which identity
// produced the capture — in practice one browser profile per test
// account, exported separately per account. Only the fields the
// Exchange model carries are imported (method, URL, status,
// request/response bodies); the capture's headers and cookies —
// where its auth material lives — are dropped by construction,
// exactly as Recorder.Export drops them.
//
// Entries that lack a request method/URL or a response status
// (websocket handshakes, malformed rows) are skipped. A response
// body declared base64 in the HAR content encoding is decoded.
// Returns an error when the file is not a HAR document with a
// log.entries list, or when a base64 body cannot be decoded.
func LoadHar(path, identityLabel string) ([]models.Exchange, error) {
	return LoadHarWithHeaders(path, identityLabel, false)
}

// LoadHarWithHeaders is LoadHar with opt-in header capture:
// when captureHeaders is true, sanitised header records
// (names + presence, allowlisted values only) are imported
// from the capture; secret values are dropped by
// SanitizeHeaders and never reach the Exchange.
func LoadHarWithHeaders(path, identityLabel string, captureHeaders bool) ([]models.Exchange, error) {
	raw, err := readRecordingFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var data any
	if err := dec.Decode(&data); err != nil {
		return nil, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("%s is not a HAR file (trailing data)", path)
	}
	doc, ok := data.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not a HAR file (no log.entries list)", path)
	}
	log, ok := doc["log"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not a HAR file (no log.entries list)", path)
	}
	entries, ok := log["entries"].([]any)
	if !ok {
		return nil, fmt.Errorf("%s is not a HAR file (no log.entries list)", path)
	}
	exchanges := make([]models.Exchange, 0, len(entries))
	for _, entry := range entries {
		entryMap, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		exchange, ok, err := harEntryToExchange(entryMap, identityLabel, path, captureHeaders)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		exchanges = append(exchanges, exchange)
	}
	return exchanges, nil
}

// harEntryToExchange converts one HAR entry to an Exchange.
// The second return value is false for entries to skip (missing
// method, URL or integer status); err is non-nil only for an
// undecodable base64 response body.
func harEntryToExchange(entry map[string]any, identityLabel, path string, captureHeaders bool) (models.Exchange, bool, error) {
	request, ok := entry["request"].(map[string]any)
	if !ok {
		return models.Exchange{}, false, nil
	}
	response, ok := entry["response"].(map[string]any)
	if !ok {
		return models.Exchange{}, false, nil
	}
	methodRaw, _ := request["method"].(string)
	method := strings.ToUpper(strings.TrimSpace(methodRaw))
	urlRaw, _ := request["url"].(string)
	// Fragments and embedded credentials can carry
	// tokens; never sent as-is, never stored.
	reqURL := scrubRecordedURL(strings.TrimSpace(urlRaw))
	status, ok := numberToInt(response["status"])
	if !validMethodToken(method) || reqURL == "" || hasURLControl(reqURL) ||
		!ok || status < 100 || status > 599 {
		// Status 0 (failed request) and other non-HTTP
		// statuses are not exchanges; importing them
		// would fabricate judgeable traffic.
		return models.Exchange{}, false, nil
	}
	requestBody := ""
	if postData, ok := request["postData"].(map[string]any); ok {
		if text, ok := postData["text"].(string); ok && text != "" {
			requestBody = text
		} else if params, ok := postData["params"].([]any); ok {
			// Form captures often carry params with no
			// text body; rebuild the urlencoded body.
			form := url.Values{}
			for _, item := range params {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				name, _ := m["name"].(string)
				value, _ := m["value"].(string)
				if name != "" {
					form.Add(name, value)
				}
			}
			requestBody = form.Encode()
		}
	}
	responseBody := ""
	if content, ok := response["content"].(map[string]any); ok {
		if text, ok := content["text"].(string); ok {
			if encoding, _ := content["encoding"].(string); strings.EqualFold(encoding, "base64") {
				decoded, err := decodeHarBase64(text)
				if err != nil {
					return models.Exchange{}, false, fmt.Errorf(
						"%s: undecodable base64 response body for %s %s", path, method, errorURL(reqURL))
				}
				responseBody = string(decoded)
			} else {
				responseBody = text
			}
		}
	}
	exchange := models.Exchange{
		IdentityLabel: normalizeLabel(identityLabel),
		Method:        method,
		URL:           reqURL,
		Status:        status,
		RequestBody:   requestBody,
		ResponseBody:  responseBody,
	}
	if captureHeaders {
		exchange.RequestHeaders = harHeaders(request["headers"])
		exchange.ResponseHeaders = harHeaders(response["headers"])
	}
	return exchange, true, nil
}

// decodeHarBase64 decodes a HAR base64 body tolerating
// the whitespace wrapping and alphabet/padding variants
// real exporters emit.
func decodeHarBase64(text string) ([]byte, error) {
	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, text)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if decoded, err := enc.DecodeString(clean); err == nil {
			return decoded, nil
		}
	}
	return base64.StdEncoding.DecodeString(clean)
}

// normalizeHeaderName folds case and the '_'/'-'/'.'
// separator spellings some servers treat as one header.
func normalizeHeaderName(name string) string {
	return strings.NewReplacer("_", "-", ".", "-").
		Replace(strings.ToLower(strings.TrimSpace(name)))
}

// credentialHeaderName reports whether a per-request header
// name is a credential carrier by shape, beyond the named
// list in Request: any api-key/token/secret/session/
// authorization/cookie/signature spelling, in any separator
// or joined form. A bare "auth" segment alone does not
// count (X-Novel-Auth is an unclassified header whose
// presence capture records; auth beside key/token does).
func credentialHeaderName(name string) bool {
	joined := strings.ReplaceAll(
		normalizeHeaderName(name), "-", "")
	for _, marker := range []string{
		"apikey", "token", "secret", "signature", "session",
		"authorization", "cookie", "password", "passwd",
		"credential", "jwt", "bearer", "privatekey",
		"accesskey", "authkey",
	} {
		if strings.Contains(joined, marker) {
			return true
		}
	}
	for _, seg := range strings.Split(
		normalizeHeaderName(name), "-") {
		switch seg {
		case "otp", "totp", "hmac", "sid", "pin":
			return true
		}
	}
	return false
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
// field, dropping format characters, so padding cannot
// split one identity into two and a newline cannot
// inject lines into reports that print the label.
// scrubRecordedURL removes the parts of a URL that must
// never reach a recording: the fragment (can carry OAuth
// tokens, never sent to the server), any userinfo
// (embedded credentials), and credential-named parameters
// (query or matrix: access_token=…, ;jsessionid=…) — a
// reset/presigned token in a recorded URL is a live
// credential in every export. Everything else is preserved
// byte-for-byte; ordinary query parameters are request
// evidence. Applied where a recording is created: live
// recording, HAR import and dump/export.
func scrubRecordedURL(raw string) string {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		raw = raw[:i]
	}
	return scrubCredentialURLParams(scrubCredentialPathSegments(scrubUserinfo(raw)))
}

// decodePercentLayers folds up to three percent-encoding
// layers for judging only (lane AR 2026-12-29): a
// double-encoded name (tok%2565n) is "token" to a stack that
// decodes twice, the same layering replay's carrier gates
// assume, so the scrubber must not stop at one decode.
func decodePercentLayers(s string) string {
	for i := 0; i < 3; i++ {
		un, err := url.QueryUnescape(s)
		if err != nil || un == s {
			break
		}
		s = un
	}
	return s
}

// benignPurposeNext reports whether the segment after a
// credential-purpose segment is a well-known page, not a
// secret, in any percent-encoded spelling.
func benignPurposeNext(value string) bool {
	switch strings.ToLower(decodePercentLayers(value)) {
	case "", "login", "logout", "refresh", "callback",
		"authorize", "token", "revoke", "userinfo":
		return true
	}
	return false
}

// scrubCredentialPathSegments redacts the segment after a
// credential-purpose segment (/reset-password/<token>,
// /magic-link/<token>, /invite/<code>): a path-carried
// credential is the same live secret as ?token=
// (review 2026-12-28). Ordinary segments stay verbatim.
func scrubCredentialPathSegments(raw string) string {
	head, rest := raw, ""
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		head, rest = raw[:i], raw[i:]
	}
	segs := strings.Split(head, "/")
	purpose := func(name string) bool {
		// Percent-encoded and underscore spellings name the
		// same purpose segment (/%72eset/…, /reset_password/…):
		// decode bounded layers before matching (lane AR
		// 2026-12-29), as the parameter scrubber now does.
		name = strings.ReplaceAll(strings.ToLower(decodePercentLayers(name)), "_", "-")
		switch name {
		case "reset-password", "reset", "magic-link", "magic",
			"invite", "token", "session", "verify", "confirm",
			"unsubscribe", "api-key", "auth",
			// Compound purpose segments (lane L wave 2).
			"password-reset", "forgot-password",
			"accept-invite", "share", "activate",
			"activation", "redeem", "claim", "join":
			return true
		}
		return false
	}
	for i, seg := range segs {
		name := seg
		if j := strings.IndexByte(name, ';'); j >= 0 {
			name = name[:j]
		}
		// An encoded slash folds purpose and secret into one
		// segment (/reset%2f<secret>): judge the decoded
		// halves, or the secret exports whole.
		if decoded := decodePercentLayers(name); decoded != name {
			if parts := strings.FieldsFunc(decoded, func(r rune) bool {
				return r == '/' || r == '\\'
			}); len(parts) > 1 && purpose(parts[0]) &&
				len(parts[1]) >= 6 && !benignPurposeNext(parts[1]) {
				segs[i] = "REDACTED"
				continue
			}
		}
		if !purpose(name) {
			continue
		}
		if i+1 >= len(segs) {
			continue
		}
		next := segs[i+1]
		value := next
		suffix := ""
		if j := strings.IndexByte(next, ';'); j >= 0 {
			value, suffix = next[:j], next[j:]
		}
		if benignPurposeNext(value) {
			continue
		}
		if len(value) >= 6 {
			segs[i+1] = "REDACTED" + suffix
		}
	}
	return strings.Join(segs, "/") + rest
}

// scrubLoadedURL is the exchange-load boundary. Fragment
// and userinfo are still scrubbed (2026-12-19), but
// credential-named parameter values are preserved: the
// export file already holds them, load is the analysis
// input (apikeyleak's key_in_url_served verdict and
// ownership-by-hash are unreachable if the loader redacts
// the value first — the 2026-12-23 lane-L extension of
// scrubRecordedURL to credential params blinded exactly
// that inventory), and bodies are likewise preserved on
// load for the same reason. Nothing new is persisted by
// loading; a re-export passes through toRecord and
// scrubRecordedURL, so the value never reaches a new file,
// and analysis output renders endpoint templates with the
// query stripped.
func scrubLoadedURL(raw string) string {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		raw = raw[:i]
	}
	return scrubUserinfo(raw)
}

// urlCodeParam reports whether a URL parameter name
// carries a code segment (code, verification_code,
// reset-code): in a URL that is an OAuth/verification
// credential, unlike a bare "code" body field, which is
// usually a status or country code and stays evidence
// (lane J 2026-12-25).
func urlCodeParam(name string) bool {
	for _, seg := range strings.FieldsFunc(strings.ToLower(name),
		func(r rune) bool { return r == '_' || r == '-' || r == '.' }) {
		switch seg {
		case "code",
			// One-time purpose credentials (lane L
			// wave 4): ?reset= / ?magic= / ?invite=
			// values are live credentials in a URL.
			"reset", "magic", "invite", "share",
			"verification", "activate", "redeem",
			"claim", "join":
			return true
		}
	}
	return false
}

// scrubCredentialURLParams redacts values of credential-
// named parameters after '?' (pairs split on '&' or ';')
// and matrix parameters after ';' in the path. Names are
// percent-decoded before matching, so access%5Ftoken and
// %74oken cannot dress past the check; the original
// spelling and all other bytes are preserved.
func scrubCredentialURLParams(raw string) string {
	carrierValue := false
	scrubPair := func(pair string) string {
		name, _, hasValue := strings.Cut(pair, "=")
		if hasValue {
			decoded := decodePercentLayers(name)
			// Name/value split across parameters
			// (lane L wave 16).
			if carrierValue {
				switch strings.ToLower(decoded) {
				case "value", "data", "content":
					return name + "=REDACTED"
				}
			}
			if credentialKey(decoded) || urlCodeParam(decoded) {
				return name + "=REDACTED"
			}
		}
		// Encoded separators hide a credential pair inside a
		// benign one (x=1%26token%3d…, or token%3d… with no
		// literal '='): judge the decode-then-parse expansion
		// too, and redact the whole pair rather than leave
		// the secret in an export (lane AR 2026-12-29).
		if expanded := decodePercentLayers(pair); expanded != pair {
			for _, sub := range strings.FieldsFunc(expanded, func(r rune) bool {
				return r == '&' || r == ';'
			}) {
				subName, subValue, ok := strings.Cut(sub, "=")
				if ok && subValue != "" &&
					(credentialKey(subName) || urlCodeParam(subName)) {
					if hasValue {
						return name + "=REDACTED"
					}
					return "REDACTED"
				}
			}
		}
		return pair
	}
	scrubList := func(list string, seps string) string {
		carrierValue = false
		for _, pair := range strings.FieldsFunc(list,
			func(r rune) bool { return strings.ContainsRune(seps, r) }) {
			name, value, ok := strings.Cut(pair, "=")
			if !ok {
				continue
			}
			switch strings.ToLower(decodePercentLayers(name)) {
			case "name", "key", "field":
				if credentialKey(decodePercentLayers(value)) {
					carrierValue = true
				}
			}
		}
		var out strings.Builder
		start := 0
		for i := 0; i <= len(list); i++ {
			if i == len(list) || strings.IndexByte(seps, list[i]) >= 0 {
				out.WriteString(scrubPair(list[start:i]))
				if i < len(list) {
					out.WriteByte(list[i])
				}
				start = i + 1
			}
		}
		return out.String()
	}
	base, query, hasQuery := strings.Cut(raw, "?")
	// Matrix parameters live in the path, after the
	// authority; only ';' segments there are pairs.
	if i := strings.Index(base, "://"); i >= 0 {
		if j := strings.IndexByte(base[i+3:], '/'); j >= 0 {
			head, path := base[:i+3+j], base[i+3+j:]
			if k := strings.IndexByte(path, ';'); k >= 0 {
				base = head + path[:k+1] + scrubList(path[k+1:], ";/")
			}
		}
	} else if k := strings.IndexByte(base, ';'); k >= 0 {
		base = base[:k+1] + scrubList(base[k+1:], ";/")
	}
	if !hasQuery {
		return base
	}
	return base + "?" + scrubList(query, "&;")
}

// scrubUserinfo strips "user:pass@" from every authority
// in s (a recorded URL, or an allowlisted header value
// such as an Origin a hostile peer filled with
// credentials). String surgery, not url.Parse, so the
// rest of the value is preserved exactly.
func scrubUserinfo(s string) string {
	search := 0
	for search < len(s) {
		var start int
		if search == 0 && strings.HasPrefix(s, "//") {
			start = 2
		} else {
			i := strings.Index(s[search:], "://")
			if i < 0 {
				return s
			}
			start = search + i + 3
		}
		end := len(s)
		for j := start; j < len(s); j++ {
			if strings.IndexByte("/?# \t\"'", s[j]) >= 0 {
				end = j
				break
			}
		}
		if at := strings.LastIndexByte(s[start:end], '@'); at >= 0 {
			s = s[:start] + s[start+at+1:]
			end -= at + 1
		}
		search = end
	}
	return s
}

// errorURL is the form of a URL safe for an error string
// (logs, reports): scrubRecordedURL plus the query cut,
// since a query can carry access tokens.
func errorURL(raw string) string {
	raw = scrubRecordedURL(raw)
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw = raw[:i]
	}
	return raw
}

// scrubURLError rewrites a *url.Error's URL to errorURL
// form so transport/construction errors cannot echo a
// query token or embedded credentials. Other errors pass
// through unchanged; wrapping (errors.Is/As) is kept.
func scrubURLError(err error) error {
	if ue, ok := err.(*url.Error); ok {
		clone := *ue
		clone.URL = errorURL(ue.URL)
		return &clone
	}
	return err
}

// validMethodToken reports whether m is an RFC 9110
// token, the only shape an HTTP method may take. A
// foreign file's "G ET" is not an exchange.
func validMethodToken(m string) bool {
	if m == "" {
		return false
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		ok := ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
			('0' <= c && c <= '9') ||
			strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !ok {
			return false
		}
	}
	return true
}

// hasURLControl reports whether s carries a control
// character (tab included): such a URL in a foreign
// file could forge log/report lines.
func hasURLControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func copyStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func normalizeLabel(label string) string {
	fields := strings.Fields(foldNameLookalikes(label))
	if len(fields) == 0 {
		return ""
	}
	name := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x200b && r <= 0x200f) ||
			(r >= 0x202a && r <= 0x202e) || r == 0xfeff {
			return -1
		}
		return r
	}, fields[0])
	// A secret/comma-shaped label must not print in an
	// export or forge a multi-identity list (wave-7);
	// hash suffix keeps distinct labels distinct.
	lower := strings.ToLower(name)
	for _, prefix := range []string{"whsec_", "sk-", "sk_live", "rk_live",
		"ghp_", "github_pat_", "glpat-", "npm_", "hf_", "xoxb-", "xoxe-"} {
		if strings.Contains(lower, prefix) || strings.ContainsAny(name, ",;=@") {
			sum := sha256.Sum256([]byte(name))
			return "{redacted}~" + hex.EncodeToString(sum[:4])
		}
	}
	if utf8.RuneCountInString(name) > 128 {
		sum := sha256.Sum256([]byte(name))
		return string([]rune(name)[:64]) + "…~" + hex.EncodeToString(sum[:4])
	}
	return name
}

// foldNameLookalikes folds fullwidth/math/circled/
// homoglyph spellings and drops format/combining
// characters, so a disguised credential name or
// identity label judges as its plain spelling.
func foldNameLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) ||
			unicode.Is(unicode.Cf, r) {
			return -1
		}
		if folded, ok := foldExtraLetter(r); ok {
			return folded
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if folded, ok := homoglyphLetters[r]; ok {
			return folded
		}
		return r
	}, s)
}

// foldExtraLetter folds math/circled/squared/small-cap
// letter spellings to the ASCII letter they imitate
// (wave-7 review): a destructive verb spelled with them
// is the same verb to a normalising server.
func foldExtraLetter(r rune) (rune, bool) {
	for _, block := range []struct{ start, base rune }{
		{0x1d400, 'A'}, {0x1d41a, 'a'}, {0x1d434, 'A'}, {0x1d44e, 'a'},
		{0x1d468, 'A'}, {0x1d482, 'a'}, {0x1d504, 'A'}, {0x1d51e, 'a'},
		{0x1d538, 'A'}, {0x1d552, 'a'}, {0x1d56c, 'A'}, {0x1d586, 'a'},
		{0x1d5a0, 'A'}, {0x1d5ba, 'a'}, {0x1d5d4, 'A'}, {0x1d5ee, 'a'},
		{0x1d608, 'A'}, {0x1d622, 'a'}, {0x1d63c, 'A'}, {0x1d656, 'a'},
		{0x1d670, 'A'}, {0x1d68a, 'a'},
		{0x24b6, 'A'}, {0x24d0, 'a'}, {0x249c, 'a'},
		{0x1f130, 'A'}, {0x1f170, 'A'}, {0x1f1e6, 'A'},
	} {
		if r >= block.start && r < block.start+26 {
			return block.base + (r - block.start), true
		}
	}
	if r == 0x210e {
		return 'h', true
	}
	if small, ok := smallCaps[r]; ok {
		return small, true
	}
	return r, false
}

var smallCaps = map[rune]rune{
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e', 'ꜰ': 'f',
	'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l',
	'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o', 'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r',
	'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y',
	'ᴢ': 'z',
}

var homoglyphLetters = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x',
	'у': 'y', 'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j', 'һ': 'h',
	'ԁ': 'd', 'ӏ': 'l', 'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K',
	'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'І': 'I', 'Ѕ': 'S', 'Ј': 'J', 'α': 'a', 'ο': 'o',
	'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'κ': 'k', 'ι': 'i',
	'ν': 'v', 'ω': 'w', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H',
	'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P',
	'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
}
