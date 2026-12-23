// Package session is the identity engine, part 2: login flows and
// session management (Week 2).
//
// The identities loader only reads *static* auth material from a YAML
// file, so a run against a lab whose JWTs expired (or whose database
// was reset) would silently record 401s and the ownership map would
// learn nothing. This package turns credentials into a live Identity
// inside the tool: it POSTs a login flow, extracts the token from the
// JSON response, and hands back an Identity the recorder can use.
//
// Login flows proven against the labs (see
// labs/reprovision.py, which does the same calls outside the tool):
//
//   - crAPI: POST /identity/api/auth/login {"email","password"} ->
//     200 {"token": "<jwt>"}; the token travels as
//     Authorization: Bearer.
//   - Juice Shop: POST /rest/user/login {"email","password"} -> 200
//     {"authentication": {"token": "<jwt>"}}; the token travels as
//     Authorization: Bearer AND as the "token" cookie, because Juice
//     /rest endpoints read the cookie, not the header.
//
// Registration / signup stays a provisioning concern of the lab
// scripts: this package only logs in. Credentials are supplied at
// the call site (or from a gitignored seed file by the caller) and
// are never written to disk, never exported, and never appear in an
// error or a log line — errors carry a status code and a fixed
// reason, never a body, token or password.
package session

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// LoginFlow describes one login endpoint: where to log in, where the
// token lives in the JSON reply, and how the token travels afterwards.
type LoginFlow struct {
	// Label is the identity this flow logs in as ("alice", "bob").
	Label string
	// LoginURL is the login endpoint, e.g.
	// "http://127.0.0.1:8080/identity/api/auth/login".
	LoginURL string
	// TokenJSONPath is the dotted path to the token in the JSON
	// response body: "token" for crAPI, "authentication.token" for
	// Juice Shop.
	TokenJSONPath string
	// HeaderName is the auth header the token travels in, e.g.
	// "Authorization". Empty means no header is set.
	HeaderName string
	// BearerPrefix, when true, prefixes the token with "Bearer " in
	// the header value.
	BearerPrefix bool
	// CookieNames lists the cookies the token is also planted in,
	// e.g. ["token"] for Juice Shop. Empty means no cookies.
	CookieNames []string
}

// Credentials are the login credentials for one identity. Both labs
// use email + password.
type Credentials struct {
	Email    string
	Password string
}

// String renders credentials without the password.
func (c Credentials) String() string {
	// Email is caller-supplied: never let it inject log
	// lines or terminal escapes via %v (wave5-K).
	return "Credentials{Email:" + sanitizeForError(c.Email) + ", Password:<redacted>}"
}

// GoString keeps %#v formatting redacted too.
func (c Credentials) GoString() string { return c.String() }

// LoginError is returned when a login fails. It carries the label, the
// HTTP status when one was received (0 when the failure happened
// before any response), and a fixed reason. It never contains a token,
// a password, or any part of a response body.
type LoginError struct {
	Label  string
	Status int
	Reason string
}

func (e *LoginError) Error() string {
	// Label/Reason can carry caller- or config-supplied
	// text: never let control or format characters inject
	// extra log lines or terminal escapes via an error.
	label, reason := sanitizeForError(e.Label), sanitizeForError(e.Reason)
	if e.Status != 0 {
		return fmt.Sprintf("login for identity '%s' failed: %s (status %d)", label, reason, e.Status)
	}
	return fmt.Sprintf("login for identity '%s' failed: %s", label, reason)
}

// sanitizeForError replaces control/format runes with '?'.
func sanitizeForError(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, s)
}

// validLabel reports whether label is a safe identity key:
// non-empty, unpadded, and free of whitespace, control and
// format runes (log spoofing and lookalike identities).
// Whitespace anywhere is refused, not just padding: the
// recorder normalises labels to their first field, so
// "alice bob" and "alice" would merge into one recorded
// identity (2026-12-23).
func validLabel(label string) bool {
	if label == "" || label != strings.TrimSpace(label) {
		return false
	}
	for _, r := range label {
		if unicode.IsSpace(r) || unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// validateCredentials checks credential shape before any
// traffic: a non-empty password (sent verbatim, spaces and
// all) and an email with no whitespace/control/format
// runes. The values never appear in the error.
func validateCredentials(label string, creds Credentials) error {
	if strings.TrimSpace(creds.Email) == "" ||
		strings.TrimSpace(creds.Password) == "" {
		return &LoginError{Label: label, Reason: "credentials have an empty email or password"}
	}
	for _, r := range creds.Email {
		if unicode.IsSpace(r) || unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) {
			return &LoginError{Label: label, Reason: "credentials email has whitespace or control characters"}
		}
	}
	if len(creds.Email) > 320 || len(creds.Password) > 4096 {
		return &LoginError{Label: label, Reason: "credentials email or password is oversized"}
	}
	return nil
}

// Validate checks a flow before any traffic is sent.
func (f LoginFlow) Validate() error {
	if strings.TrimSpace(f.Label) == "" {
		return &LoginError{Label: f.Label, Reason: "login flow has an empty label"}
	}
	if !validLabel(f.Label) || len(f.Label) > 128 {
		return &LoginError{Label: f.Label, Reason: "login flow label has padding or control characters"}
	}
	if strings.TrimSpace(f.LoginURL) == "" {
		return &LoginError{Label: f.Label, Reason: "login flow has an empty login URL"}
	}
	// The scope check approves a scheme-completed spelling;
	// the request must use that same absolute http(s) URL,
	// never a relative/schemeless one scope read differently.
	if len(f.LoginURL) > 8192 {
		return &LoginError{Label: f.Label, Reason: "login flow login URL is oversized"}
	}
	u, err := url.Parse(f.LoginURL)
	if err != nil || u.Hostname() == "" ||
		!(strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) {
		return &LoginError{Label: f.Label, Reason: "login flow login URL is not an absolute http(s) URL"}
	}
	// Userinfo would ride as a second, unrecorded credential
	// (and print wherever the flow is formatted); a fragment
	// is never sent and only confuses which endpoint was
	// approved. Scope rejects userinfo too, but config load
	// must not accept it either (wave31-BZ).
	if u.User != nil || u.Fragment != "" || u.RawFragment != "" {
		return &LoginError{Label: f.Label, Reason: "login flow login URL carries userinfo or a fragment"}
	}
	if strings.TrimSpace(f.TokenJSONPath) == "" {
		return &LoginError{Label: f.Label, Reason: "login flow has an empty token JSON path"}
	}
	parts := strings.Split(f.TokenJSONPath, ".")
	if len(parts) > 16 {
		return &LoginError{Label: f.Label, Reason: "login flow token JSON path is too deep"}
	}
	for _, part := range parts {
		if part == "" || len(part) > 128 || part != strings.TrimSpace(part) ||
			strings.ContainsAny(part, " \t\r\n\x00") {
			return &LoginError{Label: f.Label, Reason: "login flow token JSON path has an empty or padded part"}
		}
		for _, r := range part {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				return &LoginError{Label: f.Label, Reason: "login flow token JSON path has an empty or padded part"}
			}
		}
	}
	if f.HeaderName == "" && len(f.CookieNames) == 0 {
		return &LoginError{Label: f.Label, Reason: "login flow sets neither a header nor a cookie for the token"}
	}
	if f.BearerPrefix && f.HeaderName == "" {
		return &LoginError{Label: f.Label, Reason: "login flow bearer prefix has no header to prefix"}
	}
	if len(f.HeaderName) > 128 || len(f.CookieNames) > 32 {
		return &LoginError{Label: f.Label, Reason: "login flow header or cookie list is oversized"}
	}
	if f.HeaderName != "" && !isToken(f.HeaderName) {
		return &LoginError{Label: f.Label, Reason: "login flow header name is not a valid header name"}
	}
	// Planting a token in a transport/cookie header is
	// request smuggling or cookie confusion, not auth.
	switch strings.ToLower(f.HeaderName) {
	case "cookie", "set-cookie", "host", "content-length",
		"transfer-encoding", "connection", "te", "trailer",
		"upgrade", "proxy-authorization", "proxy-connection",
		"content-type", "content-encoding", "expect",
		"keep-alive", "x-forwarded-for", "x-forwarded-host",
		"x-forwarded-proto", "x-real-ip", "forwarded":
		return &LoginError{Label: f.Label, Reason: "login flow header name is a transport or cookie header"}
	}
	seenCookies := map[string]bool{}
	for _, name := range f.CookieNames {
		if len(name) > 128 || !isToken(name) {
			return &LoginError{Label: f.Label, Reason: "login flow cookie name is not a valid cookie name"}
		}
		if seenCookies[name] {
			return &LoginError{Label: f.Label, Reason: "login flow lists a cookie name twice"}
		}
		seenCookies[name] = true
	}
	return nil
}

// isToken reports whether s is an RFC 9110 token (valid
// header/cookie name): no separators, spaces or controls.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-',
			'.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

// maxLoginBody bounds a login response: a token reply is
// small; an unbounded read is a memory sink.
const maxLoginBody = 1 << 20

// defaultClient is the nil-client login client: direct
// (no proxy), bounded time, and redirects are NOT
// followed — a 307 would carry the credential body to
// whatever origin the login endpoint named, outside the
// scope check that approved the original URL.
func defaultClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{Proxy: nil},
		Timeout:   30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Login logs in as flow.Label and returns the live Identity.
//
// The login URL is scope-checked first: an out-of-scope URL returns
// an *OutOfScopeError before any traffic is sent. Credentials are
// POSTed as JSON {"email","password"}; the token is extracted at
// flow.TokenJSONPath and planted per the flow. A non-200 status, an
// unparseable body, or a missing/non-string token is a *LoginError.
func Login(client *http.Client, flow LoginFlow, creds Credentials, s *scope.Scope) (models.Identity, error) {
	if err := flow.Validate(); err != nil {
		return models.Identity{}, err
	}
	if err := validateCredentials(flow.Label, creds); err != nil {
		return models.Identity{}, err
	}
	if _, err := s.Check(flow.LoginURL); err != nil {
		return models.Identity{}, err
	}
	if client == nil {
		client = defaultClient()
	} else {
		// A caller-supplied client must not widen what scope
		// approved: following a 307/308 would carry the
		// credential body to an unapproved origin, and a
		// shared cookie jar would carry one identity's
		// cookies into another's login. Copy, never mutate
		// the caller's client; transport (e.g. a lab proxy)
		// is the caller's choice and stays (wave31-BZ).
		contained := *client
		contained.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
		contained.Jar = nil
		if contained.Timeout <= 0 || contained.Timeout > 2*time.Minute {
			contained.Timeout = 30 * time.Second
		}
		client = &contained
	}
	payload, err := json.Marshal(map[string]string{"email": creds.Email, "password": creds.Password})
	if err != nil {
		return models.Identity{}, &LoginError{Label: flow.Label, Reason: "could not encode login request"}
	}
	req, err := http.NewRequest(http.MethodPost, flow.LoginURL, bytes.NewReader(payload))
	if err != nil {
		return models.Identity{}, &LoginError{Label: flow.Label, Reason: "could not build login request"}
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return models.Identity{}, &LoginError{Label: flow.Label, Reason: "login request failed"}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxLoginBody+1))
	if err != nil {
		return models.Identity{}, &LoginError{Label: flow.Label, Status: resp.StatusCode, Reason: "could not read login response"}
	}
	if len(body) > maxLoginBody {
		return models.Identity{}, &LoginError{Label: flow.Label, Status: resp.StatusCode, Reason: "login response too large"}
	}
	if resp.StatusCode != http.StatusOK {
		return models.Identity{}, &LoginError{Label: flow.Label, Status: resp.StatusCode, Reason: "unexpected status"}
	}
	token, err := extractToken(body, flow.TokenJSONPath)
	if err != nil {
		return models.Identity{}, &LoginError{Label: flow.Label, Status: resp.StatusCode, Reason: err.Error()}
	}
	return buildIdentity(flow, token), nil
}

// extractToken walks a JSON document by dotted path and returns the
// string found there. The token value itself is never included in an
// error.
func extractToken(body []byte, path string) (string, error) {
	var doc any
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", fmt.Errorf("login response is not valid JSON")
	}
	current := doc
	for _, part := range strings.Split(path, ".") {
		m, ok := current.(map[string]any)
		if !ok {
			return "", fmt.Errorf("token missing at JSON path '%s'", path)
		}
		current, ok = m[part]
		if !ok {
			return "", fmt.Errorf("token missing at JSON path '%s'", path)
		}
	}
	token, ok := current.(string)
	if !ok || strings.TrimSpace(token) == "" {
		return "", fmt.Errorf("token missing at JSON path '%s'", path)
	}
	token = strings.TrimSpace(token)
	// The token is planted verbatim in a header and possibly
	// a cookie, and replayed on every later request: cap its
	// size, and allow only printable-ASCII cookie-octets
	// (no controls, DEL, quote, backslash, separators or
	// non-ASCII format/space characters to break out of the
	// planting or spoof logs).
	if len(token) > maxTokenLen {
		return "", fmt.Errorf("token at JSON path '%s' is too large", path)
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' ||
			c == ';' || c == ',' {
			return "", fmt.Errorf("token at JSON path '%s' has an unsafe shape", path)
		}
	}
	if reason := deadJWTReason(token); reason != "" {
		return "", fmt.Errorf("token at JSON path '%s' %s", path, reason)
	}
	return token, nil
}

// maxTokenLen bounds a planted token: real JWTs/opaque
// session tokens are far smaller; an unbounded one is
// replayed in every header/cookie.
const maxTokenLen = 8192

// deadJWTReason returns why token is a provably dead JWT
// (expired, or not yet valid), or "" when it is live, has
// no time claims, or is not a parseable JWT at all (opaque
// tokens are the server's business, checked by probing).
// Planting a dead JWT would silently 401 every request.
func deadJWTReason(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		payload, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return ""
		}
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return ""
	}
	now := float64(time.Now().Unix())
	if exp, ok := claimTime(claims["exp"]); ok && exp <= now {
		return "is already expired"
	}
	if nbf, ok := claimTime(claims["nbf"]); ok && nbf > now {
		return "is not yet valid"
	}
	return ""
}

// claimTime reads a NumericDate claim spelled as a JSON
// number or a quoted number (some issuers quote them).
func claimTime(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil
	}
	return 0, false
}

// buildIdentity plants the token per the flow: header (optionally
// Bearer-prefixed) and/or cookies.
func buildIdentity(flow LoginFlow, token string) models.Identity {
	id := models.Identity{
		Label:       flow.Label,
		AuthHeaders: make(map[string]string),
		Cookies:     make(map[string]string),
	}
	if flow.HeaderName != "" {
		value := token
		if flow.BearerPrefix {
			value = "Bearer " + token
		}
		id.AuthHeaders[flow.HeaderName] = value
	}
	for _, name := range flow.CookieNames {
		id.Cookies[name] = token
	}
	return id
}

// SessionManager holds one live session per identity label: the flow
// and credentials that produced it, and the current Identity. It is
// safe for concurrent use: the mutex guards the maps only, never the
// network I/O, so parallel crawls log in and refresh without
// serialising on each other (speed is an official requirement since
// the 2026-12-05 scope expansion).
type SessionManager struct {
	client  *http.Client
	scope   *scope.Scope
	mu      sync.Mutex
	flows   map[string]LoginFlow
	creds   map[string]Credentials
	current map[string]models.Identity
	// loginSeq/storedSeq order concurrent logins per label:
	// a slow login that started before a newer one must not
	// overwrite the newer token when it finally lands.
	loginSeq  map[string]uint64
	storedSeq map[string]uint64
	// refreshLocks coalesce EnsureFresh refreshes per
	// label: parallel refreshes would each invalidate
	// the previous token server-side. Direct Login stays
	// concurrent (sequence-guarded) by design.
	refreshLocks map[string]*sync.Mutex
}

// NewSessionManager returns an empty manager. A nil client gets the
// default direct (no-proxy) client. The scope and client are
// snapshotted: later mutation of the caller's allowlist map
// or transport must neither widen nor reroute this manager's
// logins (2026-12-23; a nil scope stays nil and refuses).
func NewSessionManager(client *http.Client, s *scope.Scope) *SessionManager {
	if client == nil {
		client = defaultClient()
	} else {
		snapshot := *client
		if transport, ok := snapshot.Transport.(*http.Transport); ok {
			snapshot.Transport = transport.Clone()
		}
		client = &snapshot
	}
	s = s.Clone()
	return &SessionManager{
		client:       client,
		scope:        s,
		flows:        make(map[string]LoginFlow),
		creds:        make(map[string]Credentials),
		current:      make(map[string]models.Identity),
		loginSeq:     make(map[string]uint64),
		storedSeq:    make(map[string]uint64),
		refreshLocks: make(map[string]*sync.Mutex),
	}
}

// Add registers a login flow with its credentials. A duplicate label
// or an invalid flow is an error; nothing is stored then.
func (m *SessionManager) Add(flow LoginFlow, creds Credentials) error {
	if m == nil {
		return &LoginError{Label: flow.Label, Reason: "no session manager"}
	}
	if err := flow.Validate(); err != nil {
		return err
	}
	if err := validateCredentials(flow.Label, creds); err != nil {
		return err
	}
	flow.CookieNames = append([]string(nil), flow.CookieNames...)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureMapsLocked()
	if _, exists := m.flows[flow.Label]; exists {
		return &LoginError{Label: flow.Label, Reason: "duplicate session label"}
	}
	// Same account under two labels on one host is one
	// principal: rotating per-login tokens would evade the
	// same-token check and manufacture cross-identity proof.
	for other, otherFlow := range m.flows {
		if canonicalEmail(m.creds[other].Email) == canonicalEmail(creds.Email) &&
			loginHost(otherFlow.LoginURL) == loginHost(flow.LoginURL) {
			return &LoginError{Label: flow.Label,
				Reason: "same login email as label " + other + " on this host; refusing masquerade session"}
		}
	}
	m.flows[flow.Label] = flow
	m.creds[flow.Label] = creds
	return nil
}

// Login logs in as label and stores the resulting Identity,
// replacing any previous session for that label.
func (m *SessionManager) Login(label string) (models.Identity, error) {
	return m.doLogin(label)
}

// refreshLockFor returns the per-label EnsureFresh lock,
// creating it on first use (zero-value managers included).
func (m *SessionManager) refreshLockFor(label string) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureMapsLocked()
	lock, ok := m.refreshLocks[label]
	if !ok {
		lock = &sync.Mutex{}
		m.refreshLocks[label] = lock
	}
	return lock
}

func (m *SessionManager) doLogin(label string) (models.Identity, error) {
	flow, creds, seq, ok := m.flowFor(label)
	if !ok {
		return models.Identity{}, &LoginError{Label: label, Reason: "unknown session label"}
	}
	id, err := Login(m.client, flow, creds, m.scope)
	if err != nil {
		return models.Identity{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if seq < m.storedSeq[label] {
		// A newer login already landed (and may have
		// invalidated this token server-side): keep it and
		// hand this caller the live identity instead.
		return copyIdentity(m.current[label]), nil
	}
	// One principal masquerading as two labels would
	// manufacture cross-identity proof: refuse a login
	// whose credential material matches another label's
	// live session (identities loader rule, same reason).
	for other, cur := range m.current {
		if other != label && sharesCredential(id, cur) {
			return models.Identity{}, &LoginError{Label: label,
				Reason: "login returned the same credential as label " + other + "; refusing masquerade session"}
		}
	}
	m.current[label] = copyIdentity(id)
	m.storedSeq[label] = seq
	return id, nil
}

// flowFor returns a copy of the registered flow and credentials for
// label, plus this login's sequence number, so the network call
// happens outside the lock.
// ensureMapsLocked lazily initialises a zero-value manager.
func (m *SessionManager) ensureMapsLocked() {
	if m.flows == nil {
		m.flows = make(map[string]LoginFlow)
	}
	if m.creds == nil {
		m.creds = make(map[string]Credentials)
	}
	if m.current == nil {
		m.current = make(map[string]models.Identity)
	}
	if m.loginSeq == nil {
		m.loginSeq = make(map[string]uint64)
	}
	if m.storedSeq == nil {
		m.storedSeq = make(map[string]uint64)
	}
	if m.refreshLocks == nil {
		m.refreshLocks = make(map[string]*sync.Mutex)
	}
}

// canonicalEmail folds spellings of one mailbox for the
// same-account check: case, fullwidth ASCII (a server
// that folds them sees one account) and a trailing root
// dot on the domain.
func canonicalEmail(email string) string {
	folded := strings.Map(func(r rune) rune {
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		return r
	}, email)
	return strings.TrimRight(strings.ToLower(folded), ".")
}

// loginHost canonicalises a login URL's host for the
// same-account check: lower case, root dots dropped, and
// every loopback spelling folded to "localhost" — the
// same account via 127.0.0.1 and via localhost is one
// principal, and rotating tokens would otherwise evade
// both masquerade checks (wave31-BZ).
func loginHost(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	host := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
	if decoded, err := url.PathUnescape(host); err == nil {
		host = strings.TrimRight(strings.ToLower(decoded), ".")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "localhost"
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return "localhost"
		}
		return ip.String()
	}
	// inet_aton loopback forms: 127.1, 2130706433,
	// 0x7f000001, 0177.0.0.1 all dial 127.0.0.1.
	parts := strings.Split(host, ".")
	if len(parts) <= 4 {
		values := make([]uint64, 0, len(parts))
		ok := true
		for _, part := range parts {
			v, good := parseAtonPart(part)
			if !good {
				ok = false
				break
			}
			values = append(values, v)
		}
		if ok && len(values) == 1 && values[0]>>24 == 127 && values[0] <= 0xffffffff ||
			ok && len(values) > 1 && values[0] == 127 {
			return "localhost"
		}
	}
	return host
}

func parseAtonPart(part string) (uint64, bool) {
	if part == "" {
		return 0, false
	}
	base, digits := 10, part
	switch {
	case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
		base, digits = 16, part[2:]
	case len(part) > 1 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	v, err := strconv.ParseUint(digits, base, 64)
	return v, err == nil
}

func (m *SessionManager) flowFor(label string) (LoginFlow, Credentials, uint64, bool) {
	if m == nil {
		return LoginFlow{}, Credentials{}, 0, false
	}
	m.mu.Lock()
	m.ensureMapsLocked()
	defer m.mu.Unlock()
	flow, ok := m.flows[label]
	if !ok {
		return LoginFlow{}, Credentials{}, 0, false
	}
	m.loginSeq[label]++
	return flow, m.creds[label], m.loginSeq[label], true
}

// LoginAll logs in every registered label, in label order for a
// stable sequence. The first failure stops the run and is returned;
// identities logged in before the failure stay stored.
func (m *SessionManager) LoginAll() error {
	if m == nil {
		return &LoginError{Reason: "no session manager"}
	}
	for _, label := range m.labels() {
		if _, err := m.Login(label); err != nil {
			return err
		}
	}
	return nil
}

// Identity returns the current live Identity for label, or false
// when that label has not logged in yet.
func (m *SessionManager) Identity(label string) (models.Identity, bool) {
	if m == nil {
		return models.Identity{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.current[label]
	if !ok {
		return models.Identity{}, false
	}
	return copyIdentity(id), true
}

// Labels returns the registered labels in sorted order.
func (m *SessionManager) Labels() []string { return m.labels() }

// Refresh re-logs in as label and stores the fresh Identity.
func (m *SessionManager) Refresh(label string) (models.Identity, error) {
	return m.Login(label)
}

// EnsureFresh checks whether label's session is still accepted by
// running probe with the current Identity. The probe returns the HTTP
// status it observed. When the probe reports 401, the session is
// refreshed exactly once and the fresh Identity is returned with
// refreshed=true, so the caller can retry the probe itself. Any other
// status returns the current Identity with refreshed=false. An unknown
// label, a missing session, or a probe error is an error.
func (m *SessionManager) EnsureFresh(label string, probe func(models.Identity) (int, error)) (models.Identity, bool, error) {
	if probe == nil {
		return models.Identity{}, false, &LoginError{Label: label, Reason: "no probe supplied"}
	}
	current, ok := m.Identity(label)
	if !ok {
		return models.Identity{}, false, &LoginError{Label: label, Reason: "no live session for label"}
	}
	// The probe gets its own copy: mutating it must not
	// poison the identity returned to the caller.
	status, err := probe(copyIdentity(current))
	if err != nil {
		return models.Identity{}, false, err
	}
	if status != http.StatusUnauthorized {
		return current, false, nil
	}
	// Coalesce concurrent refreshes: if another caller
	// already replaced the session we probed, hand back
	// that fresh identity instead of logging in again
	// (which could invalidate theirs server-side).
	lock := m.refreshLockFor(label)
	lock.Lock()
	defer lock.Unlock()
	if now, ok := m.Identity(label); ok && !sameIdentity(now, current) {
		return now, true, nil
	}
	fresh, err := m.doLogin(label)
	if err != nil {
		return models.Identity{}, false, err
	}
	return fresh, true, nil
}

// sameIdentity reports whether two identities carry the
// same label and credential material.
func sameIdentity(a, b models.Identity) bool {
	if a.Label != b.Label || len(a.AuthHeaders) != len(b.AuthHeaders) ||
		len(a.Cookies) != len(b.Cookies) {
		return false
	}
	for k, v := range a.AuthHeaders {
		if b.AuthHeaders[k] != v {
			return false
		}
	}
	for k, v := range a.Cookies {
		if b.Cookies[k] != v {
			return false
		}
	}
	return true
}

// labels returns the registered labels in sorted order.
func (m *SessionManager) labels() []string {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.flows))
	for label := range m.flows {
		out = append(out, label)
	}
	sort.Strings(out)
	return out
}

// LoadLoginFlows loads and validates login flows from a YAML file:
//
//	flows:
//	  - label: alice
//	    login_url: http://127.0.0.1:8080/identity/api/auth/login
//	    token_json_path: token
//	    header_name: Authorization
//	    bearer_prefix: true
//	  - label: bob
//	    login_url: http://127.0.0.1:3000/rest/user/login
//	    token_json_path: authentication.token
//	    header_name: Authorization
//	    bearer_prefix: true
//	    cookie_names: [token]
//
// It performs no network I/O.
func LoadLoginFlows(path string) ([]LoginFlow, error) {
	raw, err := readConfigFile(path)
	if err != nil {
		return nil, &LoginError{Reason: fmt.Sprintf("cannot read login flows file %s", path)}
	}
	var data any
	if err := yaml.Unmarshal(raw, &data); err != nil {
		return nil, &LoginError{Reason: fmt.Sprintf("login flows file %s is not valid YAML", path)}
	}
	return ParseLoginFlows(data)
}

// ParseLoginFlows validates already-parsed YAML data and builds
// LoginFlow values. The top level must be a mapping with a `flows`
// list; each entry is validated by LoginFlow.Validate, and labels
// must be unique.
func ParseLoginFlows(data any) ([]LoginFlow, error) {
	m, ok := data.(map[string]any)
	if !ok {
		return nil, &LoginError{Reason: "login flows config must be a mapping with a 'flows' list"}
	}
	for key := range m {
		if key != "flows" {
			return nil, &LoginError{Reason: fmt.Sprintf("login flows config has unknown field '%s'", safeFieldName(key))}
		}
	}
	entries, ok := m["flows"].([]any)
	if !ok || len(entries) == 0 || len(entries) > maxConfigEntries {
		return nil, &LoginError{Reason: "login flows config must be a mapping with a 'flows' list"}
	}
	flows := make([]LoginFlow, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for i, entry := range entries {
		where := fmt.Sprintf("flows[%d]", i)
		em, ok := entry.(map[string]any)
		if !ok {
			return nil, &LoginError{Reason: fmt.Sprintf("%s must be a mapping", where)}
		}
		flow, err := parseFlowEntry(em, where)
		if err != nil {
			return nil, err
		}
		if seen[flow.Label] {
			return nil, &LoginError{Label: flow.Label, Reason: fmt.Sprintf("duplicate login flow label '%s' in %s", flow.Label, where)}
		}
		seen[flow.Label] = true
		flows = append(flows, flow)
	}
	return flows, nil
}

func parseFlowEntry(em map[string]any, where string) (LoginFlow, error) {
	flow := LoginFlow{}
	known := map[string]bool{
		"label": true, "login_url": true, "token_json_path": true,
		"header_name": true, "bearer_prefix": true,
		"cookie_names": true,
	}
	for key := range em {
		if !known[key] {
			return LoginFlow{}, &LoginError{Reason: fmt.Sprintf("%s has unknown field '%s'", where, safeFieldName(key))}
		}
	}
	stringField := func(key string) (string, error) {
		raw, present := em[key]
		if !present || raw == nil {
			return "", nil
		}
		value, ok := raw.(string)
		if !ok {
			return "", &LoginError{Reason: fmt.Sprintf("%s.%s must be a string", where, key)}
		}
		return value, nil
	}
	var err error
	if flow.Label, err = stringField("label"); err != nil {
		return LoginFlow{}, err
	}
	if flow.LoginURL, err = stringField("login_url"); err != nil {
		return LoginFlow{}, err
	}
	if flow.TokenJSONPath, err = stringField("token_json_path"); err != nil {
		return LoginFlow{}, err
	}
	if flow.HeaderName, err = stringField("header_name"); err != nil {
		return LoginFlow{}, err
	}
	if raw, present := em["bearer_prefix"]; present && raw != nil {
		bearer, ok := raw.(bool)
		if !ok {
			return LoginFlow{}, &LoginError{Label: flow.Label, Reason: fmt.Sprintf("%s.bearer_prefix must be a boolean", where)}
		}
		flow.BearerPrefix = bearer
	}
	if raw, ok := em["cookie_names"].([]any); ok && len(raw) <= 32 {
		for _, item := range raw {
			name, ok := item.(string)
			if !ok || strings.TrimSpace(name) == "" {
				return LoginFlow{}, &LoginError{Label: flow.Label, Reason: fmt.Sprintf("%s.cookie_names must list non-empty strings", where)}
			}
			flow.CookieNames = append(flow.CookieNames, name)
		}
	} else if em["cookie_names"] != nil {
		return LoginFlow{}, &LoginError{Label: flow.Label, Reason: fmt.Sprintf("%s.cookie_names must be a list", where)}
	}
	if err := flow.Validate(); err != nil {
		return LoginFlow{}, err
	}
	return flow, nil
}

// LoadCredentials loads per-label login credentials from a YAML file:
//
//	credentials:
//	  alice:
//	    email: alice@lab.local
//	    password: <lab password>
//	  bob:
//	    email: bob@lab.local
//	    password: <lab password>
//
// The file holds live passwords: keep it gitignored, never commit
// it, and never print it. This function performs no network I/O.
func LoadCredentials(path string) (map[string]Credentials, error) {
	raw, err := readConfigFile(path)
	if err != nil {
		return nil, &LoginError{Reason: fmt.Sprintf("cannot read credentials file %s", path)}
	}
	var data any
	if err := yaml.Unmarshal(raw, &data); err != nil {
		return nil, &LoginError{Reason: fmt.Sprintf("credentials file %s is not valid YAML", path)}
	}
	return ParseCredentials(data)
}

// ParseCredentials validates already-parsed YAML data and builds the
// label -> Credentials map. Every entry needs a non-empty email and
// password.
func ParseCredentials(data any) (map[string]Credentials, error) {
	m, ok := data.(map[string]any)
	if !ok {
		return nil, &LoginError{Reason: "credentials config must be a mapping with a 'credentials' mapping"}
	}
	for key := range m {
		if key != "credentials" {
			return nil, &LoginError{Reason: fmt.Sprintf("credentials config has unknown field '%s'", safeFieldName(key))}
		}
	}
	entries, ok := m["credentials"].(map[string]any)
	if !ok || len(entries) == 0 || len(entries) > maxConfigEntries {
		return nil, &LoginError{Reason: "credentials config must be a mapping with a 'credentials' mapping"}
	}
	creds := make(map[string]Credentials, len(entries))
	for label, raw := range entries {
		if !validLabel(label) || len(label) > 128 {
			return nil, &LoginError{Label: label, Reason: "credentials label has padding or control characters"}
		}
		em, ok := raw.(map[string]any)
		if !ok {
			return nil, &LoginError{Label: label, Reason: fmt.Sprintf("credentials['%s'] must be a mapping with 'email' and 'password'", label)}
		}
		for key := range em {
			if key != "email" && key != "password" {
				return nil, &LoginError{Label: label, Reason: fmt.Sprintf("credentials['%s'] has unknown field '%s'", label, safeFieldName(key))}
			}
		}
		email, _ := em["email"].(string)
		password, _ := em["password"].(string)
		if strings.TrimSpace(email) == "" || strings.TrimSpace(password) == "" {
			return nil, &LoginError{Label: label, Reason: fmt.Sprintf("credentials['%s'] needs a non-empty 'email' and 'password'", label)}
		}
		if err := validateCredentials(label,
			Credentials{Email: email, Password: password}); err != nil {
			return nil, err
		}
		creds[label] = Credentials{Email: email, Password: password}
	}
	return creds, nil
}

// copyIdentity deep-copies the header/cookie maps so a
// caller mutating a returned Identity cannot poison the
// manager's stored session (or vice versa).
func copyIdentity(id models.Identity) models.Identity {
	out := id
	if id.AuthHeaders != nil {
		out.AuthHeaders = make(map[string]string, len(id.AuthHeaders))
		for k, v := range id.AuthHeaders {
			out.AuthHeaders[k] = v
		}
	}
	if id.Cookies != nil {
		out.Cookies = make(map[string]string, len(id.Cookies))
		for k, v := range id.Cookies {
			out.Cookies[k] = v
		}
	}
	return out
}

// readConfigFile reads a login/credentials config with a
// size bound: these files are small by construction.
func readConfigFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxLoginBody+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxLoginBody {
		return nil, fmt.Errorf("config file too large")
	}
	return raw, nil
}

// credentialValue normalises a planted token for the
// masquerade check: "Bearer X" in a header and raw "X" in
// a cookie are the same credential.
func credentialValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
		v = strings.TrimSpace(v[7:])
	}
	return v
}

func sharesCredential(a, b models.Identity) bool {
	vals := map[string]bool{}
	for _, v := range a.AuthHeaders {
		if v = credentialValue(v); v != "" {
			vals[v] = true
		}
	}
	for _, v := range a.Cookies {
		if v = credentialValue(v); v != "" {
			vals[v] = true
		}
	}
	for _, v := range b.AuthHeaders {
		if vals[credentialValue(v)] {
			return true
		}
	}
	for _, v := range b.Cookies {
		if vals[credentialValue(v)] {
			return true
		}
	}
	return false
}

// maxConfigEntries bounds a login/credentials config: a
// run provisions a handful of identities, and an
// unbounded list is a login-hammering / memory sink.
const maxConfigEntries = 256

// safeFieldName renders an unknown config field name for
// an error: a plausible misspelled field prints, anything
// long or credential-shaped (a pasted secret used as a
// key) is redacted instead of reflected (wave31-BZ).
func safeFieldName(key string) string {
	if key == "" || len(key) > 64 {
		return "{redacted}"
	}
	lower := strings.ToLower(key)
	for _, prefix := range []string{
		"sk-", "sk_", "ghp_", "gho_", "github_pat_",
		"glpat-", "xoxb-", "xoxp-", "akia", "aiza",
	} {
		if strings.HasPrefix(lower, prefix) {
			return "{redacted}"
		}
	}
	for _, r := range key {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return "{redacted}"
		}
	}
	return key
}
