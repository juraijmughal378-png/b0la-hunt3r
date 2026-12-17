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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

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
	return "Credentials{Email:" + c.Email + ", Password:<redacted>}"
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
	if e.Status != 0 {
		return fmt.Sprintf("login for identity '%s' failed: %s (status %d)", e.Label, e.Reason, e.Status)
	}
	return fmt.Sprintf("login for identity '%s' failed: %s", e.Label, e.Reason)
}

// Validate checks a flow before any traffic is sent.
func (f LoginFlow) Validate() error {
	if strings.TrimSpace(f.Label) == "" {
		return &LoginError{Label: f.Label, Reason: "login flow has an empty label"}
	}
	if f.Label != strings.TrimSpace(f.Label) ||
		strings.ContainsAny(f.Label, "\r\n\x00") {
		return &LoginError{Label: f.Label, Reason: "login flow label has padding or control characters"}
	}
	if strings.TrimSpace(f.LoginURL) == "" {
		return &LoginError{Label: f.Label, Reason: "login flow has an empty login URL"}
	}
	if strings.TrimSpace(f.TokenJSONPath) == "" {
		return &LoginError{Label: f.Label, Reason: "login flow has an empty token JSON path"}
	}
	for _, part := range strings.Split(f.TokenJSONPath, ".") {
		if part == "" || part != strings.TrimSpace(part) ||
			strings.ContainsAny(part, " \t\r\n\x00") {
			return &LoginError{Label: f.Label, Reason: "login flow token JSON path has an empty or padded part"}
		}
	}
	if f.HeaderName == "" && len(f.CookieNames) == 0 {
		return &LoginError{Label: f.Label, Reason: "login flow sets neither a header nor a cookie for the token"}
	}
	if f.HeaderName != "" && !isToken(f.HeaderName) {
		return &LoginError{Label: f.Label, Reason: "login flow header name is not a valid header name"}
	}
	seenCookies := map[string]bool{}
	for _, name := range f.CookieNames {
		if !isToken(name) {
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
	if strings.TrimSpace(creds.Email) == "" || strings.TrimSpace(creds.Password) == "" {
		return models.Identity{}, &LoginError{Label: flow.Label, Reason: "credentials have an empty email or password"}
	}
	if _, err := s.Check(flow.LoginURL); err != nil {
		return models.Identity{}, err
	}
	if client == nil {
		client = defaultClient()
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
	if strings.ContainsAny(token, " \t\r\n\x00;,") {
		// A token with internal whitespace/separators
		// cannot travel in a header or cookie safely.
		return "", fmt.Errorf("token at JSON path '%s' has an unsafe shape", path)
	}
	return token, nil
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
}

// NewSessionManager returns an empty manager. A nil client gets the
// default direct (no-proxy) client.
func NewSessionManager(client *http.Client, s *scope.Scope) *SessionManager {
	if client == nil {
		client = defaultClient()
	}
	return &SessionManager{
		client:  client,
		scope:   s,
		flows:   make(map[string]LoginFlow),
		creds:   make(map[string]Credentials),
		current: make(map[string]models.Identity),
	}
}

// Add registers a login flow with its credentials. A duplicate label
// or an invalid flow is an error; nothing is stored then.
func (m *SessionManager) Add(flow LoginFlow, creds Credentials) error {
	if err := flow.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(creds.Email) == "" ||
		strings.TrimSpace(creds.Password) == "" {
		return &LoginError{Label: flow.Label, Reason: "credentials have an empty email or password"}
	}
	flow.CookieNames = append([]string(nil), flow.CookieNames...)
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.flows[flow.Label]; exists {
		return &LoginError{Label: flow.Label, Reason: "duplicate session label"}
	}
	m.flows[flow.Label] = flow
	m.creds[flow.Label] = creds
	return nil
}

// Login logs in as label and stores the resulting Identity,
// replacing any previous session for that label.
func (m *SessionManager) Login(label string) (models.Identity, error) {
	flow, creds, ok := m.flowFor(label)
	if !ok {
		return models.Identity{}, &LoginError{Label: label, Reason: "unknown session label"}
	}
	id, err := Login(m.client, flow, creds, m.scope)
	if err != nil {
		return models.Identity{}, err
	}
	m.mu.Lock()
	m.current[label] = copyIdentity(id)
	m.mu.Unlock()
	return id, nil
}

// flowFor returns a copy of the registered flow and credentials for
// label, so the network call happens outside the lock.
func (m *SessionManager) flowFor(label string) (LoginFlow, Credentials, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	flow, ok := m.flows[label]
	if !ok {
		return LoginFlow{}, Credentials{}, false
	}
	return flow, m.creds[label], true
}

// LoginAll logs in every registered label, in label order for a
// stable sequence. The first failure stops the run and is returned;
// identities logged in before the failure stay stored.
func (m *SessionManager) LoginAll() error {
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
	status, err := probe(current)
	if err != nil {
		return models.Identity{}, false, err
	}
	if status != http.StatusUnauthorized {
		return current, false, nil
	}
	fresh, err := m.Refresh(label)
	if err != nil {
		return models.Identity{}, false, err
	}
	return fresh, true, nil
}

// labels returns the registered labels in sorted order.
func (m *SessionManager) labels() []string {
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
	entries, ok := m["flows"].([]any)
	if !ok {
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
			return LoginFlow{}, &LoginError{Reason: fmt.Sprintf("%s has unknown field '%s'", where, key)}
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
	if raw, ok := em["cookie_names"].([]any); ok {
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
	entries, ok := m["credentials"].(map[string]any)
	if !ok {
		return nil, &LoginError{Reason: "credentials config must be a mapping with a 'credentials' mapping"}
	}
	creds := make(map[string]Credentials, len(entries))
	for label, raw := range entries {
		em, ok := raw.(map[string]any)
		if !ok {
			return nil, &LoginError{Label: label, Reason: fmt.Sprintf("credentials['%s'] must be a mapping with 'email' and 'password'", label)}
		}
		for key := range em {
			if key != "email" && key != "password" {
				return nil, &LoginError{Label: label, Reason: fmt.Sprintf("credentials['%s'] has unknown field '%s'", label, key)}
			}
		}
		email, _ := em["email"].(string)
		password, _ := em["password"].(string)
		if strings.TrimSpace(email) == "" || strings.TrimSpace(password) == "" {
			return nil, &LoginError{Label: label, Reason: fmt.Sprintf("credentials['%s'] needs a non-empty 'email' and 'password'", label)}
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
