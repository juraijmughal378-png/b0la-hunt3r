// Package models holds the core data model for B0LA-HUNT3R (see
// DESIGN.md). It mirrors the Python dataclasses in b0la_hunt3r/models.py
// field for field; the Python implementation remains the reference.
package models

import (
	"encoding/json"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Identity roles (2026-12-16). Role is an optional
// operator declaration in the identities file; it is
// metadata about the provisioned account, never proof
// by itself — the target's behaviour still decides
// every verdict. The empty Role means "not declared":
// EffectiveRole then reports RoleUser for backward
// compatibility, but role enforcement (verify-action /
// matrix function checks) only fires on an explicitly
// declared role, so pre-role identities files keep
// working exactly as before.
const (
	RoleAdmin     = "admin"
	RoleUser      = "user"
	RoleAnonymous = "anonymous"
)

// ValidRole reports whether role is a declared-role
// value the identities loader accepts.
func ValidRole(role string) bool {
	switch role {
	case RoleAdmin, RoleUser, RoleAnonymous:
		return true
	}
	return false
}

// Identity is one provisioned test account. Auth material stays local,
// never logged.
type Identity struct {
	Label string
	// Role is the explicitly declared role (RoleAdmin,
	// RoleUser or RoleAnonymous), or "" when the
	// operator declared none. Use EffectiveRole for
	// display/defaulting; compare Role directly when
	// the distinction between declared and undeclared
	// matters (enforcement).
	Role        string
	AuthHeaders map[string]string
	Cookies     map[string]string
}

// EffectiveRole returns the declared role, or RoleUser
// when none was declared (the pre-role default).
func (i Identity) EffectiveRole() string {
	if !ValidRole(i.Role) {
		// Undeclared (backward compat) or unrecognised:
		// display/defaulting never invents a privileged role.
		return RoleUser
	}
	return i.Role
}

// foldControls replaces control characters so a hostile
// label cannot forge log lines or terminal escapes.
func foldControls(s string) string {
	// Rune-wise: C0/C1 controls, DEL, line/paragraph
	// separators, every Unicode format character (Cf:
	// zero-width marks, bidi overrides, the Arabic
	// letter mark, word joiner, soft hyphen, tag
	// characters, …), variation selectors and Hangul
	// fillers all fold to a space, so a hostile label
	// cannot forge log lines, terminal escapes,
	// visually reordered text or invisible payloads.
	// Ordinary unicode is preserved.
	var b []rune
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) ||
			r == 0x2028 || r == 0x2029 ||
			unicode.Is(unicode.Cf, r) ||
			(r >= 0xfe00 && r <= 0xfe0f) ||
			(r >= 0xe0100 && r <= 0xe01ef) ||
			r == 0x115f || r == 0x1160 ||
			r == 0x17b4 || r == 0x17b5 || r == 0xffa0 ||
			r == 0x3164 || r == 0x034f || r == 0xfffc || r == 0x2800 ||
			r == utf8.RuneError {
			r = ' '
		}
		b = append(b, r)
	}
	return string(b)
}

// String renders an identity without auth material, so
// logging an identity can never leak a token or cookie.
// The label is quoted so a label carrying field syntax
// ("alice, Role:admin") cannot forge a second field.
func (i Identity) String() string {
	return "Identity{Label:" + strconv.Quote(foldControls(i.safeLabel())) + ", Role:" + i.EffectiveRole() +
		", AuthHeaders:<redacted>, Cookies:<redacted>}"
}

// GoString keeps %#v formatting redacted too.
func (i Identity) GoString() string { return i.String() }

// MarshalJSON exports only the label and declared role:
// auth material stays local even when an identity is
// nested in a struct or map handed to a JSON encoder.
func (i Identity) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Label string
		Role  string
	}{Label: i.safeLabel(), Role: i.safeRole()})
}

// OwnedObject is one object attributed to the identity that owns it.
type OwnedObject struct {
	ObjectID       string
	OwnerLabel     string
	SourceEndpoint string
	CanaryMarker   string // optional; empty when not a canary object
}

// HasCanary reports whether the object carries a canary marker
// (Python: canary_marker is not None).
func (o OwnedObject) HasCanary() bool { return o.CanaryMarker != "" }

// CoreProjectionPair is one (path, value) entry of an ObjectRef core
// projection. Python stores a sorted tuple of (str, object) pairs; Go
// keeps an ordered slice of pairs.
type CoreProjectionPair struct {
	Path  string
	Value any
}

// ObjectRef is one candidate object ID extracted from an exchange,
// together with the family it belongs to (see ownership extraction in
// the Python reference).
//
// Path-segment IDs carry the endpoint family. IDs found in a JSON body
// carry the endpoint family plus the field path they were found at
// (e.g. `api/things#items.owner_id`), so nested IDs naming different
// kinds of sub-objects do not collide in one family.
//
// ContentHash fingerprints the object's own content as seen in this
// exchange — the response body for a path ID, the containing JSON
// object for a body ID — and feeds shared-object detection.
//
// CoreProjection is the representation-tolerant companion fingerprint
// (body IDs only): the containing object flattened to its scalar
// leaves, keyed by normalised field path, with volatile bookkeeping
// fields (timestamps, counters) removed. Two representations of one
// public object — a list view and a detail view — nest differently
// and carry different bookkeeping, but their scalar cores are equal.
// Equality is the whole rule: a representation that merely carries
// less (a server stripping a private field for a non-owner) must not
// match, or a genuine leak would be reclassified as public. It is nil
// when the object carries fewer than two non-ID scalar leaves, so a
// bare `{id: …}` slice can never be matched on the ID alone.
type ObjectRef struct {
	ObjectID       string
	Family         string
	ContentHash    string // optional; empty when not computed
	CoreProjection []CoreProjectionPair
}

// CookieFlags is the attribute-only record of one
// Set-Cookie header (wave 6, 2026-12-10). It carries no
// cookie name and no cookie value — both are discarded at
// capture. SessionLike is computed at capture time from the
// cookie name (session/auth/token-shaped names) and the
// name is then thrown away, so cookie verdicts can be
// scoped to session-like cookies without storing the name.
// SameSite is a category only: "", "lax", "strict", "none"
// or "invalid" — never the raw attribute text.
type CookieFlags struct {
	SessionLike bool
	Secure      bool
	HTTPOnly    bool
	SameSite    string // "", "lax", "strict", "none", "invalid"
	PathPresent bool
	// Prefix is the RFC 6265bis name-prefix category
	// computed at capture time (2026-12-12): "", "host"
	// (__Host-), "secure" (__Secure-), or the "-case"
	// variants when the name carries the prefix letters
	// in the wrong case (browsers match prefixes
	// case-sensitively, so __HOST- earns no protection).
	// The name itself
	// is still discarded. DomainPresent and PathRoot are
	// the other two __Host- rule inputs: the prefix
	// forbids a Domain attribute and requires Path=/.
	Prefix        string // "", "host", "secure", "host-case", "secure-case"
	DomainPresent bool
	PathRoot      bool
}

// HeaderRecord is one opt-in captured HTTP header (wave 5,
// 2026-12-10; see docs/security.md and DESIGN.md "Header
// capture"). Name is lower-cased. Present records that the
// header was sent/received. Value is non-empty only for the
// recorder's conservative allowlist of non-secret headers
// (content-type, cache-control, access-control-allow-origin,
// …); for every other header — Authorization, Cookie,
// Set-Cookie, any API-key or token header, and any header
// nobody has classified yet — Value is always empty. The
// rule is allowlist, not denylist: an unrecognised header
// can never leak its value into a recording. Cookies is
// non-empty only on a set-cookie record: attribute flags
// per cookie, never a name or value (CookieFlags).
type HeaderRecord struct {
	Name    string
	Present bool
	Value   string // allowlisted headers only; empty otherwise
	Cookies []CookieFlags
	// CSP is non-nil only on a content-security-policy
	// (or -report-only) record: the directive-category
	// shape computed at capture (2026-12-13). The policy
	// value — which carries script nonces — is discarded
	// exactly like a cookie value; see CSPShape.
	CSP *CSPShape
}

// Exchange is one recorded request/response, tagged with its identity.
//
// RequestHeaders/ResponseHeaders are nil unless header
// capture was explicitly opted into for the recording (or
// the HAR import). Nil means "not captured" — header-based
// verdicts must treat it as unjudgeable, never as "header
// absent". Recordings written before header capture existed
// parse with both fields nil, unchanged.
type Exchange struct {
	IdentityLabel   string
	Method          string
	URL             string
	Status          int
	RequestBody     string
	ResponseBody    string
	RequestHeaders  []HeaderRecord
	ResponseHeaders []HeaderRecord
}

// HasHeader reports whether headers contains a present
// record for name (case-insensitive).
func HasHeader(headers []HeaderRecord, name string) bool {
	name = trimSpace(name)
	if name == "" {
		return false
	}
	for _, h := range headers {
		if h.Present && equalFoldASCII(trimSpace(h.Name), name) {
			return true
		}
	}
	return false
}

// HeaderValue returns the recorded value for name and
// whether a value was recorded at all. A present but
// redacted (non-allowlisted) header returns ("", false):
// presence is known, the value is not, by design.
func HeaderValue(headers []HeaderRecord, name string) (string, bool) {
	if len(headers) == 0 {
		// No records: nothing can match, so skip the
		// sensitive-name normalisation every guard module
		// would otherwise pay per exchange (2026-12-23
		// stress profile: ~62MB per 10k Collect).
		return "", false
	}
	name = trimSpace(name)
	if name == "" || sensitiveHeaderName(name) {
		return "", false
	}
	for _, h := range headers {
		if h.Present && equalFoldASCII(trimSpace(h.Name), name) && h.Value != "" &&
			headerValueSafe(h.Value) &&
			!sensitiveHeaderName(trimSpace(h.Name)) {
			return h.Value, true
		}
	}
	return "", false
}

// headerValueSafe reports whether a recorded value is
// printable field text. A foreign record whose value
// carries CR/LF or other controls is a log-forging
// payload, not a policy value, and is refused at read
// time; a tab is legal field whitespace.
func headerValueSafe(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if (r < 0x20 && r != '\t') || (r >= 0x7f && r <= 0x9f) ||
			r == 0x2028 || r == 0x2029 {
			return false
		}
	}
	return true
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// Finding is a candidate the Oracle confirmed. Nothing becomes a
// Finding any other way.
type Finding struct {
	Title         string
	OwnerLabel    string
	AccessedAs    string
	Endpoint      string
	CanaryMarker  string // optional; empty when the proof is not a canary
	Reproductions int
}

// PropertyProbe is one mass-assignment probe: inject Field with
// PlantedValue into an update of the identity's own object, then
// verify by re-read.
type PropertyProbe struct {
	Field        string
	PlantedValue any
}

// PropertyProbeResult is the deterministic outcome of one
// PropertyProbe.
//
// Verdict is one of:
//   - "stored" — the planted value was found on re-read: the server
//     accepted and persisted a property it should own.
//   - "not_stored" — the update was accepted but the planted value is
//     absent (or different) on re-read.
//   - "rejected" — the update request itself was refused (4xx).
//   - "inconclusive" — verification was impossible (e.g. the field
//     was already equal to the planted value at baseline, or the
//     re-read failed).
type PropertyProbeResult struct {
	Field        string
	PlantedValue any
	UpdateStatus int
	Verdict      string
	Detail       string
}

// SessionValue is one session-bound value learned from an identity's
// own traffic: a CSRF token, nonce or similar field whose value
// belongs to the session that received it, not to the request that
// carries it.
//
// Name is the field name as it appeared in the response it was
// learned from; SourceEndpoint is "<METHOD> <url>" of that exchange.
// Values are stored as strings — that is how they travel in form
// fields, query parameters and JSON bodies alike.
type SessionValue struct {
	Name           string
	Value          string
	SourceEndpoint string
}

// Operation is one operation from an OpenAPI specification: an HTTP
// method on a path template (e.g.
// `GET /identity/api/v2/user/dashboard`). OperationID is the spec's
// operationId when it declares one.
type Operation struct {
	Method      string
	Path        string
	OperationID string
}

// OperationCoverage is how one spec Operation was exercised by
// recorded traffic: the labels of the identities that hit it and the
// total number of recorded exchanges that matched it.
type OperationCoverage struct {
	Operation Operation
	CoveredBy []string
	Hits      int
}

// PolicyOverride is a declared expectation that replaces the
// ownership-derived default in the access matrix for one identity:
// Expected ("allowed" / "denied") for one object, or for every object
// when ObjectID is "*" — e.g. an admin identity expected to read
// everything, or a suspended identity expected to read nothing.
type PolicyOverride struct {
	IdentityLabel string
	ObjectID      string
	Expected      string
}

// AccessExpectation is one cell of the expected-access matrix:
// whether IdentityLabel is expected to be able to access the object
// named by (ObjectID, SourceEndpoint), and the basis the expectation
// was derived from.
//
// Expected is "allowed" or "denied". Basis is one of:
//   - "owner" — the identity owns the object.
//   - "non-owner" — another identity owns it and it is not shared.
//   - "shared" — the object is shared/public: every identity is
//     expected to be able to read it.
//   - "override" — a PolicyOverride replaced the derived default.
type AccessExpectation struct {
	IdentityLabel  string
	ObjectID       string
	SourceEndpoint string
	Expected       string
	Basis          string
}

// ExposureFinding is one excessive-data-exposure flag from the
// exposure scan.
//
// Kind is "undeclared_field" (present in a response, absent from the
// operation's declared response schema) or "sensitive_field" (the
// field name marks it as a credential or secret). Declared is true
// when the spec declares the field, false when it does not, and nil
// when no schema exists to judge by. Findings name the field path
// only — never a value — so a leaked hash or token cannot land in a
// report. Identities lists every identity whose traffic showed the
// field, and Occurrences counts the exchanges.
type ExposureFinding struct {
	IdentityLabel string
	Method        string
	URL           string
	Operation     string
	FieldPath     string
	Kind          string
	Declared      *bool
	Identities    []string
	Occurrences   int
}

// DependencyEdge is one producer -> consumer edge of the spec
// dependency graph: Producer is an operation whose 2xx response
// declares the IDField, and Consumer is a parameterised operation
// under the same collection prefix (Via) whose path parameter that
// field feeds.
type DependencyEdge struct {
	Producer Operation
	Consumer Operation
	Via      string
	IDField  string
}

// JwtClaimInventory is the passive inventory of one identity's own
// JWT.
//
// Only claim names and their JSON types are recorded — never values —
// so no token material can leak through this record. AuthzClaims are
// the claims that carry authorisation weight (role, scope,
// permissions, tenant, admin flags); IDClaims identify the subject.
// Algorithm is the header's `alg` value.
type JwtClaimInventory struct {
	IdentityLabel string
	Claims        []CoreProjectionPair // (claim name, JSON type) pairs
	AuthzClaims   []string
	IDClaims      []string
	Algorithm     string
	HasExpiry     bool
}

// AccessVerdict is the deterministic classification of one observed
// access against the expected-access matrix.
//
// Verdict is one of:
//   - "as_expected" — the observed behaviour matches the matrix.
//   - "policy_violation" — a non-owner actually received the object's
//     content: the BOLA signal.
//   - "inconclusive" — the observation cannot decide: a success
//     status without the object's content, an error or redirect,
//     expected access that was refused, or no expectation exists for
//     the pair (Expected is then "unknown").
type AccessVerdict struct {
	IdentityLabel string
	ObjectID      string
	Expected      string
	Verdict       string
	Detail        string
}

// IdFamilyProfile is the identifier-format profile of one endpoint
// family, built from the object IDs the ownership map observed there.
//
// Kind is the family's dominant ID shape: "sequential" (pure integers
// whose observed span is dense — the next ID is guessable by
// counting), "uuid", "hex", "token" (long alphanumeric), "numeric"
// (integers, but too sparse or too few to call sequential), "short"
// (brief alphanumeric strings) or "mixed" (no shape covers a
// majority). Predictable is true only for "sequential": the one class
// where an attacker who has seen a few IDs can enumerate the rest
// without any other leak — which is prioritisation context for the
// analyst, never a finding by itself (a sequential ID behind a
// working ownership check is fine; behind a broken one it is the
// whole attack). EntropyBits is a rough per-character Shannon
// estimate times the typical length, for the non-sequential kinds.
type IdFamilyProfile struct {
	Family      string
	Count       int
	Kind        string
	Predictable bool
	MinID       string
	MaxID       string
	Sample      []string
	EntropyBits float64
	Note        string
}

// OperationSecurity is one operation's declared-authentication state
// in an OpenAPI spec.
//
// State is one of:
//   - "secured" — the operation declares its own `security`
//     requirement; Schemes names the schemes in its first requirement
//     alternative.
//   - "public" — the operation declares `security: []`, an explicit
//     opt-out: no authentication, on purpose, in writing.
//   - "global" — the operation declares nothing and inherits the
//     spec's top-level `security` requirement.
//   - "undeclared" — neither the operation nor the spec declares
//     anything: whether the endpoint checks auth is simply not
//     written down — the spec's blind spot, and the first place to
//     look with recorded traffic.
type OperationSecurity struct {
	Method  string
	Path    string
	State   string
	Schemes []string
}

// HeaderValues returns every recorded value for name:
// repeated list headers (Cache-Control, Vary) are legal
// and each record carries part of the list.
func HeaderValues(headers []HeaderRecord, name string) []string {
	out := []string{}
	if len(headers) == 0 {
		return out
	}
	name = trimSpace(name)
	if name == "" || sensitiveHeaderName(name) {
		return out
	}
	for _, h := range headers {
		if h.Present && equalFoldASCII(trimSpace(h.Name), name) && h.Value != "" &&
			headerValueSafe(h.Value) &&
			!sensitiveHeaderName(trimSpace(h.Name)) {
			out = append(out, h.Value)
		}
	}
	return out
}

func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n' || s[start] == '\v' || s[start] == '\f') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\r' || s[end-1] == '\n' || s[end-1] == '\v' || s[end-1] == '\f') {
		end--
	}
	return s[start:end]
}

// sensitiveHeaderName reports whether a header name marks
// its value as credential material. HeaderValue enforces
// this at read time as defence in depth: the recorder's
// allowlist already keeps such values out, but a foreign
// or hand-edited recording that smuggles one in must not
// hand it back to a report. Matching is by name part
// split on any separator (hyphen, underscore, dot, …)
// after lookalike/whitespace/format characters are
// folded away, so x_api_key, x-credentials,
// www-authenticate and a fullwidth or zero-width-spliced
// "authorization" are all caught, while
// access-control-allow-credentials (a boolean) and
// strict-transport-security stay readable. Any "key"
// part counts: api/access/subscription/functions keys
// are all credential material.
func sensitiveHeaderName(name string) bool {
	name = normalizeLookalikes(trimSpace(name))
	var cleaned []rune
	for _, r := range name {
		if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) ||
			r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			continue
		}
		if 'A' <= r && r <= 'Z' {
			r += 'a' - 'A'
		}
		cleaned = append(cleaned, r)
	}
	name = string(cleaned)
	if name == "access-control-allow-credentials" {
		return false
	}
	parts := strings.FieldsFunc(name, func(r rune) bool {
		return !(('a' <= r && r <= 'z') || ('0' <= r && r <= '9'))
	})
	for _, part := range parts {
		switch part {
		case "authorization", "authenticate", "authentication",
			"cookie", "cookies", "password", "passwords",
			"passwd", "passphrase", "pwd",
			"secret", "secrets", "token", "tokens",
			"session", "sessionid", "jsessionid", "phpsessid",
			"apikey", "auth", "private",
			"credential", "credentials", "bearer", "jwt",
			"key", "keys", "signature", "csrf", "xsrf",
			"otp", "hmac", "digest", "authz", "cert",
			"pin", "verification", "code",
			// Review 2026-12-28: passcode/totp/nonce
			// headers leaked verbatim.
			"passcode", "passkey", "totp", "mfa", "nonce",
			// Wave6 2026-12-30: connect.sid / sid is a
			// session id under its Express name.
			"sid":
			return true
		}
	}
	// Concatenated spellings (accesstoken, clientsecret,
	// a separator-spliced authori-zation) join to a
	// credential marker even when no single part matches.
	joined := strings.Join(parts, "")
	// Word-boundary exception (review 2026-12-28 wave
	// AM): a marker that is only a substring of a
	// different ordinary word is not a credential name —
	// "token" in tokenizer, "secret" in secretary,
	// "session" in obsession. Strip those benign words
	// and scan the remainder, so a credential marker
	// glued onto one (tokenizerToken, secretary-secret
	// via the part check above) still counts; only the
	// benign word itself is excused, nothing around it.
	for _, benign := range []string{
		"tokenization", "tokenisation",
		"tokenizer", "tokeniser",
		"tokenizing", "tokenising",
		"tokenize", "tokenise",
		"secretarial", "secretariat",
		"secretaries", "secretary",
		"obsession", "possession", "sessional",
	} {
		joined = strings.ReplaceAll(joined, benign, "")
	}
	for _, marker := range []string{
		"authorization", "authentication", "apikey",
		"accesstoken", "refreshtoken", "sessiontoken",
		"authtoken", "clientsecret", "privatekey",
		"setcookie", "sessionid",
		// Review 2026-12-28: concatenated spellings.
		"secretkey", "appsecret", "bearertoken", "password",
		// Review 2026-12-28 second pass: camelCase
		// names glue to secrettoken/idtoken/
		// sessioncookie/apisecret — no part matches,
		// so the joined form must carry the family.
		"token", "secret", "cookie", "session",
		"credential", "bearer", "csrf", "xsrf", "jwt",
		// Wave6 2026-12-30: concatenated connectsid.
		// Bare "sid" is not a joined marker: it is a
		// substring of consider/inside.
		"connectsid",
	} {
		if strings.Contains(joined, marker) {
			return true
		}
	}
	return false
}
