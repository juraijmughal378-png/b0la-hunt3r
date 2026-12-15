// Package models holds the core data model for B0LA-HUNT3R (see
// DESIGN.md). It mirrors the Python dataclasses in b0la_hunt3r/models.py
// field for field; the Python implementation remains the reference.
package models

// Identity is one provisioned test account. Auth material stays local,
// never logged.
type Identity struct {
	Label       string
	AuthHeaders map[string]string
	Cookies     map[string]string
}

// String renders an identity without auth material, so
// logging an identity can never leak a token or cookie.
func (i Identity) String() string {
	return "Identity{Label:" + i.Label + ", AuthHeaders:<redacted>, Cookies:<redacted>}"
}

// GoString keeps %#v formatting redacted too.
func (i Identity) GoString() string { return i.String() }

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
	for _, h := range headers {
		if h.Present && equalFoldASCII(h.Name, name) {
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
	for _, h := range headers {
		if h.Present && equalFoldASCII(h.Name, name) && h.Value != "" {
			return h.Value, true
		}
	}
	return "", false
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
	for _, h := range headers {
		if h.Present && equalFoldASCII(h.Name, name) && h.Value != "" {
			out = append(out, h.Value)
		}
	}
	return out
}

func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && (s[start] == ' ' || s[start] == '\t') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	return s[start:end]
}
