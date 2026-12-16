// Package findingstore deduplicates BOLA findings
// across runs by a stable fingerprint.
//
// The same access-control hole is rediscovered on
// every run, but rarely with byte-identical evidence:
// the canary object is re-planted (new object id, new
// marker), the replay hits a different instance of
// the same route, and query parameters such as
// pagination or cache-busters drift. Counting those
// as new findings inflates every report and breaks
// run-over-run diffing ("what is actually new since
// yesterday?"), which is the question a client
// paying for re-tests asks first.
//
// A finding's identity is therefore the tuple
// (class, owner, accessed-as, method, URL template),
// where the URL template replaces instance-specific
// path segments — numeric ids, UUIDs, and long opaque
// tokens — with {id} and drops the query string and
// fragment. The marker hash is deliberately NOT part
// of the fingerprint: a re-planted canary proves the
// same hole with fresh evidence and must deduplicate
// against the original, not spawn a twin. Title and
// Reportable are likewise excluded — they are
// presentation and policy, not identity; rewording a
// title or flipping reportability must not resurrect
// a known finding as "new".
//
// The store keeps the first finding seen under each
// fingerprint (first evidence wins; later duplicates
// are reported as not-new and discarded), is safe for
// concurrent use by parallel replay workers, and
// round-trips through JSON so a run can load the
// previous run's store and diff against it.
package findingstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"sync"
	"unicode"
)

// Finding is one confirmed (or candidate) BOLA /
// access-control finding. OwnerLabel names the
// identity the accessed object belongs to,
// AccessedAs the identity that actually received it,
// and MarkerSHA256 the hash of the canary marker that
// proved the access. Reportable is the reporting
// policy verdict, carried for consumers but excluded
// from the fingerprint.
type Finding struct {
	Title        string `json:"title"`
	Class        string `json:"class"`
	OwnerLabel   string `json:"owner_label"`
	AccessedAs   string `json:"accessed_as"`
	Method       string `json:"method"`
	URL          string `json:"url"`
	MarkerSHA256 string `json:"marker_sha256"`
	Reportable   bool   `json:"reportable"`
}

// Fingerprint returns the stable identity of f: the
// SHA-256 hex digest over the length-prefixed fields
// class, owner, accessedAs, method and url-template.
// Length prefixes keep field boundaries unambiguous: with
// a plain separator join, class "bola|read" + owner
// "victim" would collide with class "bola" + owner
// "read|victim" and a distinct finding would dedupe away.
// Class and method are case-folded (they come from
// fixed vocabularies spelled inconsistently across
// producers); owner and accessed-as labels are only
// trimmed, since identity labels may be
// case-significant. MarkerSHA256, Title, and
// Reportable never contribute.
func Fingerprint(f Finding) string {
	parts := []string{
		strings.ToLower(strings.TrimSpace(f.Class)),
		strings.TrimSpace(f.OwnerLabel),
		strings.TrimSpace(f.AccessedAs),
		strings.ToUpper(strings.TrimSpace(f.Method)),
		TemplateURL(f.URL),
	}
	var b strings.Builder
	for _, part := range parts {
		fmt.Fprintf(&b, "%d:%s;", len(part), part)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// TemplateURL reduces a URL to its route template:
// query and fragment are stripped, the host (when
// present) is lowercased and kept so the same path on
// different hosts stays distinct, and each
// instance-specific path segment becomes {id}. A
// bare path (no scheme/host) templates the same way.
// Unparseable input is templated as a raw path rather
// than rejected — fingerprinting must never fail on
// odd evidence.
//
// Spellings of the same route canonicalise together so
// one hole does not split into many findings: default
// ports and a trailing-dot host are dropped, percent-
// encoded segment characters are decoded (an encoded
// slash stays encoded — it is not a separator), empty
// and "." segments collapse, ".." pops the previous
// segment, and a trailing slash is dropped.
func TemplateURL(raw string) string {
	raw = strings.TrimSpace(raw)
	prefix, path := "", raw
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		scheme := strings.ToLower(u.Scheme)
		host := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
		if strings.Contains(host, ":") {
			host = "[" + host + "]" // IPv6 literal
		}
		if port := u.Port(); port != "" &&
			!(scheme == "https" && port == "443") &&
			!(scheme == "http" && port == "80") {
			host += ":" + port
		}
		if scheme != "" {
			prefix = scheme + "://" + host
		} else {
			prefix = "//" + host
		}
		path = u.EscapedPath()
	} else {
		// Strip query/fragment from a bare path (or an
		// unparseable URL) by hand.
		if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
	}
	if path == "" {
		path = "/"
	}
	absolute := prefix != "" || strings.HasPrefix(path, "/")
	var stack []string
	for _, seg := range strings.Split(path, "/") {
		seg = decodeSegment(seg)
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i] // matrix parameters are instance data
		}
		switch seg {
		case "", ".":
			continue
		case "..":
			if n := len(stack); n > 0 && stack[n-1] != ".." {
				stack = stack[:n-1]
			} else if !absolute {
				stack = append(stack, seg)
			}
			continue
		}
		stack = append(stack, templateSegment(seg))
	}
	if absolute {
		return prefix + "/" + strings.Join(stack, "/")
	}
	if len(stack) == 0 {
		return "."
	}
	return strings.Join(stack, "/")
}

// decodeSegment percent-decodes one path segment for
// templating, unless the decoding would change the
// segment's structure (an encoded slash, backslash or
// control character): those stay in their encoded form
// so distinct routes cannot collapse together.
func decodeSegment(seg string) string {
	decoded, err := url.PathUnescape(seg)
	if err != nil || decoded == seg {
		return seg
	}
	for _, r := range decoded {
		if r == '/' || r == '\\' || unicode.IsControl(r) {
			// A decoded id shape is still an id even if it
			// needed encoding to travel (braced UUIDs).
			if isIDLike(decoded) || isBracedUUID(decoded) {
				return decoded
			}
			return seg
		}
	}
	return decoded
}

// templateSegment maps one path segment to {id} when
// it looks instance-specific, preserving a file
// extension ("/files/123.pdf" -> "/files/{id}.pdf")
// and a word prefix on separator-joined ids
// ("ord_12345" -> "ord_{id}") so distinct routes
// sharing an id shape do not collapse together.
func templateSegment(seg string) string {
	if seg == "" {
		return seg
	}
	if isEmailLike(seg) || isJWTLike(seg) || isBracedUUID(seg) {
		return "{id}"
	}
	stem, ext := seg, ""
	if i := strings.LastIndex(seg, "."); i > 0 {
		if suffix := seg[i+1:]; isAlpha(suffix) && len(suffix) <= 8 {
			stem, ext = seg[:i], seg[i:]
		}
	}
	if isIDLike(stem) {
		return "{id}" + ext
	}
	if i := strings.LastIndexAny(stem, "-_"); i > 0 && isIDLike(stem[i+1:]) {
		return stem[:i+1] + "{id}" + ext
	}
	return seg
}

// isIDLike reports whether a segment (or segment
// tail) is an instance identifier rather than a
// route word: all-numeric, a UUID, a long hex string,
// or a long opaque token. Short words — including
// version segments like "v2" and "oauth2" — are route
// vocabulary and never match.
func isIDLike(s string) bool {
	if s == "" {
		return false
	}
	if isAllDigits(s) || isUUID(s) {
		return true
	}
	if len(s) > 1 && (s[0] == '-' || s[0] == '+') && isAllDigits(s[1:]) {
		return true
	}
	if len(s) >= 16 && isHex(s) {
		return true
	}
	// Long opaque token (base64url-ish session/object
	// tokens, ULIDs, nanoids): long enough that no
	// human route word reaches it, drawn only from
	// token characters, and containing a digit or
	// mixed case so a long lowercase dictionary word
	// in a route survives.
	if len(s) >= 20 && isTokenChars(s) && (hasDigit(s) || hasMixedCase(s)) {
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return len(s) > 0
}

func isBracedUUID(s string) bool {
	return len(s) == 38 && s[0] == '{' && s[len(s)-1] == '}' &&
		isUUID(s[1:len(s)-1])
}

// isEmailLike reports whether a segment is an email
// address — an instance identifier (often PII) in the
// path, never route vocabulary.
func isEmailLike(s string) bool {
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || strings.Contains(domain, "@") {
		return false
	}
	for _, r := range local {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) ||
			strings.ContainsRune("._%+-", r)) {
			return false
		}
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" {
			return false
		}
		for _, r := range label {
			if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-') {
				return false
			}
		}
	}
	return isAlpha(labels[len(labels)-1]) && len(labels[len(labels)-1]) >= 2
}

// isJWTLike reports whether a segment is a JWT/JWS
// compact serialisation: three base64url parts, the
// header part starting with the usual eyJ ("{" in
// base64url). A dotted filename does not match.
func isJWTLike(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 || !strings.HasPrefix(parts[0], "eyJ") {
		return false
	}
	for _, part := range parts {
		if len(part) < 8 || !isTokenChars(part) {
			return false
		}
	}
	return true
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !isHexRune(r) {
				return false
			}
		}
	}
	return true
}

func isHex(s string) bool {
	for _, r := range s {
		if !isHexRune(r) {
			return false
		}
	}
	return len(s) > 0
}

func isHexRune(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

func isAlpha(s string) bool {
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	return len(s) > 0
}

func isTokenChars(s string) bool {
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok {
			return false
		}
	}
	return true
}

func hasDigit(s string) bool {
	for _, r := range s {
		if r >= '0' && r <= '9' {
			return true
		}
	}
	return false
}

func hasMixedCase(s string) bool {
	var lower, upper bool
	for _, r := range s {
		lower = lower || (r >= 'a' && r <= 'z')
		upper = upper || (r >= 'A' && r <= 'Z')
	}
	return lower && upper
}

// Store is a thread-safe set of findings keyed by
// fingerprint. The zero value is ready to use.
type Store struct {
	mu       sync.RWMutex
	byFinger map[string]Finding
}

// New returns an empty store.
func New() *Store {
	return &Store{byFinger: make(map[string]Finding)}
}

// Add inserts f and reports whether it was new.
// A duplicate fingerprint keeps the first finding
// stored (first evidence wins) and returns false.
func (s *Store) Add(f Finding) bool {
	fp := Fingerprint(f)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byFinger == nil {
		s.byFinger = make(map[string]Finding)
	}
	if _, seen := s.byFinger[fp]; seen {
		return false
	}
	s.byFinger[fp] = f
	return true
}

// Has reports whether a finding with f's fingerprint
// is already stored, without inserting it.
func (s *Store) Has(f Finding) bool {
	fp := Fingerprint(f)
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, seen := s.byFinger[fp]
	return seen
}

// Len returns the number of distinct findings stored.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byFinger)
}

// All returns every stored finding sorted by
// fingerprint, so output is deterministic across runs
// regardless of insertion or concurrency order.
func (s *Store) All() []Finding {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fps := make([]string, 0, len(s.byFinger))
	for fp := range s.byFinger {
		fps = append(fps, fp)
	}
	sort.Strings(fps)
	out := make([]Finding, 0, len(fps))
	for _, fp := range fps {
		out = append(out, s.byFinger[fp])
	}
	return out
}

// wire is the JSON form: findings in fingerprint
// order, so a saved store diffs cleanly between runs.
type wire struct {
	Findings []Finding `json:"findings"`
}

// MarshalJSON serialises the store deterministically
// (findings sorted by fingerprint).
func (s *Store) MarshalJSON() ([]byte, error) {
	findings := s.All()
	if findings == nil {
		findings = []Finding{}
	}
	return json.Marshal(wire{Findings: findings})
}

// UnmarshalJSON replaces the store's contents with
// the serialised findings, deduplicating by
// fingerprint (first occurrence wins). The shape must
// be exactly what MarshalJSON emits: a null document,
// a missing/null findings list, an unknown key (the
// classic mistyped "finding"), a null entry or trailing
// data are errors, never a silent wipe of the store.
// On error the store is left unchanged.
func (s *Store) UnmarshalJSON(data []byte) error {
	var w struct {
		Findings *[]*Finding `json:"findings"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return fmt.Errorf("findingstore: decode: %w", err)
	}
	if w.Findings == nil {
		return fmt.Errorf("findingstore: decode: missing findings list")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("findingstore: decode: trailing data after store")
	}
	fresh := make(map[string]Finding, len(*w.Findings))
	for _, fp := range *w.Findings {
		if fp == nil {
			return fmt.Errorf("findingstore: decode: null finding entry")
		}
		f := *fp
		key := Fingerprint(f)
		if _, seen := fresh[key]; !seen {
			fresh[key] = f
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byFinger = fresh
	return nil
}

// Save serialises the store to JSON bytes for
// persistence between runs.
func (s *Store) Save() ([]byte, error) {
	return s.MarshalJSON()
}

// Load replaces the store's contents from bytes
// produced by Save.
func (s *Store) Load(data []byte) error {
	return s.UnmarshalJSON(data)
}
