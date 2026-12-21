// Package canary is the Week 3 canary system: unique,
// unguessable markers planted in objects owned by one
// identity, so the oracle can prove — deterministically,
// with no similarity heuristic — that another identity
// received the owner's private object content.
//
// A canary marker is 128 bits of crypto/rand entropy,
// rendered as "b0la-canary-<32 hex>". The marker lives
// only inside the owner's private object (a note body, a
// profile field, an order comment — wherever the app lets
// the owner store text). It is never placed in a URL, and
// reports/logs carry only its SHA-256 hash (the
// proofcontract canary binding), never the raw marker.
//
// This package owns the marker lifecycle contract:
// minting, registration against an owned object, lookup
// for the oracle, and cleanup bookkeeping. Actually
// creating the object on a target is the planter's job
// (a later Week 3 step, app-specific); registration here
// is what makes a planted object oracle-visible.
package canary

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// MarkerPrefix namespaces every canary marker so a match
// in a response body is unambiguous.
const MarkerPrefix = "b0la-canary-"

// MarkerEntropyBytes is the marker entropy: 128 bits.
// Guessing or colliding with another identity's marker
// is not a practical false-positive path.
const MarkerEntropyBytes = 16

// ErrInvalidMarker is returned when a string is not a
// well-formed canary marker.
var ErrInvalidMarker = errors.New("not a well-formed canary marker")

// Mint creates a fresh unguessable canary marker.
func Mint() (string, error) {
	buf := make([]byte, MarkerEntropyBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("mint canary marker: %w", err)
	}
	return MarkerPrefix + hex.EncodeToString(buf), nil
}

// Valid reports whether s is a well-formed canary marker:
// the prefix plus exactly 32 lowercase hex characters.
func Valid(s string) bool {
	if !strings.HasPrefix(s, MarkerPrefix) {
		return false
	}
	rest := s[len(MarkerPrefix):]
	if len(rest) != MarkerEntropyBytes*2 {
		return false
	}
	for _, c := range rest {
		if !(('0' <= c && c <= '9') || ('a' <= c && c <= 'f')) {
			return false
		}
	}
	return true
}

// Hash returns the SHA-256 of a marker, hex-encoded. This
// is the only form of a marker allowed in reports, logs
// and evidence packs.
func Hash(marker string) string {
	sum := sha256.Sum256([]byte(marker))
	return hex.EncodeToString(sum[:])
}

// FindMarkers returns every well-formed canary marker
// appearing in body, sorted and deduplicated. The oracle
// uses it to ask "whose canary is in this response?"
// without knowing markers in advance.
func FindMarkers(body string) []string {
	seen := map[string]bool{}
	var out []string
	for i := 0; i+len(MarkerPrefix) <= len(body); {
		j := strings.Index(body[i:], MarkerPrefix)
		if j < 0 {
			break
		}
		start := i + j
		end := start + len(MarkerPrefix) + MarkerEntropyBytes*2
		if end <= len(body) && Valid(body[start:end]) {
			m := body[start:end]
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
		i = start + len(MarkerPrefix)
	}
	sort.Strings(out)
	return out
}

// Canary is one planted canary object: the marker, the
// identity that owns the object carrying it, and where
// it was planted. ObjectID/SourceEndpoint identify the
// object in the ownership map once the planter created
// it; they may be empty between minting and planting.
type Canary struct {
	Marker         string
	OwnerLabel     string
	ObjectID       string
	SourceEndpoint string
}

// OwnedObject projects the canary into the ownership
// map's registration shape.
func (c Canary) OwnedObject() models.OwnedObject {
	return models.OwnedObject{
		ObjectID:       c.ObjectID,
		OwnerLabel:     c.OwnerLabel,
		SourceEndpoint: c.SourceEndpoint,
		CanaryMarker:   c.Marker,
	}
}

// Registry holds every canary planted in a run, keyed by
// marker. It is the oracle's ground truth for "whose
// marker is this?" and the cleanup list for teardown.
// Safe for concurrent use. The zero value is ready to use.
type Registry struct {
	mu       sync.RWMutex
	byMarker map[string]Canary
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{byMarker: map[string]Canary{}}
}

// Register records a planted canary. The marker must be
// well-formed and the owner named; re-registering the
// same marker for the same owner updates the object
// binding (mint → plant), while the same marker under a
// different owner is an error — a marker has exactly one
// owner, or it proves nothing.
func (r *Registry) Register(c Canary) error {
	if !Valid(c.Marker) {
		return fmt.Errorf("%w: %q", ErrInvalidMarker, Hash(c.Marker))
	}
	// Normalise the owner label so padding cannot split one
	// owner into two, and refuse control characters, which
	// have no place in an identity label and would inject
	// lines into reports/logs that print it.
	c.OwnerLabel = normalizeOwner(c.OwnerLabel)
	if c.OwnerLabel == "" {
		return errors.New("canary owner label is required")
	}
	// Format characters (bidi overrides, zero-width) and
	// line/paragraph separators are refused alongside
	// controls: they make visually identical labels distinct
	// owners and can spoof report/log lines. The binding
	// fields get the same treatment — they are printed in
	// cleanup lists and reports too. Lengths are bounded so
	// a label cannot bloat every error that names it.
	if err := checkLabel("canary owner label", c.OwnerLabel, 256); err != nil {
		return err
	}
	if err := checkLabel("canary object id", c.ObjectID, 1024); err != nil {
		return err
	}
	if err := checkLabel("canary source endpoint", c.SourceEndpoint, 8192); err != nil {
		return err
	}
	// The endpoint and object id are printed in cleanup
	// lists and reports; embedded credentials must never
	// ride along. The errors name no part of the value.
	if err := checkEndpointCredentials("canary source endpoint", c.SourceEndpoint); err != nil {
		return err
	}
	if err := checkEndpointCredentials("canary object id", c.ObjectID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byMarker == nil {
		r.byMarker = map[string]Canary{}
	}
	if prev, ok := r.byMarker[c.Marker]; ok {
		if prev.OwnerLabel != c.OwnerLabel {
			return fmt.Errorf("canary %s already registered to %q, cannot reassign to %q",
				Hash(c.Marker), prev.OwnerLabel, c.OwnerLabel)
		}
		// Re-registering must not erase the planted object
		// binding: the cleanup list is built from it, and
		// losing it strands the object. Each half is
		// preserved independently, so a partial update
		// (object id only, or endpoint only) keeps the rest.
		if c.ObjectID == "" {
			c.ObjectID = prev.ObjectID
		}
		if c.SourceEndpoint == "" {
			c.SourceEndpoint = prev.SourceEndpoint
		}
	}
	r.byMarker[c.Marker] = c
	return nil
}

// MintFor mints a marker for ownerLabel and registers it
// (unplanted: no object binding yet). The caller plants
// the marker into an object the owner creates, then
// re-registers with the object binding.
func (r *Registry) MintFor(ownerLabel string) (Canary, error) {
	marker, err := Mint()
	if err != nil {
		return Canary{}, err
	}
	c := Canary{Marker: marker, OwnerLabel: normalizeOwner(ownerLabel)}
	if err := r.Register(c); err != nil {
		return Canary{}, err
	}
	return c, nil
}

// OwnerOf returns the identity that owns the object
// carrying marker, and whether the marker is registered.
func (r *Registry) OwnerOf(marker string) (string, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.byMarker[marker]
	return c.OwnerLabel, ok
}

// Lookup returns the full canary record for marker.
func (r *Registry) Lookup(marker string) (Canary, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.byMarker[marker]
	return c, ok
}

// ForOwner returns every canary owned by ownerLabel,
// sorted by marker for determinism.
func (r *Registry) ForOwner(ownerLabel string) []Canary {
	ownerLabel = normalizeOwner(ownerLabel)
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []Canary
	for _, c := range r.byMarker {
		if c.OwnerLabel == ownerLabel {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Marker < out[j].Marker })
	return out
}

// All returns every registered canary, sorted by marker.
// This is the cleanup list: every planted object the run
// must delete (or report as left behind) at teardown.
func (r *Registry) All() []Canary {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Canary, 0, len(r.byMarker))
	for _, c := range r.byMarker {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Marker < out[j].Marker })
	return out
}

// Remove drops a canary from the registry after its
// object has been cleaned up. Removing an unknown marker
// is a no-op reporting false.
func (r *Registry) Remove(marker string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.byMarker[marker]; !ok {
		return false
	}
	delete(r.byMarker, marker)
	return true
}

// Len returns the number of registered canaries.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.byMarker)
}

// checkLabel refuses control, format (bidi/zero-width),
// line/paragraph-separator and invisible characters in a
// registry label, and bounds its length in bytes.
func checkLabel(what, value string, maxBytes int) error {
	// Length first: the bound must bite before any scan of an
	// unbounded value (FindMarkers allocates per marker found).
	if len(value) > maxBytes {
		return fmt.Errorf("%s is too long (%d bytes, max %d)", what, len(value), maxBytes)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s is not valid UTF-8", what)
	}
	if containsRawMarker(value) {
		// A label carrying the raw marker would leak it into
		// every report, cleanup list and error that prints
		// the label; only the hash may travel. Case, separator,
		// fullwidth and percent-encoded spellings count: each
		// is the marker to any reader who normalises it.
		return fmt.Errorf("%s must not contain a raw canary marker", what)
	}
	for _, ch := range value {
		if unicode.IsControl(ch) || unicode.Is(unicode.Cf, ch) ||
			unicode.Is(unicode.Zl, ch) || unicode.Is(unicode.Zp, ch) ||
			invisibleLabelRune(ch) {
			return fmt.Errorf("%s contains a control, format or invisible character", what)
		}
	}
	return nil
}

// containsRawMarker reports whether value carries a canary
// marker in any readily normalised spelling: any case, any
// separators between the parts or inside the hex body,
// fullwidth characters, or percent-encoding (peeled a bounded
// number of layers). Stripping every non-alphanumeric before
// the search fails closed on marker-shaped text; a label that
// merely names the tool ("b0la-hunt3r") or carries a marker
// hash ("canary-sha256:…") does not match.
func containsRawMarker(value string) bool {
	s := foldFullwidth(value)
	for i := 0; i < 3; i++ {
		unescaped, err := url.PathUnescape(s)
		if err != nil || unescaped == s {
			break
		}
		s = unescaped
	}
	var b strings.Builder
	for _, c := range strings.ToLower(s) {
		if ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') {
			b.WriteRune(c)
		}
	}
	stripped := b.String()
	const needle = "b0lacanary"
	for i := 0; ; {
		j := strings.Index(stripped[i:], needle)
		if j < 0 {
			return false
		}
		rest := stripped[i+j+len(needle):]
		if len(rest) >= MarkerEntropyBytes*2 && isHex(rest[:MarkerEntropyBytes*2]) {
			return true
		}
		i += j + len(needle)
	}
}

func isHex(s string) bool {
	for _, c := range s {
		if !(('0' <= c && c <= '9') || ('a' <= c && c <= 'f')) {
			return false
		}
	}
	return true
}

// foldFullwidth folds fullwidth ASCII (ｔｏｋｅｎ, ＠, ／) to
// ASCII so detection sees the spelling a reader would.
func foldFullwidth(s string) string {
	return strings.Map(func(r rune) rune {
		if '！' <= r && r <= '～' {
			return r - '！' + '!'
		}
		return r
	}, s)
}

// invisibleLabelRune reports runes that render invisibly or
// blank without being control/format characters: variation
// selectors, the combining grapheme joiner, and Hangul/Braille
// fillers. Left in, each makes a visually identical twin label
// that is a distinct owner or object in every report.
func invisibleLabelRune(ch rune) bool {
	switch ch {
	case 0x034f, 0x115f, 0x1160, 0x2800, 0x3164, 0xffa0:
		return true
	}
	return (0xfe00 <= ch && ch <= 0xfe0f) || // variation selectors
		(0xe0100 <= ch && ch <= 0xe01ef) // variation selectors supplement
}

// sensitiveEndpointParams are query/fragment parameter names
// whose values are credentials. An endpoint carrying one would
// print the secret into cleanup lists and reports.
var sensitiveEndpointParams = map[string]bool{
	"access_token": true, "refresh_token": true, "id_token": true,
	"token": true, "auth_token": true, "api_token": true,
	"api_key": true, "apikey": true, "api-key": true, "x-api-key": true,
	"key": true, "password": true, "passwd": true, "pwd": true,
	"secret": true, "client_secret": true, "auth": true,
	"authorization": true, "session": true, "session_id": true,
	"sessionid": true, "jsessionid": true, "signature": true,
	"sig": true, "x-amz-signature": true, "x-goog-signature": true,
}

// checkEndpointCredentials refuses a value carrying
// credentials, in userinfo or in a query/fragment/matrix
// parameter. It scans the raw string instead of trusting
// url.Parse: a leading space, a "GET " method prefix or a bad
// escape makes Parse fail, which used to skip the userinfo
// check and store the credential. Backslashes are scanned as
// slashes, as browsers treat them in special-scheme URLs. The
// errors name no part of the value.
func checkEndpointCredentials(what, endpoint string) error {
	// Fullwidth spellings (ｔｏｋｅｎ＝…, user：pass＠host) are
	// folded first so they cannot slip past the ASCII scan.
	scan := strings.ReplaceAll(foldFullwidth(endpoint), "\\", "/")
	for rest := scan; ; {
		i := strings.Index(rest, "//")
		if i < 0 {
			break
		}
		authority := rest[i+2:]
		if j := strings.IndexAny(authority, "/?# \t"); j >= 0 {
			authority = authority[:j]
		}
		if strings.Contains(authority, "@") {
			return fmt.Errorf("%s must not carry userinfo credentials", what)
		}
		rest = rest[i+2:]
	}
	// Schemeless userinfo ("user:pass@host/x") has no "//"
	// for the scan above; a colon before an "@" in the first
	// segment is credential-shaped.
	first := scan
	if j := strings.IndexAny(first, "/?#"); j >= 0 {
		first = first[:j]
	}
	if at := strings.IndexByte(first, '@'); at > 0 && strings.Contains(first[:at], ":") {
		return fmt.Errorf("%s must not carry userinfo credentials", what)
	}
	credentialParam := func(pair string) bool {
		// A bare name with no value ("…/auth/login", "?token")
		// carries no secret; only a key=value pair can.
		if !strings.Contains(pair, "=") &&
			!strings.Contains(strings.ToLower(pair), "%3d") {
			return false
		}
		// The key/value separator may itself be percent-encoded
		// ("token%3d…"); cut at whichever spelling comes first.
		key := pair
		if i := strings.Index(pair, "="); i >= 0 {
			key = pair[:i]
		}
		if i := strings.Index(strings.ToLower(pair), "%3d"); i >= 0 && i < len(key) {
			key = pair[:i]
		}
		if unescaped, err := url.QueryUnescape(key); err == nil {
			key = unescaped
		}
		return sensitiveEndpointParam(key)
	}
	// Matrix parameters (";token=..." in a path segment),
	// ampersand parameters stranded in the path
	// ("/x&token=..."), and a bare credential segment
	// ("/token=.../") all carry the same secret.
	path := scan
	if idx := strings.IndexAny(path, "?#"); idx >= 0 {
		path = path[:idx]
	}
	for _, seg := range strings.Split(path, "/") {
		for _, param := range strings.FieldsFunc(seg, func(r rune) bool {
			return r == ';' || r == '&'
		}) {
			if credentialParam(param) {
				return fmt.Errorf("%s must not carry credential parameters", what)
			}
		}
	}
	if idx := strings.IndexAny(scan, "?#"); idx >= 0 {
		params := scan[idx+1:]
		for _, pair := range strings.FieldsFunc(params, func(r rune) bool {
			return r == '&' || r == ';' || r == '#' || r == '?'
		}) {
			if credentialParam(pair) {
				return fmt.Errorf("%s must not carry credential parameters", what)
			}
		}
	}
	return nil
}

// sensitiveEndpointParam reports whether a parameter name
// names credential material: an exact known name, a name
// whose last word (split on separators/camelCase) is a
// credential word (oauth_token, X-Amz-Security-Token,
// clientSecret), or a fused suffix (accessToken). A
// credential word as a mere prefix (token_count) is benign.
func sensitiveEndpointParam(key string) bool {
	key = strings.TrimSpace(key)
	if sensitiveEndpointParams[strings.ToLower(key)] {
		return true
	}
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.TrimRight(string(cur), "0123456789"))
			cur = nil
		}
	}
	prevLower := false
	for _, r := range key {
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
	if len(words) == 0 {
		return false
	}
	switch words[len(words)-1] {
	case "token", "secret", "key", "password", "passwd", "pwd",
		"signature", "sig", "credential", "credentials", "session",
		"auth", "authorization", "authentication", "authorisation",
		"jwt", "bearer", "otp", "csrf", "xsrf", "apikey", "passphrase",
		"cookie", "hmac", "totp":
		return true
	}
	joined := strings.Join(words, "")
	for _, suffix := range []string{"token", "secret", "sessionid",
		"jsessionid", "apikey", "secretkey", "authkey",
		"privatekey", "sessionkey", "accesskey"} {
		if strings.HasSuffix(joined, suffix) {
			return true
		}
	}
	return false
}

// normalizeOwner folds runs of ordinary whitespace to one
// space: tab and every Unicode space separator (Zs — NBSP,
// em/ideographic/narrow spaces, ...), so respelling the gap
// cannot split one owner into two. Line/paragraph separators
// are NOT folded: checkLabel refuses them.
func normalizeOwner(label string) string {
	label = strings.TrimSpace(label)
	return strings.Join(strings.FieldsFunc(label, func(r rune) bool {
		return r == '\t' || unicode.Is(unicode.Zs, r)
	}), " ")
}
