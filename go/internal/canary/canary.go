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
	if u, err := url.Parse(c.SourceEndpoint); err == nil && u.User != nil {
		// The endpoint is printed in cleanup lists and
		// reports; embedded credentials must never ride
		// along. The error names no part of the value.
		return errors.New("canary source endpoint must not carry userinfo credentials")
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

// checkLabel refuses control, format (bidi/zero-width) and
// line/paragraph-separator characters in a registry label,
// and bounds its length in bytes.
func checkLabel(what, value string, maxBytes int) error {
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s is not valid UTF-8", what)
	}
	if len(FindMarkers(value)) > 0 {
		// A label carrying the raw marker would leak it into
		// every report, cleanup list and error that prints
		// the label; only the hash may travel.
		return fmt.Errorf("%s must not contain a raw canary marker", what)
	}
	if len(value) > maxBytes {
		return fmt.Errorf("%s is too long (%d bytes, max %d)", what, len(value), maxBytes)
	}
	for _, ch := range value {
		if unicode.IsControl(ch) || unicode.Is(unicode.Cf, ch) ||
			unicode.Is(unicode.Zl, ch) || unicode.Is(unicode.Zp, ch) {
			return fmt.Errorf("%s contains a control or format character", what)
		}
	}
	return nil
}

// normalizeOwner folds runs of ordinary whitespace
// (including NBSP) to one space. Line/paragraph
// separators are NOT folded: checkLabel refuses them.
func normalizeOwner(label string) string {
	label = strings.TrimSpace(label)
	return strings.Join(strings.FieldsFunc(label, func(r rune) bool {
		switch r {
		case ' ', '\t', 0xa0:
			return true
		}
		return false
	}), " ")
}
