// Package accessmatrix is the expected-access matrix with policy
// verdicts (the AuthMatrix axis) (Go port).
//
// Burp's AuthMatrix showed that an explicit expected-access model
// turns "the two responses look similar" into "the behaviour differs
// from policy" — a stronger signal — but its matrix is written by
// hand and its oracle is a human-written regex. Here the matrix is
// *derived* from the OwnershipMap instead: the map is already the
// ground truth AuthMatrix makes the tester type in. Owner ->
// allowed; non-owner -> denied; shared/public object -> allowed
// for everyone. A small declarative override list covers the
// expectations ownership cannot express (an admin identity allowed
// everywhere, a suspended one denied everything).
//
// The verdict half is the project's deterministic-oracle
// discipline applied to that matrix. A `policy_violation` — the
// BOLA signal — requires the object's content to actually be
// present in the non-owner's response: a bare 2xx proves nothing
// (empty shells, metadata-only bodies and lenient endpoints all
// return 2xx), so content presence is checked against the object's
// canary marker when it has one, and otherwise against the
// object's identifying content as extracted by
// `ownership.ExtractObjectRefs` in the same family the owner's
// ground truth came from, in an element-identity field: a
// nested owner.id or a thing_id foreign key naming the same
// number is a different object and proves nothing, at the
// detail URL exactly as at the collection URL. Everything
// that cannot decide — 2xx
// without the content, errors, redirects, expected access that was
// refused — is `inconclusive`, never a finding.
//
// Pure and deterministic: no network I/O, no status-only verdicts.
// A `policy_violation` verdict is a confirmed classification of one
// observed access, not yet a `Finding` — the Oracle (Week 4)
// decides, under the same second-run reproduction rule as every
// other class.
//
// Mirrors b0la_hunt3r/accessmatrix.py.
package accessmatrix

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

const (
	// Allowed is the expected-access value for an access the
	// identity is expected to be able to make.
	Allowed = "allowed"
	// Denied is the expected-access value for an access the
	// identity is expected not to be able to make.
	Denied = "denied"
	// Wildcard is the PolicyOverride ObjectID that matches every
	// object for one identity.
	Wildcard = "*"
)

var refusalStatuses = map[int]bool{401: true, 403: true, 404: true}

// normalizeIdentityLabel folds an identity label exactly
// as the ownership map does when it attributes objects,
// by calling the map's own fold: format characters drop,
// controls/whitespace break fields, first field wins,
// case is preserved (ALICE is not alice), homoglyph /
// fullwidth / styled spellings fold to the Latin label,
// and secret/email/oversized labels redact with a hash.
// A local weaker copy of this fold derived an owner
// provisioned as a homoglyph or email label as a
// non-owner, fabricating policy_violation verdicts
// against the owner (lane M wave2, 2026-12-30).
func normalizeIdentityLabel(label string) string {
	return ownership.NormalizeLabel(label)
}

// usableCanary reports whether a canary marker is strong
// enough to be content proof on its own. A whitespace, very
// short, or low-entropy marker (" ", "a", "42", "aaaaaaaa",
// "abababab", "123123123") appears in unrelated bodies, so
// substring presence would fabricate a policy_violation; such
// a marker is ignored and the ID-based content check decides
// instead. Real canaries are long random tokens, well above
// the floor. Surrounding padding is not part of the marker:
// a marker recorded as "  CANARY-XYZ-99  " is searched for
// trimmed, or the leak that carries the bare token is missed.
func usableCanary(marker string) bool {
	runes := []rune(strings.TrimSpace(marker))
	if len(runes) < 8 {
		return false
	}
	distinct := map[rune]bool{}
	freq := map[rune]int{}
	for _, r := range runes {
		distinct[r] = true
		freq[r]++
	}
	if len(distinct) < 4 {
		return false
	}
	// Distinct-count alone passes periodic and sequential
	// spellings ("abcdabcdabcd", "abcd1234abcd1234",
	// "abcdefgh", "12345678"): a handful of effective
	// characters repeated or walked in order appears in
	// unrelated bodies just as "abababab" does (lane M,
	// 2026-12-23). A real random marker is neither.
	if isPeriodicRunes(runes) || isSequentialRunes(runes) {
		return false
	}
	// The same applies to the spellings a human picks when
	// asked for a marker (lane AF, 2026-12-25): a date
	// ("2026-12-25"), a common word with a short tail
	// ("password123", "welcome123", hex-speak
	// "deadbeefcafe"), a keyboard walk ("qwerty1234"), a
	// sequential run covering half the marker
	// ("abcdefgh1", "hello12345"), a doubled monotonic
	// walk ("1122334455"), interleaved walks
	// ("a1b2c3d4e5"), or one character dominating
	// ("aaaaaaab1c"). Each appears in unrelated bodies, so
	// substring presence fabricates a violation. A long
	// random token containing such a fragment (the usual
	// "b0la-canary-<hex>") stays usable: the checks below
	// only fire when the weak pattern dominates.
	// Dominance only condemns a short marker: a long
	// zero-padded hex token is still an exact, unique
	// string however many zeros it carries.
	if len(runes) <= 16 {
		for _, n := range freq {
			if n*2 > len(runes) {
				return false
			}
		}
	}
	if isDateLikeRunes(runes) || isMonotonicRunes(runes) ||
		isInterleavedWalk(runes) || commonWordDominated(runes) {
		return false
	}
	if run := longestWalkRun(runes); run >= 5 && run*2 >= len(runes) {
		return false
	}
	return true
}

// isDateLikeRunes reports whether runes is only digits and
// date/time separators: "2026-12-25", "20261225",
// "12/25/2026" — a value unrelated bodies carry daily.
func isDateLikeRunes(runes []rune) bool {
	for _, r := range runes {
		if r >= '0' && r <= '9' {
			continue
		}
		switch r {
		case '-', '/', '.', ':', '_', ' ':
		default:
			return false
		}
	}
	return true
}

// isMonotonicRunes reports whether every step is 0 or +1
// (or 0 or -1): "1122334455" walks in order with repeats.
func isMonotonicRunes(runes []rune) bool {
	up, down := true, true
	for i := 1; i < len(runes); i++ {
		switch runes[i] - runes[i-1] {
		case 0:
		case 1:
			down = false
		case -1:
			up = false
		default:
			return false
		}
	}
	return up || down
}

// isInterleavedWalk reports whether the even and odd
// positions each walk sequentially: "a1b2c3d4e5" is two
// interleaved sequences, not entropy.
func isInterleavedWalk(runes []rune) bool {
	if len(runes) < 8 {
		return false
	}
	for parity := 0; parity < 2; parity++ {
		var sub []rune
		for i := parity; i < len(runes); i += 2 {
			sub = append(sub, runes[i])
		}
		if len(sub) < 4 || !isSequentialRunes(sub) {
			return false
		}
	}
	return true
}

// commonMarkerWords are words a human-chosen marker is
// built from; a marker that is one of these plus at most
// four other alphanumeric characters is guessable text
// that appears in unrelated bodies, not a canary.
var commonMarkerWords = []string{
	"password", "passwd", "welcome", "letmein", "changeme",
	"success", "secret", "default", "hello", "admin",
	"login", "monkey", "dragon", "sunshine", "master",
	"shadow", "football", "baseball", "superman",
	"canary", "test",
	"dead", "beef", "cafe", "face", "babe", "feed",
}

func commonWordDominated(runes []rune) bool {
	alnum := make([]rune, 0, len(runes))
	for _, r := range runes {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			alnum = append(alnum, unicode.ToLower(r))
		}
	}
	s := string(alnum)
	matched := false
	for _, word := range commonMarkerWords {
		if strings.Contains(s, word) {
			matched = true
			s = strings.ReplaceAll(s, word, "")
		}
	}
	return matched && len(s) <= 4
}

// longestWalkRun returns the longest run of consecutive
// runes walking in one direction: codepoint steps of +1
// or -1 ("abcdefgh", "54321"), or adjacent keys on one
// keyboard row ("qwerty", "asdfgh", "zxcvbn").
func longestWalkRun(runes []rune) int {
	best, run := 1, 1
	var step rune
	for i := 1; i < len(runes); i++ {
		d := runes[i] - runes[i-1]
		if (d == 1 || d == -1) && d == step {
			run++
		} else if d == 1 || d == -1 {
			run, step = 2, d
		} else {
			run, step = 1, 0
		}
		if run > best {
			best = run
		}
	}
	lowered := strings.ToLower(string(runes))
	for _, row := range []string{"qwertyuiop", "asdfghjkl", "zxcvbnm"} {
		for _, dir := range []string{row, reverseString(row)} {
			for start := 0; start < len(dir); start++ {
				for end := start + 5; end <= len(dir); end++ {
					if end-start > best && strings.Contains(lowered, dir[start:end]) {
						best = end - start
					}
				}
			}
		}
	}
	return best
}

func reverseString(s string) string {
	runes := []rune(s)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	return string(runes)
}

// isPeriodicRunes reports whether runes is a repetition
// (final repeat may be partial) of a shorter unit.
func isPeriodicRunes(runes []rune) bool {
	for period := 1; period*2 <= len(runes); period++ {
		ok := true
		for i := period; i < len(runes); i++ {
			if runes[i] != runes[i-period] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// isSequentialRunes reports whether every step between
// consecutive runes is the same +1 or -1 codepoint step.
func isSequentialRunes(runes []rune) bool {
	step := runes[1] - runes[0]
	if step != 1 && step != -1 {
		return false
	}
	for i := 2; i < len(runes); i++ {
		if runes[i]-runes[i-1] != step {
			return false
		}
	}
	return true
}

// canaryNeedle is the exact string searched for in a response
// body: the marker without recording padding.
func canaryNeedle(marker string) string {
	return strings.TrimSpace(marker)
}

// canaryInResponse reports whether the response carries the
// needle anywhere it can disclose content: the body, or a
// present response header's value (Content-Disposition
// filename, ETag, a debug header) or name (a debug header
// named for the object; header names are recorded even
// where values are allowlisted away). Body-only searching
// missed header disclosure and read a leak inconclusive
// (review 2026-12-28; header names lane Q 2026-12-29).
func canaryInResponse(exchange models.Exchange, needle string) bool {
	if strings.Contains(exchange.ResponseBody, needle) {
		return true
	}
	for _, h := range exchange.ResponseHeaders {
		if h.Present && (strings.Contains(h.Value, needle) ||
			strings.Contains(h.Name, needle)) {
			return true
		}
	}
	return false
}

// canonicalObjectID folds ID spellings that name the same
// object, exactly as the ownership map keys them: numeric
// leading zeros (signed too, so -05/-5 and -0/0 collide) and
// UUID/ObjectId case. The map stores the raw first-seen
// spelling, so without this a leak body naming "042" or a
// lower-cased UUID never matched the object learned as "42"
// or upper-case, and the violation was missed. Padding is
// NOT folded: " 42" names no object.
func canonicalObjectID(id string) string {
	digits := strings.TrimPrefix(id, "-")
	numeric := digits != ""
	for _, r := range digits {
		if r < '0' || r > '9' {
			numeric = false
			break
		}
	}
	if numeric {
		trimmed := strings.TrimLeft(digits, "0")
		if trimmed == "" {
			return "0"
		}
		if strings.HasPrefix(id, "-") {
			return "-" + trimmed
		}
		return trimmed
	}
	if isUUIDShape(id) || isObjectIDShape(id) {
		return strings.ToLower(id)
	}
	return id
}

func isHexString(s string) bool {
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
			return false
		}
	}
	return s != ""
}

func isUUIDShape(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i, r := range id {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !isHexString(string(r)) {
				return false
			}
		}
	}
	return true
}

func isObjectIDShape(id string) bool {
	return len(id) == 24 && isHexString(id)
}

// AccessMatrix is the derived expected-access matrix: one
// AccessExpectation per (identity, object) pair. Built by
// BuildAccessMatrix; queried with Expected / ExpectationFor.
type AccessMatrix struct {
	expectations []models.AccessExpectation
	// sharedObjects keys (canonical ID + source endpoint)
	// the objects the ownership map marked shared/public.
	// Retained because a roster listing only the owner
	// builds no shared cell, yet the reserved anonymous
	// identity's expectation still derives from it
	// (review 2026-12-26).
	sharedObjects map[string]bool
}

// isAnonymousLabel reports whether a normalised label is
// the reserved unauthenticated identity. Anonymous is a
// class, not a roster member: it is never an owner, so
// its expectation derives from ownership whether or not
// the roster listed it.
func isAnonymousLabel(label string) bool {
	return strings.EqualFold(label, "anonymous")
}

// Identities returns every identity label that has at least one
// expectation, in first-seen order.
func (m *AccessMatrix) Identities() []string {
	labels := []string{}
	if m == nil {
		return labels
	}
	seen := map[string]bool{}
	for _, exp := range m.expectations {
		if !seen[exp.IdentityLabel] {
			seen[exp.IdentityLabel] = true
			labels = append(labels, exp.IdentityLabel)
		}
	}
	return labels
}

// Expectations returns every cell of the matrix, in build order
// (object by object, identity by identity).
func (m *AccessMatrix) Expectations() []models.AccessExpectation {
	if m == nil {
		return []models.AccessExpectation{}
	}
	out := make([]models.AccessExpectation, len(m.expectations))
	copy(out, m.expectations)
	return out
}

// ExpectationFor returns the expectation for one identity/object
// pair, or nil when the matrix has no cell for the pair — or when
// cells disagree, which happens only for a bare ID the map holds
// under the same source endpoint with different owners in
// different families: genuinely ambiguous, so no expectation is
// invented for it.
func (m *AccessMatrix) ExpectationFor(identityLabel string, obj models.OwnedObject) *models.AccessExpectation {
	if m == nil {
		return nil
	}
	identityLabel = normalizeIdentityLabel(identityLabel)
	var first *models.AccessExpectation
	bases := map[string]bool{}
	for i, exp := range m.expectations {
		if exp.IdentityLabel == identityLabel && canonicalObjectID(exp.ObjectID) == canonicalObjectID(obj.ObjectID) && exp.SourceEndpoint == obj.SourceEndpoint {
			bases[exp.Basis] = true
			if first == nil {
				c := m.expectations[i]
				first = &c
			} else if exp.Expected != first.Expected {
				return nil
			}
		}
	}
	if first == nil && isAnonymousLabel(identityLabel) {
		// No roster cell: derive the anonymous expectation
		// from the object's own cells and shared marking,
		// exactly as BuildAccessMatrix would have derived
		// it had anonymous been listed. A shared marking
		// beside a denied cell for the same ID/endpoint is
		// two families disagreeing — genuinely ambiguous,
		// so no expectation is invented (review
		// 2026-12-26).
		known, denied, shared := false, false,
			m.sharedObjects[canonicalObjectID(obj.ObjectID)+
				"\x00"+obj.SourceEndpoint]
		var explicit *models.AccessExpectation
		for i, exp := range m.expectations {
			if canonicalObjectID(exp.ObjectID) != canonicalObjectID(obj.ObjectID) ||
				exp.SourceEndpoint != obj.SourceEndpoint {
				continue
			}
			known = true
			if isAnonymousLabel(exp.IdentityLabel) {
				// An explicit anonymous cell (any case
				// spelling) is the expectation; the
				// derivation must not override it.
				if explicit != nil &&
					explicit.Expected != exp.Expected {
					return nil
				}
				c := m.expectations[i]
				explicit = &c
			}
			if exp.Basis == "non-owner" && exp.Expected == Denied {
				denied = true
			}
			if exp.Basis == "shared" && exp.Expected == Allowed {
				shared = true
			}
		}
		if explicit != nil {
			return explicit
		}
		if known && !(shared && denied) {
			expected, basis := Denied, "non-owner"
			switch {
			case shared:
				expected, basis = Allowed, "shared"
			case isAnonymousLabel(normalizeIdentityLabel(obj.OwnerLabel)):
				expected, basis = Allowed, "owner"
			}
			return &models.AccessExpectation{
				IdentityLabel:  identityLabel,
				ObjectID:       obj.ObjectID,
				SourceEndpoint: obj.SourceEndpoint,
				Expected:       expected,
				Basis:          basis,
			}
		}
		return nil
	}
	if first != nil {
		// The cell must agree with the object it is being
		// applied to: a same-ID/same-endpoint object whose
		// owner differs from the owner the matrix was
		// derived from (a stale or foreign object) would
		// otherwise fabricate a violation against its own
		// owner ("bob does not own this object (bob
		// does)"). Ownership-derived bases are the only
		// ones that can contradict the owner; a shared or
		// override cell legitimately differs.
		if owner := normalizeIdentityLabel(obj.OwnerLabel); owner != "" &&
			len(bases) == 1 {
			if identityLabel == owner && bases["non-owner"] {
				return nil
			}
			if identityLabel != owner && bases["owner"] {
				return nil
			}
		}
	}
	return first
}

// Expected returns "allowed" / "denied" for one identity and
// object, or "" when no expectation covers the pair or the
// covering cells disagree. endpoint, when given, is an object's
// source_endpoint ("<METHOD> <url>") and restricts the lookup to
// cells for that exact object.
func (m *AccessMatrix) Expected(identityLabel, objectID string, endpoint ...string) string {
	if m == nil {
		return ""
	}
	identityLabel = normalizeIdentityLabel(identityLabel)
	values := map[string]bool{}
	for _, exp := range m.expectations {
		if exp.IdentityLabel != identityLabel || canonicalObjectID(exp.ObjectID) != canonicalObjectID(objectID) {
			continue
		}
		if len(endpoint) > 0 && exp.SourceEndpoint != endpoint[0] {
			continue
		}
		values[exp.Expected] = true
	}
	if len(values) == 1 {
		for v := range values {
			return v
		}
	}
	if len(values) == 0 && isAnonymousLabel(identityLabel) {
		// Mirror ExpectationFor's anonymous derivation so
		// the two lookups never disagree (review
		// 2026-12-26).
		known, denied, shared := false, false, false
		explicit := ""
		for _, exp := range m.expectations {
			if canonicalObjectID(exp.ObjectID) != canonicalObjectID(objectID) {
				continue
			}
			if len(endpoint) > 0 && exp.SourceEndpoint != endpoint[0] {
				continue
			}
			known = true
			if isAnonymousLabel(exp.IdentityLabel) {
				if explicit != "" && explicit != exp.Expected {
					return ""
				}
				explicit = exp.Expected
			}
			if exp.Basis == "non-owner" && exp.Expected == Denied {
				denied = true
			}
			if exp.Basis == "shared" && exp.Expected == Allowed {
				shared = true
			}
		}
		for key := range m.sharedObjects {
			id, ep, _ := strings.Cut(key, "\x00")
			if id == canonicalObjectID(objectID) &&
				(len(endpoint) == 0 || ep == endpoint[0]) {
				shared = true
			}
		}
		switch {
		case explicit != "":
			return explicit
		case known && shared && denied:
			return ""
		case known && shared:
			return Allowed
		case known:
			return Denied
		}
	}
	return ""
}

// BuildAccessMatrix derives an AccessMatrix from an OwnershipMap.
//
// One cell per (identity, object): the owner is "allowed" (basis
// "owner"); a shared/public object is "allowed" for every other
// identity too (basis "shared"); any other identity is "denied"
// (basis "non-owner"). identities defaults to every identity the
// map has evidence about — object owners first, then the parties
// of recorded conflicts, in first-seen order; a caller that knows
// its full roster (the labs do) should pass it explicitly. An
// override replaces the derived cell for its (identity, object)
// pair — an exact-object override beats the identity-wide "*"
// one — with basis "override". Identical cells (a bare ID the map
// holds in several families of one endpoint) are stored once.
//
// An error is returned for an override whose Expected is not
// "allowed" or "denied" or whose ObjectID is empty. ObjectID
// matching folds canonical spellings (leading zeros, UUID
// case; no trimming) and a
// repeated override for one pair resolves last-wins. A nil
// ownership map is an error, not a panic.
func BuildAccessMatrix(ownership *ownership.OwnershipMap, identities []string, overrides []models.PolicyOverride) (*AccessMatrix, error) {
	if ownership == nil {
		return nil, fmt.Errorf("BuildAccessMatrix: ownership map is nil")
	}
	objects := ownership.AllObjects()
	var labels []string
	if identities == nil {
		seen := map[string]bool{}
		for _, obj := range objects {
			label := normalizeIdentityLabel(obj.OwnerLabel)
			if label != "" && !seen[label] {
				seen[label] = true
				labels = append(labels, label)
			}
		}
		for _, conflict := range ownership.Conflicts() {
			for _, raw := range []string{conflict[1], conflict[2]} {
				label := normalizeIdentityLabel(raw)
				if label != "" && !seen[label] {
					seen[label] = true
					labels = append(labels, label)
				}
			}
		}
	} else {
		for _, raw := range identities {
			if label := normalizeIdentityLabel(raw); label != "" {
				labels = append(labels, label)
			}
		}
	}
	type declaredKey struct {
		identity string
		objectID string
	}
	declared := map[declaredKey]string{}
	for _, override := range overrides {
		if override.Expected != Allowed && override.Expected != Denied {
			return nil, fmt.Errorf("PolicyOverride expected must be %q or %q, got %q.", Allowed, Denied, override.Expected)
		}
		identity := normalizeIdentityLabel(override.IdentityLabel)
		if identity == "" {
			continue
		}
		objectID := override.ObjectID
		if objectID == "" {
			return nil, fmt.Errorf("PolicyOverride for %q has an empty ObjectID (use %q for every object).", identity, Wildcard)
		}
		found := false
		for _, label := range labels {
			if label == identity {
				found = true
				break
			}
		}
		if !found {
			labels = append(labels, identity)
		}
		declared[declaredKey{identity, canonicalObjectID(objectID)}] = override.Expected
	}

	expectations := []models.AccessExpectation{}
	seen := map[[5]string]bool{}
	sharedObjects := map[string]bool{}
	for _, obj := range objects {
		shared := isSharedObject(ownership, obj)
		if shared {
			sharedObjects[canonicalObjectID(obj.ObjectID)+
				"\x00"+obj.SourceEndpoint] = true
		}
		owner := normalizeIdentityLabel(obj.OwnerLabel)
		for _, label := range labels {
			var expected, basis string
			switch {
			case label == owner:
				expected, basis = Allowed, "owner"
			case shared:
				expected, basis = Allowed, "shared"
			default:
				expected, basis = Denied, "non-owner"
			}
			override, ok := declared[declaredKey{label, canonicalObjectID(obj.ObjectID)}]
			if !ok {
				override, ok = declared[declaredKey{label, Wildcard}]
			}
			if ok {
				expected, basis = override, "override"
			}
			cell := models.AccessExpectation{
				IdentityLabel:  label,
				ObjectID:       obj.ObjectID,
				SourceEndpoint: obj.SourceEndpoint,
				Expected:       expected,
				Basis:          basis,
			}
			key := [5]string{cell.IdentityLabel, cell.ObjectID, cell.SourceEndpoint, cell.Expected, cell.Basis}
			if !seen[key] {
				seen[key] = true
				expectations = append(expectations, cell)
			}
		}
	}
	return &AccessMatrix{
		expectations:  expectations,
		sharedObjects: sharedObjects,
	}, nil
}

// isSharedObject reports whether obj itself is shared/public,
// scoped to the object kind that earned the marking. The
// decision is made on the family the shared marking was
// earned in (ownership.SharedFamilies), never on source
// endpoint equality: a private object learned from a list
// and a shared nested owner.id sighting from that same list
// share a source endpoint, and the endpoint test downgraded
// the private object to allowed-for-everyone (lane M,
// 2026-12-23). A shared family counts only when it names
// this object itself: the object's own family (path ID), an
// element-identity field under it (list element), the
// detail path of a list-learned object, or the
// collection/aggregate bridges ResponseContainsObject
// already trusts. A nested owner.id or foreign-key family
// never downgrades. Families are host-blind, so a shared
// family counts only when the marking was earned on the
// object's own origin (wave AG, 2026-12-28): the same
// route+ID public on another origin must not downgrade a
// private object here.
func isSharedObject(own *ownership.OwnershipMap, obj models.OwnedObject) bool {
	family := ownership.EndpointFamily(obj.SourceEndpoint, obj.ObjectID)
	for _, sharedFamily := range own.SharedFamilies(obj.ObjectID) {
		if !sharedFamilyOnObjectOrigin(own, obj, sharedFamily) {
			continue
		}
		if sharedFamily == family {
			return true
		}
		// Detail path of a list-learned object, mirroring
		// refExplainsObject: one more /{id} under a
		// collection family, never under a detail family.
		if sharedFamily == family+"/{id}" && family != "{id}" &&
			!strings.HasSuffix(family, "/{id}") {
			return true
		}
		if strings.HasPrefix(sharedFamily, family+"#") &&
			isElementIdentityField(sharedFamily[len(family)+1:]) {
			return true
		}
		ref := models.ObjectRef{ObjectID: obj.ObjectID, Family: sharedFamily}
		if collectionBridge(family, ref) || collectionNamedField(family, ref) {
			return true
		}
	}
	return false
}

// sharedFamilyOnObjectOrigin reports whether the shared
// marking for sharedFamily was earned on obj's origin.
// SharedFamilies returns display families with the origin
// scope stripped, so the scope is re-checked through
// IsSharedAt at a synthesised endpoint on obj's origin in
// that family: IsSharedAt matches only a marking whose
// scope equals the endpoint's (or is unknown, the
// relative-URL fallback ownership itself uses). The
// "{id}" placeholder becomes a synthetic numeric segment,
// which EndpointFamily folds back to "{id}" whatever
// spelling obj's own ID uses.
func sharedFamilyOnObjectOrigin(own *ownership.OwnershipMap, obj models.OwnedObject, sharedFamily string) bool {
	base, _, _ := strings.Cut(sharedFamily, "#")
	segments := strings.Split(base, "/")
	for i, segment := range segments {
		if segment == "{id}" {
			segments[i] = "42"
		}
	}
	origin := ""
	if fields := strings.Fields(obj.SourceEndpoint); len(fields) > 0 {
		if parsed, err := url.Parse(fields[len(fields)-1]); err == nil &&
			parsed.Host != "" {
			origin = parsed.Scheme + "://" + parsed.Host
		}
	}
	endpoint := "GET " + origin + "/" + strings.Join(segments, "/")
	return own.IsSharedAt(obj.ObjectID, endpoint)
}

// ResponseContainsObject reports whether exchange's response
// actually carries the object's content — the check that keeps
// verdicts from resting on status alone. With a canary marker,
// the marker must appear in the response body. Otherwise the
// object's ID must be extracted from the response *body* in the
// object's own family context: a body-extracted ref in one of the
// family's per-field sub-families, or — when the ID is not already
// a segment of the request URL, where its appearance would prove
// nothing — a bare-family ref, which can then only have come from
// the body. A 2xx response whose body never identifies the object
// (empty shell, metadata-only, an error payload) does not count,
// which is exactly what makes "2xx but no content" inconclusive
// rather than a violation in ClassifyAccess. The ID-based
// check is origin-scoped (wave AG, 2026-12-28): families are
// host-blind, so the same route+ID on another origin is a
// different object and its bare ID proves nothing here; a
// canary marker, being a unique token, still counts from
// any origin, and a relative URL on either side carries no
// origin evidence and keeps pooling.
func ResponseContainsObject(obj models.OwnedObject, exchange models.Exchange) bool {
	if usableCanary(obj.CanaryMarker) {
		needle := canaryNeedle(obj.CanaryMarker)
		// Reflection control (review 2026-12-27): a
		// marker arriving via the request itself proves
		// echo, not access. Wave D 2026-12-28: the
		// request side uses the oracle's downgrade-only
		// control matcher, not exact substring — a
		// marker carried percent-encoded, JSON-escaped,
		// base64 or case-folded and echoed decoded is
		// still reflection, and exact matching counted
		// it as leaked content.
		if oracle.ContainsControlValue(exchange.URL, needle) ||
			oracle.ContainsControlValue(exchange.RequestBody, needle) {
			return false
		}
		for _, h := range exchange.RequestHeaders {
			// Header names too: a marker carried as a
			// request header name and echoed in the
			// response is reflection, not access
			// (lane Q 2026-12-29).
			if oracle.ContainsControlValue(h.Value, needle) ||
				oracle.ContainsControlValue(h.Name, needle) {
				return false
			}
		}
		return canaryInResponse(exchange, needle)
	}
	if originsDiffer(obj, exchange) {
		return false
	}
	if exchange.ResponseBody == "" {
		return false
	}
	family := ownership.EndpointFamily(obj.SourceEndpoint, obj.ObjectID)
	probe := models.Exchange{
		IdentityLabel: exchange.IdentityLabel,
		Method:        exchange.Method,
		URL:           exchange.URL,
		Status:        exchange.Status,
		ResponseBody:  exchange.ResponseBody,
	}
	urlHasID := false
	if parsed, err := url.Parse(exchange.URL); err == nil {
		for _, segment := range strings.Split(parsed.Path, "/") {
			if canonicalObjectID(segment) == canonicalObjectID(obj.ObjectID) {
				urlHasID = true
				break
			}
		}
	}
	for _, ref := range ownership.ExtractObjectRefs(probe) {
		if canonicalObjectID(ref.ObjectID) != canonicalObjectID(obj.ObjectID) {
			continue
		}
		if strings.HasPrefix(ref.Family, family+"#") &&
			isElementIdentityField(ref.Family[len(family)+1:]) {
			return true
		}
		if ref.Family == family && !urlHasID {
			return true
		}
		if collectionBridge(family, ref) {
			return true
		}
		if collectionNamedField(family, ref) {
			return true
		}
	}
	return false
}

// collectionNamedField recognises an aggregate/search response
// that names the object's own collection as the field holding
// the element: {"things":[{"id":42}]} for a thing learned from
// api/things/{id} (or api/things), optionally under recognised
// envelopes (data.things.id, things.items.id). The field must
// name this collection exactly — a sibling collection reusing
// the bare ID ({"widgets":[{"id":42}]}) and a nested owner
// ({"things":[{"owner":{"id":42}}]}) never count. Without this,
// an aggregate-endpoint leak of a private object was invisible
// to the matrix even though the body names the collection.
func collectionNamedField(family string, ref models.ObjectRef) bool {
	_, field, hasField := strings.Cut(ref.Family, "#")
	if !hasField {
		return false
	}
	segments := strings.Split(family, "/")
	collection := segments[len(segments)-1]
	if collection == "{id}" {
		if len(segments) < 2 {
			return false // root detail has no collection name
		}
		collection = segments[len(segments)-2]
	}
	if collection == "" || collection == "{id}" {
		return false
	}
	parts := strings.Split(field, ".")
	leaf := parts[len(parts)-1]
	if !strings.EqualFold(leaf, "id") && !strings.EqualFold(leaf, "_id") {
		return false
	}
	// The chain must be recognised envelopes around exactly
	// one occurrence of the collection name. Enumerating the
	// collection's position (instead of stripping envelopes
	// from both ends) keeps an envelope-named collection
	// itself recognisable: {"data":[{"id":42}]} for an object
	// learned from api/data/{id}, or {"items":[...]} from
	// api/items/{id}, where stripping ate the collection.
	chain := parts[:len(parts)-1]
	for i, key := range chain {
		if !strings.EqualFold(key, collection) {
			continue
		}
		ok := true
		for j, other := range chain {
			if j != i && !isEnvelopeKey(other) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// isEnvelopeKey reports whether a body field key is a
// recognised list/response envelope (see isElementIdentityField).
func isEnvelopeKey(key string) bool {
	switch strings.ToLower(key) {
	case "items", "item", "data", "results", "result", "records", "record",
		"entries", "entry", "list", "rows", "row", "content",
		"payload", "response", "node", "nodes", "edges", "edge":
		return true
	}
	return false
}

// collectionBridge recognises the collection/list shape of
// the same object (2026-12-17, closing the 2026-12-15
// known gap): an object learned from a detail endpoint
// (family api/things/{id}) whose ID appears as an element
// identity in the parent collection response
// (GET /api/things -> [{"id":42,...}], ref family
// api/things#id), and the reverse — an object learned from
// a list (family api/things) returned by the detail
// endpoint (ref family api/things/{id}#id). Before this,
// both classified inconclusive, so a list-endpoint leak of
// a detail-learned private object was invisible to the
// matrix.
//
// Conservative by construction: the ref family base must be
// exactly the parent collection of the detail family (or
// vice versa) — sibling collections reusing a bare ID never
// bridge — and the ID must sit in an element-identity field
// (id, or <envelope>.id for the usual list envelopes), so a
// nested owner.id or a thing_id foreign key naming the same
// number proves nothing.
func collectionBridge(family string, ref models.ObjectRef) bool {
	base, field, hasField := strings.Cut(ref.Family, "#")
	if !hasField || !isElementIdentityField(field) {
		return false
	}
	if base == "" || family == "" {
		// The parent collection of a root detail (/{id}) is
		// the root itself, whose family is empty.
		return (base == "" && family == "{id}") || (family == "" && base == "{id}")
	}
	return base+"/{id}" == family || family+"/{id}" == base
}

// isElementIdentityField reports whether a body field path
// names the identity of an element itself: a bare "id" (or
// "_id"), or "id" under a chain of recognised envelope keys
// (items.id, data.items.id, Relay data.edges.node.id).
// Envelope and leaf spellings are
// case-insensitive, so PascalCase APIs (Items.Id, DATA.ID)
// count too. Any other key in the chain — owner.id,
// data.owner.id, thing_id — names a different object and
// never counts.
func isElementIdentityField(field string) bool {
	parts := strings.Split(field, ".")
	leaf := parts[len(parts)-1]
	if !strings.EqualFold(leaf, "id") && !strings.EqualFold(leaf, "_id") {
		return false
	}
	for _, envelope := range parts[:len(parts)-1] {
		if !isEnvelopeKey(envelope) {
			return false
		}
	}
	return true
}

// ClassifyAccess classifies one observed access against the
// matrix.
//
// contentReturned is whether the object's content was actually
// in the response (see ResponseContainsObject) — the caller
// supplies it so this function stays a pure policy check:
//
//   - expected denied + 2xx + content present -> "policy_violation"
//     (the BOLA signal: a non-owner received the object);
//   - expected denied + clean refusal (401/403/404) -> "as_expected";
//   - expected allowed + 2xx + content present -> "as_expected";
//   - everything else — 2xx without the content, errors, redirects,
//     expected access refused, or no expectation for the pair —
//     is "inconclusive".
func ClassifyAccess(matrix *AccessMatrix, obj models.OwnedObject, identityLabel string, status int, contentReturned bool) models.AccessVerdict {
	identityLabel = normalizeIdentityLabel(identityLabel)
	expectation := matrix.ExpectationFor(identityLabel, obj)
	if expectation == nil {
		return models.AccessVerdict{
			IdentityLabel: identityLabel,
			ObjectID:      obj.ObjectID,
			Expected:      "unknown",
			Verdict:       "inconclusive",
			Detail:        "the matrix has no expectation for this pair",
		}
	}
	success := status >= 200 && status < 300 && status != 204 && status != 205 && status != 206
	if expectation.Expected == Denied {
		if success && contentReturned {
			return models.AccessVerdict{
				IdentityLabel: identityLabel,
				ObjectID:      obj.ObjectID,
				Expected:      Denied,
				Verdict:       "policy_violation",
				Detail: fmt.Sprintf("%s does not own this object (%s does) but received its content (HTTP %d)",
					identityLabel, normalizeIdentityLabel(obj.OwnerLabel), status),
			}
		}
		if success {
			return models.AccessVerdict{
				IdentityLabel: identityLabel,
				ObjectID:      obj.ObjectID,
				Expected:      Denied,
				Verdict:       "inconclusive",
				Detail:        fmt.Sprintf("HTTP %d but the object's content was not in the response", status),
			}
		}
		if refusalStatuses[status] && contentReturned {
			// A refusal whose body nevertheless carries the
			// object's content is not a clean refusal:
			// reporting as_expected would be false assurance.
			return models.AccessVerdict{
				IdentityLabel: identityLabel,
				ObjectID:      obj.ObjectID,
				Expected:      Denied,
				Verdict:       "inconclusive",
				Detail:        fmt.Sprintf("HTTP %d refusal body nevertheless carried the object's content", status),
			}
		}
		if refusalStatuses[status] {
			return models.AccessVerdict{
				IdentityLabel: identityLabel,
				ObjectID:      obj.ObjectID,
				Expected:      Denied,
				Verdict:       "as_expected",
				Detail:        fmt.Sprintf("access refused with HTTP %d, as required", status),
			}
		}
		return models.AccessVerdict{
			IdentityLabel: identityLabel,
			ObjectID:      obj.ObjectID,
			Expected:      Denied,
			Verdict:       "inconclusive",
			Detail:        fmt.Sprintf("HTTP %d neither grants nor cleanly refuses access", status),
		}
	}
	if success && contentReturned {
		return models.AccessVerdict{
			IdentityLabel: identityLabel,
			ObjectID:      obj.ObjectID,
			Expected:      Allowed,
			Verdict:       "as_expected",
			Detail:        "the object's content was returned, as expected",
		}
	}
	if success {
		return models.AccessVerdict{
			IdentityLabel: identityLabel,
			ObjectID:      obj.ObjectID,
			Expected:      Allowed,
			Verdict:       "inconclusive",
			Detail:        fmt.Sprintf("HTTP %d but the object's content was not in the response", status),
		}
	}
	return models.AccessVerdict{
		IdentityLabel: identityLabel,
		ObjectID:      obj.ObjectID,
		Expected:      Allowed,
		Verdict:       "inconclusive",
		Detail:        fmt.Sprintf("expected access was not observed (HTTP %d)", status),
	}
}

// refExplainsObject reports whether ref is a sighting of an
// object from family: the exact family (path ID), an
// element-identity field under it, the collection/detail
// bridge, a collection-named aggregate field, or the detail
// path of a list-learned object. A ref no candidate explains
// — a sibling collection reusing the bare ID, an aggregate
// field naming a different collection, a nested owner.id —
// is not a sighting of the object and earns no verdict: in
// particular a sibling collection's 403 must not read as
// as_expected for the private object.
func refExplainsObject(family string, ref models.ObjectRef) bool {
	return refExplainScore(family, ref) > 0
}

// refExplainScore ranks how directly ref is a sighting of
// an object from family: the exact family or an
// element-identity field under it (4) beats the detail
// path of a list-learned object (3), which beats the
// collection/detail bridge (2), which beats a
// collection-named aggregate field (1). Candidate choice
// in VerdictsForExchange uses the score so a
// bridge-explained namesake registered first cannot
// shadow the object the ref directly names (review
// 2026-12-26).
func refExplainScore(family string, ref models.ObjectRef) int {
	if ref.Family == family {
		return 4
	}
	if strings.HasPrefix(ref.Family, family+"#") &&
		isElementIdentityField(ref.Family[len(family)+1:]) {
		return 4
	}
	// Detail path of a list-learned object. A family already
	// ending in /{id} is a detail family; one more /{id} is a
	// sub-collection, not this object.
	if ref.Family == family+"/{id}" && family != "{id}" &&
		!strings.HasSuffix(family, "/{id}") {
		return 3
	}
	if collectionBridge(family, ref) {
		return 2
	}
	if collectionNamedField(family, ref) {
		return 1
	}
	return 0
}

// originKey normalises a URL's origin for comparison,
// mirroring the ownership map's origin scope (wave AB):
// scheme, lower-case hostname with trailing dot dropped
// and loopback spellings folded, non-default port kept
// and the scheme's default port dropped. "" when the
// URL carries no host.
func originKey(rawURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	}
	port := parsed.Port()
	if n, err := strconv.Atoi(port); err == nil {
		port = strconv.Itoa(n)
		if scheme == "https" && n == 443 || scheme == "http" && n == 80 {
			port = ""
		}
	}
	origin := scheme + "://" + host
	if port != "" {
		origin += ":" + port
	}
	return origin
}

// originsDiffer reports whether the exchange hit a
// different origin than the object's source endpoint
// ("<METHOD> <url>"). A relative URL on either side
// carries no origin evidence and never differs.
func originsDiffer(obj models.OwnedObject, exchange models.Exchange) bool {
	fields := strings.Fields(obj.SourceEndpoint)
	if len(fields) == 0 {
		return false
	}
	source := originKey(fields[len(fields)-1])
	hit := originKey(exchange.URL)
	return source != "" && hit != "" && source != hit
}

// VerdictsForExchange classifies every map-known object one
// recorded exchange touched, for the identity that made it: one
// verdict per distinct object (ID + source endpoint) extracted
// from the exchange, in first-seen order — the same bare ID
// leaked from two collections in one aggregate response earns
// two verdicts, not one. Objects the map does not know are skipped (no
// ground truth, no verdict), as are refs no known object's
// family explains. Content presence is decided per object by
// ResponseContainsObject. Finally, any canary object whose
// marker appears in the response body gets a verdict even when
// no extracted ID ref names it — a marker-only leak, a marker
// riding inside another object's element, or one hidden behind
// a same-ID namesake must not pass unseen.
func VerdictsForExchange(matrix *AccessMatrix, own *ownership.OwnershipMap, exchange models.Exchange) []models.AccessVerdict {
	if matrix == nil || own == nil {
		return []models.AccessVerdict{}
	}
	objects := own.AllObjects()
	byID := map[string][]models.OwnedObject{}
	for _, obj := range objects {
		key := canonicalObjectID(obj.ObjectID)
		byID[key] = append(byID[key], obj)
	}
	verdicts := []models.AccessVerdict{}
	verdicted := map[string]bool{}
	objectKey := func(obj models.OwnedObject) string {
		return obj.ObjectID + "\x00" + obj.SourceEndpoint
	}
	// Refs are extracted without the request body: an ID
	// only the request supplied (POST /api/things with
	// {"id":42} refused 403) never tested access to the
	// object, so it earns no verdict — least of all an
	// as_expected enforcement reading (lane AF,
	// 2026-12-25). Path IDs and response-body IDs still
	// earn theirs, and content proof already ignored the
	// request body.
	received := exchange
	received.RequestBody = ""
	for _, ref := range ownership.ExtractObjectRefs(received) {
		candidates, ok := byID[canonicalObjectID(ref.ObjectID)]
		if !ok {
			continue
		}
		// The candidate whose family most directly
		// explains this ref wins over a bare-ID namesake
		// from another collection (or one explained only
		// via the collection bridge); among equally
		// direct candidates, one learned from the
		// exchange's own origin wins over a same-path
		// namesake on another origin, then first-seen order
		// decides. When the most direct candidate already
		// earned a verdict from an earlier ref of this
		// exchange (path ID plus body ID naming the same
		// object), a less direct namesake must not take
		// the ref over and fabricate a second verdict.
		bestScore := 0
		for _, candidate := range candidates {
			family := ownership.EndpointFamily(candidate.SourceEndpoint, candidate.ObjectID)
			if score := refExplainScore(family, ref); score > bestScore {
				bestScore = score
			}
		}
		var obj *models.OwnedObject
		bestOriginOK := false
		for i, candidate := range candidates {
			if verdicted[objectKey(candidate)] {
				continue
			}
			family := ownership.EndpointFamily(candidate.SourceEndpoint, candidate.ObjectID)
			if refExplainScore(family, ref) != bestScore || bestScore == 0 {
				continue
			}
			originOK := !originsDiffer(candidate, exchange)
			if obj == nil || (originOK && !bestOriginOK) {
				obj = &candidates[i]
				bestOriginOK = originOK
			}
		}
		if obj == nil {
			continue
		}
		verdicted[objectKey(*obj)] = true
		content := ResponseContainsObject(*obj, exchange)
		verdict := ClassifyAccess(
			matrix, *obj,
			exchange.IdentityLabel, exchange.Status, content,
		)
		if !content && verdict.Verdict == "as_expected" {
			// A refusal that never tested object access
			// must not read as enforcement: an OPTIONS /
			// TRACE / CONNECT exchange (CORS preflight,
			// diagnostics) is refused or answered without
			// touching the object, and a refusal from a
			// different origin than the object's source
			// endpoint says nothing about this object.
			// Content-bearing responses keep their verdict
			// above: a canary marker is unique content
			// and leaks from anywhere (bare-ID content
			// is already origin-scoped).
			if method := strings.ToUpper(strings.TrimFunc(exchange.Method,
				func(r rune) bool {
					return unicode.IsControl(r) || unicode.IsSpace(r) ||
						unicode.Is(unicode.Cf, r)
				})); method == "OPTIONS" ||
				method == "TRACE" || method == "CONNECT" {
				verdict.Verdict = "inconclusive"
				verdict.Detail = fmt.Sprintf("HTTP %d on a %s request does not test object access", exchange.Status, method)
			} else if originsDiffer(*obj, exchange) {
				verdict.Verdict = "inconclusive"
				verdict.Detail = fmt.Sprintf("HTTP %d came from a different origin than the object's source endpoint, so it does not test this object", exchange.Status)
			}
		}
		verdicts = append(verdicts, verdict)
	}
	for _, obj := range objects {
		if !usableCanary(obj.CanaryMarker) || verdicted[objectKey(obj)] {
			continue
		}
		if !canaryInResponse(exchange, canaryNeedle(obj.CanaryMarker)) {
			continue
		}
		// Reflection control (review 2026-12-27): an
		// echoed marker the request itself carried is
		// not access.
		if !ResponseContainsObject(obj, exchange) {
			continue
		}
		verdicted[objectKey(obj)] = true
		verdicts = append(verdicts, ClassifyAccess(
			matrix, obj,
			exchange.IdentityLabel, exchange.Status, true,
		))
	}
	return verdicts
}
