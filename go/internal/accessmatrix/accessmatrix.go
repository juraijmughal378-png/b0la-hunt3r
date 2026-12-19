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
	"net/url"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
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

// normalizeIdentityLabel folds identity-label padding exactly
// as the ownership map does when it attributes objects:
// format characters drop, controls/whitespace break fields,
// first field wins, case is preserved (ALICE is not alice).
// Without this, an exchange the map attributed to "alice"
// under a padded label classified as a stranger here.
func normalizeIdentityLabel(label string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, label)
	if fields := strings.Fields(cleaned); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// AccessMatrix is the derived expected-access matrix: one
// AccessExpectation per (identity, object) pair. Built by
// BuildAccessMatrix; queried with Expected / ExpectationFor.
type AccessMatrix struct {
	expectations []models.AccessExpectation
}

// Identities returns every identity label that has at least one
// expectation, in first-seen order.
func (m *AccessMatrix) Identities() []string {
	labels := []string{}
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
	identityLabel = normalizeIdentityLabel(identityLabel)
	var first *models.AccessExpectation
	for i, exp := range m.expectations {
		if exp.IdentityLabel == identityLabel && exp.ObjectID == obj.ObjectID && exp.SourceEndpoint == obj.SourceEndpoint {
			if first == nil {
				c := m.expectations[i]
				first = &c
			} else if exp.Expected != first.Expected {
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
	identityLabel = normalizeIdentityLabel(identityLabel)
	values := map[string]bool{}
	for _, exp := range m.expectations {
		if exp.IdentityLabel != identityLabel || exp.ObjectID != objectID {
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
// "allowed" or "denied".
func BuildAccessMatrix(ownership *ownership.OwnershipMap, identities []string, overrides []models.PolicyOverride) (*AccessMatrix, error) {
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
		declared[declaredKey{identity, override.ObjectID}] = override.Expected
	}

	expectations := []models.AccessExpectation{}
	seen := map[[5]string]bool{}
	for _, obj := range objects {
		shared := isSharedObject(ownership, obj)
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
			override, ok := declared[declaredKey{label, obj.ObjectID}]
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
	return &AccessMatrix{expectations: expectations}, nil
}

// isSharedObject reports whether obj itself is shared/public,
// scoped to the object kind that earned the marking.
// ownership.IsSharedAt alone is too broad for the downgrade
// decision: it also fires when a nested sighting of the same
// number (an owner.id inside another object both identities
// fetched identically) was marked shared, which would make a
// private object allowed for everyone. So a shared sighting
// must additionally be this object: the same source endpoint,
// or the same endpoint family with — for detail families —
// this object's ID as the endpoint's ID segment. A shared
// sighting under a different concrete object (things/43
// naming owner 42) never downgrades things/42.
func isSharedObject(own *ownership.OwnershipMap, obj models.OwnedObject) bool {
	if !own.IsSharedAt(obj.ObjectID, obj.SourceEndpoint) {
		return false
	}
	family := ownership.EndpointFamily(obj.SourceEndpoint, obj.ObjectID)
	detail := false
	for _, segment := range strings.Split(family, "/") {
		if segment == "{id}" {
			detail = true
		}
	}
	for _, shared := range own.SharedObjects() {
		if shared.ObjectID != obj.ObjectID {
			continue
		}
		if shared.SourceEndpoint == obj.SourceEndpoint {
			return true
		}
		if ownership.EndpointFamily(shared.SourceEndpoint, shared.ObjectID) != family {
			continue
		}
		if !detail {
			return true
		}
		for _, segment := range endpointPathSegments(shared.SourceEndpoint) {
			if segment == obj.ObjectID {
				return true
			}
		}
	}
	return false
}

// endpointPathSegments returns the URL path segments of an
// endpoint ("<METHOD> <url>").
func endpointPathSegments(endpoint string) []string {
	raw := strings.TrimSpace(endpoint)
	if i := strings.Index(raw, " "); i >= 0 {
		raw = strings.TrimSpace(raw[i+1:])
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	return strings.Split(parsed.Path, "/")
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
// rather than a violation in ClassifyAccess.
func ResponseContainsObject(obj models.OwnedObject, exchange models.Exchange) bool {
	if obj.CanaryMarker != "" {
		return strings.Contains(exchange.ResponseBody, obj.CanaryMarker)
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
			if segment == obj.ObjectID {
				urlHasID = true
				break
			}
		}
	}
	for _, ref := range ownership.ExtractObjectRefs(probe) {
		if ref.ObjectID != obj.ObjectID {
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
// (items.id, data.items.id). Envelope and leaf spellings are
// case-insensitive, so PascalCase APIs (Items.Id, DATA.ID)
// count too. Any other key in the chain — owner.id,
// data.owner.id, thing_id — names a different object and
// never counts.
func isElementIdentityField(field string) bool {
	parts := strings.Split(field, ".")
	leaf := parts[len(parts)-1]
	if !strings.EqualFold(leaf, "id") && leaf != "_id" {
		return false
	}
	for _, envelope := range parts[:len(parts)-1] {
		switch strings.ToLower(envelope) {
		case "items", "item", "data", "results", "result", "records", "record",
			"entries", "entry", "list", "rows", "row", "content",
			"payload", "response":
		default:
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
	success := status >= 200 && status < 300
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
// bridge, or the detail path of a list-learned object. A ref
// no candidate explains — a sibling collection reusing the
// bare ID, a search result, a nested owner.id — is not a
// sighting of the object and earns no verdict: in particular
// a sibling collection's 403 must not read as as_expected
// for the private object.
func refExplainsObject(family string, ref models.ObjectRef) bool {
	if ref.Family == family {
		return true
	}
	// Detail path of a list-learned object. A family already
	// ending in /{id} is a detail family; one more /{id} is a
	// sub-collection, not this object.
	if ref.Family == family+"/{id}" && family != "{id}" &&
		!strings.HasSuffix(family, "/{id}") {
		return true
	}
	if strings.HasPrefix(ref.Family, family+"#") &&
		isElementIdentityField(ref.Family[len(family)+1:]) {
		return true
	}
	return collectionBridge(family, ref)
}

// VerdictsForExchange classifies every map-known object one
// recorded exchange touched, for the identity that made it: one
// verdict per distinct object ID extracted from the exchange, in
// first-seen order. Objects the map does not know are skipped (no
// ground truth, no verdict), as are refs no known object's
// family explains. Content presence is decided per object by
// ResponseContainsObject. Finally, any canary object whose
// marker appears in the response body gets a verdict even when
// no extracted ID ref names it — a marker-only leak, a marker
// riding inside another object's element, or one hidden behind
// a same-ID namesake must not pass unseen.
func VerdictsForExchange(matrix *AccessMatrix, own *ownership.OwnershipMap, exchange models.Exchange) []models.AccessVerdict {
	objects := own.AllObjects()
	byID := map[string][]models.OwnedObject{}
	for _, obj := range objects {
		byID[obj.ObjectID] = append(byID[obj.ObjectID], obj)
	}
	verdicts := []models.AccessVerdict{}
	seen := map[string]bool{}
	verdicted := map[string]bool{}
	objectKey := func(obj models.OwnedObject) string {
		return obj.ObjectID + "\x00" + obj.SourceEndpoint
	}
	for _, ref := range ownership.ExtractObjectRefs(exchange) {
		if seen[ref.ObjectID] {
			continue
		}
		candidates, ok := byID[ref.ObjectID]
		if !ok {
			continue
		}
		var obj *models.OwnedObject
		for i, candidate := range candidates {
			family := ownership.EndpointFamily(candidate.SourceEndpoint, candidate.ObjectID)
			// The candidate whose family actually explains
			// this ref wins over a bare-ID namesake from
			// another collection.
			if refExplainsObject(family, ref) {
				obj = &candidates[i]
				break
			}
		}
		if obj == nil {
			continue
		}
		seen[ref.ObjectID] = true
		verdicted[objectKey(*obj)] = true
		verdicts = append(verdicts, ClassifyAccess(
			matrix, *obj,
			exchange.IdentityLabel, exchange.Status,
			ResponseContainsObject(*obj, exchange),
		))
	}
	for _, obj := range objects {
		if obj.CanaryMarker == "" || verdicted[objectKey(obj)] {
			continue
		}
		if !strings.Contains(exchange.ResponseBody, obj.CanaryMarker) {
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
