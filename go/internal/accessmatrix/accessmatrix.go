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
// ground truth came from. Everything that cannot decide — 2xx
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
			if !seen[obj.OwnerLabel] {
				seen[obj.OwnerLabel] = true
				labels = append(labels, obj.OwnerLabel)
			}
		}
		for _, conflict := range ownership.Conflicts() {
			for _, label := range []string{conflict[1], conflict[2]} {
				if !seen[label] {
					seen[label] = true
					labels = append(labels, label)
				}
			}
		}
	} else {
		labels = append([]string{}, identities...)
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
		found := false
		for _, label := range labels {
			if label == override.IdentityLabel {
				found = true
				break
			}
		}
		if !found {
			labels = append(labels, override.IdentityLabel)
		}
		declared[declaredKey{override.IdentityLabel, override.ObjectID}] = override.Expected
	}

	expectations := []models.AccessExpectation{}
	seen := map[[5]string]bool{}
	for _, obj := range objects {
		shared := ownership.IsSharedAt(obj.ObjectID, obj.SourceEndpoint)
		for _, label := range labels {
			var expected, basis string
			switch {
			case label == obj.OwnerLabel:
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
		if strings.HasPrefix(ref.Family, family+"#") {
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
	return base+"/{id}" == family || family+"/{id}" == base
}

// isElementIdentityField reports whether a body field path
// names the identity of a collection element itself: a bare
// "id", or "id" under one recognised list envelope key.
func isElementIdentityField(field string) bool {
	if field == "id" {
		return true
	}
	envelope, leaf, ok := strings.Cut(field, ".")
	if !ok || leaf != "id" {
		return false
	}
	switch envelope {
	case "items", "data", "results", "records", "entries", "list", "rows", "content":
		return true
	}
	return false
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
					identityLabel, obj.OwnerLabel, status),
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

// VerdictsForExchange classifies every map-known object one
// recorded exchange touched, for the identity that made it: one
// verdict per distinct object ID extracted from the exchange, in
// first-seen order. Objects the map does not know are skipped (no
// ground truth, no verdict). Content presence is decided per
// object by ResponseContainsObject.
func VerdictsForExchange(matrix *AccessMatrix, own *ownership.OwnershipMap, exchange models.Exchange) []models.AccessVerdict {
	byID := map[string][]models.OwnedObject{}
	for _, obj := range own.AllObjects() {
		byID[obj.ObjectID] = append(byID[obj.ObjectID], obj)
	}
	verdicts := []models.AccessVerdict{}
	seen := map[string]bool{}
	for _, ref := range ownership.ExtractObjectRefs(exchange) {
		if seen[ref.ObjectID] {
			continue
		}
		candidates, ok := byID[ref.ObjectID]
		if !ok {
			continue
		}
		seen[ref.ObjectID] = true
		obj := candidates[0]
		for _, candidate := range candidates {
			family := ownership.EndpointFamily(candidate.SourceEndpoint, candidate.ObjectID)
			// Exact family, per-field sub-family, or the
			// collection/detail bridge: the candidate whose
			// family actually explains this ref wins over
			// a bare-ID namesake from another collection.
			if ref.Family == family || strings.HasPrefix(ref.Family, family+"#") ||
				collectionBridge(family, ref) {
				obj = candidate
				break
			}
		}
		verdicts = append(verdicts, ClassifyAccess(
			matrix, obj,
			exchange.IdentityLabel, exchange.Status,
			ResponseContainsObject(obj, exchange),
		))
	}
	return verdicts
}
