package bolataxonomy

import "testing"

// Adversarial review 2026-12-23 (Lane J): summary must never
// count a shared/invalid signal as a confirmed family, even
// when a hand-built or JSON-loaded row spells the reason code
// as a case/underscore variant (Family itself is normalised
// in SummarizeClassifications, so codes must be too), and an
// invalid-descriptor code beside a real family is the same
// inconsistent pairing wave 13B handled for shared codes.
func TestReview20261223SummaryVariantAndInvalidCodesNeverInflate(t *testing.T) {
	s := SummarizeClassifications([]Classification{
		{Family: FamilyDirectObject, ReasonCodes: []string{"Shared_By_Design"}},
		{Family: FamilyActionLevel, ReasonCodes: []string{"SHARED-BY-DESIGN-NOT-DOWNGRADED"}},
		{Family: FamilyVerticalFunction, ReasonCodes: []string{ReasonInvalidDescriptor}},
		{Family: FamilyDirectObject, ReasonCodes: []string{" invalid_descriptor "}},
		{Family: FamilyDirectObject, ReasonCodes: []string{ReasonPrecedence}},
	})
	if s.Total != 5 || s.Classified != 1 || s.Unclassified != 4 {
		t.Fatalf("summary = %+v, want total 5 classified 1 unclassified 4", s)
	}
}

// Pins: shared-by-design outranks every family shape at once
// (unauthenticated + GraphQL global ID + delete), and an
// unknown location spelling stays unclassified (never guessed
// into graphql-global-id) even when shared.
func TestReview20261223SharedOutranksAllAndUnknownStaysUnclassified(t *testing.T) {
	shared := Classify(Descriptor{
		Method: "DELETE", Path: "Mutation.deleteDocument",
		IdentifierLocation: LocationGraphQLGlobalID,
		ActionKind:         ActionDelete,
		PrivilegeDirection: DirectionUnauthenticated,
		SharedByDesign:     true,
	})
	if shared.Family != FamilyUnclassified || !shared.Downgraded ||
		shared.SeverityHint != SeverityInfo {
		t.Fatalf("shared widest shape = %+v, want unclassified downgraded info", shared)
	}
	unknown := Classify(Descriptor{
		Method: "GET", Path: "node",
		IdentifierLocation: "graphql", // ambiguous: arg vs global ID
		ActionKind:         ActionRead,
		PrivilegeDirection: DirectionHorizontal,
		SharedByDesign:     true,
	})
	if unknown.Family != FamilyUnclassified || unknown.Downgraded ||
		unknown.SeverityHint != SeverityUnknown {
		t.Fatalf("unknown location = %+v, want unclassified not-downgraded unknown", unknown)
	}
	// Precedence pin: vertical outranks GraphQL global ID,
	// which outranks a state-changing action.
	vertical := Classify(Descriptor{
		Method: "DELETE", Path: "Mutation.deleteDocument",
		IdentifierLocation: LocationGraphQLGlobalID,
		ActionKind:         ActionDelete,
		PrivilegeDirection: DirectionVertical,
	})
	if vertical.Family != FamilyVerticalFunction {
		t.Fatalf("vertical+global-id+delete family = %s, want vertical-function", vertical.Family)
	}
}
