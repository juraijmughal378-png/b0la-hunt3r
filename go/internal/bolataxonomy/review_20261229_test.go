package bolataxonomy

import "testing"

// POST is GraphQL transport, not an action: a
// GraphQL-location descriptor naming no operation type
// must not derive a write (and high severity) from the
// verb alone. Naming the operation type with a
// separator variant still derives.
func TestReview20261229GraphQLPostTransportNotAction(t *testing.T) {
	c := Classify(Descriptor{
		Method: "POST", Path: "/graphql",
		IdentifierLocation: LocationGraphQLArg,
		PrivilegeDirection: DirectionHorizontal,
	})
	if c.Family != FamilyUnclassified ||
		c.SeverityHint != SeverityUnknown {
		t.Fatalf("POST /graphql no op type: family=%q action=%q severity=%q, "+
			"want unclassified/unknown", c.Family, c.ActionKind, c.SeverityHint)
	}
	// Explicit action with POST transport: no false clash.
	c = Classify(Descriptor{
		Method: "POST", Path: "/graphql",
		IdentifierLocation: LocationGraphQLArg,
		ActionKind:         ActionRead,
		PrivilegeDirection: DirectionHorizontal,
	})
	if c.Family != FamilyDirectObject {
		t.Fatalf("explicit read over POST: family=%q, want direct-object", c.Family)
	}
	for _, code := range c.ReasonCodes {
		if code == ReasonMethodActionClash {
			t.Fatalf("explicit read over POST noted a false clash: %v", c.Reasons)
		}
	}
	// Positive controls: operation type named with a
	// separator variant derives; REST POST still writes.
	for _, tc := range []struct{ path, family, action string }{
		{"Query:document", FamilyDirectObject, ActionRead},
		{"Query/document", FamilyDirectObject, ActionRead},
		{"Mutation deleteDocument", FamilyActionLevel, ActionWrite},
	} {
		c = Classify(Descriptor{
			Method: "POST", Path: tc.path,
			IdentifierLocation: LocationGraphQLArg,
			PrivilegeDirection: DirectionHorizontal,
		})
		if c.Family != tc.family || c.ActionKind != tc.action {
			t.Errorf("path %q: family=%q action=%q, want %q/%q",
				tc.path, c.Family, c.ActionKind, tc.family, tc.action)
		}
	}
	c = Classify(Descriptor{
		Method: "POST", Path: "/api/documents/{id}",
		IdentifierLocation: LocationPath,
		PrivilegeDirection: DirectionHorizontal,
	})
	if c.Family != FamilyActionLevel || c.ActionKind != ActionWrite {
		t.Fatalf("REST POST control: family=%q action=%q", c.Family, c.ActionKind)
	}
}
