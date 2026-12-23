package bolataxonomy

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Wave 13B hardening: the shared-by-design downgrade, end to
// end. Wave 3C pinned two downgrade edges (invalid-shared
// states not-downgraded; a Downgraded row never inflates a
// family). This wave pins the rest of the contract the report
// paths rely on: every valid shared shape downgrades, every
// invalid shared shape does not, and no shared signal on an
// inconsistent (hand-built / JSON-loaded) classification can
// inflate a family count.

func wave13BHasCode(c Classification, code string) bool {
	for _, got := range c.ReasonCodes {
		if got == code {
			return true
		}
	}
	return false
}

// Every valid direction x location x action shape: with the
// shared flag it must downgrade to unclassified/info, and
// without it the same shape must classify into a real family
// and never downgrade. The precedence table in the main test
// file only asserted the family for its shared cases, which
// unclassified satisfies even if the downgrade itself broke.
func TestWave13BSharedValidMatrixAlwaysDowngrades(t *testing.T) {
	methodFor := map[string]string{
		ActionRead: "GET", ActionWrite: "PUT",
		ActionDelete: "DELETE", ActionCustomAction: "POST",
	}
	locations := []string{
		LocationPath, LocationQuery, LocationBody, LocationHeader,
		LocationGraphQLArg, LocationGraphQLGlobalID,
		LocationNested, LocationBatch,
	}
	combos := 0
	for _, direction := range []string{
		DirectionHorizontal, DirectionVertical, DirectionUnauthenticated,
	} {
		locs := locations
		if direction == DirectionVertical {
			// A vertical failure need name no object.
			locs = append(append([]string{}, locations...), "")
		}
		for _, location := range locs {
			for action, method := range methodFor {
				combos++
				d := Descriptor{
					Method: method, Path: "/api/documents/{id}",
					IdentifierLocation: location, ActionKind: action,
					PrivilegeDirection: direction,
				}
				plain := Classify(d)
				if plain.Family == FamilyUnclassified || plain.Downgraded ||
					plain.SeverityHint == SeverityInfo {
					t.Errorf("non-shared %s/%s/%s: family=%q downgraded=%v severity=%q, want a real family, not downgraded, not info",
						direction, location, action,
						plain.Family, plain.Downgraded, plain.SeverityHint)
				}
				d.SharedByDesign = true
				shared := Classify(d)
				if shared.Family != FamilyUnclassified || !shared.Downgraded ||
					shared.SeverityHint != SeverityInfo {
					t.Errorf("shared %s/%s/%s: family=%q downgraded=%v severity=%q, want unclassified, downgraded, info (reasons %v)",
						direction, location, action,
						shared.Family, shared.Downgraded,
						shared.SeverityHint, shared.Reasons)
				}
				if !wave13BHasCode(shared, ReasonSharedByDesign) ||
					wave13BHasCode(shared, ReasonPrecedence) ||
					wave13BHasCode(shared, ReasonInvalidDescriptor) {
					t.Errorf("shared %s/%s/%s: reason codes %v, want %q and no precedence/invalid code",
						direction, location, action,
						shared.ReasonCodes, ReasonSharedByDesign)
				}
				if fix, _ := FixFor(FamilyUnclassified); shared.FixRecommendation != fix {
					t.Errorf("shared %s/%s/%s: fix recommendation is not the unclassified fix",
						direction, location, action)
				}
			}
		}
	}
	if combos != 100 {
		t.Fatalf("matrix covered %d combos, want 100 (3 directions x 8 locations x 4 actions, plus 4 vertical-no-location)", combos)
	}
}

// Every way a descriptor can be invalid, with the shared flag
// set: precedence rule 1 wins, so none of them downgrade, none
// grade info, and summarising them counts zero shared-by-design
// (that summary field counts downgrades; the not-downgraded
// rows are reported separately by the caller, e.g.
// clientreport, from the descriptor flag).
func TestWave13BSharedInvalidMatrixNeverDowngrades(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Descriptor)
	}{
		{"empty path", func(d *Descriptor) { d.Path = "  " }},
		{"empty direction", func(d *Descriptor) { d.PrivilegeDirection = "" }},
		{"unknown direction", func(d *Descriptor) { d.PrivilegeDirection = "diagonal" }},
		{"empty location horizontal", func(d *Descriptor) { d.IdentifierLocation = "" }},
		{"empty location unauthenticated", func(d *Descriptor) {
			d.IdentifierLocation, d.PrivilegeDirection = "", DirectionUnauthenticated
		}},
		{"unknown location", func(d *Descriptor) { d.IdentifierLocation = "cookie-jar" }},
		{"ambiguous graphql location", func(d *Descriptor) { d.IdentifierLocation = "graphql" }},
		{"unknown action", func(d *Descriptor) { d.ActionKind = "explode" }},
		{"no action no method", func(d *Descriptor) { d.ActionKind, d.Method = "", "" }},
		{"no action custom method", func(d *Descriptor) { d.ActionKind, d.Method = "", "BREW" }},
	}
	descriptors := make([]Descriptor, 0, len(cases))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := valid()
			d.SharedByDesign = true
			tc.mutate(&d)
			descriptors = append(descriptors, d)
			got := Classify(d)
			if got.Family != FamilyUnclassified || got.Downgraded ||
				got.SeverityHint != SeverityUnknown {
				t.Fatalf("family=%q downgraded=%v severity=%q, want unclassified, not downgraded, unknown",
					got.Family, got.Downgraded, got.SeverityHint)
			}
			wantCodes := []string{ReasonInvalidDescriptor, ReasonSharedNotDowngraded}
			if !reflect.DeepEqual(got.ReasonCodes, wantCodes) {
				t.Errorf("reason codes = %v, want exactly %v", got.ReasonCodes, wantCodes)
			}
			if !strings.Contains(strings.Join(got.Reasons, " | "), "not downgraded") {
				t.Errorf("reasons %v do not state the shared flag was not downgraded", got.Reasons)
			}
		})
	}
	s := Summarize(descriptors)
	if s.Total != len(cases) || s.Classified != 0 ||
		s.Unclassified != len(cases) || s.SharedByDesign != 0 {
		t.Errorf("summary = %+v, want total/unclassified %d, classified 0, shared 0 (no downgrade on bad data)",
			s, len(cases))
	}
}

// Action derivation and a method/action clash are recorded
// before the downgrade rule fires; neither may swallow or
// replace the downgrade, and the code order stays
// derivation/clash first, shared-by-design last.
func TestWave13BSharedDerivedAndClashStillDowngrade(t *testing.T) {
	derived := valid()
	derived.Method, derived.ActionKind, derived.SharedByDesign = "DELETE", "", true
	got := Classify(derived)
	if !got.Downgraded || got.SeverityHint != SeverityInfo ||
		got.ActionKind != ActionDelete {
		t.Fatalf("derived shared: downgraded=%v severity=%q action=%q, want downgraded/info/delete",
			got.Downgraded, got.SeverityHint, got.ActionKind)
	}
	if want := []string{ReasonActionDerived, ReasonSharedByDesign}; !reflect.DeepEqual(got.ReasonCodes, want) {
		t.Errorf("derived shared reason codes = %v, want %v", got.ReasonCodes, want)
	}

	clash := valid()
	clash.Method, clash.ActionKind, clash.SharedByDesign = "GET", ActionDelete, true
	got = Classify(clash)
	if !got.Downgraded || got.SeverityHint != SeverityInfo ||
		got.ActionKind != ActionDelete {
		t.Fatalf("clash shared: downgraded=%v severity=%q action=%q, want downgraded/info/delete",
			got.Downgraded, got.SeverityHint, got.ActionKind)
	}
	if want := []string{ReasonMethodActionClash, ReasonSharedByDesign}; !reflect.DeepEqual(got.ReasonCodes, want) {
		t.Errorf("clash shared reason codes = %v, want %v", got.ReasonCodes, want)
	}
}

// Classify never emits a real family together with a shared
// signal: a valid shared descriptor downgrades into
// unclassified, an invalid one is unclassified not-downgraded.
// So a hand-built or JSON-loaded classification that pairs a
// real family with the descriptor's shared flag, or with a
// shared reason code, but no Downgraded flag is inconsistent
// input. Summarising it must not inflate that family (the
// exact inflation the downgrade exists to prevent); it lands
// in unclassified. SharedByDesign in the summary still counts
// Downgraded rows only, so these rows do not raise it.
func TestWave13BSummarizeSharedSignalNeverInflatesFamily(t *testing.T) {
	s := SummarizeClassifications([]Classification{
		{Family: FamilyDirectObject, Descriptor: Descriptor{SharedByDesign: true}},
		{Family: "Direct_Object", Descriptor: Descriptor{SharedByDesign: true}},
		{Family: FamilyActionLevel, ReasonCodes: []string{ReasonSharedByDesign}},
		{Family: FamilyVerticalFunction, ReasonCodes: []string{ReasonSharedNotDowngraded}},
		{Family: FamilyDirectObject, Downgraded: true},
		{Family: FamilyDirectObject},
	})
	if s.Total != 6 || s.Classified != 1 || s.Unclassified != 5 ||
		s.SharedByDesign != 1 {
		t.Fatalf("summary = %+v, want total 6 classified 1 unclassified 5 shared 1 (downgraded only)", s)
	}
	for _, fc := range s.Families {
		want := 0
		switch fc.Family {
		case FamilyDirectObject:
			want = 1
		case FamilyUnclassified:
			want = 5
		}
		if fc.Count != want {
			t.Errorf("%s count = %d, want %d", fc.Family, fc.Count, want)
		}
	}
}

// A summary of nothing but downgrades: classified is zero,
// every row is unclassified at 100%, and the shared count
// accounts for the whole total.
func TestWave13BSummarizeOnlyDowngraded(t *testing.T) {
	shared := func(mutate func(*Descriptor)) Descriptor {
		d := valid()
		d.SharedByDesign = true
		mutate(&d)
		return d
	}
	s := Summarize([]Descriptor{
		shared(func(d *Descriptor) {}),
		shared(func(d *Descriptor) {
			d.Method, d.ActionKind = "DELETE", ActionDelete
			d.PrivilegeDirection = DirectionUnauthenticated
		}),
		shared(func(d *Descriptor) {
			d.IdentifierLocation = LocationGraphQLGlobalID
		}),
	})
	if s.Total != 3 || s.Classified != 0 || s.Unclassified != 3 ||
		s.SharedByDesign != 3 {
		t.Fatalf("summary = %+v, want total 3 classified 0 unclassified 3 shared 3", s)
	}
	for _, fc := range s.Families {
		wantCount, wantPercent := 0, 0.0
		if fc.Family == FamilyUnclassified {
			wantCount, wantPercent = 3, 100
		}
		if fc.Count != wantCount || fc.Percent != wantPercent {
			t.Errorf("%s = %d (%.1f%%), want %d (%.1f%%)",
				fc.Family, fc.Count, fc.Percent, wantCount, wantPercent)
		}
	}
}

// Classifications travel through JSON report packs: the
// downgrade flag and shared signals must survive the round
// trip, and the summary must be identical before and after,
// for downgraded, invalid-shared and ordinary rows alike.
func TestWave13BDowngradeJSONRoundTripSummaryStable(t *testing.T) {
	sharedValid := valid()
	sharedValid.SharedByDesign = true
	sharedInvalid := valid()
	sharedInvalid.SharedByDesign = true
	sharedInvalid.IdentifierLocation = "cookie-jar"
	classifications := ClassifyAll([]Descriptor{valid(), sharedValid, sharedInvalid})
	before := SummarizeClassifications(classifications)
	if before.Total != 3 || before.Classified != 1 ||
		before.Unclassified != 2 || before.SharedByDesign != 1 {
		t.Fatalf("summary before round trip = %+v, want total 3 classified 1 unclassified 2 shared 1", before)
	}
	raw, err := json.Marshal(classifications)
	if err != nil {
		t.Fatalf("marshal classifications: %v", err)
	}
	var loaded []Classification
	if err := json.Unmarshal(raw, &loaded); err != nil {
		t.Fatalf("unmarshal classifications: %v", err)
	}
	if !reflect.DeepEqual(loaded, classifications) {
		t.Fatalf("round trip differs:\n%+v\n%+v", loaded, classifications)
	}
	if after := SummarizeClassifications(loaded); !reflect.DeepEqual(after, before) {
		t.Errorf("summary after round trip = %+v, want %+v", after, before)
	}
}
