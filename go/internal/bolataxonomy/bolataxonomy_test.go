package bolataxonomy

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
)

func valid() Descriptor {
	return Descriptor{
		Method:             "GET",
		Path:               "/api/documents/{id}",
		IdentifierLocation: LocationPath,
		ActionKind:         ActionRead,
		PrivilegeDirection: DirectionHorizontal,
	}
}

func TestClassifyFamilies(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Descriptor)
		family string
	}{
		{"direct read path", func(d *Descriptor) {}, FamilyDirectObject},
		{"direct read query", func(d *Descriptor) { d.IdentifierLocation = LocationQuery }, FamilyDirectObject},
		{"direct read body", func(d *Descriptor) { d.IdentifierLocation = LocationBody }, FamilyDirectObject},
		{"direct read header", func(d *Descriptor) { d.IdentifierLocation = LocationHeader }, FamilyDirectObject},
		{"direct read graphql arg", func(d *Descriptor) {
			d.IdentifierLocation = LocationGraphQLArg
			d.Path = "Query.document"
		}, FamilyDirectObject},
		{"action write", func(d *Descriptor) { d.Method, d.ActionKind = "PUT", ActionWrite }, FamilyActionLevel},
		{"action delete", func(d *Descriptor) { d.Method, d.ActionKind = "DELETE", ActionDelete }, FamilyActionLevel},
		{"action custom", func(d *Descriptor) {
			d.Method, d.ActionKind, d.Path = "POST", ActionCustomAction, "/api/documents/{id}/share"
		}, FamilyActionLevel},
		{"graphql global id read", func(d *Descriptor) {
			d.IdentifierLocation, d.Path = LocationGraphQLGlobalID, "node"
		}, FamilyGraphQLGlobalID},
		{"nested read", func(d *Descriptor) {
			d.IdentifierLocation, d.Path = LocationNested, "/api/projects/{id}/files/{id}"
		}, FamilyNestedObject},
		{"batch read", func(d *Descriptor) { d.IdentifierLocation = LocationBatch }, FamilyBatchElement},
		{"vertical", func(d *Descriptor) {
			d.PrivilegeDirection, d.Path = DirectionVertical, "/api/admin/users"
		}, FamilyVerticalFunction},
		{"unauthenticated", func(d *Descriptor) {
			d.PrivilegeDirection = DirectionUnauthenticated
		}, FamilyUnauthenticatedObject},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := valid()
			tc.mutate(&d)
			got := Classify(d)
			if got.Family != tc.family {
				t.Fatalf("family = %q, want %q (reasons %v)", got.Family, tc.family, got.Reasons)
			}
			if got.FixRecommendation == "" {
				t.Error("empty fix recommendation")
			}
			if got.SeverityHint == "" || got.SeverityHint == SeverityUnknown {
				t.Errorf("severity hint = %q, want a real hint", got.SeverityHint)
			}
			if len(got.Reasons) == 0 {
				t.Error("no reasons recorded")
			}
			if got.Downgraded {
				t.Error("classified finding marked downgraded")
			}
		})
	}
}

// Precedence conflicts: several rules match, the documented
// first rule must win every time.
func TestClassifyPrecedenceConflicts(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Descriptor)
		family string
	}{
		{"unauthenticated beats global-id delete", func(d *Descriptor) {
			d.PrivilegeDirection = DirectionUnauthenticated
			d.IdentifierLocation = LocationGraphQLGlobalID
			d.Method, d.ActionKind = "DELETE", ActionDelete
		}, FamilyUnauthenticatedObject},
		{"unauthenticated beats batch write", func(d *Descriptor) {
			d.PrivilegeDirection = DirectionUnauthenticated
			d.IdentifierLocation = LocationBatch
			d.Method, d.ActionKind = "PUT", ActionWrite
		}, FamilyUnauthenticatedObject},
		{"vertical beats nested delete", func(d *Descriptor) {
			d.PrivilegeDirection = DirectionVertical
			d.IdentifierLocation = LocationNested
			d.Method, d.ActionKind = "DELETE", ActionDelete
		}, FamilyVerticalFunction},
		{"vertical beats global-id", func(d *Descriptor) {
			d.PrivilegeDirection = DirectionVertical
			d.IdentifierLocation = LocationGraphQLGlobalID
		}, FamilyVerticalFunction},
		{"global-id beats delete action", func(d *Descriptor) {
			d.IdentifierLocation = LocationGraphQLGlobalID
			d.Method, d.ActionKind = "DELETE", ActionDelete
		}, FamilyGraphQLGlobalID},
		{"global-id beats custom action", func(d *Descriptor) {
			d.IdentifierLocation = LocationGraphQLGlobalID
			d.Method, d.ActionKind = "POST", ActionCustomAction
		}, FamilyGraphQLGlobalID},
		{"batch beats delete action", func(d *Descriptor) {
			d.IdentifierLocation = LocationBatch
			d.Method, d.ActionKind = "DELETE", ActionDelete
		}, FamilyBatchElement},
		{"nested beats write action", func(d *Descriptor) {
			d.IdentifierLocation = LocationNested
			d.Method, d.ActionKind = "PATCH", ActionWrite
		}, FamilyNestedObject},
		{"shared beats unauthenticated", func(d *Descriptor) {
			d.SharedByDesign = true
			d.PrivilegeDirection = DirectionUnauthenticated
		}, FamilyUnclassified},
		{"shared beats vertical delete", func(d *Descriptor) {
			d.SharedByDesign = true
			d.PrivilegeDirection = DirectionVertical
			d.Method, d.ActionKind = "DELETE", ActionDelete
		}, FamilyUnclassified},
		{"invalid beats shared", func(d *Descriptor) {
			d.SharedByDesign = true
			d.IdentifierLocation = "cookie-jar"
		}, FamilyUnclassified},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := valid()
			tc.mutate(&d)
			if got := Classify(d); got.Family != tc.family {
				t.Fatalf("family = %q, want %q (reasons %v)", got.Family, tc.family, got.Reasons)
			}
		})
	}
}

func TestClassifyInvalidDescriptors(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Descriptor)
		wantSub string
	}{
		{"empty path", func(d *Descriptor) { d.Path = "  " }, "path/operation is empty"},
		{"empty direction", func(d *Descriptor) { d.PrivilegeDirection = "" }, "privilege direction is empty"},
		{"unknown direction", func(d *Descriptor) { d.PrivilegeDirection = "diagonal" }, "unknown privilege direction"},
		{"empty location horizontal", func(d *Descriptor) { d.IdentifierLocation = "" }, "identifier location is empty"},
		{"empty location unauthenticated", func(d *Descriptor) {
			d.IdentifierLocation, d.PrivilegeDirection = "", DirectionUnauthenticated
		}, "identifier location is empty"},
		{"unknown location", func(d *Descriptor) { d.IdentifierLocation = "cookie" }, "unknown identifier location"},
		{"ambiguous graphql location", func(d *Descriptor) { d.IdentifierLocation = "graphql" }, "unknown identifier location"},
		{"unknown action", func(d *Descriptor) { d.ActionKind = "explode" }, "unknown action kind"},
		{"no action no method", func(d *Descriptor) { d.ActionKind, d.Method = "", "" }, "no method was given"},
		{"no action custom method", func(d *Descriptor) { d.ActionKind, d.Method = "", "BREW" }, "does not derive one"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := valid()
			tc.mutate(&d)
			got := Classify(d)
			if got.Family != FamilyUnclassified {
				t.Fatalf("family = %q, want unclassified", got.Family)
			}
			if got.SeverityHint != SeverityUnknown {
				t.Errorf("severity = %q, want unknown", got.SeverityHint)
			}
			if got.Downgraded {
				t.Error("invalid descriptor marked downgraded (that flag is shared-only)")
			}
			joined := strings.Join(got.Reasons, " | ")
			if !strings.Contains(joined, tc.wantSub) {
				t.Errorf("reasons %q do not contain %q", joined, tc.wantSub)
			}
			if len(got.ReasonCodes) == 0 || got.ReasonCodes[0] != ReasonInvalidDescriptor {
				t.Errorf("reason codes = %v, want first %q", got.ReasonCodes, ReasonInvalidDescriptor)
			}
		})
	}
}

func TestClassifyEmptyDescriptorListsEveryProblem(t *testing.T) {
	got := Classify(Descriptor{})
	if got.Family != FamilyUnclassified {
		t.Fatalf("family = %q, want unclassified", got.Family)
	}
	// path, direction, location, action: four problems, one pass.
	if len(got.Reasons) != 4 {
		t.Fatalf("reasons = %v, want 4 problems listed", got.Reasons)
	}
}

func TestClassifySharedByDesignDowngrades(t *testing.T) {
	d := valid()
	d.SharedByDesign = true
	got := Classify(d)
	if got.Family != FamilyUnclassified || !got.Downgraded {
		t.Fatalf("family=%q downgraded=%v, want unclassified+downgraded", got.Family, got.Downgraded)
	}
	if got.SeverityHint != SeverityInfo {
		t.Errorf("severity = %q, want info", got.SeverityHint)
	}
	if !strings.Contains(strings.Join(got.Reasons, " "), "shared by design") {
		t.Errorf("reasons %v do not explain the downgrade", got.Reasons)
	}
	found := false
	for _, code := range got.ReasonCodes {
		if code == ReasonSharedByDesign {
			found = true
		}
	}
	if !found {
		t.Errorf("reason codes %v missing %q", got.ReasonCodes, ReasonSharedByDesign)
	}
}

func TestClassifyVerticalNeedsNoLocation(t *testing.T) {
	d := valid()
	d.PrivilegeDirection = DirectionVertical
	d.IdentifierLocation = ""
	d.Path = "/api/admin/users"
	got := Classify(d)
	if got.Family != FamilyVerticalFunction {
		t.Fatalf("family = %q, want vertical-function (reasons %v)", got.Family, got.Reasons)
	}
}

func TestClassifyActionDerivedFromMethod(t *testing.T) {
	cases := []struct {
		method, action, family string
	}{
		{"GET", ActionRead, FamilyDirectObject},
		{"HEAD", ActionRead, FamilyDirectObject},
		{"OPTIONS", ActionRead, FamilyDirectObject},
		{"POST", ActionWrite, FamilyActionLevel},
		{"PUT", ActionWrite, FamilyActionLevel},
		{"PATCH", ActionWrite, FamilyActionLevel},
		{"DELETE", ActionDelete, FamilyActionLevel},
		{"delete", ActionDelete, FamilyActionLevel},
	}
	for _, tc := range cases {
		t.Run(tc.method, func(t *testing.T) {
			d := valid()
			d.Method, d.ActionKind = tc.method, ""
			got := Classify(d)
			if got.ActionKind != tc.action || got.Family != tc.family {
				t.Fatalf("action=%q family=%q, want %q/%q", got.ActionKind, got.Family, tc.action, tc.family)
			}
			found := false
			for _, code := range got.ReasonCodes {
				if code == ReasonActionDerived {
					found = true
				}
			}
			if !found {
				t.Errorf("reason codes %v missing derived marker", got.ReasonCodes)
			}
		})
	}
}

func TestClassifyExplicitActionBeatsMethodAndNotesClash(t *testing.T) {
	d := valid()
	d.Method, d.ActionKind = "GET", ActionDelete // e.g. a GET-shaped delete route
	got := Classify(d)
	if got.Family != FamilyActionLevel || got.ActionKind != ActionDelete {
		t.Fatalf("family=%q action=%q, want action-level/delete", got.Family, got.ActionKind)
	}
	found := false
	for _, code := range got.ReasonCodes {
		if code == ReasonMethodActionClash {
			found = true
		}
	}
	if !found {
		t.Errorf("reason codes %v missing clash marker", got.ReasonCodes)
	}
}

func TestClassifyNormalisesSpellings(t *testing.T) {
	d := Descriptor{
		Method:             " post ",
		Path:               "Mutation.deleteDocument",
		IdentifierLocation: "GraphQL_Global_ID",
		ActionKind:         "DELETE",
		PrivilegeDirection: "Horizontal",
	}
	got := Classify(d)
	if got.Family != FamilyGraphQLGlobalID {
		t.Fatalf("family = %q, want graphql-global-id (reasons %v)", got.Family, got.Reasons)
	}
	if got.IdentifierLocation != LocationGraphQLGlobalID ||
		got.ActionKind != ActionDelete ||
		got.PrivilegeDirection != DirectionHorizontal {
		t.Errorf("normalised fields = %q/%q/%q", got.IdentifierLocation, got.ActionKind, got.PrivilegeDirection)
	}
	// The echo is the descriptor exactly as supplied.
	if got.Descriptor != d {
		t.Errorf("descriptor echo mutated: %+v vs %+v", got.Descriptor, d)
	}
}

func TestClassifyAliases(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Descriptor)
		family string
	}{
		{"global-id alias", func(d *Descriptor) { d.IdentifierLocation = "global-id" }, FamilyGraphQLGlobalID},
		{"nested-object alias", func(d *Descriptor) { d.IdentifierLocation = "nested-object" }, FamilyNestedObject},
		{"batch-element alias", func(d *Descriptor) { d.IdentifierLocation = "batch-element" }, FamilyBatchElement},
		{"custom alias", func(d *Descriptor) {
			d.Method, d.ActionKind = "POST", "custom"
		}, FamilyActionLevel},
		{"anonymous alias", func(d *Descriptor) { d.PrivilegeDirection = "anonymous" }, FamilyUnauthenticatedObject},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := valid()
			tc.mutate(&d)
			if got := Classify(d); got.Family != tc.family {
				t.Fatalf("family = %q, want %q", got.Family, tc.family)
			}
		})
	}
}

func TestSeverityHints(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Descriptor)
		want   string
	}{
		{"direct read medium", func(d *Descriptor) {}, SeverityMedium},
		{"action write high", func(d *Descriptor) { d.Method, d.ActionKind = "PUT", ActionWrite }, SeverityHigh},
		{"action delete high", func(d *Descriptor) { d.Method, d.ActionKind = "DELETE", ActionDelete }, SeverityHigh},
		{"nested read medium", func(d *Descriptor) { d.IdentifierLocation = LocationNested }, SeverityMedium},
		{"nested write high", func(d *Descriptor) {
			d.IdentifierLocation, d.Method, d.ActionKind = LocationNested, "PUT", ActionWrite
		}, SeverityHigh},
		{"batch read medium", func(d *Descriptor) { d.IdentifierLocation = LocationBatch }, SeverityMedium},
		{"global-id read medium", func(d *Descriptor) { d.IdentifierLocation = LocationGraphQLGlobalID }, SeverityMedium},
		{"vertical read high", func(d *Descriptor) { d.PrivilegeDirection = DirectionVertical }, SeverityHigh},
		{"vertical write critical", func(d *Descriptor) {
			d.PrivilegeDirection, d.Method, d.ActionKind = DirectionVertical, "POST", ActionWrite
		}, SeverityCritical},
		{"unauthenticated read high", func(d *Descriptor) { d.PrivilegeDirection = DirectionUnauthenticated }, SeverityHigh},
		{"unauthenticated delete critical", func(d *Descriptor) {
			d.PrivilegeDirection, d.Method, d.ActionKind = DirectionUnauthenticated, "DELETE", ActionDelete
		}, SeverityCritical},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := valid()
			tc.mutate(&d)
			if got := Classify(d); got.SeverityHint != tc.want {
				t.Fatalf("severity = %q, want %q", got.SeverityHint, tc.want)
			}
		})
	}
}

func TestFixForEveryFamily(t *testing.T) {
	for _, family := range Families() {
		fix, ok := FixFor(family)
		if !ok || fix == "" {
			t.Errorf("FixFor(%q) = %q, %v; want non-empty fix", family, fix, ok)
		}
	}
	if _, ok := FixFor("not-a-family"); ok {
		t.Error("FixFor accepted an unknown family")
	}
	if fix, ok := FixFor("Direct_Object"); !ok || fix == "" {
		t.Error("FixFor rejected a spelling variant")
	}
	// Family fixes must actually differ: identical text would
	// defeat the point of splitting families.
	seen := map[string]string{}
	for _, family := range Families() {
		fix, _ := FixFor(family)
		if other, dup := seen[fix]; dup {
			t.Errorf("families %q and %q share identical fix text", other, family)
		}
		seen[fix] = family
	}
}

func TestFamiliesOrderAndCopy(t *testing.T) {
	want := []string{
		FamilyUnauthenticatedObject, FamilyVerticalFunction,
		FamilyGraphQLGlobalID, FamilyBatchElement,
		FamilyNestedObject, FamilyActionLevel,
		FamilyDirectObject, FamilyUnclassified,
	}
	got := Families()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Families() = %v, want %v", got, want)
	}
	got[0] = "mutated"
	if Families()[0] == "mutated" {
		t.Error("Families() returned shared backing array")
	}
}

func mixedDescriptors() []Descriptor {
	mk := func(mutate func(*Descriptor)) Descriptor {
		d := valid()
		mutate(&d)
		return d
	}
	return []Descriptor{
		mk(func(d *Descriptor) {}), // direct
		mk(func(d *Descriptor) {}), // direct
		mk(func(d *Descriptor) { d.Method, d.ActionKind = "PUT", ActionWrite }),     // action
		mk(func(d *Descriptor) { d.IdentifierLocation = LocationGraphQLGlobalID }),  // global-id
		mk(func(d *Descriptor) { d.IdentifierLocation = LocationNested }),           // nested
		mk(func(d *Descriptor) { d.IdentifierLocation = LocationBatch }),            // batch
		mk(func(d *Descriptor) { d.PrivilegeDirection = DirectionVertical }),        // vertical
		mk(func(d *Descriptor) { d.PrivilegeDirection = DirectionUnauthenticated }), // unauthenticated
		mk(func(d *Descriptor) { d.SharedByDesign = true }),                         // unclassified, shared
		mk(func(d *Descriptor) { d.IdentifierLocation = "cookie" }),                 // unclassified, invalid
	}
}

func TestSummarizeCountsAndPercents(t *testing.T) {
	s := Summarize(mixedDescriptors())
	if s.Total != 10 || s.Classified != 8 || s.Unclassified != 2 || s.SharedByDesign != 1 {
		t.Fatalf("summary totals = %+v, want total 10 classified 8 unclassified 2 shared 1", s)
	}
	wantCounts := map[string]int{
		FamilyDirectObject: 2, FamilyActionLevel: 1,
		FamilyGraphQLGlobalID: 1, FamilyNestedObject: 1,
		FamilyBatchElement: 1, FamilyVerticalFunction: 1,
		FamilyUnauthenticatedObject: 1, FamilyUnclassified: 2,
	}
	if len(s.Families) != len(Families()) {
		t.Fatalf("families = %d rows, want %d (zeros included)", len(s.Families), len(Families()))
	}
	sum := 0.0
	for i, fc := range s.Families {
		if fc.Family != Families()[i] {
			t.Errorf("row %d family = %q, want reporting order %q", i, fc.Family, Families()[i])
		}
		if fc.Count != wantCounts[fc.Family] {
			t.Errorf("%s count = %d, want %d", fc.Family, fc.Count, wantCounts[fc.Family])
		}
		wantPercent := float64(wantCounts[fc.Family]) * 10
		if fc.Percent != wantPercent {
			t.Errorf("%s percent = %v, want %v", fc.Family, fc.Percent, wantPercent)
		}
		sum += fc.Percent
	}
	if math.Abs(sum-100) > 1e-9 {
		t.Errorf("percents sum to %v, want 100", sum)
	}
}

// Thirds are the classic rounding trap: 33.3+33.3+33.3 = 99.9
// under naive rounding. Largest remainder must land on 100.0,
// with the extra tenth going to the earliest family in
// reporting order on a tie.
func TestSummarizePercentRoundingThirds(t *testing.T) {
	ds := []Descriptor{
		valid(), // direct
		func() Descriptor { d := valid(); d.Method, d.ActionKind = "PUT", ActionWrite; return d }(),
		func() Descriptor { d := valid(); d.IdentifierLocation = LocationNested; return d }(),
	}
	s := Summarize(ds)
	percents := map[string]float64{}
	sum := 0.0
	for _, fc := range s.Families {
		percents[fc.Family] = fc.Percent
		sum += fc.Percent
	}
	if math.Abs(sum-100) > 1e-9 {
		t.Fatalf("percents sum to %v, want exactly 100 (%v)", sum, percents)
	}
	// Tie among the three: nested-object is earliest in
	// reporting order, so it carries the extra tenth.
	if percents[FamilyNestedObject] != 33.4 ||
		percents[FamilyActionLevel] != 33.3 ||
		percents[FamilyDirectObject] != 33.3 {
		t.Errorf("thirds = nested %v action %v direct %v, want 33.4/33.3/33.3",
			percents[FamilyNestedObject], percents[FamilyActionLevel], percents[FamilyDirectObject])
	}
}

func TestSummarizeEmpty(t *testing.T) {
	for _, s := range []Summary{Summarize(nil), Summarize([]Descriptor{}),
		SummarizeClassifications(nil)} {
		if s.Total != 0 || s.Classified != 0 || s.Unclassified != 0 || s.SharedByDesign != 0 {
			t.Fatalf("empty summary = %+v, want all zero", s)
		}
		if len(s.Families) != len(Families()) {
			t.Fatalf("empty summary has %d family rows, want %d", len(s.Families), len(Families()))
		}
		for _, fc := range s.Families {
			if fc.Count != 0 || fc.Percent != 0 {
				t.Errorf("empty summary row %+v, want zero count and percent", fc)
			}
		}
	}
}

func TestSummarizeSingleFamilyIs100(t *testing.T) {
	s := Summarize([]Descriptor{valid(), valid(), valid()})
	for _, fc := range s.Families {
		want := 0.0
		if fc.Family == FamilyDirectObject {
			want = 100
		}
		if fc.Percent != want {
			t.Errorf("%s percent = %v, want %v", fc.Family, fc.Percent, want)
		}
	}
}

func TestSummarizeClassificationsUnknownFamilyCountsUnclassified(t *testing.T) {
	s := SummarizeClassifications([]Classification{
		{Family: "family-from-the-future"},
		{Family: FamilyDirectObject},
		{Family: ""},
	})
	if s.Total != 3 || s.Classified != 1 || s.Unclassified != 2 {
		t.Fatalf("summary = %+v, want total 3 classified 1 unclassified 2", s)
	}
}

func TestDeterminism(t *testing.T) {
	ds := mixedDescriptors()
	first := Summarize(ds)
	for i := 0; i < 50; i++ {
		if got := Summarize(ds); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d summary differs:\n%+v\n%+v", i, got, first)
		}
		if got := ClassifyAll(ds); !reflect.DeepEqual(got, ClassifyAll(ds)) {
			t.Fatalf("run %d classifications differ", i)
		}
	}
	// Input order must not change the aggregate.
	reversed := make([]Descriptor, len(ds))
	for i, d := range ds {
		reversed[len(ds)-1-i] = d
	}
	if got := Summarize(reversed); !reflect.DeepEqual(got, first) {
		t.Errorf("reversed input summary differs:\n%+v\n%+v", got, first)
	}
}

func TestInputsNotMutated(t *testing.T) {
	ds := mixedDescriptors()
	before := make([]Descriptor, len(ds))
	copy(before, ds)
	_ = ClassifyAll(ds)
	_ = Summarize(ds)
	if !reflect.DeepEqual(ds, before) {
		t.Errorf("input slice mutated:\n%+v\n%+v", ds, before)
	}
	cs := ClassifyAll(ds)
	csBefore := make([]Classification, len(cs))
	copy(csBefore, cs)
	_ = SummarizeClassifications(cs)
	if !reflect.DeepEqual(cs, csBefore) {
		t.Error("classifications slice mutated by SummarizeClassifications")
	}
}

func TestClassifyAllPreservesOrder(t *testing.T) {
	ds := mixedDescriptors()
	got := ClassifyAll(ds)
	if len(got) != len(ds) {
		t.Fatalf("ClassifyAll returned %d, want %d", len(got), len(ds))
	}
	for i := range ds {
		if got[i].Descriptor != ds[i] {
			t.Errorf("element %d out of order", i)
		}
	}
	if empty := ClassifyAll(nil); empty == nil || len(empty) != 0 {
		t.Errorf("ClassifyAll(nil) = %v, want empty non-nil slice", empty)
	}
}

func TestJSONMarshalable(t *testing.T) {
	c := Classify(valid())
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal classification: %v", err)
	}
	for _, key := range []string{
		`"family":"direct-object"`, `"severity_hint":"medium"`,
		`"fix_recommendation":`, `"identifier_location":"path"`,
		`"action_kind":"read"`, `"privilege_direction":"horizontal"`,
		`"downgraded":false`, `"reason_codes":`, `"reasons":`,
		`"descriptor":`, `"shared_by_design":false`,
	} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("classification JSON missing %s\n%s", key, raw)
		}
	}
	var roundTrip Classification
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("unmarshal classification: %v", err)
	}
	if !reflect.DeepEqual(roundTrip, c) {
		t.Errorf("round trip differs:\n%+v\n%+v", roundTrip, c)
	}

	s := Summarize(mixedDescriptors())
	raw, err = json.Marshal(s)
	if err != nil {
		t.Fatalf("marshal summary: %v", err)
	}
	for _, key := range []string{
		`"total":10`, `"classified":8`, `"unclassified":2`,
		`"shared_by_design":1`, `"families":`, `"percent":`,
	} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("summary JSON missing %s\n%s", key, raw)
		}
	}
	var sRoundTrip Summary
	if err := json.Unmarshal(raw, &sRoundTrip); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if !reflect.DeepEqual(sRoundTrip, s) {
		t.Errorf("summary round trip differs:\n%+v\n%+v", sRoundTrip, s)
	}
}

// An adversarial field value must not bloat the reason text,
// while the descriptor echo keeps it verbatim.
func TestUnknownValueReasonIsBounded(t *testing.T) {
	d := valid()
	d.IdentifierLocation = strings.Repeat("x", 100000)
	got := Classify(d)
	if got.Family != FamilyUnclassified {
		t.Fatalf("family = %q, want unclassified", got.Family)
	}
	for _, reason := range got.Reasons {
		if len(reason) > 200 {
			t.Errorf("reason length %d, want bounded: %.80q...", len(reason), reason)
		}
	}
	if got.Descriptor.IdentifierLocation != d.IdentifierLocation {
		t.Error("descriptor echo truncated the original value")
	}
}
