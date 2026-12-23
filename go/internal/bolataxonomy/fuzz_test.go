package bolataxonomy

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

// Added 2026-12-22 hardening wave: this package had no fuzz
// target. Arbitrary descriptor strings must never panic, the
// family must always be one of Families(), and summary
// percentages must sum to exactly 100.0 (in tenths) for any
// non-empty input, or be all zero for an empty one.
func FuzzClassify(f *testing.F) {
	// One seed per family, plus the downgrade/invalid paths.
	f.Add("GET", "/api/documents/{id}", "path", "read", "horizontal", false)
	f.Add("DELETE", "/api/documents/{id}", "path", "delete", "horizontal", false)
	f.Add("POST", "Mutation.deleteDocument", "graphql-global-id", "delete", "horizontal", false)
	f.Add("PUT", "/api/teams/{id}/members/{id}", "nested", "write", "horizontal", false)
	f.Add("POST", "/api/documents/batch", "batch", "delete", "horizontal", false)
	f.Add("GET", "/api/admin/users", "", "read", "vertical", false)
	f.Add("GET", "/api/documents/{id}", "query", "read", "unauthenticated", false)
	f.Add("GET", "/api/documents/{id}", "path", "read", "horizontal", true)
	// Invalid / alias / adversarial spellings.
	f.Add("", "", "", "", "", false)
	f.Add("get", "node", "Global_ID", "CUSTOM", "Anonymous", false)
	f.Add("FROBNICATE", "/x", "graphql", "read", "horizontal", false)
	f.Add("GET", "  ", " path ", " read ", " horizontal ", false)
	f.Add("DELETE", "/x", "path", "read", "horizontal", false)
	f.Add("\x00\xff", strings.Repeat("-", 200), "___", "  ", "\t", true)
	f.Add("GET", "/api/\u202e documents", "ｐａｔｈ", "ｒｅａｄ", "horizontal", false)

	f.Fuzz(func(t *testing.T, method, path, location, action, direction string, shared bool) {
		d := Descriptor{
			Method:             method,
			Path:               path,
			IdentifierLocation: location,
			ActionKind:         action,
			PrivilegeDirection: direction,
			SharedByDesign:     shared,
		}
		got := Classify(d)

		families := Families()
		inSet := false
		for _, fam := range families {
			if got.Family == fam {
				inSet = true
			}
		}
		if !inSet {
			t.Fatalf("family %q not in Families() %v (descriptor %+v)", got.Family, families, d)
		}
		if got.Descriptor != d {
			t.Fatalf("descriptor echo mutated: got %+v want %+v", got.Descriptor, d)
		}
		switch got.SeverityHint {
		case SeverityCritical, SeverityHigh, SeverityMedium,
			SeverityLow, SeverityInfo, SeverityUnknown:
		default:
			t.Fatalf("severity hint %q outside the known set", got.SeverityHint)
		}
		if fix, ok := FixFor(got.Family); !ok || fix == "" || fix != got.FixRecommendation {
			t.Fatalf("fix recommendation mismatch for family %q: ok=%v", got.Family, ok)
		}
		if len(got.Reasons) == 0 || len(got.ReasonCodes) == 0 {
			t.Fatalf("classification carries no reasons: %+v", got)
		}
		if got.Downgraded && (!shared || got.Family != FamilyUnclassified) {
			t.Fatalf("downgraded without shared-by-design unclassified: %+v", got)
		}
		if shared && got.Family != FamilyUnclassified {
			// Shared-by-design is either downgraded-unclassified
			// or invalid-unclassified; never a real family.
			t.Fatalf("shared-by-design classified into family %q", got.Family)
		}
		if again := Classify(d); !reflect.DeepEqual(got, again) {
			t.Fatalf("Classify not deterministic:\n%+v\n%+v", got, again)
		}

		// Summary over a small derived set (the fuzz descriptor
		// plus rotations of its fields, so several families and
		// the unclassified bucket can all be populated), and
		// over hand-built classifications with an arbitrary
		// family name, which must land in unclassified.
		descriptors := []Descriptor{
			d,
			{Method: action, Path: path, IdentifierLocation: direction,
				ActionKind: location, PrivilegeDirection: method, SharedByDesign: !shared},
			{Method: "GET", Path: "/api/documents/{id}", IdentifierLocation: "path",
				ActionKind: "read", PrivilegeDirection: "horizontal"},
			{Method: "DELETE", Path: "/api/documents/{id}", IdentifierLocation: "batch",
				ActionKind: "delete", PrivilegeDirection: "unauthenticated"},
		}
		checkSummary(t, Summarize(descriptors), len(descriptors))
		checkSummary(t, Summarize(nil), 0)
		checkSummary(t, SummarizeClassifications([]Classification{
			{Family: location}, {Family: direction, Downgraded: shared}, got,
		}), 3)
	})
}

func checkSummary(t *testing.T, s Summary, wantTotal int) {
	t.Helper()
	if s.Total != wantTotal {
		t.Fatalf("summary total %d, want %d", s.Total, wantTotal)
	}
	if s.SharedByDesign > s.Unclassified {
		t.Fatalf("shared-by-design %d exceeds unclassified %d",
			s.SharedByDesign, s.Unclassified)
	}
	if s.Classified+s.Unclassified != s.Total {
		t.Fatalf("classified %d + unclassified %d != total %d",
			s.Classified, s.Unclassified, s.Total)
	}
	families := Families()
	if len(s.Families) != len(families) {
		t.Fatalf("summary has %d family rows, want %d", len(s.Families), len(families))
	}
	countSum, tenthSum := 0, 0
	for i, fc := range s.Families {
		if fc.Family != families[i] {
			t.Fatalf("family row %d is %q, want reporting order %q", i, fc.Family, families[i])
		}
		if fc.Count < 0 || fc.Count > s.Total {
			t.Fatalf("family %q count %d outside [0,%d]", fc.Family, fc.Count, s.Total)
		}
		if fc.Percent < 0 || fc.Percent > 100 || math.IsNaN(fc.Percent) {
			t.Fatalf("family %q percent %v outside [0,100]", fc.Family, fc.Percent)
		}
		countSum += fc.Count
		tenthSum += int(math.Round(fc.Percent * 10))
	}
	if countSum != s.Total {
		t.Fatalf("family counts sum %d != total %d", countSum, s.Total)
	}
	if s.Total == 0 {
		if tenthSum != 0 {
			t.Fatalf("empty summary percentages sum to %d tenths, want 0", tenthSum)
		}
	} else if tenthSum != 1000 {
		t.Fatalf("percentages sum to %d tenths, want exactly 1000 (100.0%%): %+v",
			tenthSum, s.Families)
	}
}
