package globalid

import (
	"strings"
	"testing"
)

// Review 2026-12-26 (wave 5): numeric ID lists and numeric
// variable defaults invisible to scanning, and a resolved
// $variable counted twice in ScanBody's inventory.

func TestReview20261226NumericListsAndDefaults(t *testing.T) {
	refs := ScanQuery(`query { nodes(ids: [1, 2, 3]) { id } }`)
	if len(refs) != 3 {
		t.Fatalf("numeric nodes list = %+v, want 3 refs", refs)
	}
	for i, want := range []string{"1", "2", "3"} {
		if refs[i].Value != want || !refs[i].IsNodeField {
			t.Fatalf("refs[%d] = %+v, want node value %s", i, refs[i], want)
		}
	}
	// Mixed list: global string plus numeric literal.
	refs = ScanQuery(`query { nodes(ids: ["Tm90ZTo3", 42]) { id } }`)
	if len(refs) != 2 || !refs[0].IsGlobal || refs[1].Value != "42" {
		t.Fatalf("mixed nodes list = %+v", refs)
	}
	// Numeric variable default, scalar and list-typed.
	refs = ScanQuery(`query($id: ID = 42) { node(id: $id) { id } }`)
	found := false
	for _, r := range refs {
		if r.Variable == "id" && r.Value == "42" {
			found = true
		}
	}
	if !found {
		t.Fatalf("numeric default missed: %+v", refs)
	}
	refs = ScanQuery(`query($ids: [ID] = [1, 2]) { nodes(ids: $ids) { id } }`)
	values := []string{}
	for _, r := range refs {
		if r.Variable == "ids" && r.Value != "" {
			values = append(values, r.Value)
		}
	}
	if strings.Join(values, ",") != "1,2" {
		t.Fatalf("numeric list default = %+v", refs)
	}
	// Positive control: a non-ID numeric list stays out.
	if refs := ScanQuery(`query { search(first: [1, 2]) { id } }`); len(refs) != 0 {
		t.Fatalf("non-ID numeric list harvested: %+v", refs)
	}
}

func TestReview20261226ScanBodyResolvedVariableCountedOnce(t *testing.T) {
	body := `{"query":"query($cursor: ID!) { node(id: $cursor) { id } }",` +
		`"variables":{"cursor":"VXNlcjo0Mg=="}}`
	refs := ScanBody(body)
	if len(refs) != 1 || !refs[0].IsNodeField || !refs[0].IsGlobal {
		t.Fatalf("resolved variable double-counted: %+v", refs)
	}
	// List variable resolved element by element, still once each.
	body = `{"query":"query { nodes(ids: $ids) { id } }",` +
		`"variables":{"ids":["Tm90ZTo3","VXNlcjo0Mg=="]}}`
	refs = ScanBody(body)
	if len(refs) != 2 {
		t.Fatalf("resolved list double-counted: %+v", refs)
	}
	for _, r := range refs {
		if !r.IsNodeField || !r.IsGlobal {
			t.Fatalf("resolved list ref = %+v", r)
		}
	}
	// Positive control: an unused ID variable is still harvested
	// alongside the query's own literal reference.
	body = `{"query":"query { user(id: \"1\") { id } }",` +
		`"variables":{"otherId":42}}`
	refs = ScanBody(body)
	if len(refs) != 2 {
		t.Fatalf("unused variable harvest lost: %+v", refs)
	}
}
