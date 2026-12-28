package globalid

import "testing"

// Review 2026-12-28 second pass: a block string is a
// string value wherever a string is expected, not only
// description text. node(id: """...""") executes on a
// real server (the lab resolver resolves it), so the
// scanner blanking every block string hid the
// reference entirely.

func TestReview20261228bBlockStringArgumentValue(t *testing.T) {
	refs := ScanQuery(`query { node(id: """VXNlcjox""") { id } }`)
	if len(refs) != 1 || !refs[0].IsNodeField || !refs[0].IsGlobal ||
		refs[0].Global.Type != "User" || refs[0].Global.LocalID != "1" {
		t.Fatalf("block-string node id missed: %+v", refs)
	}
	// Block-string element inside a list argument.
	refs = ScanQuery(`query { nodes(ids: ["""VXNlcjox""", "Tm90ZTo3"]) { id } }`)
	if len(refs) != 2 || refs[0].Value != "VXNlcjox" || refs[1].Value != "Tm90ZTo3" {
		t.Fatalf("block-string list element missed: %+v", refs)
	}
	// Indented block-string variable default carries
	// dedent semantics: the value is the ID, not the
	// whitespace around it.
	refs = ScanQuery("query($id: ID = \"\"\"\n  VXNlcjox\n  \"\"\") { node(id: $id) { id } }")
	found := false
	for _, r := range refs {
		if r.Value == "VXNlcjox" && r.IsGlobal {
			found = true
		}
	}
	if !found {
		t.Fatalf("block-string variable default missed: %+v", refs)
	}
	// Positive controls: a block-string description is
	// still description text — a node shape inside it
	// must not inventory — and a plain string node id
	// still scans.
	refs = ScanQuery("\"\"\" node(id: \"VXNlcjox\") \"\"\" query { viewer { id } }")
	for _, r := range refs {
		if r.Value == "VXNlcjox" || r.IsNodeField {
			t.Fatalf("description block string inventoried: %+v", refs)
		}
	}
	refs = ScanQuery(`query { node(id: "VXNlcjox") { id } }`)
	if len(refs) != 1 || !refs[0].IsGlobal {
		t.Fatalf("plain string node id lost: %+v", refs)
	}
}
