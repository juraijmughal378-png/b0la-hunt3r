package globalid

import (
	"strings"
	"testing"
	"time"
)

// Review 2026-12-28 (wave C): string-literal punctuation
// breaking the field scan, float literals fabricating
// integer ID references, and quadratic scanning of a
// capped-size query.

func TestReview20261228StringPunctuationDoesNotBreakFieldScan(t *testing.T) {
	// A parenthesis inside a sibling string argument is
	// data, not query structure: the node(id:) reference
	// beside it must still inventory.
	refs := ScanQuery(`query { node(id: "VXNlcjox", label: "a(b") { id } }`)
	if len(refs) != 1 || !refs[0].IsNodeField || !refs[0].IsGlobal ||
		refs[0].Global.Type != "User" || refs[0].Global.LocalID != "1" {
		t.Fatalf("paren in string hid node reference: %+v", refs)
	}
	// A bracket inside a list string likewise.
	refs = ScanQuery(`query { nodes(ids: ["VXNlcjox", "a]b", "Tm90ZTo3"]) { id } }`)
	if len(refs) != 3 {
		t.Fatalf("bracket in list string broke scan: %+v", refs)
	}
	// Positive control: a node shape inside a string is
	// still data, never a field.
	refs = ScanQuery(`query { search(q: "node(id: \"VXNlcjox\")") { id } }`)
	for _, r := range refs {
		if r.IsNodeField {
			t.Fatalf("string contents inventoried as node field: %+v", refs)
		}
	}
}

func TestReview20261228FloatLiteralIsNotIntegerID(t *testing.T) {
	// id: 1.5 is not the integer ID 1; truncating the
	// literal fabricated a reference to a different
	// object. The list-literal path already guards this.
	for _, q := range []string{
		`query { user(id: 1.5) { id } }`,
		`query { user(id: 1e3) { id } }`,
		`query { user(id: 123abc) { id } }`,
		`query($id: ID = 1.5) { user(id: $id) { id } }`,
	} {
		for _, r := range ScanQuery(q) {
			if r.Value == "1" || r.Value == "123" {
				t.Fatalf("%s fabricated integer reference %+v", q, r)
			}
		}
	}
	// Positive control: a genuine integer literal and
	// integer default still inventory.
	refs := ScanQuery(`query($id: ID = 42) { user(id: 7) { id } }`)
	values := map[string]bool{}
	for _, r := range refs {
		values[r.Value] = true
	}
	if !values["7"] || !values["42"] {
		t.Fatalf("integer references lost: %+v", refs)
	}
}

func TestReview20261228ScanQueryNotQuadratic(t *testing.T) {
	// A capped-size query (under the 1MB scan cap) full of
	// small fields with string arguments must scan in
	// linear-ish time: recordings are untrusted input and
	// a quadratic scan is a denial of service on the
	// scanner itself.
	query := "query { " + strings.Repeat(`f(a:"x") `, 60000) + "}"
	start := time.Now()
	refs := ScanQuery(query)
	elapsed := time.Since(start)
	if len(refs) != 0 {
		t.Fatalf("non-ID fields harvested: %d refs", len(refs))
	}
	if elapsed > 5*time.Second {
		t.Fatalf("ScanQuery quadratic: %d bytes took %v", len(query), elapsed)
	}
	// Positive control: the same shape with a real node
	// reference at the end still finds it.
	query = "query { " + strings.Repeat(`f(a:"x") `, 1000) +
		`node(id: "VXNlcjox") { id } }`
	refs = ScanQuery(query)
	if len(refs) != 1 || !refs[0].IsGlobal {
		t.Fatalf("node reference after filler lost: %+v", refs)
	}
}
