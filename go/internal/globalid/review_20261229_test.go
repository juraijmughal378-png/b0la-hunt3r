package globalid

import "testing"

// A float/exponent/junk-tailed numeric token in an ID
// list is not an integer ID, and its tail digits are
// not a second ID either: [1.5, 1e3] once harvested
// the phantom IDs 5 and 3.
func TestReview20261229ListFloatTailNoPhantomID(t *testing.T) {
	refs := ScanQuery(
		`{ nodes(ids: [1.5, 1e3, 1e+3, 123abc, 2, "3", -4]) { id } }`)
	var values []string
	for _, r := range refs {
		values = append(values, r.Value)
	}
	want := []string{"2", "3", "-4"}
	if len(values) != len(want) {
		t.Fatalf("values = %v, want %v", values, want)
	}
	for i := range want {
		if values[i] != want[i] {
			t.Fatalf("values = %v, want %v", values, want)
		}
	}
	// Positive control: plain integer list still scans.
	refs = ScanQuery(`{ nodes(ids: [1, 2]) { id } }`)
	if len(refs) != 2 || refs[0].Value != "1" || refs[1].Value != "2" {
		t.Fatalf("positive control refs = %+v", refs)
	}
}
