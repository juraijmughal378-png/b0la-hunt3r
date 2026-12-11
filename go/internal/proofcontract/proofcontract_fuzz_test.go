package proofcontract

import (
	"reflect"
	"slices"
	"testing"
)

// FuzzParseValidate: arbitrary bytes must never crash the
// strict parser or validator; invalid packs stay invalid,
// problems are sorted, and validation is deterministic.
func FuzzParseValidate(f *testing.F) {
	f.Add([]byte(`{"schema_version":1}`))
	f.Add([]byte(`not json`))
	f.Add([]byte(`{"schema_version":1,"exchanges":[{"role":"accessed"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		pack, err := Parse(data)
		if err != nil {
			return
		}
		result := Validate(pack)
		if result.Valid && len(result.Problems) != 0 {
			t.Fatalf("valid with problems: %v", result.Problems)
		}
		if !result.Valid && len(result.Problems) == 0 {
			t.Fatal("invalid without problems")
		}
		if !slices.IsSorted(result.Problems) {
			t.Fatalf("problems not sorted: %v", result.Problems)
		}
		if again := Validate(pack); !reflect.DeepEqual(again, result) {
			t.Fatalf("validation not deterministic: %+v vs %+v", result, again)
		}
	})
}
