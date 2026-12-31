package differ

import (
	"strings"
	"testing"
)

// Lane C (2026-12-31): duplicate keys carrying different
// values, and account-state *_at / *_count names the
// volatile mask still erased. A body that names owner_id
// twice with different values is parser-ambiguous (first-
// wins and last-wins readers disagree); Diff reported it
// equal to the last-wins body, hiding the other value.

func TestLaneCDuplicateKeysDifferingValuesNotEqual(t *testing.T) {
	for _, tc := range [][2]string{
		{`{"owner_id":101,"owner_id":202}`, `{"owner_id":202}`},
		{`{"owner_id":202}`, `{"owner_id":101,"owner_id":202}`},
		{"{\"owner\\u005fid\":101,\"owner_id\":202}", `{"owner_id":202}`},
		{`{"a":{"id":1,"id":2}}`, `{"a":{"id":2}}`},
		{`{"id":1,"id":2}`, `{"id":2,"id":1}`},
	} {
		if r := Diff(tc[0], tc[1]); r.Equal {
			t.Errorf("Diff(%s, %s) equal despite differing duplicate keys", tc[0], tc[1])
		}
	}
	// Controls: same-value duplicates and plain equality
	// still compare equal; a real difference still differs.
	if r := Diff(`{"id":42,"id":42,"title":"x"}`, `{"title":"x","id":42}`); !r.Equal {
		t.Errorf("same-value duplicate control: %+v", r.Differences)
	}
	if r := Diff(`{"id":42}`, `{"id":42}`); !r.Equal {
		t.Errorf("plain equality control: %+v", r.Differences)
	}
	if r := Diff(`{"id":42}`, `{"id":43}`); r.Equal {
		t.Error("different IDs compared equal")
	}
	// Identical ambiguous bodies are the same record.
	if r := Diff(`{"id":1,"id":2}`, `{"id":1,"id":2}`); !r.Equal {
		t.Errorf("identical duplicate-key bodies: %+v", r.Differences)
	}
}

// born_at is a birth date and credit/seat counts are
// entitlement state, not fetch bookkeeping: masking them
// made two different accounts compare equal. The plural
// forms (credits/seats) and birth_at were already refused;
// the singular/born spellings were not.
func TestLaneCAccountStateNamesNotMasked(t *testing.T) {
	for _, tc := range [][2]string{
		{`{"born_at":"1990-01-01T00:00:00Z"}`, `{"born_at":"2000-01-01T00:00:00Z"}`},
		{`{"credit_count":10}`, `{"credit_count":0}`},
		{`{"seat_count":2}`, `{"seat_count":50}`},
	} {
		if r := Diff(tc[0], tc[1]); r.Equal {
			t.Errorf("Diff(%s, %s) equal: account state masked", tc[0], tc[1])
		}
	}
	// Controls: genuine dynamic content still masks.
	if r := Diff(`{"view_count":10,"updated_at":"2026-01-01T00:00:00Z"}`,
		`{"view_count":11,"updated_at":"2026-01-02T00:00:00Z"}`); !r.Equal {
		t.Errorf("dynamic control no longer masks: %+v", r.Differences)
	}
}

// Dynamic-content positive controls probed this lane:
// ULID/nanoid identifiers under a generic key stay
// different, and type-distinct states stay distinct.
func TestLaneCDynamicControls(t *testing.T) {
	for _, tc := range [][2]string{
		{`{"ref":"01ARZ3NDEKTSV4RRFFQ69G5FAV"}`, `{"ref":"01BX5ZZKBKACTAV9WEVGEMMVRZ"}`},
		{`{"a":0}`, `{"a":false}`},
		{`{"a":""}`, `{"a":null}`},
		{`{"deleted_at":null}`, `{"deleted_at":"2026-01-01T00:00:00Z"}`},
	} {
		if r := Diff(tc[0], tc[1]); r.Equal {
			t.Errorf("Diff(%s, %s) equal", tc[0], tc[1])
		}
	}
}

// Duplicate secret values must not echo in the difference
// excerpts, and token/remaining counts are entitlement
// state (lane C wave 2).
func TestLaneCDuplicateSecretNotEchoedAndEntitlementCounts(t *testing.T) {
	r := Diff(`{"password":"hunter2-secret-a","password":"hunter2-secret-b"}`,
		`{"password":"hunter2-secret-b"}`)
	if r.Equal {
		t.Fatal("differing duplicate secret compared equal")
	}
	for _, d := range r.Differences {
		if strings.Contains(d.A, "hunter2") || strings.Contains(d.B, "hunter2") {
			t.Fatalf("secret echoed in diff: %+v", d)
		}
	}
	for _, tc := range [][2]string{
		{`{"token_count":100}`, `{"token_count":0}`},
		{`{"remaining_count":5}`, `{"remaining_count":0}`},
		{`[{"id":1,"id":2}]`, `[{"id":2}]`},
	} {
		if r := Diff(tc[0], tc[1]); r.Equal {
			t.Errorf("Diff(%s, %s) equal", tc[0], tc[1])
		}
	}
	// Controls: same-value duplicates in arrays and
	// sibling objects sharing a key still compare equal.
	if r := Diff(`{"a":{"id":1},"b":{"id":1}}`, `{"b":{"id":1},"a":{"id":1}}`); !r.Equal {
		t.Errorf("sibling same-key control: %+v", r.Differences)
	}
}
