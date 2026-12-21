package readbody

import (
	"strings"
	"testing"
)

func TestIsSafeReadBodyQuery(t *testing.T) {
	safe := []struct{ method, body string }{
		{"QUERY", ""},
		{"QUERY", `{"filter":{"owner_id":42},"fields":["title"]}`},
		{"QUERY", `{"query":"{ document(id: 42) { title } }"}`},
		{"QUERY", `[{"id":1},{"id":2}]`},
		{"QUERY", `{"action":"search","q":"notes"}`},
		{"GET", ""},
		{"POST", `{"query":"{ document(id: 42) { title } }"}`},
	}
	for _, tc := range safe {
		if !IsSafeReadBody(tc.method, tc.body) {
			t.Errorf("IsSafeReadBody(%s, %s) = false, want true", tc.method, tc.body)
		}
	}
	unsafe := []struct{ method, body string }{
		{"QUERY", `{"_method":"DELETE"}`},
		{"QUERY", `{"action":"delete","id":42}`},
		{"QUERY", `{"filter":{"delete":true}}`},
		{"QUERY", `{"operation":"transfer","to":9}`},
		{"QUERY", `{"query":"mutation { deleteDocument(id: 42) }"}`},
		{"QUERY", `{"id":42,"id":43}`},
		{"QUERY", `{"filter":{"id":1,"id":2}}`},
		{"QUERY", `not json`},
		{"QUERY", `{"extensions":{"persistedQuery":{"sha256Hash":"x"}}}`},
		{"GET", `{"filter":{"id":42}}`},
		{"POST", `{"filter":{"id":42}}`},
		{"POST", `{"query":"mutation { deleteDocument(id: 42) }"}`},
	}
	for _, tc := range unsafe {
		if IsSafeReadBody(tc.method, tc.body) {
			t.Errorf("IsSafeReadBody(%s, %s) = true, want false", tc.method, tc.body)
		}
	}
}

func FuzzIsSafeReadBody(f *testing.F) {
	f.Add("QUERY", `{"filter":{"id":42}}`)
	f.Add("QUERY", `{"_method":"DELETE"}`)
	f.Add("POST", `{"query":"{ document(id: 1) { title } }"}`)
	f.Add("QUERY", `{"a":{"b":{"delete":true}}}`)
	f.Fuzz(func(t *testing.T, method, body string) {
		if IsSafeReadBody(method, body) {
			// A safe QUERY body must never carry a
			// destructive key spelling in plain form.
			lower := strings.ToLower(body)
			for _, bad := range []string{`"_method":`, `"mutation":`, `"delete":`} {
				if strings.Contains(lower, bad) {
					t.Fatalf("safe body contains %s: %s", bad, body)
				}
			}
		}
	})
}

func TestReviewerEscapedAndCarrierBodies(t *testing.T) {
	unsafe := []string{
		`{"\u0071uery":"mutation { deleteNote(id:42) }"}`,
		`{"query":"{ me }","persistedQuery":{"sha256Hash":"abc"}}`,
		`{"query":"{ me }","method":"DELETE"}`,
		`{"query":"{ me }","action":"delete"}`,
		`{"query":"{ me }","docId":"mutation-doc"}`,
		`{"query":"{ me }","id":"mutation-doc"}`,
		`{"op":"delete"}`,
		`{"action":"deleteNote"}`,
		`{"share":true}`,
		`{"$set":{"title":"x"}}`,
		`[{"op":"remove","path":"/title"}]`,
	}
	for _, body := range unsafe {
		if IsSafeReadBody("QUERY", body) {
			t.Errorf("QUERY safe=true for %s", body)
		}
		if IsSafeReadBody("POST", body) {
			t.Errorf("POST safe=true for %s", body)
		}
	}
	if !IsSafeReadBody("POST", `{"query":"{ me }","variables":{"id":1}}`) {
		t.Error("plain GraphQL query with variables refused")
	}
}

func TestIsGraphQLShaped(t *testing.T) {
	for body, want := range map[string]bool{
		`{"query":"{ me }"}`:            true,
		`{"mutation":"mutation { x }"}`: true,
		`{"variables":{"id":1}}`:        true,
		`{"filter":{"id":1}}`:           false,
		`not json`:                      false,
		`[{"query":"{ me }"}]`:          false,
	} {
		if got := IsGraphQLShaped(body); got != want {
			t.Errorf("IsGraphQLShaped(%s)=%v want %v", body, got, want)
		}
	}
}
