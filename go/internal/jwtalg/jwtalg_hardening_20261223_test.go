package jwtalg

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane Q (2026-12-23): kid shapes that reached a path or
// query in spellings the inventory missed — NUL
// truncation, double-quote/encoded-quote SQLi, encoded
// UNION separators, ~user/ home-relative, $-operator
// string kid.
func TestLaneQKidInjectionShapes(t *testing.T) {
	for _, kid := range []string{
		"..\x00/secret", `x" OR "1"="1`, "a%22b", "%27",
		"union%20select", "union+select", "union%09all%20select",
		"~alice/keys", "$gt", "$where",
	} {
		if !kidInjectionShaped(kid) {
			t.Errorf("kid %q not flagged injection-shaped", kid)
		}
	}
	// Plain relative-path and namespaced kids stay
	// unflagged: only traversal/absolute/injection
	// shapes are signals, by design.
	for _, kid := range []string{"keys/prod-1", "tenant:key-1", "2024-01-key", "~key-1"} {
		if kidInjectionShaped(kid) {
			t.Errorf("benign kid %q flagged", kid)
		}
	}
}

// Lane Q: case-variant header keys bind in
// case-insensitive JSON deserialisers; {"Alg":"none"}
// used to make the token invisible entirely and
// {"Kid":"../../x"} hid the kid shape.
func TestLaneQCaseVariantHeaderKeys(t *testing.T) {
	for _, hdr := range []string{`{"Alg":"none"}`, `{"ALG":"none"}`, `{"aLg":"NoNe"}`} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/me", 200, token(hdr, ""), ""),
		}))
		if e.Verdict != VerdictAlgNoneServed || e.Algorithm != "none" {
			t.Errorf("header %s -> %+v, want alg_none_served", hdr, e)
		}
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200,
			token(`{"alg":"HS256","Kid":"../../secret"}`, "c2ln"), ""),
	}))
	if e.Verdict != VerdictKidInjectionShapedServed || !e.HasKid {
		t.Fatalf("case-variant Kid -> %+v", e)
	}
	assertValueFree(t, e, "../../secret")
	// HS-vs-RS confusion surface: the two families
	// record distinctly, never folded together.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, token(`{"alg":"HS256"}`, "c2ln"), ""),
		ex("alice", "GET", "https://api.example.test/me", 200, token(`{"alg":"RS256"}`, "c2ln"), ""),
	})
	if len(entries) != 2 {
		t.Fatalf("HS/RS entries = %+v, want 2 distinct", entries)
	}
}
