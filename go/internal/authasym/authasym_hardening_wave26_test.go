package authasym

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 26 (2026-12-17): adversarial grouping,
// spelling, secret-leak and determinism shapes. The same
// resource spelled with different parameter names, slash
// shapes or percent-escapes must group; distinct resources
// (case, year segments, sub-resources) must not merge;
// query secrets and concrete IDs must never reach a
// report; empty operations manufacture nothing.

// Parameter names are not resource identity: {id} in the
// read and {userId} in the write (or the percent-encoded
// spelling) are the same resource, and the same templated
// write spelled two ways is reported once, deterministically.
func TestWave26ParamNameGroupingAndDedup(t *testing.T) {
	found := FindAsymmetries(hardeningOps(
		op("GET", "/users/{id}/posts", "secured"),
		op("PUT", "/users/{userId}/posts/{postId}", "public"),
		op("GET", "/notes/%7Bid%7D/items", "secured"),
		op("DELETE", "/notes/{noteId}/items/{itemId}", "undeclared"),
	))
	if len(found) != 2 {
		t.Fatalf("found = %+v, want 2 grouped asymmetries", found)
	}
	dup := FindAsymmetries(hardeningOps(
		op("GET", "/users", "secured"),
		op("PUT", "/users/{userId}", "public"),
		op("PUT", "/users/{id}", "public"),
	))
	rev := FindAsymmetries(hardeningOps(
		op("PUT", "/users/{id}", "public"),
		op("PUT", "/users/{userId}", "public"),
		op("GET", "/users", "secured"),
	))
	if len(dup) != 1 || len(rev) != 1 || dup[0] != rev[0] {
		t.Fatalf("param-name duplicate not deterministic: %+v vs %+v", dup, rev)
	}
}

// Slash shapes, dot segments, backslashes, a missing
// leading slash and percent-encoded unreserved characters
// are the same route; case and short numeric segments are
// not, so distinct resources stay separate.
func TestWave26PathSpellingGrouping(t *testing.T) {
	found := FindAsymmetries(hardeningOps(
		op("GET", "/api/users", "secured"),
		op("PUT", "//api//users//{id}/", "public"),
		op("GET", "/api/./docs", "secured"),
		op("DELETE", "api/docs/{id}", "undeclared"),
		op("GET", "/%75sers", "secured"),
		op("PATCH", `\users\{id}`, "public"),
		op("GET", "/api/x/../notes", "secured"),
		op("PUT", "/api/notes/{id}", "public"),
	))
	if len(found) != 4 {
		t.Fatalf("found = %+v, want 4 grouped asymmetries", found)
	}
	none := FindAsymmetries(hardeningOps(
		op("GET", "/Users/{id}", "secured"),
		op("PUT", "/users/{id}", "public"),
		op("GET", "/2024/reports", "secured"),
		op("PUT", "/2025/reports", "public"),
		op("GET", "/teams/{id}", "secured"),
		op("PUT", "/teams/{id}/posts/{postId}", "public"),
	))
	// Case and year lookalikes are different resources,
	// and a sub-resource write does not group with the
	// parent item read.
	if len(none) != 0 {
		t.Fatalf("distinct resources merged: %+v", none)
	}
}

// Query strings, fragments and concrete identifier
// segments are secrets/IDs, not route structure: they are
// stripped or folded before reporting, so neither Path
// nor Detail can carry them.
func TestWave26SecretsNeverReported(t *testing.T) {
	found := FindAsymmetries(hardeningOps(
		op("GET", "/users/98765432109876543210?token=SECRETTOKENVALUE1", "secured"),
		op("PUT", "/users/12345678901234567890?token=SECRETTOKENVALUE2#frag", "public"),
		op("GET", "/docs/123e4567-e89b-12d3-a456-426614174000", "secured"),
		op("DELETE", "/docs/123e4567-e89b-12d3-a456-426614174001", "public"),
	))
	if len(found) != 2 {
		t.Fatalf("found = %+v, want 2 asymmetries", found)
	}
	for _, a := range found {
		if strings.Contains(a.Path, "SECRET") || strings.Contains(a.Detail(), "SECRET") ||
			strings.Contains(a.Path, "9876543210") || strings.Contains(a.Path, "123e4567") {
			t.Errorf("secret/ID leaked: %+v / %s", a, a.Detail())
		}
		if !strings.HasSuffix(a.Path, "/{id}") {
			t.Errorf("concrete ID not folded: %q", a.Path)
		}
	}
}

// Empty and malformed operations name no resource and must
// not group together; method/state spellings with embedded
// whitespace or zero-width characters still normalise,
// while fullwidth lookalikes are not the real tokens.
func TestWave26MalformedAndTokenSpellings(t *testing.T) {
	if found := FindAsymmetries(hardeningOps(
		op("GET", "", "secured"),
		op("PUT", "   ", "public"),
		op("GET", "?token=SECRETTOKENVALUE1", "secured"),
		op("", "/users/{id}", "secured"),
		op("PUT", "/users/{id}", "public"),
	)); len(found) != 0 {
		t.Fatalf("malformed operations manufactured asymmetry: %+v", found)
	}
	found := FindAsymmetries(hardeningOps(
		op("G ET", "/users/{id}", "sec ured"),
		op("p\u200dut", "/users/{id}", "pub lic"),
	))
	if len(found) != 1 || found[0].Kind != "write-public-while-read-secured" {
		t.Fatalf("token spellings not normalised: %+v", found)
	}
	if found := FindAsymmetries(hardeningOps(
		op("ｇet", "/users/{id}", "secured"),
		op("PUT", "/users/{id}", "public"),
	)); len(found) != 0 {
		t.Fatalf("fullwidth method treated as GET: %+v", found)
	}
	// Bidi and C1 controls in a hostile path cannot spoof
	// or forge report lines.
	a := Asymmetry{Path: "/users/\u202e{di}\u0085FAKE", ReadMethod: "GET",
		ReadState: "secured", WriteMethod: "PUT", WriteState: "public"}
	if strings.ContainsAny(a.Detail(), "\u202e\u0085") {
		t.Fatalf("detail carries bidi/C1 control: %q", a.Detail())
	}
}

// Output is deterministic under input reordering (including
// secured-vs-global read ties), and a huge inventory of
// distinct writes resolves one-for-one.
func TestWave26DeterminismAndHugeDistinct(t *testing.T) {
	inv := hardeningOps(
		op("GET", "/z/{id}", "global"),
		op("GET", "/z/{id}", "secured"),
		op("PUT", "/z/{id}", "public"),
		op("HEAD", "/a/{id}", "secured"),
		op("DELETE", "/a/{id}", "undeclared"),
		op("PATCH", "/a/{id}", "public"),
	)
	rev := make([]models.OperationSecurity, len(inv))
	for i, o := range inv {
		rev[len(inv)-1-i] = o
	}
	a, b := FindAsymmetries(inv), FindAsymmetries(rev)
	if len(a) != 3 || len(a) != len(b) {
		t.Fatalf("found = %+v vs %+v, want 3 each", a, b)
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("reorder changed output: %+v vs %+v", a, b)
		}
	}
	if a[2].ReadState != "secured" {
		t.Fatalf("secured/global tie not deterministic: %+v", a[2])
	}
	var huge []models.OperationSecurity
	for i := 0; i < 5000; i++ {
		// Distinct literal route words (letters only, so
		// no segment folds as a concrete ID), each with
		// its own secured read.
		name := fmt.Sprintf("/r/item%c%c%c", 'a'+i/676%26, 'a'+i/26%26, 'a'+i%26)
		huge = append(huge, op("GET", name, "secured"), op("PUT", name, "public"))
	}
	if found := FindAsymmetries(huge); len(found) != 5000 {
		t.Fatalf("huge distinct found = %d, want 5000", len(found))
	}
}
