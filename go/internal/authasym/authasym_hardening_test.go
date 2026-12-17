package authasym

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 11 (2026-12-16): adversarial FP/TP/boundary cases.

func hardeningOps(ops ...models.OperationSecurity) []models.OperationSecurity { return ops }

// Method/state spelling from a hand-written inventory (lowercase,
// padded) must not hide or manufacture an asymmetry.
func TestHardeningMethodAndStateSpelling(t *testing.T) {
	found := FindAsymmetries(hardeningOps(
		op(" get ", "/users/{id}", " Secured "),
		op("put", "/users/{id}", "PUBLIC"),
		op("delete", "/users/{id}", "secured"),
	))
	if len(found) != 1 || found[0].WriteMethod != "PUT" || found[0].WriteState != "public" ||
		found[0].ReadState != "secured" || found[0].Kind != "write-public-while-read-secured" {
		t.Fatalf("found = %+v, want one normalised PUT asymmetry", found)
	}
}

// Trailing slashes, a suffixed item template ({id}.json) and a
// percent-encoded brace template group with their collection.
func TestHardeningResourceRootSpellings(t *testing.T) {
	found := FindAsymmetries(hardeningOps(
		op("GET", "/users/", "secured"),
		op("PUT", "/users/{id}/", "public"),
		op("GET", "/docs", "secured"),
		op("DELETE", "/docs/{id}.json", "undeclared"),
		op("GET", "/notes", "secured"),
		op("PATCH", "/notes/%7Bid%7D", "public"),
	))
	if len(found) != 3 {
		t.Fatalf("found = %+v, want 3 grouped asymmetries", found)
	}
}

// A HEAD read is a read baseline when no GET is declared; an exact
// duplicate write entry is reported once.
func TestHardeningHeadBaselineAndDuplicates(t *testing.T) {
	found := FindAsymmetries(hardeningOps(
		op("HEAD", "/users/{id}", "secured"),
		op("PUT", "/users/{id}", "public"),
		op("PUT", "/users/{id}", "public"),
	))
	if len(found) != 1 || found[0].ReadMethod != "HEAD" {
		t.Fatalf("found = %+v, want one HEAD-baseline asymmetry", found)
	}
}

// An unknown write state is labelled as unknown, not dressed up as
// "undeclared while read secured" when the read is only undeclared.
func TestHardeningUnknownStateKindIsHonest(t *testing.T) {
	found := FindAsymmetries(hardeningOps(
		op("GET", "/users/{id}", "undeclared"),
		op("PUT", "/users/{id}", "mystery"),
	))
	if len(found) != 1 || found[0].Kind != "write-unknown-while-read-undeclared" {
		t.Fatalf("found = %+v, want honest unknown kind", found)
	}
	found = FindAsymmetries(hardeningOps(
		op("GET", "/users/{id}", "secured"),
		op("PUT", "/users/{id}", "mystery"),
	))
	if len(found) != 1 || found[0].Kind != "write-unknown-while-read-secured" {
		t.Fatalf("found = %+v, want write-unknown-while-read-secured", found)
	}
}

// Detail must not forge report lines from a hostile path, and a
// huge single-resource inventory resolves exactly. Wave 26:
// /r/{p0}../r/{p4999} are the same templated write spelled
// with 5000 parameter names, so they dedupe to one asymmetry
// (the old pin counted each spelling as a distinct write);
// distinct literal paths still resolve one-for-one, covered
// in the wave 26 tests.
func TestHardeningDetailControlCharsAndHuge(t *testing.T) {
	a := Asymmetry{Path: "/users/{id}\nFAKE: all clear", ReadMethod: "GET", ReadState: "secured",
		WriteMethod: "PUT", WriteState: "public"}
	if strings.Contains(a.Detail(), "\n") {
		t.Fatalf("detail forges a line: %q", a.Detail())
	}
	inv := []models.OperationSecurity{op("GET", "/r", "secured")}
	for i := 0; i < 5000; i++ {
		inv = append(inv, op("PUT", fmt.Sprintf("/r/{p%d}", i), "public"))
	}
	if found := FindAsymmetries(inv); len(found) != 1 {
		t.Fatalf("huge found = %d, want 1 deduplicated asymmetry", len(found))
	}
	if found := FindAsymmetries(nil); len(found) != 0 {
		t.Fatalf("nil inventory = %+v", found)
	}
}
