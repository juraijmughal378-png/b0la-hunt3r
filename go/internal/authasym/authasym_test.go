package authasym

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func op(method, path, state string) models.OperationSecurity {
	return models.OperationSecurity{Method: method, Path: path, State: state}
}

// TestFindAsymmetriesDolibarrPattern is the CVE-2026-71507 shape:
// the reads on a supplier bank account are secured, the writes are
// undeclared — all four must be flagged. The writes sit on two path
// templates (the collection and one item); they group as one
// resource because the item template is the collection template
// plus a trailing `{rowid}`.
func TestFindAsymmetriesDolibarrPattern(t *testing.T) {
	inventory := []models.OperationSecurity{
		op("GET", "/thirdparties/{id}/bankaccounts", "secured"),
		op("POST", "/thirdparties/{id}/bankaccounts", "undeclared"),
		op("PUT", "/thirdparties/{id}/bankaccounts", "undeclared"),
		op("GET", "/thirdparties/{id}/bankaccounts/{rowid}", "secured"),
		op("PUT", "/thirdparties/{id}/bankaccounts/{rowid}", "undeclared"),
		op("DELETE", "/thirdparties/{id}/bankaccounts/{rowid}", "undeclared"),
	}
	found := FindAsymmetries(inventory)
	if len(found) != 4 {
		t.Fatalf("asymmetries = %d, want 4: %+v", len(found), found)
	}
	want := []struct{ path, method string }{
		{"/thirdparties/{id}/bankaccounts", "PUT"},
		{"/thirdparties/{id}/bankaccounts", "POST"},
		{"/thirdparties/{id}/bankaccounts/{rowid}", "PUT"},
		{"/thirdparties/{id}/bankaccounts/{rowid}", "DELETE"},
	}
	for i, w := range want {
		if found[i].Path != w.path || found[i].WriteMethod != w.method {
			t.Fatalf("asymmetry %d = %s %s, want %s %s", i, found[i].WriteMethod, found[i].Path, w.method, w.path)
		}
	}
	for _, a := range found {
		if a.Kind != "write-undeclared-while-read-secured" {
			t.Fatalf("kind = %q, want write-undeclared-while-read-secured", a.Kind)
		}
		if !strings.Contains(a.Detail(), "could still perform the write") {
			t.Fatalf("detail = %q, want the refused-read sentence", a.Detail())
		}
	}
}

func TestFindAsymmetriesPublicWrite(t *testing.T) {
	inventory := []models.OperationSecurity{
		op("GET", "/api/invoices/{id}", "secured"),
		op("PUT", "/api/invoices/{id}", "public"),
		op("PATCH", "/api/invoices/{id}", "global"),
	}
	found := FindAsymmetries(inventory)
	if len(found) != 1 {
		t.Fatalf("asymmetries = %d, want 1: %+v", len(found), found)
	}
	if found[0].Kind != "write-public-while-read-secured" {
		t.Fatalf("kind = %q, want write-public-while-read-secured", found[0].Kind)
	}
	if found[0].WriteMethod != "PUT" {
		t.Fatalf("write method = %q, want PUT", found[0].WriteMethod)
	}
}

func TestFindAsymmetriesConsistentSpecHasNone(t *testing.T) {
	// The crAPI shape: every operation on a multi-verb path declares
	// the same auth, so there is nothing to flag.
	inventory := []models.OperationSecurity{
		op("GET", "/identity/api/v2/user/videos/{video_id}", "secured"),
		op("PUT", "/identity/api/v2/user/videos/{video_id}", "secured"),
		op("DELETE", "/identity/api/v2/user/videos/{video_id}", "secured"),
		op("GET", "/workshop/api/shop/products", "secured"),
		op("POST", "/workshop/api/shop/products", "secured"),
	}
	if found := FindAsymmetries(inventory); len(found) != 0 {
		t.Fatalf("asymmetries = %+v, want none", found)
	}
}

func TestFindAsymmetriesNoGetMeansNone(t *testing.T) {
	// Without a read to compare against there is no asymmetry to
	// state: a lone write is undeclared, not weaker-than-read.
	inventory := []models.OperationSecurity{
		op("PUT", "/api/things/{id}", "public"),
		op("DELETE", "/api/things/{id}", "public"),
	}
	if found := FindAsymmetries(inventory); len(found) != 0 {
		t.Fatalf("asymmetries = %+v, want none", found)
	}
}

func TestFindAsymmetriesWriteStrongerThanReadIsNotFlagged(t *testing.T) {
	// Public read, secured write is not a hole: the write is
	// guarded more than the read.
	inventory := []models.OperationSecurity{
		op("GET", "/api/posts/{id}", "public"),
		op("PUT", "/api/posts/{id}", "secured"),
	}
	if found := FindAsymmetries(inventory); len(found) != 0 {
		t.Fatalf("asymmetries = %+v, want none", found)
	}
}

func TestFindAsymmetriesUndeclaredReadPublicWrite(t *testing.T) {
	// Undeclared is weaker than secured but stronger than public:
	// a public write under an undeclared read is still a gap.
	inventory := []models.OperationSecurity{
		op("GET", "/api/notes/{id}", "undeclared"),
		op("DELETE", "/api/notes/{id}", "public"),
	}
	found := FindAsymmetries(inventory)
	if len(found) != 1 || found[0].Kind != "write-public-while-read-undeclared" {
		t.Fatalf("asymmetries = %+v, want one write-public-while-read-undeclared", found)
	}
}

func TestFindAsymmetriesSortedByPath(t *testing.T) {
	inventory := []models.OperationSecurity{
		op("GET", "/z/{id}", "secured"),
		op("PUT", "/z/{id}", "public"),
		op("GET", "/a/{id}", "secured"),
		op("PUT", "/a/{id}", "public"),
	}
	found := FindAsymmetries(inventory)
	if len(found) != 2 || found[0].Path != "/a/{id}" || found[1].Path != "/z/{id}" {
		t.Fatalf("asymmetries = %+v, want /a/{id} then /z/{id}", found)
	}
}
