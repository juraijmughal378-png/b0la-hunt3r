package authasym

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func op10(method, path, state string) models.OperationSecurity {
	return models.OperationSecurity{Method: method, Path: path, State: state}
}

// Wave10: non-brace parameter spellings grouped as separate
// resources, so a guarded collection read beside an
// unguarded item write was missed.
func TestWave10AltParamStylesGroup(t *testing.T) {
	for _, item := range []string{
		"/users/:id", "/users/:id.json", "/users/[id]",
		"/users/[...slug]", "/users/[[...slug]]",
		"/users/<id>", "/users/<int:id>", "/users/*path",
		"/users/**", "/users/*",
	} {
		got := FindAsymmetries([]models.OperationSecurity{
			op10("GET", "/users", "secured"),
			op10("PUT", item, "public"),
		})
		if len(got) != 1 || got[0].WriteMethod != "PUT" {
			t.Errorf("%s: got %+v, want one PUT asymmetry", item, got)
		}
	}
	// Literal colon segments stay literal resources.
	if got := FindAsymmetries([]models.OperationSecurity{
		op10("GET", "/urn", "secured"),
		op10("PUT", "/urn:user:1", "public"),
	}); len(got) != 0 {
		t.Errorf("literal colon segment grouped: %+v", got)
	}
	// Same write in brace and colon spelling dedupes once.
	got := FindAsymmetries([]models.OperationSecurity{
		op10("GET", "/users/{id}", "secured"),
		op10("PUT", "/users/{userId}", "public"),
		op10("PUT", "/users/:id", "public"),
		op10("PUT", "/users/[id]", "public"),
	})
	if len(got) != 1 {
		t.Errorf("alt-spelling dedup: got %+v, want 1", got)
	}
	// Token-shaped alt-param name never reported verbatim.
	got = FindAsymmetries([]models.OperationSecurity{
		op10("GET", "/users", "secured"),
		op10("PUT", "/users/:"+"sk_"+"live_51H7exampleSECRETvalue123456", "public"),
	})
	if len(got) != 1 || strings.Contains(got[0].Path, "SECRET") {
		t.Errorf("colon secret leaked/missed: %+v", got)
	}
}

// Wave10: encoded slash and fullwidth spellings are the
// same route; encoded dot segments collapse.
func TestWave10EncodedSlashAndFullwidth(t *testing.T) {
	for _, pair := range [][2]string{
		{"/api%2Fusers", "/api/users"},
		{"/api%2fusers/{id}", "/api/users"},
		{"/ｕｓｅｒｓ", "/users"},
		{"/users／{id}", "/users"},
		{"/api/%2e%2e%2fusers", "/users"},
	} {
		got := FindAsymmetries([]models.OperationSecurity{
			op10("GET", pair[0], "secured"),
			op10("DELETE", pair[1], "public"),
		})
		if len(got) != 1 {
			t.Errorf("%q vs %q: got %+v, want 1", pair[0], pair[1], got)
		}
	}
}

// Wave10: an unrecognised-state GET must not hide a
// secured HEAD baseline; a known-state GET still wins.
func TestWave10HeadBaselineUnknownGet(t *testing.T) {
	got := FindAsymmetries([]models.OperationSecurity{
		op10("GET", "/users", "weird"),
		op10("HEAD", "/users", "secured"),
		op10("PUT", "/users", "public"),
	})
	if len(got) != 1 || got[0].ReadMethod != "HEAD" {
		t.Errorf("unknown GET hid HEAD: %+v", got)
	}
	if got := FindAsymmetries([]models.OperationSecurity{
		op10("GET", "/users", "public"),
		op10("HEAD", "/users", "secured"),
		op10("PUT", "/users", "undeclared"),
	}); len(got) != 0 {
		t.Errorf("public GET must still win over HEAD: %+v", got)
	}
}
