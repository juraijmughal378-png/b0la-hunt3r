package authasym

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave38 (reviewer second pass): a "://" later in the path
// truncated the route to its tail and manufactured an
// asymmetry against an unrelated resource.
func TestWave38MidPathAuthorityNotStripped(t *testing.T) {
	if got := FindAsymmetries([]models.OperationSecurity{
		op10("GET", "/users", "secured"),
		op10("PUT", "/api/https://internal/users", "public"),
	}); len(got) != 0 {
		t.Errorf("mid-path authority manufactured asymmetry: %+v", got)
	}
	// The same route on both sides still compares.
	got := FindAsymmetries([]models.OperationSecurity{
		op10("GET", "/api/https://internal/users", "secured"),
		op10("PUT", "/api/https://internal/users", "public"),
	})
	if len(got) != 1 {
		t.Errorf("same mid-path route missed: %+v", got)
	}
	// A leading absolute URL still strips scheme+authority.
	got = FindAsymmetries([]models.OperationSecurity{
		op10("GET", "https://api.example.com/users", "secured"),
		op10("PUT", "/users", "public"),
	})
	if len(got) != 1 {
		t.Errorf("absolute URL read missed: %+v", got)
	}
}

// Wave38: encoded parameter delimiters, prefix-glued
// parameters and Express regex constraints are the same
// resource as the guarded collection read.
func TestWave38ParamSpellingsGroup(t *testing.T) {
	for _, item := range []string{
		"/users/%3Aid", "/users/%5Bid%5D", "/users/%3Cid%3E",
		"/users/user-:id", "/users/user_[id]", "/users/file-<id>",
		`/users/:id(\d+)`, `/users/:id([0-9]+).json`,
	} {
		got := FindAsymmetries([]models.OperationSecurity{
			op10("GET", "/users", "secured"),
			op10("PUT", item, "public"),
		})
		if len(got) != 1 || got[0].WriteMethod != "PUT" {
			t.Errorf("%s: got %+v, want one PUT asymmetry", item, got)
		}
	}
	// Literal colon segments stay literal (wave10/26 pin).
	for _, lit := range []string{"/v1:beta", "/urn:user:1"} {
		if got := FindAsymmetries([]models.OperationSecurity{
			op10("GET", "/", "secured"),
			op10("PUT", lit, "public"),
		}); len(got) != 0 {
			t.Errorf("literal %s grouped as parameter: %+v", lit, got)
		}
	}
	// Prefix-glued spellings dedupe with the brace spelling
	// mid-path, where the prefix is part of the route.
	got := FindAsymmetries([]models.OperationSecurity{
		op10("GET", "/files/file-{id}/meta", "secured"),
		op10("PUT", "/files/file-:id/meta", "public"),
		op10("PUT", "/files/file-{name}/meta", "public"),
	})
	if len(got) != 1 {
		t.Errorf("prefix-glued dedup: got %+v, want 1", got)
	}
	// A token-shaped prefix or regex literal never rides
	// through verbatim.
	got = FindAsymmetries([]models.OperationSecurity{
		op10("GET", "/users", "secured"),
		op10("PUT", "/users/"+"sk_"+"live_51H7exampleSECRETvalue123456-:id", "public"),
	})
	if len(got) != 1 || strings.Contains(got[0].Path, "SECRET") {
		t.Errorf("token prefix leaked/missed: %+v", got)
	}
}

// Wave38: percent-encoded UTF-8 is the same route as the
// literal spelling; an encoded bidi override is dropped.
func TestWave38PercentUTF8Grouping(t *testing.T) {
	got := FindAsymmetries([]models.OperationSecurity{
		op10("GET", "/caf%C3%A9", "secured"),
		op10("PUT", "/café", "public"),
	})
	if len(got) != 1 {
		t.Errorf("pct-utf8 vs literal missed: %+v", got)
	}
	got = FindAsymmetries([]models.OperationSecurity{
		op10("GET", "/users", "secured"),
		op10("PUT", "/users%E2%80%AE", "public"),
	})
	if len(got) != 1 || strings.Contains(got[0].Path, "\u202e") {
		t.Errorf("encoded bidi rode through/missed: %+v", got)
	}
	// Overlong UTF-8 stays encoded, never a separator.
	if got := FindAsymmetries([]models.OperationSecurity{
		op10("GET", "/api/users", "secured"),
		op10("PUT", "/api%C0%AFusers", "public"),
	}); len(got) != 0 {
		t.Errorf("overlong slash grouped: %+v", got)
	}
}
