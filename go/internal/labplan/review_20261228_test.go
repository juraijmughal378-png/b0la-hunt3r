package labplan

import (
	"strings"
	"testing"
)

// Review 2026-12-28 (wave F): credential/privilege
// spellings and matrix carriers a read-only audit
// verified validated clean before the fix.

func reviewRecipe(t *testing.T) Recipe {
	t.Helper()
	recipes := Recipes()
	if len(recipes) == 0 {
		t.Fatal("no shipped recipes")
	}
	r := recipes[0]
	// Deep-copy the write checks: Recipes shares slices.
	r.WriteChecks = append([]WriteCheck(nil), r.WriteChecks...)
	if problems := Validate(r); len(problems) != 0 {
		t.Fatalf("shipped recipe does not validate clean: %v", problems)
	}
	return r
}

func TestReview20261228CredentialBodySpellings(t *testing.T) {
	for _, field := range []string{
		`"Authorization":"Bearer sekrit"`,
		`"passphrase":"sekrit"`,
		`"passWord":"sekrit"`,
		`"sessionid":"sekrit"`,
		`"owner_id":1`,
		`"is_staff":true`,
		`"access_level":999`,
		`"groups":["admin"]`,
	} {
		r := reviewRecipe(t)
		r.CreateBodyTemplate = `{"title":"{{marker}}",` + field + `}`
		if len(Validate(r)) == 0 {
			t.Errorf("create body field %s accepted clean", field)
		}
	}

	// Positive control: an ordinary canary body.
	r := reviewRecipe(t)
	r.CreateBodyTemplate = `{"title":"{{marker}}","body":"hello","page_count":3}`
	if problems := Validate(r); len(problems) != 0 {
		t.Fatalf("ordinary canary body flagged: %v", problems)
	}
}

// A matrix parameter rides every rendered leg exactly
// like a query credential; parseTemplateURL refused
// query/fragment/userinfo but never inspected matrix
// parameters (planlint already refuses this shape).
func TestReview20261228MatrixCredentialRefused(t *testing.T) {
	r := reviewRecipe(t)
	mutate := func(u string) string {
		return strings.Replace(u, "/posts", "/posts;session=sekritvalue", 1)
	}
	r.CreateURLTemplate = mutate(r.CreateURLTemplate)
	r.ReadURLTemplate = mutate(r.ReadURLTemplate)
	for i := range r.WriteChecks {
		r.WriteChecks[i].URLTemplate = mutate(r.WriteChecks[i].URLTemplate)
	}
	if !strings.Contains(r.CreateURLTemplate, ";session=") {
		t.Fatalf("test setup: create template %q has no /posts to mutate", r.CreateURLTemplate)
	}
	problems := Validate(r)
	found := false
	for _, p := range problems {
		if strings.Contains(p, "matrix") {
			found = true
		}
	}
	if !found {
		t.Fatalf("matrix credential in URL templates not refused as matrix: %v", problems)
	}
}
