package labplan

import (
	"strings"
	"testing"
)

// Review 2026-12-29 (lane E): privilege/ownership/
// visibility body fields (administrator, author_id,
// created_by, org_id, jwt, _id, visibility/is_public)
// validated clean, and Validate echoed secret-shaped
// placeholder/method/check-name values in problems.
func TestReview20261229SensitiveBodyFields(t *testing.T) {
	for _, field := range []string{
		`"administrator":true`, `"privileged":true`,
		`"author_id":1`, `"created_by":1`, `"org_id":2`,
		`"jwt":"x"`, `"_id":"victim"`, `"id":"victim"`,
		`"visibility":"public"`, `"is_public":true`,
	} {
		r := Recipes()[0]
		r.CreateBodyTemplate = `{"title":"canary {{marker}}",` + field + `}`
		if probs := Validate(r); len(probs) == 0 {
			t.Fatalf("field %s validated clean", field)
		}
	}
	// Positive control: shipped recipes still validate.
	for _, r := range Recipes() {
		if probs := Validate(r); len(probs) != 0 {
			t.Fatalf("shipped recipe %s refused: %v", r.Name, probs)
		}
	}
}

func TestReview20261229ProblemsNeverEchoSecrets(t *testing.T) {
	secret := "sk-live-SECRETVALUE123456"
	r := Recipes()[0]
	r.CreateBodyTemplate = `{"title":"{{marker}} {{` + secret + `}}"}`
	r.WriteChecks[0].Name = secret
	r.WriteChecks[0].Method = secret
	probs := Validate(r)
	if len(probs) == 0 {
		t.Fatal("hostile recipe validated clean")
	}
	for _, p := range probs {
		if strings.Contains(p, secret) || strings.Contains(p, "SECRETVALUE") {
			t.Fatalf("problem echoes secret: %q", p)
		}
	}
}
