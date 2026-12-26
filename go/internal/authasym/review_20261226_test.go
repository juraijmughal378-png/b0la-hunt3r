package authasym

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-9 review 2026-12-26: secret/ID segment spellings and
// disguised state/path spellings must not leak or hide a gap.
func TestReviewSecretAndIDSegmentsNotPrinted(t *testing.T) {
	for _, seg := range []string{
		"whsec_4f8c2e91a7b34d05", "npm_4f8c2e91a7b34d05",
		"usr_41", "42.json", "doc-9", "-42", "alice@localhost",
	} {
		found := FindAsymmetries([]models.OperationSecurity{
			{Method: "GET", Path: "/api/" + seg + "/{id}", State: "secured"},
			{Method: "PUT", Path: "/api/" + seg + "/{id}", State: "public"},
		})
		if len(found) != 1 {
			t.Fatalf("seg %q: found %+v, want 1 asymmetry", seg, found)
		}
		if strings.Contains(found[0].Path, seg) ||
			strings.Contains(found[0].Detail(), seg) {
			t.Fatalf("seg %q leaked: %q / %q", seg, found[0].Path, found[0].Detail())
		}
	}
	// Positive control: ordinary route words survive.
	found := FindAsymmetries([]models.OperationSecurity{
		{Method: "GET", Path: "/api/password-reset/{id}", State: "secured"},
		{Method: "PUT", Path: "/api/password-reset/{id}", State: "public"},
	})
	if len(found) != 1 || !strings.Contains(found[0].Path, "password-reset") {
		t.Fatalf("positive control: %+v", found)
	}
}

func TestReviewHandBuiltDetailScrubsStates(t *testing.T) {
	a := Asymmetry{
		Path: "/api/users/{id}", ReadMethod: "GET",
		ReadState: "password=hunter2secret", WriteMethod: "PUT",
		WriteState: "whsec_4f8c2e91a7b34d05",
	}
	d := a.Detail()
	if strings.Contains(d, "hunter2secret") || strings.Contains(d, "whsec_") {
		t.Fatalf("Detail leaked state secret: %s", d)
	}
}

func TestReviewDisguisedStateAndPathGroup(t *testing.T) {
	// Combining-mark state spelling still reads secured.
	found := FindAsymmetries([]models.OperationSecurity{
		{Method: "GET", Path: "/api/users/{id}", State: "sec\u0301ured"},
		{Method: "PUT", Path: "/api/users/{id}", State: "public"},
	})
	if len(found) != 1 {
		t.Fatalf("combining state: found %+v, want 1", found)
	}
	// Math-bold path segment is the same resource.
	found = FindAsymmetries([]models.OperationSecurity{
		{Method: "GET", Path: "/api/users/{id}", State: "secured"},
		{Method: "PUT", Path: "/api/𝐮sers/{id}", State: "public"},
	})
	if len(found) != 1 {
		t.Fatalf("math-bold path: found %+v, want 1", found)
	}
}
