package authasym

// Lane Q 2026-12-29: Detail is the printing boundary for
// hand-built asymmetries, but cleanDetail only folded a
// non-path value that was itself token-shaped or a
// name=value/colon pair. A scheme-prefixed credential
// ("Bearer <token>", "Basic <base64>") or a credential
// word followed by its value printed verbatim.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestLaneQ20261229DetailSchemeCredentialRedacted(t *testing.T) {
	secret := "AbC123dEf456GhI789jKl012MnO345pQr678"
	for _, state := range []string{
		"Bearer " + secret,
		"bearer " + secret,
		"Basic dXNlcjpwYXNzd29yZA==",
		"password " + secret,
		"token " + secret,
	} {
		a := Asymmetry{
			Path: "/api/users/{id}", ReadMethod: "GET",
			ReadState: "secured", WriteMethod: "PUT",
			WriteState: state, Kind: "write-unknown-while-read-secured",
		}
		if d := a.Detail(); strings.Contains(d, secret) ||
			strings.Contains(d, "dXNlcjpwYXNzd29yZA==") {
			t.Errorf("Detail leaks credential state %q: %s", state, d)
		}
	}
	// Positive controls: ordinary states/methods and the
	// FindAsymmetries pipeline still print readably.
	a := Asymmetry{
		Path: "/api/users/{id}", ReadMethod: "GET",
		ReadState: "secured", WriteMethod: "PUT",
		WriteState: "public", Kind: "write-public-while-read-secured",
	}
	if d := a.Detail(); !strings.Contains(d, "secured") ||
		!strings.Contains(d, "public") || !strings.Contains(d, "/api/users/{id}") {
		t.Errorf("ordinary Detail mangled: %s", d)
	}
	found := FindAsymmetries([]models.OperationSecurity{
		{Method: "GET", Path: "/api/users", State: "secured"},
		{Method: "PUT", Path: "/api/users/{id}", State: "public"},
	})
	if len(found) != 1 || !strings.Contains(found[0].Detail(), "public") {
		t.Errorf("pipeline asymmetry Detail broken: %+v", found)
	}
}
