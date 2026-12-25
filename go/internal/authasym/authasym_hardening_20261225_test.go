package authasym

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave5 Lane Z (2026-12-25): an AKIA/ASIA/AIza key ID or a
// plain sk- key as a path segment printed verbatim in
// Asymmetry.Path and Detail; shadow already folds these.
func TestWave5ZSecretSegmentNotPrinted(t *testing.T) {
	secrets := []string{
		"AKIA" + "IOSFODNN7EXAMPLE",
		"ASIA" + "IOSFODNN7EXAMPLE",
		"AIza" + "SyD1234567890abcdefghij",
		"sk-" + "abcdefghijklmnopqrstuvwx",
		"sk_live_" + "51H7exampleSecretValue",
	}
	for _, secret := range secrets {
		got := FindAsymmetries([]models.OperationSecurity{
			{Method: "GET", Path: "/api/" + secret + "/{id}", State: "secured"},
			{Method: "DELETE", Path: "/api/" + secret + "/{id}", State: "public"},
		})
		if len(got) != 1 {
			t.Fatalf("secret segment: got %+v, want one asymmetry", got)
		}
		if strings.Contains(got[0].Path, secret) ||
			strings.Contains(got[0].Detail(), secret) {
			t.Fatalf("secret leaked: path=%q detail=%q", got[0].Path, got[0].Detail())
		}
		hand := Asymmetry{Path: "/api/" + secret + "/x", ReadMethod: "GET",
			ReadState: "secured", WriteMethod: "DELETE", WriteState: "public"}
		if strings.Contains(hand.Detail(), secret) {
			t.Fatalf("hand-built Detail leaked: %q", hand.Detail())
		}
	}
	// Route words that merely resemble a prefix stay.
	got := FindAsymmetries([]models.OperationSecurity{
		{Method: "GET", Path: "/api/asia-pacific/{id}", State: "secured"},
		{Method: "DELETE", Path: "/api/asia-pacific/{id}", State: "public"},
	})
	if len(got) != 1 || got[0].Path != "/api/asia-pacific/{id}" {
		t.Fatalf("asia-pacific route folded: %+v", got)
	}
}
