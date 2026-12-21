package shadow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 39 reviewer second pass: fullwidth/confusable
// spellings of secret and ID shapes fold like the ASCII
// shapes they imitate, and bearer/basic/authorization
// colon pairs are credentials, not route structure.
// Route-word lookalikes stay printed.

func TestWave39LookalikeSecretAndIDShapesFold(t *testing.T) {
	cases := map[string]string{
		"https://h/x/ｓｋ-abc123":            "/x/{redacted}",
		"https://h/x/ｇｈｐ_abc123xyz":        "/x/{redacted}",
		"https://h/x/１２３-４５-６７８９":          "/x/{id}",
		"https://h/x/１２３４５６":               "/x/{id}",
		"https://h/x/bearer:abc123":        "/x/{redacted}",
		"https://h/x/basic:abc123":         "/x/{redacted}",
		"https://h/x/authorization:abc123": "/x/{redacted}",
		"https://h/x/ｂｅａｒｅｒ:abc123":        "/x/{redacted}",
		// Lookalikes stay route structure.
		"https://h/x/v2":          "/x/v2",
		"https://h/x/1.2.3":       "/x/1.2.3",
		"https://h/x/１.２.３":       "/x/１.２.３",
		"https://h/x/report.json": "/x/report.json",
		"https://h/x/en:us":       "/x/en:us",
		"https://h/x/admin:panel": "/x/admin:panel",
	}
	for u, want := range cases {
		if got, _ := pathTemplate(u); got != want {
			t.Errorf("pathTemplate(%q) = %q, want %q", u, got, want)
		}
	}
	// The secret never reaches a rendered report either.
	rep := Analyze(nil, []models.Exchange{
		{Method: "GET", URL: "https://h/x/ｓｋ-abc123", Status: 200, IdentityLabel: "alice"},
		{Method: "GET", URL: "https://h/x/bearer:abc123", Status: 200, IdentityLabel: "alice"},
	})
	for _, route := range rep.Shadow {
		if strings.Contains(route.Template, "abc123") ||
			strings.Contains(route.Detail(), "abc123") {
			t.Errorf("secret leak: %+v detail %q", route, route.Detail())
		}
	}
	// Distinct credential values merge under the one
	// redacted template, as other redacted segments do.
	if len(rep.Shadow) != 1 || rep.Shadow[0].Hits != 2 {
		t.Errorf("shadow routes = %+v, want 1 merged redacted route, 2 hits", rep.Shadow)
	}
}
