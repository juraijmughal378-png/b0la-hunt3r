package relguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave9BQForeignLinkAndJWT(t *testing.T) {
	link := `<link rel="modulepreload" href="http://cdn.example.test/x.js">`
	for _, body := range []string{
		"<svg>" + link + "</svg>",
		"<math>" + link + "</math>",
		"<svg><![CDATA[" + link + "]]></svg>",
		// Duplicate attributes: first (safe) wins.
		`<link rel="stylesheet" rel="modulepreload" href="http://cdn.example.test/x.js">`,
	} {
		if e := Analyze([]models.Exchange{
			page("https://app.example.test/app", body)}); len(e) != 0 {
			t.Fatalf("inert %q => %+v", body, e)
		}
	}
	for _, body := range []string{
		link,
		"<svg><foreignObject>" + link + "</foreignObject></svg>",
		"<svg><p>" + link,
		`<link rel="modulepreload" rel="stylesheet" href="http://cdn.example.test/x.js">`,
	} {
		e := Analyze([]models.Exchange{
			page("https://app.example.test/app", body)})
		if len(e) != 1 || !e[0].Loud {
			t.Fatalf("live %q => %+v", body, e)
		}
	}
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"
	ex := page("https://app.example.test/app", link)
	ex.IdentityLabel = jwt
	e := Analyze([]models.Exchange{ex})
	if len(e) != 1 || strings.Contains(e[0].Detail(), jwt) ||
		strings.Contains(strings.Join(e[0].Identities, ","), jwt) {
		t.Fatalf("jwt identity leaked: %+v %s", e, e[0].Detail())
	}
}
