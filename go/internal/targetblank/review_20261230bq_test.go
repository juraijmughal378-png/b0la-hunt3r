package targetblank

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave9BQInertAnchorsAndJWT(t *testing.T) {
	a := `<a href="https://evil.example.test/" target="_blank">x</a>`
	for _, body := range []string{
		"<math>" + a + "</math>",
		"<select>" + a + "</select>",
		"<frameset>" + a + "</frameset>",
		"<frameset></frameset>" + a,
		`<svg><base target="_blank" href="https://evil.example.test/"></svg><a href="/x">x</a>`,
		// Duplicate attributes: first (safe) wins.
		`<a href="https://evil.example.test/" target="_self" target="_blank">x</a>`,
	} {
		if e := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)}); len(e) != 0 {
			t.Fatalf("inert %q => %+v", body, e)
		}
	}
	for _, body := range []string{
		a,
		"<svg>" + a + "</svg>", // SVG <a> is a real link
		"<svg><foreignObject>" + a + "</foreignObject></svg>",
		`<a href="https://evil.example.test/" target="_blank" target="_self">x</a>`,
	} {
		e := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)})
		if len(e) != 1 || !e[0].Loud {
			t.Fatalf("live %q => %+v", body, e)
		}
	}
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"
	ex := page("https://app.example.test/home", a)
	ex.IdentityLabel = jwt
	e := Analyze([]models.Exchange{ex})
	if len(e) != 1 || strings.Contains(e[0].Detail(), jwt) ||
		strings.Contains(strings.Join(e[0].Identities, ","), jwt) {
		t.Fatalf("jwt identity leaked: %+v %s", e, e[0].Detail())
	}
}
