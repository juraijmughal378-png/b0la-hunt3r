package trusttypesguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass: a misnested </template> pops
// everything opened inside the template (an <svg> or
// <math> spelled there included), so a head meta after
// it is delivered again; counter-based nesting left the
// foreign context open and swallowed the meta.
func TestReview20261229cTemplateForeignMisnest(t *testing.T) {
	meta := `<meta http-equiv="Content-Security-Policy" content="trusted-types *">`
	ct := []models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/html"}}
	for _, body := range []string{
		`<html><head><template><svg></template>` + meta + `</head></html>`,
		`<html><head><template><math></template>` + meta + `</head></html>`,
		`<html><head>` + meta + `</head></html>`,
	} {
		ex := page("https://app.example.test/home", body)
		ex.ResponseHeaders = ct
		entries := Analyze([]models.Exchange{ex})
		if e, ok := verdicts(entries)[VerdictWildcardPolicy]; !ok || !e.Loud {
			t.Errorf("live meta %q: %+v", body, entries)
		}
	}
	for _, body := range []string{
		`<html><head><template>` + meta + `</template></head></html>`,
		`<html><head><svg>` + meta + `</svg></head></html>`,
	} {
		ex := page("https://app.example.test/home", body)
		ex.ResponseHeaders = ct
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 || entries[0].Verdict != VerdictAbsentOnHTML {
			t.Errorf("inert meta %q: %+v", body, entries)
		}
	}
}
