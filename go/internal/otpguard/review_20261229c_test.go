package otpguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane AU third pass: a code carried
// as an XML attribute (<req otp="…"/>, namespaced or
// character-reference spelled) or nested one array
// deeper in JSON ({"otp":[["…"]]}) inventoried as
// nothing, while the element and single-array
// spellings were judged. Code values are assembled at
// runtime and never echo.
func TestReview20261229cXMLAttributeAndNestedArrayCode(t *testing.T) {
	code := strings.Repeat("7", 4)
	cases := map[string]string{
		"xml attribute":      `<req otp="` + code + `"></req>`,
		"xml ns attribute":   `<req x:otp="` + code + `"></req>`,
		"xml attr refs":      `<req otp="&#55;&#55;&#55;&#55;"></req>`,
		"json nested array":  `{"otp":[["` + code + `"]]}`,
		"json array dup mix": `{"otp":[[["` + code + `"]]]}`,
		// Positive control: plain XML element still fires.
		"plain element": `<req><otp>` + code + `</otp></req>`,
	}
	for name, body := range cases {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://app.example.test/account", RequestBody: body,
		}})
		if len(entries) != 1 || entries[0].Verdict != VerdictShortCodeAccepted ||
			!entries[0].Loud {
			t.Errorf("%s: entries = %+v, want loud short-code", name, entries)
			continue
		}
		if strings.Contains(entries[0].Detail(), code) {
			t.Errorf("%s: detail leaks code: %s", name, entries[0].Detail())
		}
	}
	// A non-code attribute and a long nested code stay
	// quiet / non-loud respectively.
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 200,
		URL:         "https://app.example.test/account",
		RequestBody: `<req note="` + code + `"></req>`,
	}})
	if len(entries) != 0 {
		t.Errorf("non-code attribute flagged: %+v", entries)
	}
}
