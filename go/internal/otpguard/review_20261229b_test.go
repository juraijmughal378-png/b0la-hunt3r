package otpguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane AC second pass: an XML code
// value spelled with character references (&#55;,
// &#x37;) or wrapped in CDATA is the same short code
// to the XML parser that accepts it, but inventoried
// as nothing. Code values are assembled at runtime
// and never echo.
func TestReview20261229bXMLCodeEncoding(t *testing.T) {
	code := strings.Repeat("7", 4)
	cases := map[string]string{
		"decimal refs": `<req><otp>&#55;&#55;&#55;&#55;</otp></req>`,
		"hex refs":     `<req><otp>&#x37;&#x37;&#x37;&#x37;</otp></req>`,
		"cdata":        `<req><otp><![CDATA[` + code + `]]></otp></req>`,
		// Positive control: plain XML code still fires.
		"plain": `<req><otp>` + code + `</otp></req>`,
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
	// A reference-spelled non-digit value is not a code.
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 200,
		URL:         "https://app.example.test/account",
		RequestBody: `<req><otp>&#97;&#97;&#97;&#97;</otp></req>`,
	}})
	if len(entries) != 0 {
		t.Errorf("non-digit refs flagged: %+v", entries)
	}
}
