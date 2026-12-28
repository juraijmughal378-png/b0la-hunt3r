package errorleak

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-AK second pass (2026-12-28): encoding depth/glue,
// bare database and connection shapes, Windows/POSIX path
// shapes outside the first-pass roots, and PII/auth-scheme
// template segments. Fake values assembled from parts only.

func TestReview20261228bEncodingDepthAndGlue(t *testing.T) {
	plain := "Traceback (most recent call last):"
	enc1 := strings.NewReplacer(" ", "%20", "(", "%28", ")", "%29", ":", "%3A").Replace(plain)
	enc3 := strings.ReplaceAll(strings.ReplaceAll(enc1, "%", "%25"), "%", "%25")
	b64 := base64.StdEncoding.EncodeToString([]byte(plain))
	hexPairs := []string{}
	raw := hex.EncodeToString([]byte(plain))
	for i := 0; i+2 <= len(raw); i += 2 {
		hexPairs = append(hexPairs, raw[i:i+2])
	}
	bodies := []string{
		enc3, // triple percent-encoded
		"blob " + base64.StdEncoding.EncodeToString([]byte(b64)), // double base64
		"error-" + b64,                        // glued prefix defeats token decode
		"data=" + b64,                         // glued key= defeats token decode
		"dump " + strings.Join(hexPairs, " "), // spaced hex pairs
		"dump " + strings.Join(hexPairs, ":"),
	}
	for _, body := range bodies {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/api/x", 500, body),
		}))
		if e.Categories[CategoryStackTrace] != 1 {
			t.Fatalf("encoded body evaded stack_trace: %q %+v", body, e)
		}
	}
	benign := base64.StdEncoding.EncodeToString([]byte("something went wrong, try again"))
	for _, body := range []string{
		"error-" + benign,
		"data=" + benign,
		"blob " + base64.StdEncoding.EncodeToString([]byte(benign)),
		"dump " + strings.Join(hexPairs[:8], " "),
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/api/x", 500, body),
		}))
		if e.Verdict != VerdictGeneric {
			t.Fatalf("benign encoded body fabricated leak: %q %+v", body, e)
		}
	}
}

func TestReview20261228bBareDatabaseAndConnectionShapes(t *testing.T) {
	cases := []struct{ body, category string }{
		{"Error: no such table: users", CategorySQLError},
		{"no such column: users.email", CategorySQLError},
		{"Invalid object name 'dbo.Users'.", CategorySQLError},
		{"org.postgresql.util.PSQLException: ERROR: duplicate key", CategorySQLError},
		{"getaddrinfo ENOTFOUND db.internal", CategoryInternalHost},
		{"Error: connect ETIMEDOUT 10.0.3.14:5432", CategoryInternalHost},
		{`failed to open D:\sites\app\web.config`, CategoryFilePath},
		{"include failed: /usr/share/nginx/html/index.php", CategoryFilePath},
		{"File \"/Users/deploy/app/main.py\", line 9", CategoryFilePath},
	}
	for _, c := range cases {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/api/x", 500, c.body),
		}))
		if e.Categories[c.category] != 1 {
			t.Fatalf("body %q evaded %s: %+v", c.body, c.category, e)
		}
	}
	for _, body := range []string{
		"no such table at this restaurant, sorry",
		"getaddrinfo ENOTFOUND example.com",
		"connect ETIMEDOUT 8.8.8.8:53",
		"see /usr/share/doc/readme for details",
		"invalid object name in your essay draft",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/api/x", 500, body),
		}))
		if e.Verdict != VerdictGeneric {
			t.Fatalf("near miss fabricated leak: %q %+v", body, e)
		}
	}
}

func TestReview20261228bTemplatePIIAndAuthScheme(t *testing.T) {
	phoneSpaced := strings.Join([]string{"+92", "300", "1234567"}, " ")
	cardUnderscored := strings.Join([]string{"4111", "1111", "1111", "1111"}, "_")
	cred := strings.Join([]string{"hun", "ter", "2", "secret"}, "")
	segs := []string{
		strings.ReplaceAll(phoneSpaced, " ", "%20"),
		cardUnderscored,
		"Bearer%20" + cred,
		"Basic%20" + cred,
	}
	leaks := []string{phoneSpaced, cardUnderscored, cred}
	for _, seg := range segs {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/users/"+seg, 500, "boom"),
		}))
		for _, leak := range leaks {
			if strings.Contains(e.Template, leak) || strings.Contains(e.Detail(), leak) {
				t.Fatalf("template/detail echoed %q via %s: %s %q", leak, seg, e.Template, e.Detail())
			}
		}
		hand := Entry{Template: "/users/" + strings.ReplaceAll(seg, "%20", " "),
			Verdict: VerdictGeneric, ErrorHits: 1}
		for _, leak := range leaks {
			if strings.Contains(hand.Detail(), leak) {
				t.Fatalf("hand-built detail echoed %q via %s: %q", leak, seg, hand.Detail())
			}
		}
	}
	// Positive control: ordinary route words survive.
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/bearer-tokens-guide", 500, "boom"),
	}))
	if e.Template != "/bearer-tokens-guide" {
		t.Fatalf("route word folded: %s", e.Template)
	}
}
