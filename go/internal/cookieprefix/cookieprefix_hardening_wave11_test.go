package cookieprefix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 11 (extra): an unparseable plaintext-http authority
// is not a trustworthy origin, and matrix-parameter dot
// segments resolve as a browser resolves them.
func TestWave11UnparseableHTTPTransport(t *testing.T) {
	hostOK := models.CookieFlags{Prefix: "host", Secure: true,
		PathPresent: true, PathRoot: true}
	// Encoded tab/space/slash glued into the host makes
	// Go's parser reject the URL; the cookie was still
	// emitted over plaintext http to a non-loopback
	// authority, so the transport shape must not vanish.
	for _, raw := range []string{
		"http://localhost%09.evil.example/",
		"http://localhost%20.evil.example/",
		"http://localhost%2fevil.example/",
		"http://app.example.test:badport/",
	} {
		entries := Analyze([]models.Exchange{exchange("GET", raw, 200, hostOK)})
		if len(entries) != 1 || entries[0].Verdict != VerdictHostViolation ||
			!strings.Contains(strings.Join(entries[0].Shapes, ","),
				"insecure-transport") {
			t.Fatalf("url %q entries = %+v, want insecure-transport violation",
				raw, entries)
		}
	}
	// Plainly-loopback or hostless unparseable forms and
	// https invent no transport shape.
	for _, raw := range []string{
		"http://localhost:badport/",
		"http://127.0.0.1:badport/",
		"http:///path",
		"https://app.example.test:badport/",
	} {
		entries := Analyze([]models.Exchange{exchange("GET", raw, 200, hostOK)})
		if len(entries) != 1 || entries[0].Verdict != VerdictHostOK {
			t.Fatalf("url %q entries = %+v, want host-ok", raw, entries)
		}
	}
}

func TestWave11MatrixDotSegmentTemplate(t *testing.T) {
	hostOK := models.CookieFlags{Prefix: "host", Secure: true,
		PathPresent: true, PathRoot: true}
	entries := Analyze([]models.Exchange{
		exchange("GET", "https://app.example.test/login", 200, hostOK),
		exchange("GET", "https://app.example.test/api/..;/login", 200, hostOK),
		exchange("GET", "https://app.example.test/api/.;/login", 200, hostOK),
		exchange("GET", "https://app.example.test/api/x/..;jsessionid=abc/login", 200, hostOK),
	})
	templates := map[string]int{}
	for _, e := range entries {
		templates[e.Template] += e.Hits
		if strings.Contains(e.Template, "..") ||
			strings.Contains(e.Template, "jsessionid") {
			t.Fatalf("template not resolved/scrubbed: %q", e.Template)
		}
	}
	if templates["/login"] != 2 || templates["/api/login"] != 2 {
		t.Fatalf("matrix dot-segment spellings split: %v", templates)
	}
}
