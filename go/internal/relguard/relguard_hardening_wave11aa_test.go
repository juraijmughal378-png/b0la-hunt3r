package relguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 11 AA: noscript fallback links are inert
// with scripting enabled, extra-slash protocol-relative
// spellings name their host, IPv6 loopback/origin
// spellings fold, abrupt/bogus comments follow the HTML
// tokenizer, and ports browsers reject load nothing.

func wave11aaEx(page, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: page, Status: 200, ResponseBody: body}
}

const wave11aaLoudLink = `<link rel="preload" as="script" href="http://evil.example/x.js">`

func TestWave11AANoscriptAndCommentShapes(t *testing.T) {
	page := "https://app.example.test/"
	for name, body := range map[string]string{
		"noscript":      `<noscript>` + wave11aaLoudLink + `</noscript>`,
		"bogus comment": `<? ` + wave11aaLoudLink + ` ?>`,
		"cdata":         `<![CDATA[ ` + wave11aaLoudLink + ` ]]>`,
	} {
		if out := Analyze([]models.Exchange{wave11aaEx(page, body)}); len(out) != 0 {
			t.Errorf("%s: inert link flagged: %+v", name, out)
		}
	}
	for name, body := range map[string]string{
		"after noscript":  `<noscript><link rel="stylesheet" href="/x.css"></noscript>` + wave11aaLoudLink,
		"abrupt comment":  `<!-->` + wave11aaLoudLink,
		"abrupt comment2": `<!--->` + wave11aaLoudLink,
		"bang comment":    `<!-- note --!>` + wave11aaLoudLink,
		"stray lt text":   `<p>1 < 2</p> x < y ` + wave11aaLoudLink,
	} {
		out := Analyze([]models.Exchange{wave11aaEx(page, body)})
		if len(out) != 1 || !out[0].Loud {
			t.Errorf("%s: real link missed: %+v", name, out)
		}
	}
}

func TestWave11AAExtraSlashProtocolRelative(t *testing.T) {
	for _, href := range []string{
		"///evil.example/x.js", "////evil.example/x.js",
		`/\/evil.example/x.js`, "//%65vil.example/x.js",
	} {
		// Protocol-relative inherits https, so judge it
		// as a cross-origin preload; from an http page
		// the same spelling is plaintext code.
		out := Analyze([]models.Exchange{wave11aaEx(
			"http://app.example.test/",
			`<link rel="preload" as="script" href="`+href+`">`)})
		if len(out) != 1 || !out[0].Loud {
			t.Errorf("href %q: %+v, want loud", href, out)
		}
	}
}

func TestWave11AAIPv6LoopbackAndOriginFolding(t *testing.T) {
	for _, href := range []string{
		"http://[::ffff:7f00:1]/x.js",
		"http://[::ffff:127.0.0.1]/x.js",
		"http://[0:0:0:0:0:0:0:1]/x.js",
	} {
		out := Analyze([]models.Exchange{wave11aaEx(
			"https://app.example.test/",
			`<link rel="preload" as="script" href="`+href+`">`)})
		for _, e := range out {
			if e.Loud {
				t.Errorf("loopback %q loud: %+v", href, e)
			}
		}
	}
	// A mapped non-loopback address is still loud.
	out := Analyze([]models.Exchange{wave11aaEx(
		"https://app.example.test/",
		`<link rel="preload" as="script" href="http://[::ffff:808:808]/x.js">`)})
	if len(out) != 1 || !out[0].Loud {
		t.Fatalf("mapped public address not loud: %+v", out)
	}
	// Expanded IPv6 spelling of the page origin is
	// same-origin: no hint inventory.
	out = Analyze([]models.Exchange{wave11aaEx(
		"https://[::1]/app",
		`<link rel="preconnect" href="https://[0:0:0:0:0:0:0:1]">`)})
	if len(out) != 0 {
		t.Fatalf("expanded same-origin hint inventoried: %+v", out)
	}
	// Mapped IPv6 stays a distinct origin from plain IPv4.
	out = Analyze([]models.Exchange{wave11aaEx(
		"https://127.0.0.1/app",
		`<link rel="preconnect" href="https://[::ffff:127.0.0.1]">`)})
	if len(out) != 1 || out[0].Verdict != VerdictResourceHintCrossOrigin {
		t.Fatalf("mapped origin folded into IPv4: %+v", out)
	}
}

func TestWave11AABadPortAndPercentPageTemplate(t *testing.T) {
	out := Analyze([]models.Exchange{wave11aaEx(
		"https://app.example.test/",
		`<link rel="preload" as="script" href="http://evil.example:99999/x.js">`)})
	if len(out) != 0 {
		t.Fatalf("browser-rejected port flagged: %+v", out)
	}
	out = Analyze([]models.Exchange{wave11aaEx(
		"https://app.example.test/",
		`<link rel="preload" as="script" href="http://evil.example:65535/x.js">`)})
	if len(out) != 1 || !out[0].Loud {
		t.Fatalf("max valid port missed: %+v", out)
	}
	out = Analyze([]models.Exchange{wave11aaEx(
		"https://%61pp.example.test/users/42/app",
		`<link rel="preconnect" href="https://cdn.example.test">`)})
	if len(out) != 1 || out[0].Template != "/users/{id}/app" {
		t.Fatalf("percent-host page template: %+v", out)
	}
	if strings.Contains(out[0].Detail(), "cdn.example") {
		t.Fatalf("host leaked into detail: %q", out[0].Detail())
	}
}
