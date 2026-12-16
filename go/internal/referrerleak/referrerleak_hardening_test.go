package referrerleak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 13 (2026-12-16).

func hard13Ex(rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: rawURL, ResponseBody: body}
}

func hard13Verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

const hard13CDN = `<script src="https://cdn.example.net/x.js"></script>`

// CamelCase / separator spellings and matrix parameters are
// the sensitive names servers use; a tokenizer parameter is
// not a token.
func TestHardeningSensitiveNameSpellings(t *testing.T) {
	for _, rawURL := range []string{
		"https://app.example.test/reset?resetToken=FAKE",
		"https://app.example.test/cb?accessToken=FAKE",
		"https://app.example.test/cb?api-key=FAKE",
		"https://app.example.test/cb?client_secret=FAKE",
		"https://app.example.test/a;jsessionid=FAKE",
		"https://app.example.test/a?x=1;token=FAKE",
	} {
		got := Analyze([]models.Exchange{hard13Ex(rawURL, hard13CDN)})
		if len(got) != 1 || got[0].Verdict != VerdictSensitiveCrossOrigin {
			t.Fatalf("url %s entries = %+v", rawURL, got)
		}
		if strings.Contains(got[0].Detail(), "FAKE") {
			t.Fatalf("value leaked: %s", got[0].Detail())
		}
	}
	if got := Analyze([]models.Exchange{hard13Ex(
		"https://app.example.test/search?tokenizer=bert", hard13CDN)}); len(got) != 0 {
		t.Fatalf("tokenizer flagged %+v", got)
	}
}

// Only real fetched subresources count: comments, data-src,
// duplicate-second src, dns-prefetch and canonical links do
// not; unquoted/entity src, srcset, poster and object data
// do. A default-port same host is same-origin.
func TestHardeningRealSubresourcesOnly(t *testing.T) {
	url := "https://app.example.test/reset?token=FAKE"
	inert := []string{
		`<!-- <script src="https://cdn.example.net/x.js"></script> -->`,
		`<img data-src="https://cdn.example.net/p.png">`,
		`<script src="/x.js" src="https://cdn.example.net/x.js"></script>`,
		`<link rel="dns-prefetch" href="https://cdn.example.net">`,
		`<link rel="canonical" href="https://cdn.example.net/reset">`,
		`<script type="text/plain" src="https://cdn.example.net/x.js"></script>`,
		`<script src="https://app.example.test:443/x.js"></script>`,
	}
	for _, body := range inert {
		by := hard13Verdicts(Analyze([]models.Exchange{hard13Ex(url, body)}))
		if _, ok := by[VerdictSensitiveCrossOrigin]; ok {
			t.Fatalf("body %s convicted cross-origin: %+v", body, by)
		}
	}
	loud := []string{
		`<script src=https://cdn.example.net/x.js></script>`,
		`<script src="https&#58;//cdn.example.net/x.js"></script>`,
		`<img srcset="https://cdn.example.net/p.png 1x">`,
		`<video poster="https://cdn.example.net/p.png"></video>`,
		`<object data="https://cdn.example.net/x.swf"></object>`,
		`<base href="https://cdn.example.net/"><script src="x.js"></script>`,
	}
	for _, body := range loud {
		by := hard13Verdicts(Analyze([]models.Exchange{hard13Ex(url, body)}))
		if _, ok := by[VerdictSensitiveCrossOrigin]; !ok {
			t.Fatalf("body %s entries = %+v", body, by)
		}
	}
}

// The effective policy decides: a safe document or element
// policy protects the load; an unsafe meta (either attribute
// order) or unsafe element policy does not, and policy text
// in prose invents nothing.
func TestHardeningEffectivePolicy(t *testing.T) {
	url := "https://app.example.test/reset?token=FAKE"
	protected := []string{
		`<meta name="referrer" content="no-referrer">` + hard13CDN,
		`<meta content="strict-origin" name="referrer">` + hard13CDN,
		`<script referrerpolicy="no-referrer" src="https://cdn.example.net/x.js"></script>`,
		`<meta name="referrer" content="unsafe-url">` +
			`<script referrerpolicy="same-origin" src="https://cdn.example.net/x.js"></script>`,
	}
	for _, body := range protected {
		by := hard13Verdicts(Analyze([]models.Exchange{hard13Ex(url, body)}))
		if _, ok := by[VerdictSensitiveCrossOrigin]; ok {
			t.Fatalf("protected body %s convicted: %+v", body, by)
		}
	}
	unsafe := []string{
		`<meta content="unsafe-url" name="referrer">` + hard13CDN,
		`<script referrerpolicy="unsafe-url" src="https://cdn.example.net/x.js"></script>`,
	}
	for _, body := range unsafe {
		by := hard13Verdicts(Analyze([]models.Exchange{
			hard13Ex("https://app.example.test/dashboard", body)}))
		if _, ok := by[VerdictPolicyUnsafe]; !ok {
			t.Fatalf("unsafe body %s entries = %+v", body, by)
		}
	}
	prose := `<p>Set referrerpolicy="unsafe-url" never.</p>` + hard13CDN
	if got := Analyze([]models.Exchange{
		hard13Ex("https://app.example.test/dashboard", prose)}); len(got) != 0 {
		t.Fatalf("policy prose flagged %+v", got)
	}
}
