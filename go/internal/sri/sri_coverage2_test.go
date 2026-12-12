package sri

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening round 2 (2026-12-12 extra): resolve,
// isIDShaped and Analyze edge branches pinned directly.

func TestResolveEdges(t *testing.T) {
	page, _ := url.Parse("https://app.example.test/dashboard")
	if got := resolve(page, "//cdn.example.net/x.js"); got == nil ||
		got.Host != "cdn.example.net" || got.Scheme != "https" {
		t.Fatalf("protocol-relative = %v", got)
	}
	if got := resolve(page, "/static/app.js"); got == nil || got.Host != "app.example.test" {
		t.Fatalf("relative = %v", got)
	}
	if got := resolve(page, "://bad url"); got != nil {
		t.Fatalf("bad ref = %v", got)
	}
}

func TestIsIDShaped(t *testing.T) {
	cases := map[string]bool{
		"42":                                   true,
		"550e8400-e29b-41d4-a716-446655440000": true,
		"507f1f77bcf86cd799439011":             true,
		"507f1f77bcf86cd79943901g":             false,
		"dashboard":                            false,
		"":                                     false,
	}
	for seg, want := range cases {
		if got := isIDShaped(seg); got != want {
			t.Fatalf("isIDShaped(%q) = %v, want %v", seg, got, want)
		}
	}
}

func TestAnalyzeEdges(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Empty src and data URI skipped.
		page(`<script src=""></script><script src="data:text/javascript,alert(1)"></script>`),
		// Stylesheet link without href skipped; non-stylesheet skipped.
		page(`<link rel="stylesheet"><link rel="preload" href="https://cdn.example.net/x.js">`),
		// Bad page URL skipped.
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "://bad",
			ResponseBody: `<script src="https://cdn.example.net/x.js"></script>`},
		// Cross-origin passive subresource: no verdict (only
		// mixed-passive when http on https).
		page(`<img src="https://img.example.net/p.png">`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

// Round 3: body truncation and matrix-parameter segments.
func TestAnalyzeRound3Edges(t *testing.T) {
	big := page(strings.Repeat("x", maxBodyScan+10) +
		`<script src="https://cdn.example.net/x.js"></script>`)
	if entries := Analyze([]models.Exchange{big}); len(entries) != 0 {
		t.Fatalf("script beyond scan bound judged: %+v", entries)
	}
	if got := templateOf("https://app.example.test/;jsessionid=ABC"); got != "/" {
		t.Fatalf("templateOf matrix-only = %q", got)
	}
}
