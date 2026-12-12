package referrerleak

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening (2026-12-12 extra): resolve,
// isIDShaped, sort tiebreaks and Analyze edges pinned.

func TestResolveEdges(t *testing.T) {
	page, _ := url.Parse("https://app.example.test/reset")
	if got := resolve(page, "//cdn.example.net/x.js"); got == nil ||
		got.Host != "cdn.example.net" {
		t.Fatalf("protocol-relative = %v", got)
	}
	if got := resolve(page, "data:text/plain,hi"); got != nil {
		t.Fatalf("data URI = %v", got)
	}
	if got := resolve(page, ""); got != nil {
		t.Fatalf("empty = %v", got)
	}
	if got := resolve(page, "://bad url"); got != nil {
		t.Fatalf("bad = %v", got)
	}
}

func TestIsIDShaped(t *testing.T) {
	cases := map[string]bool{
		"42":                                   true,
		"550e8400-e29b-41d4-a716-446655440000": true,
		"507f1f77bcf86cd799439011":             true,
		"507f1f77bcf86cd79943901g":             false,
		"reset":                                false,
		"":                                     false,
	}
	for seg, want := range cases {
		if got := isIDShaped(seg); got != want {
			t.Fatalf("isIDShaped(%q) = %v, want %v", seg, got, want)
		}
	}
}

func TestSortTiebreaksAndEdges(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:          "https://app.example.test/b?token=x",
			ResponseBody: `<script src="https://cdn.example.net/x.js"></script>`},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/a;jsessionid=ABC?token=x",
			ResponseBody: `<script src="https://cdn.example.net/x.js"></script>`},
		{IdentityLabel: "alice", Method: "GET", Status: 500,
			URL:          "https://app.example.test/a?token=x",
			ResponseBody: `<script src="https://cdn.example.net/x.js"></script>`},
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "://bad?token=x",
			ResponseBody: `<script src="https://cdn.example.net/x.js"></script>`},
	})
	if len(entries) != 2 || entries[0].Method != "GET" {
		t.Fatalf("entries = %+v", entries)
	}
	if got := templateOf("https://app.example.test/;jsessionid=ABC"); got != "/" {
		t.Fatalf("templateOf matrix-only = %q", got)
	}
	big := models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://app.example.test/reset?token=x",
		ResponseBody: strings.Repeat("x", maxBodyScan+10) +
			`<script src="https://cdn.example.net/x.js"></script>`}
	entries = Analyze([]models.Exchange{big})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveURL {
		t.Fatalf("truncated body entries = %+v", entries)
	}
}

// Round 2: sort tiebreaks across loudness, method,
// template and verdict.
func TestSortAllTiebreaks(t *testing.T) {
	mk := func(method, rawURL, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: method,
			Status: 200, URL: rawURL, ResponseBody: body}
	}
	script := `<script src="https://cdn.example.net/x.js"></script>`
	entries := Analyze([]models.Exchange{
		mk("POST", "https://app.example.test/b?token=x", script),
		mk("GET", "https://app.example.test/b?token=x", script),
		mk("GET", "https://app.example.test/a?token=x", script),
		mk("GET", "https://app.example.test/a?sid=x", `<p>none</p>`),
		mk("GET", "https://app.example.test/a",
			`<meta name="referrer" content="unsafe-url">`+script),
	})
	if len(entries) != 5 {
		t.Fatalf("entries = %+v", entries)
	}
	if !entries[0].Loud || entries[4].Loud {
		t.Fatalf("sort = %+v", entries)
	}
	if entries[0].Template != "/a" || entries[0].Method != "GET" {
		t.Fatalf("first = %+v", entries[0])
	}
}
