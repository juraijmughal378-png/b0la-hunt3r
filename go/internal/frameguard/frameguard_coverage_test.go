package frameguard

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening (2026-12-12 extra): resolve,
// isIDShaped, sort tiebreaks and Analyze edges pinned.

func TestResolveEdges(t *testing.T) {
	page, _ := url.Parse("https://app.example.test/dashboard")
	if got := resolve(page, "//widget.example.net/x"); got == nil ||
		got.Host != "widget.example.net" || got.Scheme != "https" {
		t.Fatalf("protocol-relative = %v", got)
	}
	if got := resolve(page, "://bad url"); got != nil {
		t.Fatalf("bad src = %v", got)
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

func TestSortTiebreaksAndEdges(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/b",
			ResponseBody: `<iframe src="https://widget.example.net/x"></iframe>`},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/a",
			ResponseBody: `<iframe src="https://widget.example.net/x"></iframe>`},
		{IdentityLabel: "alice", Method: "GET", Status: 500,
			URL:          "https://app.example.test/a",
			ResponseBody: `<iframe src="https://widget.example.net/x"></iframe>`},
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "://bad",
			ResponseBody: `<iframe src="https://widget.example.net/x"></iframe>`},
	})
	if len(entries) != 2 || entries[0].Template != "/a" {
		t.Fatalf("entries = %+v", entries)
	}
	if got := templateOf("://bad"); got != "/" {
		t.Fatalf("templateOf bad = %q", got)
	}
}

// Round 2: body truncation, unresolvable src, method
// tiebreak and matrix-parameter template segments.
func TestAnalyzeRound2Edges(t *testing.T) {
	big := page(strings.Repeat("x", maxBodyScan+10) +
		`<iframe src="https://widget.example.net/x"></iframe>`)
	if entries := Analyze([]models.Exchange{big}); len(entries) != 0 {
		t.Fatalf("iframe beyond scan bound judged: %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:          "https://app.example.test/a;jsessionid=ABC",
			ResponseBody: `<iframe src="https://widget.example.net/x"></iframe>`},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/a",
			ResponseBody: `<iframe src="https://widget.example.net/x"></iframe><iframe src="://bad"></iframe>`},
	})
	if len(entries) != 2 || entries[0].Method != "GET" {
		t.Fatalf("entries = %+v", entries)
	}
	if got := templateOf("https://app.example.test/;jsessionid=ABC"); got != "/" {
		t.Fatalf("templateOf matrix-only = %q", got)
	}
}
