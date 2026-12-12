package cachepoison

import (
	"net/url"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening (2026-12-12 extra): contains helpers
// and foreign-host scanning (Location header, same-host,
// trailing-dot) pinned directly.

func TestContainsHelpers(t *testing.T) {
	if !contains([]string{"a", "b"}, "b") || contains([]string{"a"}, "z") ||
		contains(nil, "a") {
		t.Fatal("contains wrong")
	}
	if !containsInt([]int{200, 404}, 404) || containsInt([]int{200}, 500) ||
		containsInt(nil, 200) {
		t.Fatal("containsInt wrong")
	}
}

func TestForeignHostsShapes(t *testing.T) {
	req, err := url.Parse("https://api.example.test/home")
	if err != nil {
		t.Fatal(err)
	}
	// Same-host absolute links are not foreign; a trailing
	// dot on a foreign host still names that host; the
	// Location header is scanned too.
	ex := models.Exchange{
		ResponseBody: `{"self":"https://api.example.test/me","cdn":"https://cdn.example.net./x"}`,
		ResponseHeaders: []models.HeaderRecord{
			{Name: "location", Present: true, Value: "https://evil.example.org/landing"},
		},
	}
	got := foreignHosts(ex, req)
	if len(got) != 2 || !got["cdn.example.net"] || !got["evil.example.org"] {
		t.Fatalf("foreignHosts = %v", got)
	}
	// No absolute URL anywhere: empty.
	if got := foreignHosts(models.Exchange{ResponseBody: "plain"}, req); len(got) != 0 {
		t.Fatalf("foreignHosts plain = %v", got)
	}
}
