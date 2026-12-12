package cachepoison

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening round 2 (2026-12-12 extra): foreign
// host scan truncation and sort tiebreaks.
func TestForeignHostsTruncation(t *testing.T) {
	req, err := url.Parse("https://api.example.test/home")
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("x", maxBodyScan+100) + " https://late.example.org/"
	got := foreignHosts(models.Exchange{ResponseBody: body}, req)
	if got["late.example.org"] {
		t.Fatalf("host beyond scan bound recorded: %v", got)
	}
	body = "https://early.example.org/ " + strings.Repeat("x", maxBodyScan)
	got = foreignHosts(models.Exchange{ResponseBody: body}, req)
	if !got["early.example.org"] {
		t.Fatalf("early host missed: %v", got)
	}
}
