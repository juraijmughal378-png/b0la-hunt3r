package presentationguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestCoverageEdges(t *testing.T) {
	// Oversized body is truncated, not panicking.
	big := strings.Repeat("a", maxBodyScan+10) + "new PresentationRequest(['https://app.example.test/r'])"
	_ = Analyze([]models.Exchange{ex("https://app.example.test/x", big)})
	// Root path and empty path templates.
	_ = Analyze([]models.Exchange{ex("https://app.example.test", `<script>new PresentationRequest(['https://app.example.test/r'])</script>`)})
	_ = Analyze([]models.Exchange{ex("https://app.example.test/", `<script>new PresentationRequest(['https://app.example.test/r'])</script>`)})
	// UUID and 24-hex id segments fold to {id}.
	for _, u := range []string{
		"https://app.example.test/a/123e4567-e89b-12d3-a456-426614174000",
		"https://app.example.test/a/0123456789abcdef01234567",
		"https://app.example.test/a/plain-segment",
		"https://app.example.test/a/;matrix",
	} {
		got := Analyze([]models.Exchange{ex(u, `<script>new PresentationRequest(['https://app.example.test/r'])</script>`)})
		if len(got) == 0 {
			t.Errorf("no entry for %s", u)
		}
	}
	if isIDShaped("") || isIDShaped("zzzzzzzzzzzzzzzzzzzzzzzz") {
		t.Error("non-id shaped as id")
	}
	if !isLoopbackHost("127.0.0.1") || !isLoopbackHost("::1") || !isLoopbackHost("x.localhost") || isLoopbackHost("example.test") {
		t.Error("loopback classification wrong")
	}
	// Sorting: loud before quiet.
	got := Analyze([]models.Exchange{
		ex("https://app.example.test/q", `<script>new PresentationRequest(['https://app.example.test/r'])</script>`),
		ex("http://app.example.test/l", `<script>new PresentationRequest(['https://app.example.test/r'])</script>`),
	})
	if len(got) >= 2 && !got[0].Loud {
		t.Errorf("loud not first: %+v", got)
	}
}
