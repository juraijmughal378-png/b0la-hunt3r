package redirect

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AF (2026-12-23): browser-spelled request URLs,
// percent-encoded delimiter hosts, template resolution.

func laneAFNext(page, value string, status int) models.Exchange {
	return ex("alice", "GET", page+"?next="+url.QueryEscape(value), status, "")
}

func TestLaneAFBrowserSpelledRequestURL(t *testing.T) {
	// Percent-encoded own host: Go's parser rejects the
	// URL, which used to drop the query inventory whole.
	e := only(t, Analyze([]models.Exchange{
		laneAFNext("https://app%2eexample.test/login", "//evil.example.test/", 302),
	}))
	if e.Verdict != VerdictExternalObserved || e.Template != "https://app.example.test/login" ||
		len(e.ExternalHosts) != 1 || e.ExternalHosts[0] != "evil.example.test" {
		t.Fatalf("percent-host page: %+v", e)
	}
	// Backslash-spelled own host: same-host value must
	// not classify external, template must resolve.
	e = only(t, Analyze([]models.Exchange{
		laneAFNext(`https:\\app.example.test\login`, "https://app.example.test/home", 302),
	}))
	if e.Verdict != VerdictRelativeOnly || e.Template != "https://app.example.test/login" {
		t.Fatalf("backslash page same-host: %+v", e)
	}
	// A backslash inside the query value is data: the
	// backslash shape is preserved, not rewritten.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", `https://app.example.test/login?next=/\evil.example.test`, 302, ""),
	}))
	if e.Shapes[ShapeBackslash] != 1 || e.Verdict != VerdictExternalObserved {
		t.Fatalf("query backslash value: %+v", e)
	}
}

func TestLaneAFPercentDelimiterHostUnnamed(t *testing.T) {
	for _, value := range []string{
		"//evil.example.test%2fSECRETVALUE0123456789",
		"//evil.example.test%40app.example.test/",
		"//evil.example.test%3a8080/",
		"//evil.example.test%5cFAKE.example.test/",
	} {
		e := only(t, Analyze([]models.Exchange{
			laneAFNext("https://app.example.test/login", value, 302),
		}))
		if e.Verdict != VerdictExternalObserved {
			t.Errorf("next=%q verdict = %s, want external observed", value, e.Verdict)
		}
		if len(e.ExternalHosts) != 0 || strings.Contains(e.Detail(), "SECRETVALUE") {
			t.Errorf("next=%q host smuggled: %v detail %q", value, e.ExternalHosts, e.Detail())
		}
	}
	// Percent-spelled real host still names cleanly.
	e := only(t, Analyze([]models.Exchange{
		laneAFNext("https://app.example.test/login", "//%65vil.example.test/", 302),
	}))
	if len(e.ExternalHosts) != 1 || e.ExternalHosts[0] != "evil.example.test" {
		t.Fatalf("percent-spelled host: %+v", e)
	}
}

func TestLaneAFTemplateResolutionAndPins(t *testing.T) {
	if got := templateOf("https://app.example.test/a/../login;jsessionid=EXAMPLE"); got != "/login" {
		t.Fatalf("templateOf dot/matrix = %q, want /login", got)
	}
	if got := templateOf("://bad url"); got != "/" {
		t.Fatalf("templateOf bad = %q, want /", got)
	}
	// Pins: one decode is the boundary — a still-encoded
	// value is a same-host path in a browser.
	for value, want := range map[string]string{
		"%2f%2fevil.example.test": ShapeOther,
		"/%2fevil.example.test":   ShapeRelative,
		"/%5cevil.example.test":   ShapeRelative,
		"///evil.example.test":    ShapeProtocolRelative,
		`\/evil.example.test`:     ShapeBackslash,
		`/\evil.example.test`:     ShapeBackslash,
	} {
		if shape, _ := classifyValue(value, "app.example.test", "https"); shape != want {
			t.Errorf("classifyValue(%q) = %s, want %s", value, shape, want)
		}
	}
	// Fragment parameters never reach the server.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/login#next=//evil.example.test", 302, ""),
	}); len(entries) != 0 {
		t.Fatalf("fragment param inventoried: %+v", entries)
	}
}
