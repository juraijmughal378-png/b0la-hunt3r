package redirect

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(identity, rawURL string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: "GET", URL: rawURL, Status: status}
}

// Math-bold, circled and small-cap parameter spellings
// inventory like the plain name.
func TestReviewDisguisedParam(t *testing.T) {
	for _, param := range []string{"𝐧𝐞𝐱𝐭", "ⓝⓔⓧⓣ", "ɴᴇxᴛ", "ｎｅｘｔ"} {
		entries := Analyze([]models.Exchange{reviewEx("alice",
			"https://app.example/login?"+param+"=//evil.example/", 302)})
		if len(entries) != 1 || entries[0].Verdict != VerdictExternalObserved {
			t.Fatalf("param %q: %+v", param, entries)
		}
	}
	entries := Analyze([]models.Exchange{reviewEx("alice",
		"https://app.example/login?next=//evil.example/", 302)})
	if len(entries) != 1 || entries[0].Param != "next" {
		t.Fatalf("control: %+v", entries)
	}
}

func TestReviewIdentityLeaks(t *testing.T) {
	for _, id := range []string{"alice@localhost", "password=hunter2secret",
		"alice:hunter2secret", "whsec_abc123def456", "npm_abc123def456", "alice,bob"} {
		entries := Analyze([]models.Exchange{reviewEx(id,
			"https://app.example/login?next=//evil.example/", 302)})
		joined := strings.Join(entries[0].Identities, ",")
		for _, leak := range []string{"alice@localhost", "hunter2secret",
			"whsec_abc123def456", "npm_abc123def456", "alice,bob"} {
			if strings.Contains(joined, leak) {
				t.Fatalf("identity %q leaked %q: %s", id, leak, joined)
			}
		}
	}
	entries := Analyze([]models.Exchange{reviewEx("alice",
		"https://app.example/login?next=//evil.example/", 302)})
	if len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("control identity: %+v", entries[0].Identities)
	}
}

// ID-shaped and email-shaped path segments fold out of the
// template instead of printing verbatim.
func TestReviewTemplateSegmentLeaks(t *testing.T) {
	entries := Analyze([]models.Exchange{reviewEx("alice",
		"https://app.example/usr_41/42.json/-42/doc-9/alice@localhost/login?next=//evil.example/", 302)})
	if len(entries) != 1 {
		t.Fatalf("entries: %+v", entries)
	}
	for _, leak := range []string{"usr_41", "42.json", "-42", "doc-9", "alice@localhost"} {
		if strings.Contains(entries[0].Template, leak) {
			t.Fatalf("template leaked %q: %s", leak, entries[0].Template)
		}
	}
	if !strings.HasSuffix(entries[0].Template, "/login") {
		t.Fatalf("control segment lost: %s", entries[0].Template)
	}
}

// Hand-built entries: secret/duplicate/comma-forged hosts
// scrub, and verdict claims the counts contradict drop.
func TestReviewHandBuiltDetail(t *testing.T) {
	d := Entry{Template: "https://whsec_abc123def456.example/login", Param: "next",
		Location: "query", Verdict: VerdictExternalObserved,
		ExternalHosts: []string{"whsec_abc123def456.example", "whsec_abc123def456.example",
			"evil.example,app.example"},
		Redirects: 0, ExternalRedirs: 0}.Detail()
	for _, leak := range []string{"abc123def456", "evil.example,app.example",
		"a 3xx followed"} {
		if strings.Contains(d, leak) {
			t.Fatalf("hand-built detail leaked/overclaimed %q: %s", leak, d)
		}
	}
	d = Entry{Template: "/login", Param: "next", Location: "query",
		Verdict: VerdictRelativeOnly,
		Shapes:  map[string]int{ShapeAbsoluteExternal: 3}}.Detail()
	if strings.Contains(d, "only relative or same-host") {
		t.Fatalf("relative claim contradicted by shapes: %s", d)
	}
	// Positive control: consistent observed entry unchanged.
	d = Entry{Template: "https://app.example/login", Param: "next",
		Location: "query", Verdict: VerdictExternalObserved,
		ExternalHosts: []string{"evil.example"},
		Redirects:     1, ExternalRedirs: 1}.Detail()
	if !strings.Contains(d, "a 3xx followed") || !strings.Contains(d, "evil.example") {
		t.Fatalf("control detail changed: %s", d)
	}
}
