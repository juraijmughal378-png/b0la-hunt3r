package redirect

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AG (2026-12-25): cross-origin aggregation,
// unknown-origin absolute values, disguised parameter
// names, secret-shaped external host labels.

func TestAG25CrossOriginNotAggregated(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.example.test/login?next=//evil.example.test/", 302, ""),
		ex("bob", "GET", "https://b.example.test/login?next=/home", 200, ""),
		ex("carol", "GET", "http://a.example.test:8080/login?next=/home", 200, ""),
	})
	if len(entries) != 3 {
		t.Fatalf("want 3 origin-separated entries, got %d: %+v", len(entries), entries)
	}
	byTemplate := map[string]Entry{}
	for _, e := range entries {
		byTemplate[e.Template] = e
	}
	a, ok := byTemplate["https://a.example.test/login"]
	if !ok || a.Verdict != VerdictExternalObserved || a.Hits != 1 ||
		len(a.Identities) != 1 || a.Identities[0] != "alice" {
		t.Fatalf("a.example entry = %+v (all %+v)", a, entries)
	}
	b, ok := byTemplate["https://b.example.test/login"]
	if !ok || b.Verdict != VerdictRelativeOnly || b.Hits != 1 {
		t.Fatalf("b.example entry = %+v", b)
	}
	if _, ok := byTemplate["http://a.example.test:8080/login"]; !ok {
		t.Fatalf("non-default-port origin not separated: %+v", entries)
	}
	// Default-port and case spellings of one origin group.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://APP.example.test:443/login?next=/home", 200, ""),
		ex("bob", "GET", "https://app.example.test/login?next=/home", 200, ""),
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		entries[0].Template != "https://app.example.test/login" {
		t.Fatalf("same-origin spellings split: %+v", entries)
	}
}

func TestAG25LoopbackOriginsNotMerged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:4100/login?next=/home", 200, ""),
		ex("bob", "GET", "http://localhost:4100/login?next=/home", 200, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("loopback origins merged: %+v", entries)
	}
}

func TestAG25UnknownOriginAbsoluteNotExternal(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/login?next=https://app.example.test/home", 302, ""),
	}))
	if e.Verdict == VerdictExternalObserved || e.ExternalRedirs != 0 ||
		e.Shapes[ShapeAbsoluteUnknownOrigin] != 1 || len(e.ExternalHosts) != 0 {
		t.Fatalf("unknown-origin absolute judged external: %+v", e)
	}
	if !strings.Contains(e.Detail(), "origin is unknown") {
		t.Fatalf("detail must state the unknown origin: %s", e.Detail())
	}
	// Protocol-relative on a relative page may name the
	// app's own host exactly as an absolute value may,
	// so it is not counted external either (review
	// 2026-12-28; supersedes the 2026-12-25 shape rule).
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/login?next=//evil.example.test/", 302, ""),
	}))
	if e.Verdict == VerdictExternalObserved || e.ExternalRedirs != 0 ||
		len(e.ExternalHosts) != 0 {
		t.Fatalf("protocol-relative on relative page: %+v", e)
	}
}

func TestAG25DisguisedParamAndSecretHostLabel(t *testing.T) {
	// Cyrillic e in "next" must not vanish.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/login?n\u0435xt=//evil.example.test/", 302, ""),
	}))
	if e.Verdict != VerdictExternalObserved {
		t.Fatalf("homoglyph param missed: %+v", e)
	}
	// A long digit-bearing subdomain label is a recorded
	// secret, not evidence to print.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/login?next=//canarysecretvalue123.evil.example.test/", 302, ""),
	}))
	if strings.Contains(strings.Join(e.ExternalHosts, ","), "canarysecretvalue123") ||
		strings.Contains(e.Detail(), "canarysecretvalue123") {
		t.Fatalf("secret host label leaked: %+v detail %s", e, e.Detail())
	}
}
