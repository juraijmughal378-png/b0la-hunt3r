package cachestorageguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass: javascript: URLs and
// iframe srcdoc documents execute as served, but the
// extractor only looked at script elements and event
// handlers, so both shapes evaded the inventory.
func TestReview20261228bJavascriptURLAndSrcdoc(t *testing.T) {
	for _, body := range []string{
		`<a href="javascript:caches.open('v1')">x</a>`,
		`<form action="javascript:caches.match(req)"><input type="submit"></form>`,
		`<iframe srcdoc="<script>caches.open('v1')</script>"></iframe>`,
	} {
		e := reviewEx("alice", "GET", "https://app.example.test/x")
		e.ResponseBody = body
		if got := Analyze([]models.Exchange{e}); len(got) != 1 {
			t.Fatalf("executable shape missed %q: %+v", body, got)
		}
	}
	// Positive controls: the same text in a non-executable
	// attribute, a plain-text srcdoc, and an ordinary link
	// stay inert; a plain script still inventories.
	for _, body := range []string{
		`<a title="javascript:caches.open('v1')">x</a>`,
		`<iframe srcdoc="caches.open('v1')"></iframe>`,
		`<a href="https://app.example.test/?q=caches.open('v1')">x</a>`,
	} {
		e := reviewEx("alice", "GET", "https://app.example.test/x")
		e.ResponseBody = body
		if got := Analyze([]models.Exchange{e}); len(got) != 0 {
			t.Fatalf("inert shape flagged %q: %+v", body, got)
		}
	}
	if got := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/x"),
	}); len(got) != 1 {
		t.Fatalf("script positive control broken: %+v", got)
	}
}

// Review 2026-12-28 second pass: a parenthesised global
// qualifier ((window).caches) evaded the scan, and a
// fullwidth localhost spelling was marked loud even
// though browsers IDNA-map it to the loopback secure
// context (aggregation already folded it to localhost).
func TestReview20261228bParenthesisedGlobalAndFullwidthLocalhost(t *testing.T) {
	for _, body := range []string{
		`<script>(window).caches.open('v1')</script>`,
		`<script>((globalThis)).caches.match(req)</script>`,
		`<script>(self).caches.open('v1')</script>`,
	} {
		e := reviewEx("alice", "GET", "https://app.example.test/x")
		e.ResponseBody = body
		if got := Analyze([]models.Exchange{e}); len(got) != 1 {
			t.Fatalf("parenthesised global missed %q: %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>(foo).caches.open('v1')</script>`,
		`<script>wrap(window).caches.open('v1')</script>`,
		`<script>(window.foo).caches.open('v1')</script>`,
	} {
		e := reviewEx("alice", "GET", "https://app.example.test/x")
		e.ResponseBody = body
		if got := Analyze([]models.Exchange{e}); len(got) != 0 {
			t.Fatalf("member lookalike flagged %q: %+v", body, got)
		}
	}
	got := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "http://ｌocalhost/x"),
	})
	if len(got) != 1 || got[0].Loud {
		t.Fatalf("fullwidth localhost marked loud: %+v", got)
	}
	// Positive control: a real http host stays loud.
	got = Analyze([]models.Exchange{
		reviewEx("alice", "GET", "http://app.example.test/x"),
	})
	if len(got) != 1 || !got[0].Loud {
		t.Fatalf("http positive control broken: %+v", got)
	}
}
