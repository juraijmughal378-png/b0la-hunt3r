package iframesandbox

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Second-pass audit 2026-12-28: <base href> rebasing of
// relative src, extra-slash authority spellings, IDNA
// host spellings of the page origin, and out-of-range
// ports (a URL a browser rejects loads nothing).

func reviewBVerdict(t *testing.T, pageURL, body string) string {
	t.Helper()
	got := Analyze([]models.Exchange{page(pageURL, body)})
	if len(got) == 0 {
		return ""
	}
	if len(got) != 1 {
		t.Fatalf("%q %q: want one entry, got %+v", pageURL, body, got)
	}
	return got[0].Verdict
}

func TestReview20261228BBaseHref(t *testing.T) {
	const home = "https://app.example.test/home"
	cross := []string{
		`<base href="https://widget.example.test/"><iframe src="/embed"></iframe>`,
		`<base href="//widget.example.test/"><iframe src="embed"></iframe>`,
		// First base with href wins.
		`<base href="https://widget.example.test/"><base href="https://app.example.test/"><iframe src="/embed"></iframe>`,
	}
	for _, body := range cross {
		if got := reviewBVerdict(t, home, body); got != VerdictCrossOriginUnsandboxed {
			t.Errorf("base-rebased %q: got %q, want cross-origin loud", body, got)
		}
	}
	same := []string{
		// Plain relative control.
		`<iframe src="/embed"></iframe>`,
		// A base after the frame does not rebase it.
		`<iframe src="/embed"></iframe><base href="https://widget.example.test/">`,
		// A base inside template content is inert.
		`<template><base href="https://widget.example.test/"></template><iframe src="/embed"></iframe>`,
		// An absolute src ignores the base.
		`<base href="https://widget.example.test/"><iframe src="https://app.example.test/embed"></iframe>`,
	}
	for _, body := range same {
		if got := reviewBVerdict(t, home, body); got != VerdictSameOriginUnsandboxed {
			t.Errorf("same-origin control %q: got %q", body, got)
		}
	}
}

func TestReview20261228BExtraSlashAuthority(t *testing.T) {
	const home = "https://app.example.test/home"
	for _, body := range []string{
		`<iframe src="https:///widget.example.test/x"></iframe>`,
		`<iframe src="///widget.example.test/x"></iframe>`,
		`<iframe src="/\/widget.example.test/x"></iframe>`,
		`<iframe src="https://widget.example.test/x"></iframe>`,
	} {
		if got := reviewBVerdict(t, home, body); got != VerdictCrossOriginUnsandboxed {
			t.Errorf("extra-slash %q: got %q, want cross-origin loud", body, got)
		}
	}
	// One slash after a same scheme is a relative path.
	if got := reviewBVerdict(t, home,
		`<iframe src="https:/widget.example.test/x"></iframe>`); got != VerdictSameOriginUnsandboxed {
		t.Errorf("single-slash relative: got %q", got)
	}
}

func TestReview20261228BIDNAAndPort(t *testing.T) {
	// Punycode page, unicode src: one origin in a browser.
	if got := reviewBVerdict(t, "https://xn--mnchen-3ya.example/home",
		"<iframe src=\"https://münchen.example/panel\"></iframe>"); got != VerdictSameOriginUnsandboxed {
		t.Errorf("idna spelling: got %q, want same-origin", got)
	}
	// Ideographic dots are label separators to IDNA.
	if got := reviewBVerdict(t, "https://app.example.test/home",
		"<iframe src=\"https://app。example。test/panel\"></iframe>"); got != VerdictSameOriginUnsandboxed {
		t.Errorf("ideographic dots: got %q, want same-origin", got)
	}
	// Out-of-range port: the URL is invalid, nothing loads.
	if got := reviewBVerdict(t, "https://app.example.test/home",
		`<iframe src="https://widget.example.test:99999/x"></iframe>`); got != "" {
		t.Errorf("invalid port flagged: %q", got)
	}
	// In-range non-default port control still flags.
	if got := reviewBVerdict(t, "https://app.example.test/home",
		`<iframe src="https://widget.example.test:8443/x"></iframe>`); got != VerdictCrossOriginUnsandboxed {
		t.Errorf("valid port control: got %q", got)
	}
}
