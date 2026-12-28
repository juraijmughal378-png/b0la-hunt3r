package mediaguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave AT second pass: <base href> re-targets
// relative media/track URLs, <noscript> content is inert
// with scripting on, and percent/fullwidth/ideographic/
// punycode host spellings resolve like a browser's.

func reviewBVerdicts(url, body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body,
	}}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const reviewBPage = "https://app.example.test/watch"

func TestReview20261228bBaseHref(t *testing.T) {
	// Positive control: plain absolute http source.
	if got := reviewBVerdicts(reviewBPage,
		`<video src="http://media.example.test/v.mp4"></video>`); got[VerdictHTTPMediaSource] != 1 ||
		got[VerdictCrossOriginMedia] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	// A base element re-targets a relative src: the load
	// is http on another host even though src is relative.
	got := reviewBVerdicts(reviewBPage,
		`<base href="http://media.example.test/"><video src="v.mp4"></video>`)
	if got[VerdictHTTPMediaSource] != 1 || got[VerdictCrossOriginMedia] != 1 {
		t.Errorf("base http relative video: %v", got)
	}
	// Same-host http base: loud http, not cross-origin.
	got = reviewBVerdicts(reviewBPage,
		`<base href="http://app.example.test/"><track src="c.vtt">`)
	if got[VerdictHTTPTrack] != 1 || got[VerdictCrossOriginMedia] != 0 {
		t.Errorf("base http relative track: %v", got)
	}
	// Protocol-relative src inherits the base scheme.
	got = reviewBVerdicts(reviewBPage,
		`<base href="http://app.example.test/"><video src="//media.example.test/v.mp4"></video>`)
	if got[VerdictHTTPMediaSource] != 1 {
		t.Errorf("base scheme protocol-relative: %v", got)
	}
	// Inert lookalikes: base after the element, a second
	// base, a quoted/template base, and a same-origin
	// https base change nothing.
	for _, body := range []string{
		`<video src="v.mp4"></video><base href="http://media.example.test/">`,
		`<base href="https://app.example.test/"><base href="http://media.example.test/"><video src="v.mp4"></video>`,
		`<template><base href="http://media.example.test/"></template><video src="v.mp4"></video>`,
		`<base href="https://app.example.test/sub/"><video src="v.mp4"></video>`,
		`<video src="v.mp4"></video>`,
	} {
		if got := reviewBVerdicts(reviewBPage, body); len(got) != 0 {
			t.Errorf("inert base shape %q flagged: %v", body, got)
		}
	}
}

func TestReview20261228bNoscriptInert(t *testing.T) {
	// With scripting on, noscript content is text: the
	// quoted media element never loads or autoplays.
	for _, body := range []string{
		`<noscript><video autoplay src="http://media.example.test/v.mp4"></video></noscript>`,
		`<noscript><track src="http://media.example.test/c.vtt"></noscript>`,
	} {
		if got := reviewBVerdicts(reviewBPage, body); len(got) != 0 {
			t.Errorf("noscript media flagged %q: %v", body, got)
		}
	}
	// Live media after the noscript still counts.
	got := reviewBVerdicts(reviewBPage,
		`<noscript><p>x</p></noscript><video src="http://media.example.test/v.mp4"></video>`)
	if got[VerdictHTTPMediaSource] != 1 {
		t.Errorf("live after noscript: %v", got)
	}
}

func TestReview20261228bHostSpellings(t *testing.T) {
	// Percent-encoded host is the host a browser resolves:
	// an http source spelled that way is still loud.
	for _, src := range []string{
		"http://%6dedia.example.test/v.mp4",
		"//%6dedia.example.test/v.mp4",
	} {
		got := reviewBVerdicts(reviewBPage, `<video src="`+src+`"></video>`)
		if got[VerdictCrossOriginMedia] != 1 {
			t.Errorf("percent host %q: %v, want cross-origin", src, got)
		}
	}
	if got := reviewBVerdicts(reviewBPage,
		`<video src="http://%6dedia.example.test/v.mp4"></video>`); got[VerdictHTTPMediaSource] != 1 {
		t.Errorf("percent host http not loud: %v", got)
	}
	// Same host in fullwidth / ideographic-dot / punycode
	// spelling is same-origin, not cross-origin.
	for _, pair := range [][2]string{
		{reviewBPage, "https://ａpp.example.test/v.mp4"},
		{reviewBPage, "https://app。example。test/v.mp4"},
		{"https://bücher.example.test/watch", "https://xn--bcher-kva.example.test/v.mp4"},
		{reviewBPage, "https://%61pp.example.test/v.mp4"},
	} {
		got := reviewBVerdicts(pair[0], `<video src="`+pair[1]+`"></video>`)
		if len(got) != 0 {
			t.Errorf("same host %q on %q flagged: %v", pair[1], pair[0], got)
		}
	}
	// Loopback in fullwidth / ideographic / percent
	// spelling is a secure context, not mixed content.
	for _, src := range []string{
		"http://ｌocalhost/v.mp4",
		"http://127。0。0。1/v.mp4",
		"http://%31%32%37.0.0.1/v.mp4",
	} {
		got := reviewBVerdicts(reviewBPage, `<video src="`+src+`"></video>`)
		if got[VerdictHTTPMediaSource] != 0 {
			t.Errorf("loopback spelling %q loud: %v", src, got)
		}
	}
}
