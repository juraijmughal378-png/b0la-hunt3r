package mediaguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardAnalyze(url, body string) []Entry {
	return Analyze([]models.Exchange{page(url, body)})
}

const hardVideo = `<video src="http://media.example.test/v.mp4"></video>`

// Media quoted in a comment, template, textarea or a
// script string loads nothing. Attribute parsing is
// exact: data-src and title lookalikes do not flag, a
// title "muted" does not suppress autoplay, and
// duplicate src (first wins) decides.
func TestHardeningInertAndAttrParsing(t *testing.T) {
	inert := []string{
		`<!-- ` + hardVideo + ` -->`,
		`<template>` + hardVideo + `</template>`,
		`<textarea>` + hardVideo + `</textarea>`,
		`<script>var s = "` + hardVideo + `";</script>`,
		`<video data-src="http://media.example.test/v.mp4"></video>`,
		`<video title="src=http://media.example.test/v.mp4 autoplay"></video>`,
		`<video src="https://app.example.test/v.mp4" src="http://media.example.test/v.mp4"></video>`,
		`<video src="" src="http://media.example.test/v.mp4"></video>`,
		"<video src=\"\u00a0http://media.example.test/v.mp4\"></video>",
	}
	for _, body := range inert {
		if entries := hardAnalyze("https://app.example.test/watch", body); len(entries) != 0 {
			t.Fatalf("%q: entries = %+v, want none", body, entries)
		}
	}
	entries := hardAnalyze("https://app.example.test/watch",
		`<video autoplay title="muted" src="/v.mp4"></video>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictAutoplayWithSound {
		t.Fatalf("entries = %+v, want autoplay-with-sound", entries)
	}
	// Boolean attributes: autoplay="false" still autoplays
	// and muted="false" still mutes.
	entries = hardAnalyze("https://app.example.test/watch",
		`<video autoplay="false" src="/v.mp4"></video>`+
			`<video autoplay muted="false" src="/v.mp4"></video>`)
	if len(entries) != 1 || entries[0].Hits != 1 {
		t.Fatalf("boolean attr entries = %+v, want 1 autoplay hit", entries)
	}
}

// Entity-encoded src, backslash/tab/C0 URL cleanup, a
// quoted ">" before src and solidus attributes are the
// same media load to a browser.
func TestHardeningExecutedSpellings(t *testing.T) {
	live := []string{
		`<video src="http&#58;//media.example.test/v.mp4"></video>`,
		`<video src="http:\\media.example.test\v.mp4"></video>`,
		"<video src=\"ht\ttp://media.example.test/v.mp4\"></video>",
		"<video src=\"\x01http://media.example.test/v.mp4\"></video>",
		`<video title="a>b" src="http://media.example.test/v.mp4"></video>`,
		`<video/src="http://media.example.test/v.mp4"></video>`,
		`<video><track src="http:\\media.example.test\c.vtt"></video>`,
	}
	for _, body := range live {
		entries := hardAnalyze("https://app.example.test/watch", body)
		found := false
		for _, e := range entries {
			if e.Loud {
				found = true
			}
		}
		if !found {
			t.Fatalf("%q: entries = %+v, want a loud entry", body, entries)
		}
	}
	entries := hardAnalyze("https://app.example.test/watch",
		`<video/autoplay src="/v.mp4"></video>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictAutoplayWithSound {
		t.Fatalf("solidus autoplay entries = %+v", entries)
	}
}

// Cross-origin folding: trailing-dot hosts, host case
// and WHATWG IPv4 spellings of the page host are not
// cross-origin; userinfo does not hide the real host.
func TestHardeningOriginFolding(t *testing.T) {
	same := []struct{ pageURL, src string }{
		{"https://app.example.test/watch", "https://APP.example.test./v.mp4"},
		{"https://127.0.0.1/watch", "https://127.1/v.mp4"},
		{"https://app.example.test/watch", "https://media.example.test@app.example.test/v.mp4"},
	}
	for _, tc := range same {
		entries := hardAnalyze(tc.pageURL, `<video src="`+tc.src+`"></video>`)
		if len(entries) != 0 {
			t.Fatalf("src %q: entries = %+v, want none", tc.src, entries)
		}
	}
	entries := hardAnalyze("https://app.example.test/watch",
		`<video src="https://app.example.test@media.example.test/v.mp4"></video>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginMedia {
		t.Fatalf("userinfo entries = %+v, want cross-origin", entries)
	}
	entries = hardAnalyze("https://app.example.test/watch",
		`<video src="\\media.example.test\v.mp4"></video>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginMedia {
		t.Fatalf("backslash entries = %+v, want cross-origin", entries)
	}
}

// A huge body aggregates exact hits and never leaks the
// media host.
func TestHardeningHuge(t *testing.T) {
	entries := hardAnalyze("https://app.example.test/watch",
		strings.Repeat(hardVideo, 2000))
	by := verdicts(entries)
	if e := by[VerdictHTTPMediaSource]; e.Hits != 2000 || !e.Loud {
		t.Fatalf("entries = %+v, want 2000 loud hits", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "media.example") {
			t.Fatalf("detail leaks host: %s", e.Detail())
		}
	}
}

// Octal IPv4 spelling of the page host is same-host; an
// out-of-range IPv4 lookalike is a different host name.
func TestHardeningIPv4Spellings(t *testing.T) {
	entries := hardAnalyze("https://127.0.0.1/watch",
		`<video src="https://0177.0.0.1/v.mp4"></video>`)
	if len(entries) != 0 {
		t.Fatalf("octal entries = %+v, want none", entries)
	}
	entries = hardAnalyze("https://127.0.0.1/watch",
		`<video src="https://999.1/v.mp4"></video>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginMedia {
		t.Fatalf("invalid ipv4 entries = %+v, want cross-origin", entries)
	}
}
