package mediaguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 57: WHATWG special-scheme spellings of an http
// source judge like http://host; same-scheme relative
// spellings do not.
func TestWave57SchemeSpellings(t *testing.T) {
	for _, src := range []string{
		"http:media.example.test/v.mp4",
		"http:/media.example.test/v.mp4",
		`http:\\media.example.test\v.mp4`,
		"http:///media.example.test/v.mp4",
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/watch",
				`<video src="`+src+`"></video>`),
		})
		if _, ok := verdicts(entries)[VerdictHTTPMediaSource]; !ok {
			t.Fatalf("src %q entries = %+v, want http-media loud", src, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/watch",
			`<video src="https:app.example.test/v.mp4"></video>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v, want none (same-scheme relative)", entries)
	}
}

// Wave 57: loopback http sources are secure-context, not
// mixed content; lookalike hosts stay loud. Cross-origin
// inventory still records a different loopback spelling
// only when the host truly differs.
func TestWave57LoopbackQuiet(t *testing.T) {
	for _, src := range []string{
		"http://127.0.0.1:8080/v.mp4",
		"http://127.1/v.mp4",
		"http://2130706433/v.mp4",
		"http://[::1]/v.mp4",
		"http://localhost./v.mp4",
		"http://dev.localhost/v.mp4",
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/watch",
				`<video src="`+src+`"></video><track src="`+src+`">`),
		})
		for _, e := range entries {
			if e.Loud {
				t.Fatalf("src %q loud entry %+v, want quiet", src, e)
			}
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/watch",
			`<video src="http://127.0.0.1.evil.example.test/v.mp4"></video>`),
	})
	if _, ok := verdicts(entries)[VerdictHTTPMediaSource]; !ok {
		t.Fatalf("entries = %+v, want loud lookalike", entries)
	}
}

// Wave 57: abrupt comment closes do not swallow live
// media; inert contexts stay quiet.
func TestWave57AbruptCommentsAndInert(t *testing.T) {
	for _, body := range []string{
		`<!--><video src="http://media.example.test/v.mp4"></video>`,
		`<!-- x --!><video src="http://media.example.test/v.mp4"></video>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/watch", body),
		})
		if _, ok := verdicts(entries)[VerdictHTTPMediaSource]; !ok {
			t.Fatalf("body %q entries = %+v, want loud", body, entries)
		}
	}
	for _, body := range []string{
		`<template><video src="http://media.example.test/v.mp4"></video></template>`,
		`<textarea><video src="http://media.example.test/v.mp4"></video></textarea>`,
		`<script>const s = '<video src="http://media.example.test/v.mp4">';</script>`,
		`<video data-src="http://media.example.test/v.mp4"></video>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/watch", body),
		})
		if len(entries) != 0 {
			t.Fatalf("body %q entries = %+v, want none", body, entries)
		}
	}
}

// Wave 57: unicode before markup must not misalign the
// scanner (Kelvin-sign ToLower offset class) or panic.
func TestWave57UnicodeOffsets(t *testing.T) {
	body := strings.Repeat("\u212a\u0130", 50) +
		`<video src="http://media.example.test/v.mp4"></video>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/watch", body),
	})
	if _, ok := verdicts(entries)[VerdictHTTPMediaSource]; !ok {
		t.Fatalf("entries = %+v, want loud", entries)
	}
}

// Wave 57: identity/method padding aggregates, empty
// identity unlisted, no injection or src leak.
func TestWave57PaddingDeterminismSecrets(t *testing.T) {
	body := `<video src="http://media.example.test/v.mp4?t=canary"></video>`
	mk := func(label, method string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: method,
			Status: 200, URL: "https://app.example.test/a%0aFAKE",
			ResponseBody: body}
	}
	entries := Analyze([]models.Exchange{
		mk(" alice ", " get "), mk("alice\nFAKE", "G ET"), mk("", "GET"),
	})
	var loud *Entry
	for i := range entries {
		if entries[i].Verdict == VerdictHTTPMediaSource {
			loud = &entries[i]
		}
	}
	if loud == nil || loud.Hits != 3 {
		t.Fatalf("entries = %+v, want loud group of 3", entries)
	}
	if len(loud.Identities) != 1 || loud.Identities[0] != "alice" {
		t.Fatalf("identities = %v", loud.Identities)
	}
	if strings.Contains(loud.Detail(), "\n") ||
		strings.Contains(loud.Detail(), "canary") ||
		strings.Contains(loud.Template, "\n") {
		t.Fatalf("injection/leak: %q %q", loud.Template, loud.Detail())
	}
}
