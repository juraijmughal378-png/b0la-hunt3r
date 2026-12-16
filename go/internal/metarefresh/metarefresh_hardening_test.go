package metarefresh

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 2 (2026-12-16): adversarial shapes. Every
// behaviour change below was confirmed failing first.

func hardAnalyze(body string) []Entry {
	return Analyze([]models.Exchange{
		page("https://app.example.test/landing", body),
	})
}

func TestHardeningInertRefreshShapesDoNotFlag(t *testing.T) {
	cases := map[string]string{
		"commented": `<!-- <meta http-equiv="refresh" content="0;url=https://evil.example.test/"> -->`,
		// data-* lookalikes are not the real attributes.
		"data attrs": `<meta data-http-equiv="refresh" data-content="0;url=https://evil.example.test/">`,
		// Attribute names inside a quoted title are inert.
		"quoted title": `<meta title=" http-equiv=refresh content=0;url=https://evil.example.test/ ">`,
		// First duplicate attribute wins.
		"duplicate content":    `<meta http-equiv="refresh" content="5;url=/home" content="0;url=https://evil.example.test/">`,
		"duplicate http-equiv": `<meta http-equiv="content-type" http-equiv="refresh" content="0;url=https://evil.example.test/">`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			for _, e := range hardAnalyze(body) {
				if e.Loud {
					t.Fatalf("loud entry for inert shape: %+v", e)
				}
			}
		})
	}
}

func TestHardeningRealRefreshShapesFlag(t *testing.T) {
	cases := map[string]string{
		"gt in quoted title": `<meta title="a>b" http-equiv="refresh" content="0;url=https://evil.example.test/">`,
		"entity target":      `<meta http-equiv="refresh" content="0;url=https://evil&#46;example.test/">`,
		"entity http-equiv":  `<meta http-equiv="refres&#104;" content="0;url=https://evil.example.test/">`,
		"backslash target":   `<meta http-equiv="refresh" content="0;url=https:\\evil.example.test/">`,
		"tab in scheme":      "<meta http-equiv=\"refresh\" content=\"0;url=ht\ttps://evil.example.test/\">",
		// The refresh grammar allows a comma separator and a
		// fractional delay with no integer part.
		"comma separator": `<meta http-equiv="refresh" content="0,url=https://evil.example.test/">`,
		"fraction delay":  `<meta http-equiv="refresh" content=".5;url=https://evil.example.test/">`,
		"solidus attr":    `<meta/http-equiv="refresh" content="0;url=https://evil.example.test/">`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			entries := hardAnalyze(body)
			if e, ok := verdicts(entries)[VerdictCrossOriginTarget]; !ok || !e.Loud {
				t.Fatalf("entries = %+v", entries)
			}
		})
	}
}

func TestHardeningDefaultPortAndHugeDelay(t *testing.T) {
	entries := hardAnalyze(`<meta http-equiv="refresh" content="5;url=https://app.example.test:443/home">`)
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginTarget || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// A delay with thousands of digits must not blow up the
	// recorded shape / detail string.
	body := `<meta http-equiv="refresh" content="` + strings.Repeat("9", 5000) +
		`;url=/home">`
	entries = hardAnalyze(body)
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries[0].Shapes[0]) > 40 || len(entries[0].Detail()) > 600 {
		t.Fatalf("shape/detail unbounded: %q", entries[0].Shapes[0])
	}
	// Zero-delay spellings still read as zero.
	for _, delay := range []string{"0", "00", "0.0", ".0"} {
		entries = hardAnalyze(`<meta http-equiv="refresh" content="` + delay + `;url=/home">`)
		if _, ok := verdicts(entries)[VerdictZeroDelay]; !ok {
			t.Fatalf("delay %s entries = %+v", delay, entries)
		}
	}
}

func TestHardeningUnterminatedCommentAndPortZero(t *testing.T) {
	entries := hardAnalyze(`<p>hi</p><!-- <meta http-equiv="refresh" content="0;url=https://evil.example.test/">`)
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	entries = hardAnalyze(`<meta http-equiv="refresh" content="5;url=https://app.example.test:0/home">`)
	if _, ok := verdicts(entries)[VerdictCrossOriginTarget]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
}
