package mixedcontent

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 2 (2026-12-16): adversarial shapes. Every
// behaviour change below was confirmed failing first.

func hardAnalyze(body string) []Entry {
	return Analyze([]models.Exchange{
		page("https://app.example.test/home", body),
	})
}

func TestHardeningInertMixedShapesDoNotFlag(t *testing.T) {
	cases := map[string]string{
		"commented":    `<!-- <script src="http://evil.example.test/a.js"></script> -->`,
		"quoted title": `<script title=" src=http://evil.example.test/a.js "></script>`,
		"data-src":     `<script data-src="http://evil.example.test/a.js"></script>`,
		// First duplicate attribute wins.
		"duplicate src": `<script src="https://cdn.example.test/a.js" src="http://evil.example.test/a.js"></script>`,
		// Inert formaction carriers.
		"button type button": `<button type="button" formaction="http://evil.example.test/submit">x</button>`,
		"input type text":    `<input type="text" formaction="http://evil.example.test/submit">`,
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

func TestHardeningRealMixedShapesFlag(t *testing.T) {
	active := map[string]string{
		"entity src":        `<script src="http://evil&#46;example.test/a.js"></script>`,
		"backslash src":     `<script src="http:\\evil.example.test/a.js"></script>`,
		"tab in scheme":     "<script src=\"ht\ttp://evil.example.test/a.js\"></script>",
		"solidus attr":      `<script/src="http://evil.example.test/a.js"></script>`,
		"button formaction": `<button formaction="http://evil.example.test/submit">x</button>`,
		"input formaction":  `<input type="submit" formaction="http://evil.example.test/submit">`,
	}
	for name, body := range active {
		t.Run(name, func(t *testing.T) {
			entries := hardAnalyze(body)
			if e, ok := verdicts(entries)[VerdictActiveHTTP]; !ok || !e.Loud {
				t.Fatalf("entries = %+v", entries)
			}
		})
	}
	passive := map[string]string{
		"img srcset":       `<img srcset="https://img.example.test/a.png 1x, http://img.example.test/b.png 2x">`,
		"source srcset":    `<picture><source srcset="http://img.example.test/a.png"></picture>`,
		"link imagesrcset": `<link rel="preload" as="image" imagesrcset="http://img.example.test/a.png">`,
		"video poster":     `<video poster="http://img.example.test/p.jpg"></video>`,
		"entity poster":    `<video poster="http://img&#46;example.test/p.jpg"></video>`,
	}
	for name, body := range passive {
		t.Run(name, func(t *testing.T) {
			entries := hardAnalyze(body)
			if e, ok := verdicts(entries)[VerdictPassiveHTTP]; !ok || e.Loud {
				t.Fatalf("entries = %+v", entries)
			}
		})
	}
}

func TestHardeningProtocolRelativeRelation(t *testing.T) {
	// Protocol-relative inherits https, so the same host is
	// same-origin in the shape (not cross-origin).
	entries := hardAnalyze(`<img src="//app.example.test/a.png">`)
	e, ok := verdicts(entries)[VerdictHTTPSSubresource]
	if !ok || len(e.Shapes) != 1 || e.Shapes[0] != "img:protocol-relative:same-origin" {
		t.Fatalf("entries = %+v", entries)
	}
	entries = hardAnalyze(`<img src="//img.example.test/a.png">`)
	e, ok = verdicts(entries)[VerdictHTTPSSubresource]
	if !ok || e.Shapes[0] != "img:protocol-relative:cross-origin" {
		t.Fatalf("entries = %+v", entries)
	}
	// Leading-zero default port is same-origin.
	entries = hardAnalyze(`<script src="https://app.example.test:0443/a.js"></script>`)
	e, ok = verdicts(entries)[VerdictHTTPSSubresource]
	if !ok || e.Shapes[0] != "script:https:same-origin" {
		t.Fatalf("entries = %+v", entries)
	}
	// Huge srcset does not hang or leak.
	body := `<img srcset="` + strings.Repeat("https://img.example.test/a.png 1x, ", 2000) +
		`http://img.example.test/b.png 2x">`
	entries = hardAnalyze(body)
	if _, ok := verdicts(entries)[VerdictPassiveHTTP]; !ok {
		t.Fatalf("huge srcset entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "img.example.test") {
		t.Fatalf("detail leaks host: %s", entries[0].Detail())
	}
}

func TestHardeningUnterminatedCommentAndPortZero(t *testing.T) {
	entries := hardAnalyze(`<p>hi</p><!-- <script src="http://evil.example.test/a.js"></script>`)
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	entries = hardAnalyze(`<script src="https://app.example.test:0/a.js"></script>`)
	e, ok := verdicts(entries)[VerdictHTTPSSubresource]
	if !ok || e.Shapes[0] != "script:https:cross-origin" {
		t.Fatalf("entries = %+v", entries)
	}
}
