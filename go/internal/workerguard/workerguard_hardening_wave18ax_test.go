package workerguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave18 AX: same-scheme references without a double
// slash are relative paths on the base origin (WHATWG),
// cross-scheme ones name the authority, and an https
// worker on an http page is cross-origin loud.
func TestWave18AXSchemeRelativeRefs(t *testing.T) {
	quiet := []struct{ pageURL, body string }{
		{"https://app.example.test/app",
			`<script>new Worker("https:cdn.other.test/w.js")</script>`},
		{"https://app.example.test/app",
			`<script>new Worker("https:/cdn.other.test/w.js")</script>`},
		{"https://app.example.test/app",
			`<script>new Worker(new URL("https:cdn.other.test/w.js","https://app.example.test/"))</script>`},
	}
	for _, tc := range quiet {
		entries := Analyze([]models.Exchange{page(tc.pageURL, tc.body)})
		if len(entries) != 1 || entries[0].Loud {
			t.Errorf("%s %q entries = %+v, want one quiet",
				tc.pageURL, tc.body, entries)
		}
	}
	loud := []struct{ pageURL, body string }{
		{"https://app.example.test/app",
			`<script>new Worker("http:cdn.other.test/w.js")</script>`},
		{"https://app.example.test/app",
			`<script>new Worker("http:/cdn.other.test/w.js")</script>`},
		{"https://app.example.test/app",
			`<script>new Worker("https://cdn.other.test/w.js")</script>`},
		{"http://app.example.test/app",
			`<script>new Worker("https://app.example.test/w.js")</script>`},
		{"http://app.example.test/app",
			`<script>new Worker(new URL("w.js","https://app.example.test/"))</script>`},
	}
	for _, tc := range loud {
		entries := Analyze([]models.Exchange{page(tc.pageURL, tc.body)})
		if !verdicts(entries)[VerdictCrossOriginScript].Loud {
			t.Errorf("%s %q entries = %+v, want cross loud",
				tc.pageURL, tc.body, entries)
		}
	}
	if got := cleanURLRefAgainst("https:/cdn.other.test/w.js", "https"); got != "/cdn.other.test/w.js" {
		t.Errorf("cleanURLRefAgainst same-scheme = %q", got)
	}
	if got := cleanURLRefAgainst("http:/cdn.other.test/w.js", "https"); got != "http://cdn.other.test/w.js" {
		t.Errorf("cleanURLRefAgainst cross-scheme = %q", got)
	}
}

// A locally bound Worker/window (function or arrow
// parameter, import, destructuring) is not the platform
// constructor; a renamed destructuring still binds the
// alias, including among other properties.
func TestWave18AXShadowAndDestructure(t *testing.T) {
	quiet := []string{
		`<script>function f(Worker){return new Worker("http://cdn.other.test/w.js")}</script>`,
		`<script>const f=(Worker)=>new Worker("http://cdn.other.test/w.js")</script>`,
		`<script>function f(window){return new window.Worker("http://cdn.other.test/w.js")}</script>`,
		`<script>const {window}=foo;new window.Worker("http://cdn.other.test/w.js")</script>`,
		`<script>import Worker from "./w.js";new Worker("http://cdn.other.test/w.js")</script>`,
	}
	for _, body := range quiet {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body)})
		if len(entries) != 0 {
			t.Errorf("body %q entries = %+v, want none", body, entries)
		}
	}
	loud := []string{
		`<script>const {Worker:W,location}=window;new W("http://cdn.other.test/w.js")</script>`,
		`<script>const {location,SharedWorker:SW}=globalThis;new SW("http://cdn.other.test/w.js")</script>`,
		`<script>const {Worker:W}=window;new Worker("http://cdn.other.test/w.js")</script>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body)})
		if !verdicts(entries)[VerdictHTTPScript].Loud {
			t.Errorf("body %q entries = %+v, want http loud", body, entries)
		}
	}
}

// Annex B HTML-like comments in JS run to end of line:
// the classic script-hiding shape still executes, and a
// hashbang line does not swallow the script.
func TestWave18AXAnnexBComments(t *testing.T) {
	loud := []string{
		"<script><!--\nnew Worker(\"http://cdn.other.test/w.js\")\n--></script>",
		"<script><!-- hidden\nnew Worker(\"http://cdn.other.test/w.js\")\n//--></script>",
		"#!/usr/bin/env node\nnew Worker(\"http://cdn.other.test/w.js\")",
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/app", body)})
		if !verdicts(entries)[VerdictHTTPScript].Loud {
			t.Errorf("body %q entries = %+v, want http loud", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page(
		"https://app.example.test/app",
		`<script><!-- new Worker("http://cdn.other.test/w.js") --></script>`)})
	if len(entries) != 0 {
		t.Errorf("same-line html comment entries = %+v, want none", entries)
	}
}
