package relguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass: link/base tokens in
// "in select"/"in frameset" mode are ignored, and a
// link parsed before the <base> was fetched against
// the page URL — a later base does not retarget it.
func TestReview20261229bLinkBaseOrderAndSelect(t *testing.T) {
	const home = "https://app.example.test/home"
	for _, body := range []string{
		`<select><link rel="preload" as="script" href="http://cdn.example.test/x.js"></select>`,
		`<frameset><link rel="preload" as="script" href="http://cdn.example.test/x.js"></frameset>`,
		`<select><base href="http://evil.example.test/"></select><link rel="preload" as="script" href="/x.js">`,
		`<link rel="preload" as="script" href="/x.js"><base href="http://evil.example.test/">`,
		`<link rel="canonical" href="/x"><base href="https://evil.example.test/">`,
	} {
		if entries := Analyze([]models.Exchange{page(home, body)}); len(entries) != 0 {
			t.Errorf("inert/unretargeted %q judged: %+v", body, entries)
		}
	}
	for _, body := range []string{
		`<base href="http://evil.example.test/"><link rel="preload" as="script" href="/x.js">`,
		`<select></select><link rel="preload" as="script" href="http://cdn.example.test/x.js">`,
		`<link rel="preload" as="script" href="http://cdn.example.test/x.js">`,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictHTTPCodePreload]; !ok || !e.Loud {
			t.Errorf("live preload %q: %+v", body, entries)
		}
	}
}
