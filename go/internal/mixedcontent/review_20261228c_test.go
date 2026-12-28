package mixedcontent

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-AU review (2026-12-28), third pass: loads beyond the
// primary src/href attribute — an <a ping> beacon, the
// obsolete background attribute, SVG href/xlink:href loads
// (script active, image/use/feImage passive) and the CSS
// image-set() string form — downgrade exactly like the
// plain forms; https forms and plain navigation/citation
// hrefs stay quiet.
func TestReview20261228cSecondaryLoads(t *testing.T) {
	has := func(body, verdict string) bool {
		for _, e := range Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "GET", Status: 200, URL: "https://app.example.test/x",
			ResponseBody: body}}) {
			if e.Verdict == verdict {
				return true
			}
		}
		return false
	}
	if !has(`<script src="http://cdn.example.test/x.js"></script>`,
		VerdictActiveHTTP) {
		t.Fatal("positive control lost")
	}
	for name, body := range map[string]string{
		"a ping":           `<a href="https://app.example.test/" ping="http://tracker.example.test/p">x</a>`,
		"area ping":        `<map><area href="https://app.example.test/" ping="http://tracker.example.test/p"></map>`,
		"body background":  `<body background="http://cdn.example.test/bg.png"></body>`,
		"table background": `<table background="http://cdn.example.test/bg.png"></table>`,
		"td background":    `<td background="http://cdn.example.test/bg.png"></td>`,
		"svg image xlink":  `<svg><image xlink:href="http://cdn.example.test/i.png"/></svg>`,
		"svg use href":     `<svg><use href="http://cdn.example.test/s.svg#x"/></svg>`,
		"svg feImage":      `<svg><feImage href="http://cdn.example.test/i.png"/></svg>`,
		"css image-set":    `<style>.a{background:image-set("http://cdn.example.test/i.png" 1x)}</style>`,
	} {
		if !has(body, VerdictPassiveHTTP) {
			t.Errorf("%s passive http load missed", name)
		}
	}
	if !has(`<svg><script xlink:href="http://cdn.example.test/x.js"></script></svg>`,
		VerdictActiveHTTP) {
		t.Error("svg script xlink:href active load missed")
	}
	for name, body := range map[string]string{
		"https ping":       `<a href="https://app.example.test/" ping="https://tracker.example.test/p">x</a>`,
		"https background": `<body background="https://cdn.example.test/bg.png"></body>`,
		"navigation href":  `<a href="http://app.example.test/x">x</a>`,
		"cite href":        `<blockquote cite="http://app.example.test/x">y</blockquote>`,
	} {
		if has(body, VerdictPassiveHTTP) || has(body, VerdictActiveHTTP) {
			t.Errorf("%s control flagged", name)
		}
	}
}
