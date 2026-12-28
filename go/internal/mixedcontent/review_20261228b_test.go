package mixedcontent

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-Y review (2026-12-28): an http subresource on an
// element carrying an onbegin/onplay handler, and an http
// form action, inventory exactly like the plain forms;
// an https form action stays quiet.
func TestReview20261228bHandlersAndForm(t *testing.T) {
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
	if !has(`<video onplay="x" src="http://cdn.example.test/v.mp4"></video>`,
		VerdictPassiveHTTP) {
		t.Error("onplay video http src missed")
	}
	if !has(`<svg><animate onbegin="x"></animate>`+
		`<img src="http://cdn.example.test/i.png"></svg>`,
		VerdictPassiveHTTP) {
		t.Error("onbegin-adjacent http img missed")
	}
	if !has(`<form action="http://app.example.test/submit"></form>`,
		VerdictActiveHTTP) {
		t.Error("http form action missed")
	}
	if has(`<form action="https://app.example.test/submit"></form>`,
		VerdictActiveHTTP) {
		t.Error("https form action flagged active")
	}
}
