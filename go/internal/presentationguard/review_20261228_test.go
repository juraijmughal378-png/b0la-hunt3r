package presentationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-O review (2026-12-28): an iframe srcdoc document and
// a javascript: URL are executable surfaces; a sandboxed
// srcdoc without allow-scripts and a javascript: URL on a
// non-activating attribute are inert. A stray '>' in
// attribute text (quote desync) must not hang the scanner.
func TestReview20261228SrcdocAndJSURL(t *testing.T) {
	expr := "new PresentationRequest(['https://app.example.test/r'])"
	has := func(body string) bool {
		for _, e := range Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "GET", Status: 200, URL: "https://app.example.test/x",
			ResponseBody: body}}) {
			if e.Verdict == VerdictRequest {
				return true
			}
		}
		return false
	}
	if !has("<script>" + expr + "</script>") {
		t.Fatal("positive control lost")
	}
	if !has(`<iframe srcdoc="<script>` + expr + `</script>"></iframe>`) {
		t.Error("srcdoc script missed")
	}
	if !has(`<a href="javascript:` + expr + `">x</a>`) {
		t.Error("javascript: href missed")
	}
	if !has(`<form action="javascript:` + expr + `"></form>`) {
		t.Error("javascript: form action missed")
	}
	if has(`<iframe sandbox srcdoc="<script>` + expr + `</script>"></iframe>`) {
		t.Error("sandboxed srcdoc (no allow-scripts) flagged")
	}
	if has(`<div title="javascript:` + expr + `">x</div>`) {
		t.Error("javascript: in inert attribute flagged")
	}
	for _, inert := range []string{"template", "textarea", "title",
		"xmp", "noscript"} {
		if has("<" + inert + "><script>" + expr + "</script></" + inert + ">") {
			t.Errorf("script inside <%s> flagged", inert)
		}
	}
	if has(`<plaintext><script>` + expr + `</script>`) {
		t.Error("script after <plaintext> flagged")
	}
	if !has(`<textarea>quoted</textarea><script>` + expr + `</script>`) {
		t.Error("real script after inert element missed")
	}
	if !has(`<div a='x'['>']></div><script>` + expr + `</script>`) {
		t.Error("stray > in attribute text lost the real script")
	}
}
