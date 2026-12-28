package presentationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-AU review (2026-12-28), third pass: a string handed
// to eval / Function / setTimeout / setInterval is code the
// browser runs, so the plain shape inside it inventories
// exactly like the direct form; the same text in an inert
// string, or handed to a lookalike member eval, stays quiet.
func TestReview20261228cStringEval(t *testing.T) {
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
	expr := "new PresentationRequest(['https://app.example.test/r'])"
	if !has("<script>" + expr + "</script>") {
		t.Fatal("positive control lost")
	}
	for name, body := range map[string]string{
		"eval":          `<script>eval("` + expr + `")</script>`,
		"window eval":   `<script>window.eval('` + expr + `')</script>`,
		"Function":      `<script>Function("return ` + expr + `")()</script>`,
		"new Function":  `<script>new Function("return ` + expr + `")()</script>`,
		"setTimeout":    `<script>setTimeout("` + expr + `", 0)</script>`,
		"setInterval":   `<script>setInterval("` + expr + `", 1000)</script>`,
		"eval concat":   `<script>eval("new Present" + "ationRequest(['https://app.example.test/r'])")</script>`,
		"eval template": "<script>eval(`" + expr + "`)</script>",
	} {
		if !has(body) {
			t.Errorf("%s string form missed", name)
		}
	}
	for name, body := range map[string]string{
		"inert string":  `<script>var s = "` + expr + `"</script>`,
		"member eval":   `<script>foo.eval("` + expr + `")</script>`,
		"benign eval":   `<script>eval("console.log(1)")</script>`,
		"timer fn form": `<script>setTimeout(function(){}, 0)</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
