package protocolhandlerguard

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: code the browser runs from a string
// must inventory like the direct form however it is
// reached -- indirect (comma) eval, eval/setTimeout via
// .call/.apply, Reflect.apply, a parenthesised string, a
// multi-argument Function (last argument is the body), and
// a data: JavaScript URL handed to dynamic import. The
// same text inert, behind a lookalike member, or in a
// non-JavaScript data: URL stays quiet.
func TestReview20261229StringCodeForms(t *testing.T) {
	has := func(body string) bool {
		for _, e := range Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "GET", Status: 200, URL: "https://app.example.test/x",
			ResponseBody: body}}) {
			if e.Verdict == VerdictRegister {
				return true
			}
		}
		return false
	}
	expr := "navigator.registerProtocolHandler('web+demo','https://app.example.test/h')"
	if !has("<script>" + expr + "</script>") {
		t.Fatal("positive control lost")
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(expr))
	pct := strings.Replace(expr, "(", "%28", 1)
	for name, body := range map[string]string{
		"eval":              `<script>eval("` + expr + `")</script>`,
		"eval paren":        `<script>eval((("` + expr + `")))</script>`,
		"comma eval":        `<script>(0,eval)("` + expr + `")</script>`,
		"comma window eval": `<script>(0,window.eval)("` + expr + `")</script>`,
		"eval call":         `<script>eval.call(null,"` + expr + `")</script>`,
		"eval apply":        `<script>window.eval.apply(null,["` + expr + `"])</script>`,
		"reflect apply":     `<script>Reflect.apply(eval,null,["` + expr + `"])</script>`,
		"timer call":        `<script>setTimeout.call(window,"` + expr + `",0)</script>`,
		"function multi":    `<script>Function("x","return ` + expr + `")()</script>`,
		"import data":       `<script>import("data:text/javascript,` + expr + `")</script>`,
		"import data pct":   `<script>import("data:text/javascript;charset=utf-8,` + pct + `")</script>`,
		"import data b64":   `<script>import("data:application/javascript;base64,` + b64 + `")</script>`,
		"import template":   "<script>import(`data:text/javascript," + expr + "`)</script>",
	} {
		if !has(body) {
			t.Errorf("%s string form missed", name)
		}
	}
	for name, body := range map[string]string{
		"inert string":    `<script>var s = "` + expr + `"</script>`,
		"member eval":     `<script>foo.eval("` + expr + `")</script>`,
		"member call":     `<script>foo.eval.call(null,"` + expr + `")</script>`,
		"reflect member":  `<script>Reflect.apply(foo.eval,null,["` + expr + `"])</script>`,
		"member import":   `<script>obj.import("data:text/javascript,` + expr + `")</script>`,
		"data plain":      `<script>import("data:text/plain,` + expr + `")</script>`,
		"data html":       `<script>import("data:text/html,` + expr + `")</script>`,
		"benign eval":     `<script>eval("console.log(1)")</script>`,
		"benign function": `<script>Function("x","return 1")()</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
