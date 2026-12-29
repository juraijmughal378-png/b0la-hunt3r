package notificationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 adversarial pass: code handed to the global
// eval indirectly -- sequence-expression indirect eval,
// eval.call / eval.apply, and a Function built through
// Reflect.construct -- runs exactly like the direct eval /
// Function / setTimeout string forms, so the shape inside
// must inventory. The same text handed to a lookalike
// member eval, an unrelated Reflect.construct, or held in
// an inert string stays quiet.
func review20261229Verdicts(body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{page("https://app.example.test/x", body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestReview20261229StringEvalLive(t *testing.T) {
	expr := "Notification.requestPermission()"
	if got := review20261229Verdicts("<script>" + expr + "</script>"); got[VerdictRequestPermission] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	for name, body := range map[string]string{
		"eval":             `<script>eval("` + expr + `")</script>`,
		"indirect eval":    `<script>(0,eval)("` + expr + `")</script>`,
		"void indirect":    `<script>(void 0,window.eval)("` + expr + `")</script>`,
		"eval.call":        `<script>eval.call(null,"` + expr + `")</script>`,
		"eval.apply":       `<script>eval.apply(null,["` + expr + `"])</script>`,
		"reflect Function": `<script>Reflect.construct(Function,["return ` + expr + `"])()</script>`,
		"setTimeout":       `<script>setTimeout("` + expr + `",0)</script>`,
		"Function":         `<script>Function("return ` + expr + `")()</script>`,
	} {
		if got := review20261229Verdicts(body); got[VerdictRequestPermission] != 1 {
			t.Errorf("%s string form missed: %v", name, got)
		}
	}
}

func TestReview20261229StringEvalInert(t *testing.T) {
	expr := "Notification.requestPermission()"
	for name, body := range map[string]string{
		"inert string":     `<script>var s="` + expr + `"</script>`,
		"member eval":      `<script>foo.eval("` + expr + `")</script>`,
		"member indirect":  `<script>(0,foo.eval)("` + expr + `")</script>`,
		"member eval.call": `<script>foo.eval.call(null,"` + expr + `")</script>`,
		"other construct":  `<script>Reflect.construct(Other,["return ` + expr + `"])()</script>`,
		"member timer":     `<script>foo.setTimeout("` + expr + `",0)</script>`,
		"benign eval":      `<script>eval("console.log(1)")</script>`,
	} {
		if got := review20261229Verdicts(body); len(got) != 0 {
			t.Errorf("%s control flagged: %v", name, got)
		}
	}
}
