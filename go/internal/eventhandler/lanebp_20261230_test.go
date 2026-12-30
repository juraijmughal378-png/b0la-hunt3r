package eventhandler

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane BP wave9 (2026-12-30): alias / Reflect /
// string-eval spellings inside a handler body reach the
// same dangerous sink as the plain spelling.
func TestLaneBP20261230AliasReflectStringEval(t *testing.T) {
	for _, code := range []string{
		`const e=eval;e(x)`,
		`const e=window.eval;e(x)`,
		`let f=Function;f(x)()`,
		`const t=setTimeout;t('go()')`,
		`const {eval:e}=window;e(x)`,
		`const w=window;w.eval(x)`,
		`Reflect.apply(eval,null,[x])`,
		`Reflect.get(window,'eval')(x)`,
		`Reflect.construct(Function,['x'])()`,
		`Reflect.apply(setTimeout,window,['go()'])`,
		`Function.call(null,'x')()`,
		`setTimeout.call(window,'go()')`,
		`setInterval.apply(window,['go()'])`,
		`(()=>{}).constructor('x')()`,
		`eval(x)`,
	} {
		body := `<button onclick="` + code + `">a</button>`
		got := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)})
		if len(got) != 1 || got[0].Verdict != VerdictDangerousHandler || !got[0].Loud {
			t.Errorf("dangerous spelling %q not loud: %+v", code, got)
		}
	}
	// Positive controls: benign/reassigned aliases,
	// ordinary-object properties, Reflect on benign
	// names, and a function-argument timer stay quiet.
	for _, code := range []string{
		`const e=save;e(x)`,
		`let e=eval;e=save;e(x)`,
		`const e=foo.eval;e(x)`,
		`foo.Function.call(null,'x')()`,
		`Reflect.apply(save,null,[x])`,
		`Reflect.get(window,'save')(x)`,
		`const t=setTimeout;t(save)`,
		`save()`,
	} {
		body := `<button onclick="` + code + `">a</button>`
		got := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)})
		if len(got) != 1 || got[0].Verdict != VerdictInlineHandlers || got[0].Loud {
			t.Errorf("benign control %q not quiet: %+v", code, got)
		}
	}
}
