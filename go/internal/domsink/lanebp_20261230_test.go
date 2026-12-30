package domsink

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane BP wave9 (2026-12-30): alias / Reflect /
// string-eval spellings of the eval family. A simple
// const alias of eval/Function/a timer, Reflect.apply /
// Reflect.get / Reflect.construct reaching them, and
// .call/.apply forms all execute code exactly as the
// plain spelling does; Reflect.set with a concatenated
// property name is still the innerHTML sink.
func TestLaneBP20261230AliasReflectStringEval(t *testing.T) {
	for _, body := range []string{
		`<script>const e=eval;e(x)</script>`,
		`<script>const e=window.eval;e(x)</script>`,
		`<script>let f=Function;f(x)()</script>`,
		`<script>const t=setTimeout;t("go()")</script>`,
		`<script>const {eval:e}=window;e(x)</script>`,
		`<script>const w=window;w.eval(x)</script>`,
		`<script>Reflect.apply(eval,null,[x])</script>`,
		`<script>Reflect.get(window,"eval")(x)</script>`,
		`<script>window.Reflect.get(window,"ev"+"al")(x)</script>`,
		`<script>Reflect.construct(Function,["x"])()</script>`,
		`<script>Reflect.apply(Function,null,["x"])()</script>`,
		`<script>Reflect.apply(setTimeout,window,["go()"])</script>`,
		`<script>eval.call(null,x)</script>`,
		`<script>Function.call(null,"x")()</script>`,
		`<script>setTimeout.call(window,"go()")</script>`,
		`<script>setInterval.apply(window,["go()"])</script>`,
		`<script>(()=>{}).constructor("x")()</script>`,
		`<script>eval.constructor("x")()</script>`,
		`<script>eval(x)</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if e, ok := verdicts(entries)[VerdictEvalFamily]; !ok || !e.Loud {
			t.Errorf("eval-family spelling %q not loud: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page(
		`<script>Reflect.set(el,"inner"+"HTML",location.hash)</script>`)})
	if e, ok := verdicts(entries)[VerdictSourceAndSink]; !ok || !e.Loud {
		t.Errorf("Reflect.set concat sink not judged: %+v", entries)
	}
	// Positive controls: benign aliases, a reassigned
	// alias, a same-named property of an ordinary object,
	// Reflect on benign names, and a function-argument
	// timer alias stay quiet.
	for _, body := range []string{
		`<script>const e=save;e(x)</script>`,
		`<script>let e=eval;e=save;e(x)</script>`,
		`<script>const e=foo.eval;e(x)</script>`,
		`<script>foo.eval.call(null,x)</script>`,
		`<script>Reflect.apply(save,null,[x])</script>`,
		`<script>Reflect.get(window,"save")(x)</script>`,
		`<script>foo.Reflect.get(window,"eval")(x)</script>`,
		`<script>const t=setTimeout;t(save)</script>`,
		`<script>Reflect.set(el,"text"+"Content",location.hash)</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		for _, e := range entries {
			if e.Loud {
				t.Errorf("benign control %q loud: %+v", body, entries)
			}
		}
	}
}
