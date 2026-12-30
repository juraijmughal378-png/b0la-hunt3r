package motionguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AB wave4 (2026-12-30): string-eval spellings a
// browser runs identically to the direct shapes. The
// Function constructor's body is its LAST argument —
// earlier arguments are parameter names, so lexing the
// first literal both missed multi-argument bodies and
// inventoried a parameter name as code. Reflect.apply
// of eval/Function and a parenthesised (window.)eval
// likewise ran the string invisibly.
func TestLaneABStringEvalForms(t *testing.T) {
	body := `DeviceMotionEvent.requestPermission()`
	positives := map[string]string{
		"direct control":          body,
		"function single arg":     `Function('` + body + `')()`,
		"function two args":       `Function('x','` + body + `')()`,
		"function three args":     `new Function('a','b','` + body + `')()`,
		"window function concat":  `window.Function('x','DeviceMotionEvent.'+'requestPermission()')()`,
		"function call":           `Function.call(null,'x','` + body + `')()`,
		"function apply":          `Function.apply(null,['x','` + body + `'])()`,
		"reflect apply eval":      `Reflect.apply(eval,null,['` + body + `'])`,
		"reflect apply win eval":  `Reflect.apply(window.eval,undefined,['` + body + `'])`,
		"reflect apply function":  `Reflect.apply(Function,null,['x','` + body + `'])()`,
		"reflect construct fn":    `Reflect.construct(Function,['x','` + body + `'])()`,
		"paren eval":              `(eval)('` + body + `')`,
		"paren window eval":       `(window.eval)('` + body + `')`,
		"double paren eval":       `((globalThis.eval))('` + body + `')`,
		"paren function two args": `(Function)('x','` + body + `')()`,
	}
	for name, js := range positives {
		got := Analyze([]models.Exchange{ex(
			"https://app.example.test/x", "<script>"+js+"</script>")})
		found := false
		for _, e := range got {
			if e.Verdict == VerdictPermission {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: permission verdict not in %+v", name, got)
		}
	}

	negatives := map[string]string{
		// First Function argument is a parameter name,
		// never code: only the last argument is the body.
		"function param name":   `Function('DeviceMotionEvent','return 1')()`,
		"function nonlit body":  `Function('` + body + `',someVar)()`,
		"construct param name":  `Reflect.construct(Function,['DeviceMotionEvent','return 1'])()`,
		"foreign function":      `foo.Function('x','` + body + `')()`,
		"foreign reflect apply": `Reflect.apply(foo.eval,null,['` + body + `'])`,
		"foreign paren eval":    `(foo.eval)('` + body + `')`,
	}
	for name, js := range negatives {
		got := Analyze([]models.Exchange{ex(
			"https://app.example.test/x", "<script>"+js+"</script>")})
		if len(got) != 0 {
			t.Errorf("%s: inert shape flagged: %+v", name, got)
		}
	}
}
