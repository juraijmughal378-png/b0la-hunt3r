package domsink

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: script-data double escape — <!--<script>
// puts the tokenizer in the double-escaped state, so the
// inner </script> only ends the double escape and code
// after it is still script a browser runs. Reflect.set
// on innerHTML is the same sink spelled reflectively.
func TestReview20261229DoubleEscapeAndReflectSet(t *testing.T) {
	for _, body := range []string{
		`<script><!--
<script>
</script>
el.innerHTML=location.hash</script>`,
		`<script>Reflect.set(el,"innerHTML",location.hash)</script>`,
		`<script>Reflect.set(el,'outerHTML',location.hash)</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if e, ok := verdicts(entries)[VerdictSourceAndSink]; !ok || !e.Loud {
			t.Errorf("sink %q not judged: %+v", body, entries)
		}
	}
	// Controls: without the <!-- escape the inner close
	// really ends the script; Reflect.set on a benign
	// property and a commented sink stay quiet; ordinary
	// sink still loud.
	for _, body := range []string{
		`<script><script></script>el.innerHTML=location.hash</script>`,
		`<script>Reflect.set(el,"textContent",location.hash)</script>`,
		`<script>// el.innerHTML=location.hash</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if _, ok := verdicts(entries)[VerdictSourceAndSink]; ok {
			t.Errorf("inert/benign %q judged source+sink: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page(`<script>el.innerHTML=location.hash</script>`)})
	if e, ok := verdicts(entries)[VerdictSourceAndSink]; !ok || !e.Loud {
		t.Errorf("ordinary sink: %+v", entries)
	}
}
