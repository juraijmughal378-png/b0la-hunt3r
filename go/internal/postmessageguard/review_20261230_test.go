package postmessageguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-30 (Lane O wave2): indirect invocation
// spellings execute identically to the direct send /
// listener shapes -- .call/.apply on the method,
// Reflect.apply, Reflect.get(...).call, a const bound
// alias and a destructured alias. A shadowed Reflect, a
// reassigned alias and a foreign addEventListener stay
// inert, and a payload secret never reaches the entry.
func TestReview20261230IndirectWildcard(t *testing.T) {
	if got := verdicts(Analyze([]models.Exchange{page(
		`<script>window.postMessage('x','*')</script>`)})); got[VerdictWildcardTarget].Hits != 1 {
		t.Fatalf("positive control: %+v", got)
	}
	for name, body := range map[string]string{
		"call":             `<script>window.postMessage.call(window,'SECRET123','*')</script>`,
		"apply":            `<script>window.postMessage.apply(window,['SECRET123','*'])</script>`,
		"reflect apply":    `<script>Reflect.apply(window.postMessage,window,['SECRET123','*'])</script>`,
		"reflect get call": `<script>Reflect.get(window,'postMessage').call(window,'SECRET123','*')</script>`,
		"bound alias":      `<script>const pm=window.postMessage.bind(window);pm('SECRET123','*')</script>`,
		"destructured":     `<script>const {postMessage:pm}=window;pm.call(window,'SECRET123','*')</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		e, ok := verdicts(entries)[VerdictWildcardTarget]
		if !ok || !e.Loud || e.Hits != 1 {
			t.Errorf("%s missed: %+v", name, entries)
		}
		for _, entry := range entries {
			if strings.Contains(entry.Detail()+strings.Join(entry.Shapes, " "), "SECRET123") {
				t.Errorf("%s leaked payload secret: %+v", name, entry)
			}
		}
	}
	// Explicit target through .call stays the quiet shape.
	entries := Analyze([]models.Exchange{page(
		`<script>window.postMessage.call(window,'x','https://peer.example.net')</script>`)})
	if _, ok := verdicts(entries)[VerdictExplicitTarget]; !ok {
		t.Errorf("explicit .call target missed: %+v", entries)
	}
	// Bound listener alias registers a real listener.
	entries = Analyze([]models.Exchange{page(
		`<script>const a=window.addEventListener.bind(window);a('message',e=>act(e.data))</script>`)})
	if e, ok := verdicts(entries)[VerdictListenerNoOriginCheck]; !ok || !e.Loud {
		t.Errorf("bound listener alias missed: %+v", entries)
	}
	for name, body := range map[string]string{
		"shadowed Reflect":   `<script>const Reflect={apply:(f,t,a)=>{}};Reflect.apply(window.postMessage,window,['x','*'])</script>`,
		"reassigned alias":   `<script>let pm=window.postMessage.bind(window);pm=()=>{};pm('x','*')</script>`,
		"foreign listener":   `<script>const a=foo.addEventListener.bind(foo);a('message',e=>act(e.data))</script>`,
		"foreign reflect fn": `<script>Reflect.apply(foo.send,foo,['x','*'])</script>`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Errorf("%s inert control flagged: %+v", name, entries)
		}
	}
}
