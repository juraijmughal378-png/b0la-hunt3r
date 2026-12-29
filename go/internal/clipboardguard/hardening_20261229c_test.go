package clipboardguard

import "testing"

// Third pass 2026-12-29: Reflect.get alias/bind forms are
// the same property read: the three-argument receiver
// form, window.Reflect, an alias of Reflect or of
// Reflect.get (assignment, destructuring, bound), and
// chains of those. A member lookalike, a shadowed
// Reflect, or an alias reassigned away stays inert.
func TestHardening20261229cReflectAliasBind(t *testing.T) {
	for _, expr := range []string{
		"<script>Reflect.get(navigator, 'clipboard', navigator).readText()</script>",
		"<script>window.Reflect.get(navigator, 'clipboard').readText()</script>",
		"<script>const R = Reflect; R.get(navigator, 'clipboard').readText()</script>",
		"<script>const g = Reflect.get; g(navigator, 'clipboard').readText()</script>",
		"<script>const {get: g} = Reflect; g(navigator, 'clipboard').readText()</script>",
		"<script>const {get} = Reflect; get(navigator, 'clipboard').readText()</script>",
		"<script>const g = Reflect.get.bind(null); g(navigator, 'clipboard').readText()</script>",
		"<script>Reflect.get.bind(null)(navigator, 'clipboard').readText()</script>",
		"<script>const R = Reflect; const g = R.get; g(navigator, 'clipboard').readText()</script>",
		"<script>const R = window.Reflect; R.get(navigator, 'clipboard').readText()</script>",
	} {
		if got := h29bVerdicts(expr); got[VerdictRead] == 0 {
			t.Errorf("missed %q: %v", expr, got)
		}
	}
	for _, expr := range []string{
		"<script>foo.Reflect.get(navigator, 'clipboard').readText()</script>",
		"<script>let R = Reflect; R = fake; R.get(navigator, 'clipboard').readText()</script>",
		"<script>const g = foo.get; g(navigator, 'clipboard').readText()</script>",
		"<script>const {get: g} = foo; g(navigator, 'clipboard').readText()</script>",
		"<script>let g = Reflect.get; g = fake; g(navigator, 'clipboard').readText()</script>",
		"<script>const Reflect = fake; Reflect.get(navigator, 'clipboard').readText()</script>",
	} {
		if got := h29bVerdicts(expr); len(got) != 0 {
			t.Errorf("false positive %q: %v", expr, got)
		}
	}
}
