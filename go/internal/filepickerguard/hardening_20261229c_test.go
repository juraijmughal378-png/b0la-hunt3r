package filepickerguard

import "testing"

// Third pass 2026-12-29: Reflect.get alias/bind forms are
// the same property read: the three-argument receiver
// form, window.Reflect, an alias of Reflect or of
// Reflect.get (assignment, destructuring, bound), and
// chains of those. A member lookalike, a shadowed
// Reflect, or an alias reassigned away stays inert.
func TestHardening20261229cReflectAliasBind(t *testing.T) {
	for _, expr := range []string{
		"<script>Reflect.get(window, 'showSaveFilePicker', window).call(window)</script>",
		"<script>window.Reflect.get(window, 'showSaveFilePicker').call(window)</script>",
		"<script>const R = Reflect; R.get(window, 'showSaveFilePicker').call(window)</script>",
		"<script>const g = Reflect.get; g(window, 'showSaveFilePicker').call(window)</script>",
		"<script>const {get: g} = Reflect; g(window, 'showSaveFilePicker').call(window)</script>",
		"<script>const {get} = Reflect; get(window, 'showSaveFilePicker').call(window)</script>",
		"<script>const g = Reflect.get.bind(null); g(window, 'showSaveFilePicker').call(window)</script>",
		"<script>Reflect.get.bind(null)(window, 'showSaveFilePicker').call(window)</script>",
		"<script>const R = Reflect; const g = R.get; g(window, 'showSaveFilePicker').call(window)</script>",
		"<script>const R = window.Reflect; R.get(window, 'showSaveFilePicker').call(window)</script>",
	} {
		if got := h29bVerdicts(expr); got[VerdictSavePicker] == 0 {
			t.Errorf("missed %q: %v", expr, got)
		}
	}
	for _, expr := range []string{
		"<script>foo.Reflect.get(window, 'showSaveFilePicker').call(window)</script>",
		"<script>let R = Reflect; R = fake; R.get(window, 'showSaveFilePicker').call(window)</script>",
		"<script>const g = foo.get; g(window, 'showSaveFilePicker').call(window)</script>",
		"<script>const {get: g} = foo; g(window, 'showSaveFilePicker').call(window)</script>",
		"<script>let g = Reflect.get; g = fake; g(window, 'showSaveFilePicker').call(window)</script>",
		"<script>const Reflect = fake; Reflect.get(window, 'showSaveFilePicker').call(window)</script>",
	} {
		if got := h29bVerdicts(expr); len(got) != 0 {
			t.Errorf("false positive %q: %v", expr, got)
		}
	}
}
