package storageguard

import "testing"

// Third pass 2026-12-29: Reflect.get alias/bind forms are
// the same property read: the three-argument receiver
// form, window.Reflect, an alias of Reflect or of
// Reflect.get (assignment, destructuring, bound), and
// chains of those. A member lookalike, a shadowed
// Reflect, or an alias reassigned away stays inert.
func TestHardening20261229cReflectAliasBind(t *testing.T) {
	for _, expr := range []string{
		"<script>Reflect.get(window, 'localStorage', window).setItem('auth_token', v)</script>",
		"<script>window.Reflect.get(window, 'localStorage').setItem('auth_token', v)</script>",
		"<script>const R = Reflect; R.get(window, 'localStorage').setItem('auth_token', v)</script>",
		"<script>const g = Reflect.get; g(window, 'localStorage').setItem('auth_token', v)</script>",
		"<script>const {get: g} = Reflect; g(window, 'localStorage').setItem('auth_token', v)</script>",
		"<script>const {get} = Reflect; get(window, 'localStorage').setItem('auth_token', v)</script>",
		"<script>const g = Reflect.get.bind(null); g(window, 'localStorage').setItem('auth_token', v)</script>",
		"<script>Reflect.get.bind(null)(window, 'localStorage').setItem('auth_token', v)</script>",
		"<script>const R = Reflect; const g = R.get; g(window, 'localStorage').setItem('auth_token', v)</script>",
		"<script>const R = window.Reflect; R.get(window, 'localStorage').setItem('auth_token', v)</script>",
	} {
		if got := h29bVerdicts(expr); got[VerdictLocalSensitiveKey] == 0 {
			t.Errorf("missed %q: %v", expr, got)
		}
	}
	for _, expr := range []string{
		"<script>foo.Reflect.get(window, 'localStorage').setItem('auth_token', v)</script>",
		"<script>let R = Reflect; R = fake; R.get(window, 'localStorage').setItem('auth_token', v)</script>",
		"<script>const g = foo.get; g(window, 'localStorage').setItem('auth_token', v)</script>",
		"<script>const {get: g} = foo; g(window, 'localStorage').setItem('auth_token', v)</script>",
		"<script>let g = Reflect.get; g = fake; g(window, 'localStorage').setItem('auth_token', v)</script>",
		"<script>const Reflect = fake; Reflect.get(window, 'localStorage').setItem('auth_token', v)</script>",
	} {
		if got := h29bVerdicts(expr); len(got) != 0 {
			t.Errorf("false positive %q: %v", expr, got)
		}
	}
}
