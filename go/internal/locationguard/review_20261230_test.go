package locationguard

import "testing"

// Review 2026-12-30 (Lane O wave2): .apply, Reflect.apply
// and a const bound alias navigate exactly like the
// direct assign/replace call (.call was folded on
// 2026-12-29, .apply was not). A shadowed Reflect, a
// reassigned alias and a foreign foo.location stay inert.
func TestReview20261230IndirectNavigation(t *testing.T) {
	if got := review20261229Verdicts(
		`<script>location.assign('javascript:x')</script>`); got[VerdictScriptScheme] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	for name, body := range map[string]string{
		"assign apply":   `<script>location.assign.apply(location,['javascript:x'])</script>`,
		"replace apply":  `<script>window.location.replace.apply(window.location,['javascript:x'])</script>`,
		"reflect apply":  `<script>Reflect.apply(location.assign,location,['javascript:x'])</script>`,
		"reflect window": `<script>Reflect.apply(window.location.assign,window.location,['javascript:x'])</script>`,
		"bound alias":    `<script>const a=location.assign.bind(location);a('javascript:x')</script>`,
		"bound replace":  `<script>const r=window.location.replace.bind(window.location);r('javascript:x')</script>`,
	} {
		if got := review20261229Verdicts(body); got[VerdictScriptScheme] != 1 {
			t.Errorf("%s missed: %v", name, got)
		}
	}
	for name, body := range map[string]string{
		"shadowed Reflect": `<script>const Reflect={apply:(f,t,a)=>{}};Reflect.apply(location.assign,location,['javascript:x'])</script>`,
		"reassigned alias": `<script>let a=location.assign.bind(location);a=()=>{};a('javascript:x')</script>`,
		"foreign apply":    `<script>foo.location.assign.apply(foo.location,['javascript:x'])</script>`,
		"foreign bound":    `<script>const a=foo.assign.bind(foo);a('javascript:x')</script>`,
		"foreign reflect":  `<script>Reflect.apply(foo.location.assign,foo.location,['javascript:x'])</script>`,
	} {
		if got := review20261229Verdicts(body); got[VerdictScriptScheme] != 0 {
			t.Errorf("%s inert control flagged: %v", name, got)
		}
	}
}
