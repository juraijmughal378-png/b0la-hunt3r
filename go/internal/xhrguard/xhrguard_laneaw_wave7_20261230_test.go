package xhrguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AW wave7 (2026-12-30): eval alias, spread open
// and defineProperty withCredentials residuals —
// spellings a browser runs identically to the plain
// credentialed cross-origin call.
func TestLaneAW7XhrResiduals(t *testing.T) {
	inner := `x.open("GET","https://evil.example.test/api");x.withCredentials=true`
	loud := []string{
		// Positive control: the plain spelling.
		`<script>` + inner + `</script>`,
		`<script>const e=eval;e('` + inner + `')</script>`,
		`<script>const e=window.eval;e('` + inner + `')</script>`,
		`<script>x.open(...["GET","https://evil.example.test/api"]);x.withCredentials=true</script>`,
		`<script>const a=["GET","https://evil.example.test/api"];x.open(...a);x.withCredentials=true</script>`,
		`<script>x.open("GET",...["https://evil.example.test/api"]);x.withCredentials=true</script>`,
		`<script>x.open(...["GET","https://evil.example.test/api"],true);x.withCredentials=true</script>`,
		`<script>Object.defineProperty(x,"withCredentials",{value:true});x.open("GET","https://evil.example.test/api")</script>`,
		`<script>Reflect.defineProperty(x,"withCredentials",{value:true});x.open("GET","https://evil.example.test/api")</script>`,
		`<script>Object.defineProperties(x,{withCredentials:{value:true}});x.open("GET","https://evil.example.test/api")</script>`,
		`<script>Object.defineProperty(x,"with"+"Credentials",{value:true});x.open("GET","https://evil.example.test/api")</script>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{page("https://app.example.test/x", body)})
		e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]
		if !ok || !e.Loud || e.Hits != 1 {
			t.Errorf("body %s entries = %+v, want one loud credentialed cross-origin", body, entries)
		}
	}
	for _, body := range []string{
		`<script>let e=eval;e=foo;e('` + inner + `')</script>`,
		`<script>const e=obj.eval;e('` + inner + `')</script>`,
		`<script>x.open(...args);x.withCredentials=true</script>`,
		`<script>const a=["GET",url];x.open(...a);x.withCredentials=true</script>`,
		`<script>Object.defineProperty(x,"withCredentials",{value:false});x.open("GET","https://evil.example.test/api")</script>`,
		`<script>Object.defineProperty(y,"withCredentials",{value:true});x.open("GET","https://evil.example.test/api")</script>`,
		`<script>const Object={defineProperty:function(){}};Object.defineProperty(x,"withCredentials",{value:true});x.open("GET","https://evil.example.test/api")</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/x", body)})
		if _, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]; ok {
			t.Errorf("body %s entries = %+v, want no loud credentialed", body, entries)
		}
	}
	// defineProperty(false) after a true assignment clears
	// it: quiet cross-origin only.
	entries := Analyze([]models.Exchange{page("https://app.example.test/x",
		`<script>x.withCredentials=true;Object.defineProperty(x,"withCredentials",{value:false});x.open("GET","https://evil.example.test/api")</script>`)})
	if e, ok := verdicts(entries)[VerdictCrossOrigin]; !ok || e.Loud || len(entries) != 1 {
		t.Errorf("defineProperty false-after-true entries = %+v, want one quiet cross-origin", entries)
	}
}
