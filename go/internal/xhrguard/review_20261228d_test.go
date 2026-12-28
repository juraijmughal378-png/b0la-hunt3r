package xhrguard

import "testing"

// Review 2026-12-28d: Object.assign(x, {withCredentials:
// true}) sets the same flag as x.withCredentials = true,
// but a credentialed cross-origin call set that way read
// as plain cross-origin. Order matters: a later false
// wins, an assign to another object does not count.
func TestReview20261228dObjectAssignWithCredentials(t *testing.T) {
	loud := []string{
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{withCredentials:true});</script>`,
		`<script>Object.assign(x,{withCredentials:true}); x.open("GET","https://evil.example.test/api");</script>`,
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{'withCredentials':true});</script>`,
		`<script>x.open("GET","https://evil.example.test/api"); x.withCredentials=false; Object.assign(x,{withCredentials:true});</script>`,
		// Positive control: direct assignment still loud.
		`<script>x.open("GET","https://evil.example.test/api"); x.withCredentials=true;</script>`,
	}
	for _, body := range loud {
		entries := hardAnalyze("https://app.example.test/x", body)
		if !verdicts(entries)[VerdictCredentialedCrossOrigin].Loud {
			t.Errorf("%s entries = %+v, want loud credentialed cross-origin", body, entries)
		}
	}
	quiet := []string{
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{withCredentials:false});</script>`,
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{withCredentials:true}); x.withCredentials=false;</script>`,
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(y,{withCredentials:true});</script>`,
		`<script>x.open("GET","https://evil.example.test/api");</script>`,
	}
	for _, body := range quiet {
		entries := hardAnalyze("https://app.example.test/x", body)
		if verdicts(entries)[VerdictCredentialedCrossOrigin].Loud ||
			len(entries) != 1 || entries[0].Verdict != VerdictCrossOrigin {
			t.Errorf("%s entries = %+v, want quiet cross-origin", body, entries)
		}
	}
}
