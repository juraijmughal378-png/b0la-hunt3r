package xhrguard

import "testing"

// 2026-12-29: Object.assign copies every source argument
// in order, and a repeated key's last value wins. The
// 2026-12-28d shape only read the first source object's
// first withCredentials key (and no key at all when a
// nested object came first), so a credentialed
// cross-origin call set through a later source, a later
// duplicate key or a spread read as plain cross-origin —
// and the mirror shapes (later false) flagged loud when
// the browser ends uncredentialed. A withCredentials key
// nested inside a value object sets nothing on x.
func TestXHRGuard20261229ObjectAssignAllSourcesLastKeyWins(t *testing.T) {
	loud := []string{
		// Later source arguments count.
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{},{withCredentials:true});</script>`,
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,defaults,{withCredentials:true});</script>`,
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{withCredentials:false},{withCredentials:true});</script>`,
		// A nested object before the key does not hide it.
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{opts:{retries:2},withCredentials:true});</script>`,
		// Repeated key: the last value wins.
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{withCredentials:false,withCredentials:true});</script>`,
		// Spread of an object literal copies its keys.
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{...{withCredentials:true}});</script>`,
		// Computed key in a later source.
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{},{['withCredentials']:true});</script>`,
		// Positive controls: first-source and direct forms.
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{withCredentials:true});</script>`,
		`<script>x.open("GET","https://evil.example.test/api"); x.withCredentials=true;</script>`,
	}
	for _, body := range loud {
		entries := hardAnalyze("https://app.example.test/x", body)
		if !verdicts(entries)[VerdictCredentialedCrossOrigin].Loud {
			t.Errorf("%s entries = %+v, want loud credentialed cross-origin", body, entries)
		}
	}
	quiet := []string{
		// Later false wins over an earlier true, in a
		// later source or a repeated key.
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{withCredentials:true},{withCredentials:false});</script>`,
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{withCredentials:true,withCredentials:false});</script>`,
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{...{withCredentials:true},withCredentials:false});</script>`,
		// A key nested inside a value object is not x's flag.
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{opts:{withCredentials:true}});</script>`,
		// Assigning to another object does not count.
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(y,{},{withCredentials:true});</script>`,
		`<script>x.open("GET","https://evil.example.test/api");</script>`,
		// Malformed assign shapes must not hang the scan.
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{);</script>`,
		`<script>x.open("GET","https://evil.example.test/api"); Object.assign(x,{...{...{...{}}}});</script>`,
	}
	for _, body := range quiet {
		entries := hardAnalyze("https://app.example.test/x", body)
		if verdicts(entries)[VerdictCredentialedCrossOrigin].Loud ||
			len(entries) != 1 || entries[0].Verdict != VerdictCrossOrigin {
			t.Errorf("%s entries = %+v, want quiet cross-origin", body, entries)
		}
	}
}
