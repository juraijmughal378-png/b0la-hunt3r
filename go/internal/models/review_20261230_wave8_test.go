package models

import "testing"

// Wave8 (lane BC, AX residual): a bare scheme-source
// https:/http: in the effective script policy allows
// scripts from any host on that scheme, so it is a
// wildcard in effect even though no literal * appears.
func TestWave8CSPSchemeSourceIsScriptWildcard(t *testing.T) {
	for _, raw := range []string{
		"script-src https:",
		"script-src http:",
		"script-src HTTPS:",
		"default-src https:",
		"default-src http:",
		"script-src 'self'; script-src-elem https:",
		"script-src 'self'; script-src-elem http:",
	} {
		if shape := ParseCSPShape(raw); !shape.ScriptWildcard {
			t.Fatalf("%q: ScriptWildcard=false, shape=%+v", raw, shape)
		}
	}
	// Positive controls: self/none/specific hosts (incl.
	// scheme-qualified hosts) and scheme-sources outside
	// the script policy are not wildcards.
	for _, raw := range []string{
		"script-src 'self'",
		"script-src 'none'",
		"script-src https://cdn.example.com",
		"script-src cdn.example.com",
		"script-src 'self'; img-src https:",
		"script-src 'self'; style-src https:",
	} {
		if shape := ParseCSPShape(raw); shape.ScriptWildcard {
			t.Fatalf("%q: ScriptWildcard=true, shape=%+v", raw, shape)
		}
	}
}
