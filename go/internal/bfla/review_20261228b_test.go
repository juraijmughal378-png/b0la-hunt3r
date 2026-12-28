package bfla

import "testing"

// Review 2026-12-28 second pass (wave AA): double-encoded
// recorded credential carriers. The body/URL checks
// decoded once, so a form name spelled %2574oken or a
// JSON key spelled \\u0074oken (escaped backslash, then
// the escape) carried the credential past validation.
func TestReview20261228bDoubleEncodedCarriersRefused(t *testing.T) {
	_, srv, marker, _ := setup(t)
	for name, suffix := range map[string]string{
		"double-pct token": "?%2574oken=SUPERSECRETVALUE",
		"triple-pct token": "?%252574oken=SUPERSECRETVALUE",
	} {
		in := readInput(srv, "/vuln/admin/users"+suffix, marker)
		if err := in.validate(); err == nil {
			t.Errorf("recorded URL %s accepted", name)
		}
	}
	for name, body := range map[string]string{
		"double-pct form":  `%2574oken=SUPERSECRETVALUE`,
		"double-esc key":   `{"\\u0074oken":"SUPERSECRETVALUE"}`,
		"uesc-of-pct form": `pass\u00253DSUPERSECRETVALUE`,
	} {
		in := readInput(srv, "/vuln/admin/users", marker)
		in.Request.Method = "POST"
		in.Request.RequestBody = body
		in.Engine = engine(true)
		if err := in.validate(); err == nil {
			t.Errorf("recorded body %s accepted", name)
		}
	}
	// Positive controls: ordinary payloads stay allowed.
	for name, body := range map[string]string{
		"role payload":    `{"role":"admin","name":"widget"}`,
		"token_type meta": `{"token_type":"bearer","grant_type":"client_credentials"}`,
		"percent prose":   `{"note":"100% coverage, discount%2520code"}`,
	} {
		in := readInput(srv, "/vuln/admin/users", marker)
		in.Request.Method = "POST"
		in.Request.RequestBody = body
		in.Engine = engine(true)
		if err := in.validate(); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
}
