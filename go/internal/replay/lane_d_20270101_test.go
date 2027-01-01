package replay

import "testing"

// Lane D 2027-01-01: PHP converts dots in multipart
// field names to underscores, so a part named
// method.override or .method arrives as the
// method_override / _method carrier. The pair-form gate
// already folds dots; the multipart shape did not, so a
// DELETE tunnel in such a part rode a safe outer verb
// past the write gate.
func TestLaneDMultipartDotCarrierNames(t *testing.T) {
	for _, name := range []string{
		"_method", "method_override",
		"method.override", ".method",
	} {
		body := "--b\r\nContent-Disposition: form-data; name=\"" +
			name + "\"\r\n\r\nDELETE\r\n--b--\r\n"
		if got := methodTunnelVerb("https://api.example.test/orders/42", body); got != "DELETE" {
			t.Errorf("multipart field %q: tunnel verb %q, want DELETE", name, got)
		}
	}
	// Positive control: an ordinary field naming a verb
	// in its value is not a tunnel.
	body := "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nDELETE\r\n--b--\r\n"
	if got := methodTunnelVerb("https://api.example.test/orders/42", body); got != "" {
		t.Fatalf("ordinary multipart field judged tunnel %q", got)
	}
}

// The methodoverride inventory judges Http-Method and
// X-Forwarded-Method as override carriers; the replay
// identity-material gate did not, so either header
// naming DELETE in identity material rode a safe replay
// without the write opt-in.
func TestLaneDHttpMethodAndForwardedMethodHeaders(t *testing.T) {
	for _, name := range []string{
		"Http-Method", "http_method", "X-Forwarded-Method",
		"x.forwarded.method",
	} {
		if !methodOverrideHeader(name) {
			t.Errorf("header %q not judged an override carrier", name)
		}
	}
	if methodOverrideHeader("X-Request-Id") {
		t.Fatal("unrelated header judged override carrier")
	}
}

// http-method and x-forwarded-method are tunnel
// parameters in the inventories; the replay tunnel gate
// did not judge either spelling in query or JSON form.
func TestLaneDHttpMethodTunnelParams(t *testing.T) {
	if got := methodTunnelVerb(
		"https://api.example.test/orders/42?http-method=DELETE", ""); got != "DELETE" {
		t.Errorf("query http-method: tunnel verb %q, want DELETE", got)
	}
	if got := methodTunnelVerb(
		"https://api.example.test/orders/42?x-forwarded-method=DELETE", ""); got != "DELETE" {
		t.Errorf("query x-forwarded-method: tunnel verb %q, want DELETE", got)
	}
	if got := methodTunnelVerb("https://api.example.test/orders/42",
		`{"http-method":"DELETE"}`); got != "DELETE" {
		t.Errorf("JSON http-method: tunnel verb %q, want DELETE", got)
	}
}

// LINK and UNLINK are known methods (Rack override
// verbs) like PURGE, which the Access-Control-Request-
// Method value grammar already accepts; a preflight
// naming one was dropped as if it were a credential.
func TestLaneDLinkUnlinkMethodToken(t *testing.T) {
	for _, verb := range []string{"LINK", "UNLINK", "PURGE", "DELETE"} {
		if !CarryableHeaderValue("Access-Control-Request-Method", verb) {
			t.Errorf("ACRM %q not carryable", verb)
		}
	}
	if CarryableHeaderValue("Access-Control-Request-Method", "BANANA") {
		t.Fatal("unknown method token carryable")
	}
}
