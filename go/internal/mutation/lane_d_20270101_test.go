package mutation

import "testing"

// Lane D 2027-01-01: PHP converts dots in multipart
// field names to underscores, so a part named
// method.override or .method is the method_override /
// _method carrier. The pair-form scan already folded
// dots (isOverrideKey), but the multipart shape check
// searched only underscore/hyphen tokens, so such a part
// carrying DELETE was not recognised as an embedded
// override shape and the entry could stay classed safe.
func TestLaneDMultipartDotCarrierShape(t *testing.T) {
	for _, name := range []string{
		"_method", "method_override",
		"method.override", ".method",
	} {
		body := "--b\r\nContent-Disposition: form-data; name=\"" +
			name + "\"\r\n\r\nDELETE\r\n--b--\r\n"
		if !bodyHasOverrideShape(body) {
			t.Errorf("multipart field %q not an override shape", name)
		}
		verbs := embeddedOverrideVerbs(PlanEntry{
			Method: "GET", URL: "https://api.example.test/orders/42",
			Body: body,
		})
		if len(verbs) == 0 {
			t.Errorf("multipart field %q: no embedded override verb", name)
		}
	}
	// Positive control: an ordinary part is not a shape.
	body := "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nDELETE\r\n--b--\r\n"
	if bodyHasOverrideShape(body) {
		t.Fatal("ordinary multipart part judged override shape")
	}
}

// The methodoverride inventory judges Http-Method and
// X-Forwarded-Method as override carriers, but the
// embedded-override scan did not know either spelling:
// an entry carrying one of those headers (or the same
// name as a parameter) naming DELETE was classed by its
// outer verb alone.
func TestLaneDHttpMethodAndForwardedMethodCarriers(t *testing.T) {
	for _, name := range []string{"Http-Method", "X-Forwarded-Method"} {
		verbs := embeddedOverrideVerbs(PlanEntry{
			Method: "GET", URL: "https://api.example.test/orders/42",
			Headers: map[string]string{name: "DELETE"},
		})
		if len(verbs) != 1 || verbs[0] != "DELETE" {
			t.Errorf("header %q: embedded verbs %v, want [DELETE]", name, verbs)
		}
	}
	for _, url := range []string{
		"https://api.example.test/orders/42?http-method=DELETE",
		"https://api.example.test/orders/42?x-forwarded-method=DELETE",
	} {
		verbs := embeddedOverrideVerbs(PlanEntry{Method: "GET", URL: url})
		if len(verbs) != 1 || verbs[0] != "DELETE" {
			t.Errorf("%s: embedded verbs %v, want [DELETE]", url, verbs)
		}
	}
	// Positive control: an unrelated header is not a
	// carrier.
	verbs := embeddedOverrideVerbs(PlanEntry{
		Method: "GET", URL: "https://api.example.test/orders/42",
		Headers: map[string]string{"X-Request-Id": "DELETE"},
	})
	if len(verbs) != 0 {
		t.Fatalf("unrelated header judged carrier: %v", verbs)
	}
}
