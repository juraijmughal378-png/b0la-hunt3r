package replay

import "testing"

// Lane D 2026-12-31: destructive carriers in shapes the
// replay gates judged in one spelling but not its siblings.
// The pair form judged every override name mutation judges
// (x-method, x-original-method, override-method, ...), but
// the JSON/XML/YAML/multipart regexes used the shorter
// tunnelParamAlt, so {"x-method":"DELETE"} rode a safe GET.
// YAML flow mappings ({_method: DELETE}) slipped the
// line-anchored YAML scans for tunnels, dispatch and
// credentials alike. Positive controls: ordinary data naming
// the same words, and a bare JSON-RPC method name, stay
// ungated.
func TestLaneD20261231CarrierShapeSiblings(t *testing.T) {
	tunnels := []string{
		`{"x-method":"DELETE"}`,
		`{"x_original_method":"DELETE"}`,
		`{"override-method":"DELETE"}`,
		`{"x-override-method":"DELETE"}`,
		`{"_method":["DELETE"]}`,
		"{_method: DELETE, id: 42}",
		"{method_override: DELETE}",
		`<request><x-method>DELETE</x-method></request>`,
		`<request x-method="DELETE"></request>`,
		"--b\r\nContent-Disposition: form-data; name=\"x-method\"\r\n\r\nDELETE\r\n--b--\r\n",
	}
	for _, body := range tunnels {
		if v := MethodTunnelVerb("https://api.example.test/notes/42", body); v != "DELETE" {
			t.Errorf("MethodTunnelVerb(body %q) = %q, want DELETE", body, v)
		}
	}
	if !destructiveBodyShape("{action: delete, id: 42}") {
		t.Errorf("YAML flow action=delete not judged destructive")
	}
	if !RecordedCredentialCarrier("https://api.example.test/notes/42",
		"{api_key: abc123secret, id: 42}") {
		t.Errorf("YAML flow api_key not judged a credential carrier")
	}
	// Positive controls.
	for _, body := range []string{
		`{"method":"listNotes"}`,
		`{"note":"delete"}`,
		"note: delete\n",
		"{note: delete, id: 42}",
		`{"x-method":"GET"}`,
	} {
		if v := MethodTunnelVerb("https://api.example.test/notes/42", body); v == "DELETE" {
			t.Errorf("MethodTunnelVerb(body %q) = DELETE, want no tunnel", body)
		}
	}
	if destructiveBodyShape("{note: delete, id: 42}") {
		t.Errorf("YAML flow note=delete judged destructive")
	}
	if RecordedCredentialCarrier("https://api.example.test/notes/42",
		"{note: abc123secret, id: 42}") {
		t.Errorf("YAML flow note judged a credential carrier")
	}
}

// A destructive word as a query parameter NAME with an
// explicitly off value (?delete=false, ?edit=0) is a mode
// flag, not a dispatch: gating it blocks ordinary reads.
// The same name with a truthy or object value still gates,
// as does action=delete. Positive controls included.
func TestLaneD20261231DestructiveNameOffValue(t *testing.T) {
	for _, u := range []string{
		"https://api.example.test/notes/42?delete=false",
		"https://api.example.test/notes/42?edit=0",
		"https://api.example.test/notes/42?share=no",
		"https://api.example.test/notes/42?confirm=off",
		"https://api.example.test/notes/42?deleted=true",
		"https://api.example.test/notes/42",
	} {
		if DestructiveActionShape(u) {
			t.Errorf("DestructiveActionShape(%q) = true, want false", u)
		}
	}
	for _, u := range []string{
		"https://api.example.test/notes/42?delete=true",
		"https://api.example.test/notes/42?delete=42",
		"https://api.example.test/notes/42?action=delete",
		"https://api.example.test/notes/42/delete",
	} {
		if !DestructiveActionShape(u) {
			t.Errorf("DestructiveActionShape(%q) = false, want true", u)
		}
	}
}

// Wave 2: credential carriers in XML attribute and
// nested-array shapes, and a GraphQL persisted operation
// named in a form body. Positive controls: the same
// shapes with ordinary fields stay ungated.
func TestLaneD20261231CredentialAndGraphQLSiblings(t *testing.T) {
	for _, body := range []string{
		`<request><token value="abc123secret"/></request>`,
		`<request token="abc123secret"></request>`,
		`{"items":[{"api_key":"abc123secret"}]}`,
		"persistedQuery=abc123hash&variables={}",
	} {
		cred := RecordedCredentialCarrier(
			"https://api.example.test/notes/42", body)
		gql := GraphQLCarrierUnsafe(
			"https://api.example.test/graphql", body)
		if !cred && !gql {
			t.Errorf("body %q judged neither credential nor GraphQL-unsafe", body)
		}
	}
	if RecordedCredentialCarrier("https://api.example.test/notes/42",
		`<request><note value="abc123secret"/></request>`) {
		t.Errorf("ordinary XML note judged a credential carrier")
	}
	if GraphQLCarrierUnsafe("https://api.example.test/graphql",
		"query={note{id}}") {
		t.Errorf("plain GraphQL query judged unsafe")
	}
}

// Wave 3 pins: a fragment is never sent, so carrier
// spellings inside it gate nothing; a GraphQL variable
// value mentioning mutation is data, not an operation.
// Positive controls: the same spellings in the query
// gate.
func TestLaneD20261231FragmentAndVariablePins(t *testing.T) {
	if v := MethodTunnelVerb(
		"https://api.example.test/notes/42#_method=DELETE", ""); v == "DELETE" {
		t.Errorf("fragment tunnel judged DELETE")
	}
	if DestructiveActionShape(
		"https://api.example.test/notes/42#action=delete") {
		t.Errorf("fragment action judged destructive")
	}
	if GraphQLCarrierUnsafe("https://api.example.test/graphql",
		"query={note{id}}&variables={\"q\":\"mutation{deleteNote}\"}") {
		t.Errorf("mutation word in variable value judged unsafe")
	}
	if v := MethodTunnelVerb(
		"https://api.example.test/notes/42?_method=DELETE", ""); v != "DELETE" {
		t.Errorf("query tunnel = %q, want DELETE", v)
	}
}

// Wave 4: carryable header values must fit the header's
// own grammar — a credential-shaped Accept or a
// Content-Type with an invented parameter is dropped,
// ordinary negotiation values carry. Positive controls
// included.
func TestLaneD20261231CarryableHeaderGrammar(t *testing.T) {
	carry := []struct{ name, value string }{
		{"Accept", "application/json, text/html;q=0.9"},
		{"Content-Type", "application/json; charset=utf-8"},
		{"Accept-Language", "en-GB, ur;q=0.8"},
		{"X-Api-Version", "2026-12-31"},
	}
	for _, c := range carry {
		if !CarryableHeaderValue(c.name, c.value) {
			t.Errorf("CarryableHeaderValue(%q, %q) = false, want true", c.name, c.value)
		}
	}
	drop := []struct{ name, value string }{
		{"Accept", "alice-credential-token"},
		{"Accept", "application/json; q=2"},
		{"Content-Type", "application/json; session=abc123"},
		{"Content-Type", "application/json, text/html"},
		{"X-Api-Version", "alice secret token value"},
		{"Authorization", "Bearer abc123"},
	}
	for _, c := range drop {
		if CarryableHeaderValue(c.name, c.value) {
			t.Errorf("CarryableHeaderValue(%q, %q) = true, want false", c.name, c.value)
		}
	}
}

// Wave 5: every tunnel spelling in every carrier shape
// judges DELETE, deterministically; safe spellings
// never judge a write verb.
func TestLaneD20261231TunnelSpellingSweep(t *testing.T) {
	names := []string{
		"_method", "method_override", "method-override",
		"http_method_override", "x-http-method-override",
		"x-method-override", "x-http-method",
		"x-original-http-method", "x-original-method",
		"x-method", "x-override-method", "override-method",
	}
	for _, name := range names {
		shapes := []string{
			"https://api.example.test/notes/42?" + name + "=DELETE",
		}
		for _, u := range shapes {
			for i := 0; i < 3; i++ {
				if v := MethodTunnelVerb(u, ""); v != "DELETE" {
					t.Errorf("MethodTunnelVerb(%q) = %q, want DELETE", u, v)
				}
			}
		}
		body := `{"` + name + `":"DELETE"}`
		if v := MethodTunnelVerb("https://api.example.test/notes/42", body); v != "DELETE" {
			t.Errorf("JSON tunnel %q = %q, want DELETE", body, v)
		}
	}
	if v := MethodTunnelVerb(
		"https://api.example.test/notes/42?_method=GET", ""); v != "GET" {
		t.Errorf("safe tunnel = %q, want GET", v)
	}
}
