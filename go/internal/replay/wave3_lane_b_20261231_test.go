package replay

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave3 lane B: bracket-nested parameter names name the
// inner carrier to nested-parameter parsers. Every gate
// judged only the base before '[', so user[api_key]=…,
// user[_method]=DELETE, data[query]=mutation{…} and
// user[action]=delete all rode a safe verb past replay
// (and crawl seeds, which share these gates).
func TestWave3LaneBNestedBracketCarriers(t *testing.T) {
	for _, u := range []string{
		"https://api.example.test/x?user[api_key]=secretvalue",
		"https://api.example.test/x?data[token]=secretvalue",
		"https://api.example.test/x?a[0][password]=secretvalue",
		"https://api.example.test/x?user[profile[api_key]]=secretvalue",
		"https://api.example.test/x?user.api_key=secretvalue",
	} {
		if !RecordedCredentialCarrier(u, "") {
			t.Errorf("RecordedCredentialCarrier(%q) = false, want true", u)
		}
	}
	if v := MethodTunnelVerb("https://api.example.test/x?user[_method]=DELETE", ""); v != "DELETE" {
		t.Errorf("nested tunnel verb = %q, want DELETE", v)
	}
	if !GraphQLCarrierUnsafe("https://api.example.test/graphql?data[query]=mutation%7BdeleteUser%7D", "") {
		t.Errorf("nested GraphQL mutation carrier judged safe")
	}
	if !DestructiveActionShape("https://api.example.test/x?user[action]=delete") {
		t.Errorf("nested dispatch action=delete judged safe")
	}
	if !destructiveBodyShape("user[action]=delete") {
		t.Errorf("nested form dispatch judged safe")
	}
	if !RecordedCredentialCarrier("https://api.example.test/x", "user[api_key]=secretvalue") {
		t.Errorf("nested form credential judged safe")
	}
	// Positive controls: ordinary nested params stay reads.
	for _, u := range []string{
		"https://api.example.test/x?filter[status]=open&page=2",
		"https://api.example.test/x?user[name]=alice",
		"https://api.example.test/notes/42?code=US&share=no",
	} {
		if RecordedCredentialCarrier(u, "") {
			t.Errorf("RecordedCredentialCarrier(%q) = true, want false", u)
		}
	}
	if v := MethodTunnelVerb("https://api.example.test/x?filter[method]=list", ""); v == "DELETE" {
		t.Errorf("ordinary nested method judged a tunnel")
	}
}

// Purpose credentials replay sent while crawl refused
// them, plus the name/value split carrier and purpose
// path routes.
func TestWave3LaneBPurposeAndSplitCarriers(t *testing.T) {
	for _, u := range []string{
		"https://api.example.test/cb?magic=secretvalue",
		"https://api.example.test/cb?code=secretvalue",
		"https://api.example.test/cb?ticket=secretvalue",
		"https://api.example.test/cb?assertion=secretvalue",
		"https://api.example.test/cb?pin=1234",
		"https://api.example.test/cb?invite=secretvalue",
		"https://api.example.test/x?name=api_key&value=secretvalue",
		"https://api.example.test/share/secretvalue123",
		"https://api.example.test/claim/secretvalue123",
		"https://api.example.test/email-verification/secretvalue123",
		"https://api.example.test/invite/AB12CD",
		"https://api.example.test/x?api_key%00=secretvalue",
	} {
		if !RecordedCredentialCarrier(u, "") {
			t.Errorf("RecordedCredentialCarrier(%q) = false, want true", u)
		}
	}
	if !RecordedCredentialCarrier("https://api.example.test/x", "name=api_key&value=secretvalue") {
		t.Errorf("name/value split body carrier judged safe")
	}
	for _, u := range []string{
		"https://api.example.test/auth/signup",
		"https://api.example.test/auth/login",
		"https://api.example.test/notes/42?share=no&code=US",
	} {
		if RecordedCredentialCarrier(u, "") {
			t.Errorf("RecordedCredentialCarrier(%q) = true, want false", u)
		}
	}
}

// Array dispatch values and verb-echo log injection.
func TestWave3LaneBArrayDispatchAndVerbEcho(t *testing.T) {
	if !destructiveBodyShape(`{"action":["delete"]}`) {
		t.Errorf("JSON array dispatch judged safe")
	}
	if !destructiveBodyShape("action: [delete]\n") {
		t.Errorf("YAML array dispatch judged safe")
	}
	if destructiveBodyShape(`{"action":["list"]}`) {
		t.Errorf("ordinary array action judged destructive")
	}
	if got := safeVerbEcho("GET\nFAKE LOG LINE"); strings.ContainsAny(got, "\n\r") {
		t.Errorf("safeVerbEcho kept a newline: %q", got)
	}
}

// Identity material must not smuggle routing/client-IP
// or wire-format headers, duplicate cookies through
// Cookie2/$ spellings, or empty credential values.
func TestWave3LaneBIdentityMaterial(t *testing.T) {
	for name, id := range map[string]models.Identity{
		"cookie2 dup":     {Label: "bob", AuthHeaders: map[string]string{"Cookie2": "$Version=1; session=abc"}, Cookies: map[string]string{"session": "xyz"}},
		"empty cookie":    {Label: "bob", Cookies: map[string]string{"session": ""}},
		"empty auth":      {Label: "bob", AuthHeaders: map[string]string{"Authorization": ""}},
		"x-real-ip":       {Label: "bob", AuthHeaders: map[string]string{"X-Real-IP": "1.2.3.4"}},
		"accept-encoding": {Label: "bob", AuthHeaders: map[string]string{"Accept-Encoding": "br"}},
		"cookie dollar":   {Label: "bob", AuthHeaders: map[string]string{"Cookie": "$session=abc"}, Cookies: map[string]string{"session": "xyz"}},
	} {
		if err := validateIdentityMaterial(id); err == nil {
			t.Errorf("%s: validateIdentityMaterial = nil, want refusal", name)
		}
	}
	if err := validateIdentityMaterial(models.Identity{
		Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer tokvalue"},
	}); err != nil {
		t.Errorf("ordinary material refused: %v", err)
	}
}

// Derived-secret derivation is bounded: field-splitting
// maximal identity material must not derive thousands
// of secrets for the scrubber to scan per body.
func TestWave3LaneBBoundedDerivedSecrets(t *testing.T) {
	headers := map[string]string{}
	for i := 0; i < 128; i++ {
		fields := make([]string, 0, 50)
		for j := 0; j < 50; j++ {
			fields = append(fields, fmt.Sprintf("fieldvalue-%d-%d-abcdefgh", i, j))
		}
		headers[fmt.Sprintf("X-Auth-%d", i)] = strings.Join(fields, " ")
	}
	secrets := identitySecrets(models.Identity{Label: "bob", AuthHeaders: headers})
	if len(secrets) > 512 {
		t.Errorf("derived %d secrets, want <= 512", len(secrets))
	}
}
