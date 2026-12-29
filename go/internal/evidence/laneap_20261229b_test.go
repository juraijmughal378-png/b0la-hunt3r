package evidence

import (
	"strings"
	"testing"
)

// Lane AP second pass (2026-12-29): character-reference
// spellings a renderer decodes but the disguise view
// did not — numeric references without a semicolon
// (browsers decode &#61 as = in text) and named
// references for ASCII punctuation (&sol;, &percnt;,
// &lowbar;, &Tab;). The secret is minted at runtime.
func TestLaneAP20261229bEntitySpellingsScrubbed(t *testing.T) {
	secret := strings.Join([]string{"lane", "ap", "secret", "value"}, "-")
	for name, text := range map[string]string{
		"numeric no semicolon": "password&#61" + secret,
		"hex no semicolon":     "password&#x3d" + secret,
		"named equals":         "password&equals;" + secret,
		"named colon":          "password&colon;" + secret,
	} {
		got := scrubCredentialText(text)
		if strings.Contains(got, secret) {
			t.Errorf("%s: secret survived scrub: %q", name, got)
		}
		if !strings.Contains(got, "REDACTED") {
			t.Errorf("%s: no redaction in %q", name, got)
		}
	}
	// A private value whose punctuation is spelled with
	// named references folds back to the value a reader
	// sees and must mask like the plain spelling.
	value := "alpha/beta_gamma%delta"
	disguised := "alpha&sol;beta&lowbar;gamma&percnt;delta"
	got := redactValues("note: "+disguised+" end", []string{value})
	if strings.Contains(got, disguised) || strings.Contains(got, value) {
		t.Errorf("named-entity private value survived: %q", got)
	}
	// Positive controls: ordinary prose with entities
	// and a bare numeric reference stays readable.
	for _, text := range []string{
		"fish &amp; chips, 5 &lt; 6",
		"see section &#167; 4 for details",
		"the password field is required",
	} {
		if got := scrubCredentialText(text); got != text {
			t.Errorf("prose altered: %q -> %q", text, got)
		}
	}
}
