package profilediff

import (
	"encoding/json"
	"strings"
	"testing"
)

// Wave 13A hardening (2026-12-22): credential echo through
// the adapter's Content-Type reporting beyond wave 3B — a
// secret carried in the charset parameter (which wave 3B
// republished when it was charset-shaped) and a long or
// unknown-top-level essence that is really a credential —
// plus form-profile embedded credentials reaching the JSON
// result.

const wave13aSecret = "fixture-" + "secret-" + "value-" + "aaaa"
const wave13aSecretB = "fixture-" + "secret-" + "value-" + "bbbb"

func TestWave13ACharsetParameterNotEchoed(t *testing.T) {
	for _, ct := range []string{
		"application/json; charset=" + wave13aSecret,
		"application/json; charset=fixture-secret-value",
		`text/html; charset="` + wave13aSecret + `"`,
	} {
		got := Compare(map[string]string{"Content-Type": ct},
			`{"id":1}`, `{"id":2}`)
		if strings.Contains(got.ContentType, "fixture-secret") {
			t.Errorf("secret charset echoed in ContentType %q", got.ContentType)
		}
		encoded, _ := json.Marshal(got)
		if strings.Contains(string(encoded), "fixture-secret") {
			t.Errorf("secret charset echoed in JSON result %s", encoded)
		}
	}
	// Real charsets still survive reporting.
	for _, ct := range []string{
		"application/json; charset=utf-8",
		"text/html; charset=ISO-8859-1",
		"text/plain; charset=windows-1252",
		"text/plain; charset=shift_jis",
	} {
		got := Compare(map[string]string{"Content-Type": ct},
			`{"id":1}`, `{"id":1}`)
		if !strings.Contains(strings.ToLower(got.ContentType), "charset=") {
			t.Errorf("real charset dropped from ContentType %q (%s)", got.ContentType, ct)
		}
	}
}

func TestWave13ABogusEssenceBounds(t *testing.T) {
	// Unknown top-level type: not a media type, do not
	// republish it as one.
	got := Compare(
		map[string]string{"Content-Type": wave13aSecret + "/" + wave13aSecretB},
		`{"id":1}`, `{"id":2}`)
	if strings.Contains(got.ContentType, wave13aSecret) {
		t.Errorf("credential essence echoed in ContentType %q", got.ContentType)
	}
	// Over-long essence under a known type is credential
	// material, not a subtype.
	long := "application/vnd." + strings.Repeat("fixture-secret-", 6) + "value+json"
	got = Compare(map[string]string{"Content-Type": long},
		`{"id":1}`, `{"id":2}`)
	if strings.Contains(got.ContentType, "fixture-secret") {
		t.Errorf("over-long essence echoed in ContentType %q", got.ContentType)
	}
	// The essence-change difference applies the same bounds.
	got = CompareResponses(
		map[string]string{"Content-Type": wave13aSecret + "/" + wave13aSecretB},
		map[string]string{"Content-Type": "application/json"},
		`{"id":1}`, `{"id":1}`)
	for _, d := range got.Differences {
		if strings.Contains(d.A+d.B, wave13aSecret) {
			t.Errorf("credential essence echoed in diff %+v", d)
		}
	}
	// Ordinary essences, including long vendor subtypes,
	// still report verbatim.
	got = Compare(
		map[string]string{"Content-Type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
		`{"id":1}`, `{"id":1}`)
	if !strings.Contains(got.ContentType, "wordprocessingml.document") {
		t.Errorf("vendor essence dropped: %q", got.ContentType)
	}
}

func TestWave13AFormEmbeddedSecretNotInResult(t *testing.T) {
	headers := map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	}
	got := Compare(headers,
		"note=Bearer%20"+wave13aSecret+"&id=7",
		"note=Bearer%20"+wave13aSecretB+"&id=8")
	encoded, _ := json.Marshal(got)
	if strings.Contains(string(encoded), wave13aSecret) {
		t.Errorf("form embedded secret echoed in JSON result %s", encoded)
	}
	if got.Verdict != VerdictDifferent {
		t.Errorf("id change must stay different: %+v", got)
	}
}
