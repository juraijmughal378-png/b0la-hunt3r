package profilediff

import (
	"encoding/json"
	"strings"
	"testing"
)

// Wave 3B hardening (2026-12-22): credential echo through
// the adapter's own reporting — a Content-Type parameter or
// a bogus essence carrying a secret, and a ParseProfile
// error quoting the supplied name back — plus the XML/HTML
// secret surfaces reaching the JSON result.

const wave3bSecret = "fixture-" + "secret-" + "value-" + "aaaa"
const wave3bSecretB = "fixture-" + "secret-" + "value-" + "bbbb"

func TestWave3BContentTypeParameterNotEchoed(t *testing.T) {
	headers := map[string]string{
		"Content-Type": "application/json; charset=utf-8; token=" + wave3bSecret,
	}
	got := Compare(headers, `{"id":1}`, `{"id":2}`)
	if strings.Contains(got.ContentType, wave3bSecret) {
		t.Fatalf("secret parameter echoed in ContentType %q", got.ContentType)
	}
	if !strings.Contains(got.ContentType, "application/json") ||
		!strings.Contains(got.ContentType, "charset=utf-8") {
		t.Fatalf("essence/charset must survive sanitisation: %q", got.ContentType)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), wave3bSecret) {
		t.Fatalf("secret echoed in JSON result %s", encoded)
	}
	// Same on the CompareResponses path.
	got = CompareResponses(headers, headers, `{"id":1}`, `{"id":1}`)
	if strings.Contains(got.ContentType, wave3bSecret) {
		t.Fatalf("secret parameter echoed in CompareResponses ContentType %q", got.ContentType)
	}
}

func TestWave3BBogusEssenceNotEchoed(t *testing.T) {
	// A "Content-Type" that is really a credential: the
	// essence-change difference must not republish it.
	tok := "ghp_" + "1234567890ABCDEFGHIJ1234"
	got := CompareResponses(
		map[string]string{"Content-Type": tok},
		map[string]string{"Content-Type": "application/json"},
		`{"id":1}`, `{"id":1}`)
	if got.Verdict != VerdictDifferent {
		t.Fatalf("essence change must stay different: %+v", got)
	}
	for _, d := range got.Differences {
		if strings.Contains(d.A+d.B+d.Path, tok) {
			t.Fatalf("credential essence echoed in diff %+v", d)
		}
	}
	if strings.Contains(got.ContentType, tok) {
		t.Fatalf("credential echoed in ContentType %q", got.ContentType)
	}
}

func TestWave3BParseProfileErrorDoesNotEchoInput(t *testing.T) {
	if _, err := ParseProfile(wave3bSecret); err == nil {
		t.Fatal("unknown profile must error")
	} else if strings.Contains(err.Error(), wave3bSecret) {
		t.Fatalf("ParseProfile error echoes supplied input: %v", err)
	}
}

func TestWave3BXMLAndHTMLSecretsNotInResult(t *testing.T) {
	xmlA := `<user><id>7</id><password>` + wave3bSecret + `</password></user>`
	xmlB := `<user><id>8</id><password>` + wave3bSecretB + `</password></user>`
	got := Compare(map[string]string{"Content-Type": "application/xml"}, xmlA, xmlB)
	encoded, _ := json.Marshal(got)
	if strings.Contains(string(encoded), wave3bSecret) {
		t.Fatalf("XML password echoed in result %s", encoded)
	}
	htmlA := `<form><input type="password" name="field1" value="` + wave3bSecret + `"></form>`
	htmlB := `<form><input type="password" name="field1" value="` + wave3bSecretB + `"></form><p>x</p>`
	got = Compare(map[string]string{"Content-Type": "text/html"}, htmlA, htmlB)
	encoded, _ = json.Marshal(got)
	if strings.Contains(string(encoded), wave3bSecret) {
		t.Fatalf("HTML password echoed in result %s", encoded)
	}
}
