package apikeyleak

// Hardening wave8: hand-built Entry fields (method,
// pattern, comma identity) leaking through Detail(),
// PEM ownership split by trailing prose when no END
// line stops the body match, labelled fields with a
// digit suffix and values with a leading base64 symbol
// or interior colon, escape spellings a parser decodes
// (&#X41;, semicolon-less &#65, JS \u{41}) and
// fullwidth/homoglyph key shapes, and byte caps
// splitting a multi-byte rune in identity/method.
// All key shapes are built at runtime; no value may
// appear in any entry field.

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	w8AWS   = "AKIA" + strings.Repeat("M", 16)
	w8Label = "Mn8Bv7Cx6Za5Lk4Jh3Gf2Ds1"
)

// A key parked in the Method or Pattern field of a
// hand-built entry, and a comma identity faking a
// second identity, must not ride out through Detail().
func TestWave8DetailMethodPatternIdentityScrub(t *testing.T) {
	e := Entry{
		Method: w8AWS, Endpoint: "https://api.example.test/x",
		Verdict: VerdictResponseBody, Pattern: w8AWS,
		Location:   LocationResponseBody,
		Identities: []string{"alice, bob", "alice"},
		Hits:       1, Statuses: []int{200},
	}
	d := e.Detail()
	if strings.Contains(d, w8AWS) {
		t.Fatalf("detail leaks key-shaped method/pattern: %q", d)
	}
	if strings.Contains(d, "alice, bob") ||
		strings.Count(d, "alice") != 1 {
		t.Fatalf("detail fakes/duplicates identity: %q", d)
	}
	if !strings.Contains(d, "{redacted}") {
		t.Fatalf("detail missing redaction: %q", d)
	}
	// Empty/space pattern and space endpoint redact too,
	// while a well-formed entry renders unchanged.
	e.Pattern, e.Method, e.Endpoint = "two words", "GET", "https://x.test/a b"
	if d := e.Detail(); !strings.Contains(d, "{redacted}-shaped") ||
		strings.Contains(d, "two words") {
		t.Fatalf("space pattern/endpoint not redacted: %q", d)
	}
	good := Entry{Method: "GET", Endpoint: "https://api.example.test/x",
		Verdict: VerdictResponseBody, Pattern: PatternAWSAccessKeyID,
		Location: LocationResponseBody, Identities: []string{"alice"},
		Hits: 1, Statuses: []int{200}}
	if d := good.Detail(); !strings.Contains(d,
		"GET https://api.example.test/x carried a aws_access_key_id-shaped") {
		t.Fatalf("well-formed detail changed: %q", d)
	}
}

// The same PEM sent with trailing prose (no END line to
// stop the greedy body match) and served bare is one
// credential: cross-identity, not a quiet response body.
func TestWave8PEMOwnershipTrailingProse(t *testing.T) {
	pem := "-----BEGIN PRIVATE KEY-----\n" +
		strings.Repeat("Ab3+", 16) + "\n" +
		strings.Repeat("Cd5/", 16)
	for name, sent := range map[string]string{
		"prose line":  pem + "\nuploaded by alice ok",
		"prose same":  pem + " uploaded ok",
		"end + prose": pem + "\n-----END PRIVATE KEY-----\nthanks",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/k", 200, sent, ""),
			ex("bob", "GET", "https://api.example.test/k", 200, "", pem),
		})
		if hVerdicts(entries)[VerdictCrossIdentityServed] != 1 {
			t.Fatalf("%s: verdicts = %v, want cross-identity (%+v)",
				name, hVerdicts(entries), entries)
		}
		hNoValueAnywhere(t, entries, strings.Repeat("Ab3+", 16))
	}
	// PEM header lines before the material are not
	// material: same key with and without them matches.
	withHeader := "-----BEGIN PRIVATE KEY-----\n" +
		"Proc-Type: 4,ENCRYPTED\n\n" + strings.Repeat("Ab3+", 16) +
		"\n" + strings.Repeat("Cd5/", 16)
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/k", 200, withHeader, ""),
		ex("bob", "GET", "https://api.example.test/k", 200, "", pem),
	})
	if hVerdicts(entries)[VerdictCrossIdentityServed] != 1 {
		t.Fatalf("PEM header line split ownership: %+v", entries)
	}
	// A different key with the same prose shape is not
	// the sender's: no fabricated cross-identity serve.
	other := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("Zx9+", 16)
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/k", 200, pem+"\nuploaded ok", ""),
		ex("bob", "GET", "https://api.example.test/k", 200, "", other),
	})
	if hVerdicts(entries)[VerdictCrossIdentityServed] != 0 {
		t.Fatalf("different PEM fabricated cross-identity: %+v", entries)
	}
}

// Digit-suffixed field names and values carrying a
// leading base64 symbol or an interior colon are the
// same labelled secret; identifier suffixes stay quiet
// and a URL in the field is an endpoint, not a key.
func TestWave8LabelledDigitSuffixAndValueSymbols(t *testing.T) {
	for name, body := range map[string]string{
		"digit suffix":  `{"api_key2":"` + w8Label + `"}`,
		"token digit":   `{"access_token2":"` + w8Label + `"}`,
		"colon value":   `{"api_key":"123456:` + w8Label[:18] + `"}`,
		"dash start":    `{"api_key":"-` + w8Label + `"}`,
		"plus start":    `{"api_key":"` + "+" + w8Label + `"}`,
		"slash start":   `{"api_key":"/` + w8Label + `"}`,
		"underscore st": `{"api_key":"_` + w8Label + `"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/c", 200, "", body),
		})
		if len(entries) != 1 || entries[0].Pattern != PatternLabelledSecret {
			t.Fatalf("%s: entries = %+v, want one labelled secret", name, entries)
		}
		hNoValueAnywhere(t, entries, w8Label)
	}
	for name, body := range map[string]string{
		"digit then id": `{"api_key2_id":"` + w8Label + `"}`,
		"url value":     `{"api_key":"https://hooks.example.test/` + w8Label + `"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/c", 200, "", body),
		})
		if len(entries) != 0 {
			t.Fatalf("%s inventoried: %+v", name, entries)
		}
	}
	// Ownership compares the whole colon value.
	colon := "123456:" + w8Label[:18]
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/k", 200,
			`{"api_key":"`+colon+`"}`, ""),
		ex("bob", "GET", "https://api.example.test/k", 200, "",
			`{"api_key":"`+colon+`"}`),
	})
	if hVerdicts(entries)[VerdictCrossIdentityServed] != 1 {
		t.Fatalf("colon value ownership split: %+v", entries)
	}
}

// Escape spellings a parser decodes before use, and
// lookalike spellings of the shape itself, still match.
func TestWave8EscapeAndLookalikeSpellings(t *testing.T) {
	for name, body := range map[string]string{
		"html upper X":  `{"api_key":"&#X4d;` + w8Label[1:] + `"}`,
		"html no semi":  `{"api_key":"&#77` + w8Label[1:] + `"}`,
		"js code point": `{"api_key":"\u{4d}` + w8Label[1:] + `"}`,
		"fullwidth aws": "ＡＫＩＡ" + strings.Repeat("Ｍ", 16),
		"homoglyph aws": "АKIA" + strings.Repeat("M", 16),
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/c", 200, "", body),
		})
		if len(entries) != 1 {
			t.Fatalf("%s: entries = %+v, want one", name, entries)
		}
		hNoValueAnywhere(t, entries, w8Label, w8AWS)
	}
}

// Byte caps on identity/method must not split a
// multi-byte rune into invalid UTF-8 output.
func TestWave8CapKeepsValidUTF8(t *testing.T) {
	id := strings.Repeat("é", 31) + "aézzzz"
	entries := Analyze([]models.Exchange{
		ex(id, "GET", "https://api.example.test/c", 200, "",
			`{"k":"`+w8AWS+`"}`),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 1 ||
		!utf8.ValidString(entries[0].Identities[0]) {
		t.Fatalf("identity cap split a rune: %+v", entries)
	}
	method := strings.Repeat("É", 15) + "AÉZZZZ"
	entries = Analyze([]models.Exchange{
		ex("alice", method, "https://api.example.test/c", 200, "",
			`{"k":"`+w8AWS+`"}`),
	})
	if len(entries) != 1 || !utf8.ValidString(entries[0].Method) ||
		!utf8.ValidString(entries[0].Detail()) {
		t.Fatalf("method cap split a rune: %+v", entries)
	}
}
