package apikeyleak

// Hardening wave36 (reviewer second pass): own-echo
// masking a cross-identity serve, labelled spellings a
// real config uses (Ruby/PHP hash, backtick/smart
// quotes, XML CDATA, YAML block scalar), curated
// secret field names (api_token, bearer_token,
// master_key, …), named HTML entities, zero-width /
// block-comment string concatenation, labelled array
// elements past the first, and Hugging Face / Groq
// provider shapes. All key shapes are built at
// runtime; no value may appear in any entry field.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var w36Val = "Mn8Bv7Cx6Za5Lk4Jh3Gf2Ds1"

// Alice and bob both sent the same value and alice is
// served it: cross-identity, not a quiet own-echo.
func TestWave36OwnEchoDoesNotMaskCrossIdentity(t *testing.T) {
	body := `{"api_key":"` + w36Val + `"}`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/k", 200, body, ""),
		ex("bob", "POST", "https://api.example.test/k", 200, body, ""),
		ex("alice", "GET", "https://api.example.test/k", 200, "", body),
	})
	if hVerdicts(entries)[VerdictCrossIdentityServed] != 1 ||
		hVerdicts(entries)[VerdictOwnKeyEcho] != 0 {
		t.Fatalf("own-echo masked cross-identity: %+v", entries)
	}
	// Only the recipient sent it: still a quiet own-echo.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/k", 200, body, ""),
		ex("alice", "GET", "https://api.example.test/k", 200, "", body),
	})
	if hVerdicts(entries)[VerdictOwnKeyEcho] != 1 ||
		hVerdicts(entries)[VerdictCrossIdentityServed] != 0 {
		t.Fatalf("pure own-echo misjudged: %+v", entries)
	}
}

func TestWave36LabelledSpellingsAndNames(t *testing.T) {
	for name, body := range map[string]string{
		"ruby hash":    `{"api_key" => "` + w36Val + `"}`,
		"php hash":     `<?php return ['api_key' => '` + w36Val + `'];`,
		"backtick":     "{\"api_key\":`" + w36Val + "`}",
		"smart quotes": "{\"api_key\":\u201c" + w36Val + "\u201d}",
		"cdata":        `<api_key><![CDATA[` + w36Val + `]]></api_key>`,
		"yaml block":   "api_key: >-\n  " + w36Val + "\n",
		"yaml literal": "api_key: |\n  " + w36Val + "\n",
		"api_token":    `{"api_token":"` + w36Val + `"}`,
		"bearer_token": `{"bearer_token":"` + w36Val + `"}`,
		"master_key":   `{"master_key":"` + w36Val + `"}`,
		"session_tok":  `{"session_token":"` + w36Val + `"}`,
		"oauth_token":  `{"oauth_token":"` + w36Val + `"}`,
		"named entity": `{"api&UnderBar;key":"` + w36Val + `"}`,
		"zw concat":    `{"api_key":"Mn8Bv7Cx6Za5"` + "\u200b" + `+"Lk4Jh3Gf2Ds1"}`,
		"cmt concat":   `{"api_key":"Mn8Bv7Cx6Za5"/*x*/+"Lk4Jh3Gf2Ds1"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/c", 200, "", body),
		})
		if len(entries) != 1 || entries[0].Pattern != PatternLabelledSecret {
			t.Fatalf("%s: entries = %+v, want one labelled secret", name, entries)
		}
		hNoValueAnywhere(t, entries, w36Val)
	}
	// Identifier suffixes of the new names stay quiet.
	for name, body := range map[string]string{
		"api_token_id":    `{"api_token_id":"` + w36Val + `"}`,
		"bearer_token_ex": `{"bearer_token_expiry":"` + w36Val + `"}`,
		"master_key_id":   `{"master_key_id":"` + w36Val + `"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/c", 200, "", body),
		})
		if len(entries) != 0 {
			t.Fatalf("%s inventoried: %+v", name, entries)
		}
	}
}

// Every element of a labelled array is labelled: the
// second key's ownership is visible, and an index
// spelling does not swallow the next field.
func TestWave36LabelledArrayElements(t *testing.T) {
	second := "Zx9Qw8Er7Ty6Ui5Op4As3Df2"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/k", 200,
			`{"api_keys":["`+w36Val+`","`+second+`"]}`, ""),
		ex("bob", "GET", "https://api.example.test/k", 200, "",
			`{"api_key":"`+second+`"}`),
	})
	if hVerdicts(entries)[VerdictCrossIdentityServed] != 1 {
		t.Fatalf("second array key ownership invisible: %+v", entries)
	}
	hNoValueAnywhere(t, entries, w36Val, second)
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/c", 200, "",
			`{"api_key[0]":"`+w36Val+`","description_long":"`+second+`"}`),
	})
	if len(entries) != 1 {
		t.Fatalf("index spelling swallowed next field: %+v", entries)
	}
}

func TestWave36HuggingFaceAndGroqShapes(t *testing.T) {
	hf := "hf_" + strings.Repeat("Ab3", 12)
	groq := "gsk_" + strings.Repeat("Ab3", 18)
	for name, tc := range map[string]struct{ body, pattern string }{
		"hf":   {`{"k":"` + hf + `"}`, PatternHuggingFaceToken},
		"groq": {`{"k":"` + groq + `"}`, PatternGroqAPIKey},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/c", 200, "", tc.body),
		})
		if len(entries) != 1 || entries[0].Pattern != tc.pattern {
			t.Fatalf("%s: entries = %+v, want %s", name, entries, tc.pattern)
		}
		hNoValueAnywhere(t, entries, hf, groq)
	}
	// Short lookalikes and a key-shaped path segment of
	// the new shapes stay quiet / redacted.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/c", 200, "",
			`{"k":"hf_short","g":"gsk_short"}`),
	})
	if len(entries) != 0 {
		t.Fatalf("short lookalikes inventoried: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/"+hf+"/x", 200, "",
			`{"k":"`+groq+`"}`),
	})
	if len(entries) != 2 {
		t.Fatalf("hf url + groq body = %+v, want two entries", entries)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Endpoint, hf) ||
			!strings.Contains(entry.Endpoint, "{redacted}") {
			t.Fatalf("hf path segment not redacted: %+v", entry)
		}
	}
}
