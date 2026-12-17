package sessionvalues

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 44: source-endpoint secrecy, whitespace values,
// substitute chunk preservation, numeric spelling
// validity, name spellings/meta property.

func TestWave44SourceEndpointSecretFree(t *testing.T) {
	store := NewSessionValueStore()
	learned := store.Observe(models.Exchange{
		Method: "GET\nFAKE", Status: 200,
		URL: "https://user:secretpw@app.example.test/reset/123456" +
			"?token=SECRETTOKENVALUE#frag",
		ResponseBody: `{"csrf_token":"abc123"}`,
	})
	if len(learned) != 1 {
		t.Fatalf("learned = %+v", learned)
	}
	src := learned[0].SourceEndpoint
	for _, leak := range []string{
		"SECRETTOKENVALUE", "secretpw", "FAKE", "\n", "#", "?",
	} {
		if strings.Contains(src, leak) {
			t.Fatalf("source endpoint %q leaks %q", src, leak)
		}
	}
	if !strings.HasPrefix(src, "GET ") ||
		!strings.Contains(src, "app.example.test") {
		t.Fatalf("source endpoint = %q", src)
	}
}

func TestWave44WhitespaceValueDoesNotOverwrite(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange(`{"csrf_token":"real-token"}`))
	for _, body := range []string{
		`{"csrf_token":"   "}`,
		`<input name="csrf_token" value=" ">`,
		`{"csrf_token":"\t\n"}`,
	} {
		if learned := store.Observe(getExchange(body)); len(learned) != 0 {
			t.Fatalf("whitespace body %q learned %+v", body, learned)
		}
	}
	if got := store.ValueOf("csrf_token"); got != "real-token" {
		t.Fatalf("value = %q, want real-token", got)
	}
	// Surrounding whitespace on a real value is trimmed.
	store.Observe(getExchange(`{"csrf_token":"  padded-token  "}`))
	if got := store.ValueOf("csrf_token"); got != "padded-token" {
		t.Fatalf("value = %q, want padded-token", got)
	}
}

func TestWave44SubstitutePreservesFlagAndBadPairs(t *testing.T) {
	store := storeWithCSRF(t, "new-token")
	out := store.Substitute(models.Exchange{
		Method: "GET",
		URL: "https://app.example.test/x?flag&csrf_token=old" +
			"&bad=%zz&x=1",
	})
	for _, want := range []string{"flag", "csrf_token=new-token", "bad=%zz", "x=1"} {
		if !strings.Contains(out.URL, want) {
			t.Fatalf("substituted URL %q missing %q", out.URL, want)
		}
	}
	out = store.Substitute(models.Exchange{
		Method:      "POST",
		URL:         "https://app.example.test/x",
		RequestBody: "flag&csrf_token=old&bad=%zz&x=1",
	})
	for _, want := range []string{"flag", "csrf_token=new-token", "bad=%zz", "x=1"} {
		if !strings.Contains(out.RequestBody, want) {
			t.Fatalf("substituted body %q missing %q", out.RequestBody, want)
		}
	}
}

func TestWave44NumericSpellingStaysValidJSON(t *testing.T) {
	for _, learned := range []string{"0123", "+123", "00", "99999999999999999999"} {
		store := NewSessionValueStore()
		store.Observe(getExchange(
			`<input name="nonce" value="` + learned + `">`))
		out := store.Substitute(models.Exchange{
			Method: "POST", URL: "https://app.example.test/x",
			RequestBody: `{"nonce":5}`,
		})
		if !json.Valid([]byte(out.RequestBody)) {
			t.Fatalf("learned %q produced invalid JSON %q",
				learned, out.RequestBody)
		}
		if !strings.Contains(out.RequestBody, learned) {
			t.Fatalf("learned %q lost in %q", learned, out.RequestBody)
		}
	}
	// Canonical integer spelling stays numeric.
	store := NewSessionValueStore()
	store.Observe(getExchange(`<input name="nonce" value="123">`))
	out := store.Substitute(models.Exchange{
		Method: "POST", URL: "https://app.example.test/x",
		RequestBody: `{"nonce":5}`,
	})
	var decoded map[string]any
	if err := json.Unmarshal([]byte(out.RequestBody), &decoded); err != nil ||
		decoded["nonce"] != float64(123) {
		t.Fatalf("body = %q, want numeric 123", out.RequestBody)
	}
}

func TestWave44NameSpellingsAndMetaProperty(t *testing.T) {
	if !IsSessionField("ｃｓｒｆ_token") {
		t.Fatal("fullwidth csrf name not recognised")
	}
	if !IsSessionField("csrf\u200btoken") {
		t.Fatal("zero-width csrf name not recognised")
	}
	for _, name := range []string{"token", "access_token", "author", ""} {
		if IsSessionField(name) {
			t.Fatalf("IsSessionField(%q) = true, want false", name)
		}
	}
	store := NewSessionValueStore()
	learned := store.Observe(getExchange(
		`<meta property="csrf-token" content="meta-token">`))
	if len(learned) != 1 || store.ValueOf("csrf_token") != "meta-token" {
		t.Fatalf("meta property learned = %+v", learned)
	}
	// Determinism: same recording, same final values.
	body := `{"csrf_token":"a","nonce":"1"}`
	first := ExtractSessionValues([]models.Exchange{getExchange(body)})
	second := ExtractSessionValues([]models.Exchange{getExchange(body)})
	if len(first) != len(second) || first[0] != second[0] ||
		first[1] != second[1] {
		t.Fatalf("not deterministic: %+v vs %+v", first, second)
	}
}
