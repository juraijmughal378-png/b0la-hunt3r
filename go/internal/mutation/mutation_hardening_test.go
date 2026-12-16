package mutation

// Hardening wave 16 (2026-12-16): adversarial FP/TP,
// boundary, unicode and huge-input cases. Every
// behaviour change was confirmed failing first.

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Percent-encoding spellings of the owner ID a server
// decodes identically — lowercase hex, fully-encoded
// digits — are the same reference and must swap; an ID
// that only appears in the authority or an opaque part
// must not.
func TestHardeningEncodedSpellings(t *testing.T) {
	ex := models.Exchange{Method: "GET", URL: "https://lab.example/api/files/a%2fb?ref=%34%32"}
	ms := Mutate(ex, "a/b", "c/d")
	if len(ms) != 1 || !strings.Contains(ms[0].URL, "c%2Fd") {
		t.Errorf("lowercase-hex path ID: mutations = %+v", ms)
	}
	ms = Mutate(models.Exchange{Method: "GET", URL: "https://lab.example/api/notes?ref=%34%32"}, "42", "43")
	if len(ms) != 1 || !strings.Contains(ms[0].URL, "ref=43") {
		t.Errorf("fully-encoded query ID: mutations = %+v", ms)
	}
	if _, changed := SwapIDs("mailto:42@lab.example", "42", "43"); changed {
		t.Error("SwapIDs swapped an opaque mailto part")
	}
	if _, changed := SwapIDs(`https:\\42.lab.example\notes`, "42", "43"); changed {
		t.Error("SwapIDs swapped inside a backslash authority")
	}
}

// A BOM-prefixed JSON body is still JSON: its string
// fields swap as JSON (unicode-escaped spellings too),
// and it is never misread as form data.
func TestHardeningBOMAndUnicodeJSON(t *testing.T) {
	ex := models.Exchange{Method: "POST", URL: "https://lab.example/api/notes",
		RequestBody: "\ufeff{\"id\":\"42\",\"owner\":\"caf\\u00e9-7\"}"}
	ms := Mutate(ex, "42", "43")
	if len(ms) != 1 || ms[0].Kind != KindJSONBody || !strings.Contains(ms[0].Body, `"43"`) {
		t.Errorf("BOM JSON mutations = %+v", ms)
	}
	ms = Mutate(models.Exchange{Method: "POST", URL: "https://lab.example/api/notes",
		RequestBody: `{"owner":"caf\u00e9-7"}`}, "café-7", "café-8")
	if len(ms) != 1 || !strings.Contains(ms[0].Body, "café-8") {
		t.Errorf("unicode-escaped JSON ID mutations = %+v", ms)
	}
}

// A hostile exponent must not turn numeric comparison
// into a memory/time blow-up, and a form content type
// is judged by its media-type essence, not substring.
func TestHardeningHugeExponentAndFormEssence(t *testing.T) {
	done := make(chan []Mutation, 1)
	go func() {
		done <- Mutate(models.Exchange{Method: "POST", URL: "https://lab.example/api/x",
			RequestBody: `{"id":1e1000000}`}, "42", "43")
	}()
	select {
	case ms := <-done:
		if len(ms) != 0 {
			t.Errorf("huge-exponent mutations = %+v, want none", ms)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("numeric comparison blew up on 1e1000000")
	}
	ex := models.Exchange{Method: "POST", URL: "https://lab.example/api/x",
		RequestBody: "id=42",
		RequestHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Present: true, Value: "text/plain; note=application/x-www-form-urlencoded"},
		}}
	if ms := Mutate(ex, "42", "43"); len(ms) != 0 {
		t.Errorf("substring content-type misread as form: %+v", ms)
	}
	ex.RequestHeaders[0].Value = "Application/X-Www-Form-Urlencoded; charset=utf-8"
	if ms := Mutate(ex, "42", "43"); len(ms) != 1 || ms[0].Kind != KindFormBody {
		t.Errorf("real form content type mutations = %+v", ms)
	}
}

// Descriptions are log lines: a hostile parameter name
// must not forge extra lines, and a unicode letter
// flank makes the ID part of a larger token.
func TestHardeningDescriptionAndUnicodeBoundary(t *testing.T) {
	ms := Mutate(models.Exchange{Method: "GET",
		URL: "https://lab.example/api/notes?x%0aFORGED=42"}, "42", "43")
	if len(ms) != 1 {
		t.Fatalf("mutations = %+v", ms)
	}
	if strings.ContainsAny(ms[0].Description, "\r\n") {
		t.Errorf("description forges a log line: %q", ms[0].Description)
	}
	if ms := Mutate(models.Exchange{Method: "GET",
		URL: "https://lab.example/api/notes/café42"}, "42", "43"); len(ms) != 0 {
		t.Errorf("unicode-flanked ID swapped: %+v", ms)
	}
	if ms := Mutate(models.Exchange{Method: "GET",
		URL: "https://lab.example/api/notes/user-42"}, "42", "43"); len(ms) != 1 {
		t.Errorf("separator-flanked ID not swapped: %+v", ms)
	}
}
