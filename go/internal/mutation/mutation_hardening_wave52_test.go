package mutation

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 52: header-name padding, matrix-parameter session
// values must never swap, semicolon query pairs, and
// description/secret hygiene.

func TestWave52HeaderNamePadding(t *testing.T) {
	ex := models.Exchange{Method: "GET", URL: "https://api.test/notes",
		RequestHeaders: []models.HeaderRecord{
			{Name: " X-Object-Id ", Present: true, Value: "42"},
			{Name: "x-user-id", Present: true, Value: "42"},
		}}
	ms := Mutate(ex, "42", "7")
	found := 0
	for _, m := range ms {
		if m.Kind == KindHeader {
			found++
			for name, value := range m.Headers {
				if strings.TrimSpace(name) != name || value != "7" {
					t.Fatalf("header override %q=%q", name, value)
				}
			}
		}
	}
	if found != 2 {
		t.Fatalf("padded header name missed: %+v", ms)
	}
}

func TestWave52MatrixParamNeverSwapped(t *testing.T) {
	ex := models.Exchange{Method: "GET",
		URL: "https://api.test/notes/42;jsessionid=42"}
	ms := Mutate(ex, "42", "7")
	if len(ms) != 1 || ms[0].URL != "https://api.test/notes/7;jsessionid=42" {
		t.Fatalf("matrix session value swapped or path missed: %+v", ms)
	}
	// ID only inside matrix params: no mutation at all.
	ex.URL = "https://api.test/notes/list;id=42"
	if ms := Mutate(ex, "42", "7"); len(ms) != 0 {
		t.Fatalf("matrix-only ID mutated: %+v", ms)
	}
	if got, changed := SwapIDs(ex.URL, "42", "7"); changed || got != ex.URL {
		t.Fatalf("SwapIDs touched matrix param: %q %v", got, changed)
	}
}

func TestWave52SemicolonQueryPairs(t *testing.T) {
	ex := models.Exchange{Method: "GET",
		URL: "https://api.test/notes?a=1;id=42"}
	ms := Mutate(ex, "42", "7")
	if len(ms) != 1 || ms[0].URL != "https://api.test/notes?a=1;id=7" {
		t.Fatalf("semicolon query pair missed: %+v", ms)
	}
	ex.URL = "https://api.test/notes?id=42;debug=1"
	ms = Mutate(ex, "42", "7")
	if len(ms) != 1 || ms[0].URL != "https://api.test/notes?id=7;debug=1" {
		t.Fatalf("semicolon after value: %+v", ms)
	}
}

func TestWave52JSONBoundariesAndSecrets(t *testing.T) {
	// Key occurrence and lookalike values never swap;
	// description never embeds either ID.
	ex := models.Exchange{Method: "POST", URL: "https://api.test/notes",
		RequestBody: `{"42":"x","id":"420","ref":"user-42"}`}
	ms := Mutate(ex, "42", "7")
	if len(ms) != 1 || !strings.Contains(ms[0].Body, `"user-7"`) {
		t.Fatalf("JSON boundary handling: %+v", ms)
	}
	for _, m := range ms {
		if strings.Contains(m.Description, "42") || strings.Contains(m.Description, "user-7") {
			t.Fatalf("description embeds ID: %q", m.Description)
		}
	}
	// Hostile parameter name cannot forge description lines.
	ex = models.Exchange{Method: "GET",
		URL: "https://api.test/notes?x%0AFAKE=42"}
	ms = Mutate(ex, "42", "7")
	if len(ms) != 1 || strings.Contains(ms[0].Description, "\n") {
		t.Fatalf("description injection: %+v", ms)
	}
}

func TestWave52HugeAndMalformed(t *testing.T) {
	big := `{"id":"` + strings.Repeat("x", 1<<20) + `"}`
	ex := models.Exchange{Method: "POST", URL: "https://api.test/notes/42",
		RequestBody: big}
	ms := Mutate(ex, "42", "7")
	if len(ms) != 1 || ms[0].Kind != KindPath {
		t.Fatalf("huge body: %+v", ms)
	}
	if ms := Mutate(models.Exchange{}, "42", "7"); len(ms) != 0 {
		t.Fatalf("empty exchange: %+v", ms)
	}
	if ms := Mutate(ex, " 42 ", "7"); len(ms) != 0 {
		t.Fatalf("padded owner ID matched: %+v", ms)
	}
}
