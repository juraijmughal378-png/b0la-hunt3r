package jsonpguard

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave45 DB (reviewer second pass): jsoncallback is a
// real legacy callback parameter name.
func TestWave45JSONCallbackParam(t *testing.T) {
	entries := Analyze([]models.Exchange{exchange(
		"https://app.example.test/api/w?jsoncallback=cb1",
		"application/javascript", `cb1({"ok":true})`)})
	if len(entries) != 1 ||
		entries[0].Verdict != VerdictCallbackJavaScript ||
		len(entries[0].Params) != 1 ||
		entries[0].Params[0] != "jsoncallback" {
		t.Fatalf("entries = %+v", entries)
	}
	if d := entries[0].Detail(); !strings.Contains(d, "(jsoncallback)") {
		t.Fatalf("detail = %q", d)
	}
}

// Wave45 DB: prefix operators and a leading --> comment
// still call the callback; opener is a global receiver;
// cb1--> mid-expression is not a call.
func TestWave45ReflectionPrefixes(t *testing.T) {
	for _, body := range []string{
		`!cb1({"ok":true})`,
		`void cb1({"ok":true})`,
		`typeof cb1({"ok":true})`,
		`~cb1({"ok":true})`,
		"--> guard\ncb1({\"ok\":true})",
		`opener.cb1({"ok":true})`,
	} {
		entries := Analyze([]models.Exchange{exchange(
			"https://app.example.test/api/w?callback=cb1",
			"text/plain", body)})
		if len(entries) != 1 ||
			entries[0].Verdict != VerdictCallbackReflected {
			t.Fatalf("body %q entries = %+v", body, entries)
		}
	}
	for _, body := range []string{
		"cb1-->\n({\"ok\":true})",
		`foo.cb1({"ok":true})`,
	} {
		entries := Analyze([]models.Exchange{exchange(
			"https://app.example.test/api/w?callback=cb1",
			"text/plain", body)})
		if len(entries) != 0 {
			t.Fatalf("body %q entries = %+v, want none", body, entries)
		}
	}
}

// Wave45 DB: administrator routes are sensitive; XSSI
// prefixes in front of JSON are the quiet good shape.
func TestWave45SensitiveAndXSSI(t *testing.T) {
	entries := Analyze([]models.Exchange{exchange(
		"https://app.example.test/api/administrator?callback=cb1",
		"application/json", `{"ok":true}`)})
	if _, ok := verdicts(entries)[VerdictCallbackSensitive]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	for _, body := range []string{
		")]}',\n{\"ok\":true}",
		`while(1);{"ok":true}`,
		`for(;;);[{"ok":true}]`,
	} {
		entries := Analyze([]models.Exchange{exchange(
			"https://app.example.test/api/w?callback=cb1",
			"text/plain", body)})
		if len(entries) != 1 ||
			entries[0].Verdict != VerdictCallbackJSON ||
			entries[0].Loud {
			t.Fatalf("body %q entries = %+v", body, entries)
		}
	}
}

// Wave45 DB: duplicate / comma-joined content-type
// headers judge by the loudest essence present.
func TestWave45DuplicateContentTypes(t *testing.T) {
	ex := exchange("https://app.example.test/api/w?callback=cb1",
		"application/json", `cb1({"ok":true})`)
	ex.ResponseHeaders = append(ex.ResponseHeaders,
		models.HeaderRecord{Name: "content-type", Present: true,
			Value: "application/javascript"})
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 ||
		entries[0].Verdict != VerdictCallbackJavaScript {
		t.Fatalf("duplicate CT entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{exchange(
		"https://app.example.test/api/w?callback=cb1",
		"application/json, text/html", `cb1({"ok":true})`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackHTML {
		t.Fatalf("comma CT entries = %+v", entries)
	}
	// A parameter value still cannot invent a verdict.
	entries = Analyze([]models.Exchange{exchange(
		"https://app.example.test/api/w?callback=cb1",
		"application/json; note=javascript", `{"ok":true}`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackJSON {
		t.Fatalf("parameter CT entries = %+v", entries)
	}
}

// Wave45 DB: origin-scoped groups that tie on method,
// template and verdict order deterministically, and a
// dotted-name body cannot make reflection quadratic.
func TestWave45DeterminismAndBounds(t *testing.T) {
	exs := []models.Exchange{
		exchange("https://b.example.test/api/w?callback=cb1",
			"application/javascript", `cb1({})`),
		exchange("https://a.example.test/api/w?callback=cb1",
			"application/javascript", `cb1({})`),
		exchange("https://a.example.test/api/w?callback=cb1",
			"application/javascript", `cb1({})`),
	}
	for i := 0; i < 20; i++ {
		entries := Analyze(exs)
		if len(entries) != 2 || entries[0].Hits != 2 ||
			entries[1].Hits != 1 {
			t.Fatalf("run %d entries = %+v", i, entries)
		}
	}
	body := strings.Repeat("a.", 100000) + `a({"ok":true})`
	start := time.Now()
	entries := Analyze([]models.Exchange{exchange(
		"https://app.example.test/api/w?callback=cb1",
		"text/plain", body)})
	if len(entries) != 0 {
		t.Fatalf("dotted entries = %+v", entries)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("dotted reflection took %s", elapsed)
	}
}
