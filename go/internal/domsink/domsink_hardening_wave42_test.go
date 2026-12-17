package domsink

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 42: only real event-handler attributes execute;
// once=/onbanana=/data-onclick= are inert data.
func TestWave42InertHandlerAttrs(t *testing.T) {
	for _, body := range []string{
		`<html><body><div once="eval(x)"></div></body></html>`,
		`<html><body><div onbanana="eval(x)"></div></body></html>`,
		`<html><body><div data-onclick="eval(x)"></div></body></html>`,
		`<html><body><div online="eval(x)"></div></body></html>`,
		`<html><body><template><div onclick="eval(x)"></div></template></body></html>`,
		`<html><body><textarea><div onclick="eval(x)"></div></textarea></body></html>`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Fatalf("inert body %q entries = %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page(
		`<html><body><div onclick="eval(x)"></div></body></html>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictEvalFamily {
		t.Fatalf("real handler entries = %+v", entries)
	}
}

// Wave 42: bracket/concat/optional spellings count;
// lookalike receivers stay quiet; document.location is
// a source; srcdoc content is executable markup.
func TestWave42QualifiedSpellings(t *testing.T) {
	loud := []string{
		`<script>window['eval'](x);</script>`,
		`<script>window['ev'+'al'](x);</script>`,
		`<script>eval?.(x);</script>`,
		`<script>el['innerHTML'] = document.location.hash;</script>`,
		`<script>el.innerHTML = self.location.search;</script>`,
		`<iframe srcdoc="<script>eval(x)<\/script>"></iframe>`,
	}
	for _, body := range loud {
		found := false
		for _, e := range Analyze([]models.Exchange{page(body)}) {
			if e.Loud {
				found = true
			}
		}
		if !found {
			t.Fatalf("body %q: want loud entry", body)
		}
	}
	for _, body := range []string{
		`<script>foo.eval(x); $eval(x); myeval(x);</script>`,
		`<script>foo.document.write(x);</script>`,
		`<script>el.innerHTML == location.hash;</script>`,
	} {
		for _, e := range Analyze([]models.Exchange{page(body)}) {
			if e.Loud {
				t.Fatalf("body %q loud entry = %+v", body, e)
			}
		}
	}
}

// Wave 42: regex literals after keywords are inert and
// division after ++ must not swallow a real sink.
func TestWave42RegexAndDivision(t *testing.T) {
	quiet := `<script>function f(){ return /eval(x)/.test(s); }</script>`
	if entries := Analyze([]models.Exchange{page(quiet)}); len(entries) != 0 {
		t.Fatalf("regex literal entries = %+v", entries)
	}
	loud := "<script>var y = x++ / 2;\neval(z);</script>"
	entries := Analyze([]models.Exchange{page(loud)})
	if len(entries) != 1 || entries[0].Verdict != VerdictEvalFamily {
		t.Fatalf("division entries = %+v", entries)
	}
}

// Wave 42: identity/method padding aggregates, never
// injects detail lines; secrets in path/query stay out.
func TestWave42PaddingSecretsDeterminism(t *testing.T) {
	body := `<script>eval(x);</script>`
	mk := func(id, method, rawurl string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method,
			Status: 200, URL: rawurl, ResponseBody: body}
	}
	exchanges := []models.Exchange{
		mk(" alice ", "G ET", "https://app.example.test/dash?token=sekrit42"),
		mk("alice\nFAKE", "get", "https://app.example.test/dash"),
		mk("alice\u200b", "GET", "https://app.example.test/%0Afake"),
	}
	entries := Analyze(exchanges)
	again := Analyze([]models.Exchange{exchanges[2], exchanges[1], exchanges[0]})
	// First two group on /dash; %0A path is its own template.
	var dash *Entry
	for i := range entries {
		if entries[i].Template == "/dash" {
			dash = &entries[i]
		}
		if strings.Contains(entries[i].Detail(), "sekrit42") ||
			strings.Contains(entries[i].Detail(), "\n") ||
			strings.Contains(entries[i].Template, "\n") {
			t.Fatalf("leak: %q %q", entries[i].Detail(), entries[i].Template)
		}
	}
	if dash == nil || dash.Hits != 2 || len(dash.Identities) != 1 ||
		dash.Identities[0] != "alice" || dash.Method != "GET" {
		t.Fatalf("entries = %+v", entries)
	}
	if len(again) != len(entries) {
		t.Fatalf("nondeterministic: %+v vs %+v", again, entries)
	}
	for i := range entries {
		if again[i].Detail() != entries[i].Detail() {
			t.Fatalf("nondeterministic order: %+v vs %+v", again, entries)
		}
	}
}

// Wave 42: empty/malformed/huge inputs and deeply
// nested template literals stay bounded.
func TestWave42StressBounds(t *testing.T) {
	for _, body := range []string{"", "<", "<script>", "\x00\xff<script>eval("} {
		_ = Analyze([]models.Exchange{page(body)})
	}
	nested := "x"
	for i := 0; i < 60; i++ {
		nested = "`${" + nested + "}`"
	}
	start := time.Now()
	_ = Analyze([]models.Exchange{page("<script>var s = " + nested + ";</script>")})
	if time.Since(start) > 5*time.Second {
		t.Fatalf("nested templates too slow: %v", time.Since(start))
	}
	huge := "<script>" + strings.Repeat("var a=1;", 60000) + "eval(x);</script>"
	_ = Analyze([]models.Exchange{page(huge)})
}
