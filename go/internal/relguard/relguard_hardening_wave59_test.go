package relguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave59Ex(id, method, page, body string) models.Exchange {
	return models.Exchange{IdentityLabel: id, Method: method,
		URL: page, Status: 200, ResponseBody: body}
}

func TestWave59LoopbackPreloadNotLoud(t *testing.T) {
	for _, c := range []struct{ page, body string }{
		{"https://localhost/app", `<link rel="preload" as="script" href="http://localhost/x.js">`},
		{"https://127.0.0.1/app", `<link rel="modulepreload" href="http://127.1/x.js">`},
		{"https://app.example.test/app", `<link rel="preload" as="script" href="http://[::1]/x.js">`},
	} {
		for _, e := range Analyze([]models.Exchange{wave59Ex("alice", "GET", c.page, c.body)}) {
			if e.Loud {
				t.Fatalf("%s %s loud: %+v", c.page, c.body, e)
			}
		}
	}
	out := Analyze([]models.Exchange{wave59Ex("alice", "GET",
		"https://app.example.test/app",
		`<link rel="preload" as="script" href="http://127.0.0.1.evil.example/x.js">`)})
	if len(out) != 1 || !out[0].Loud {
		t.Fatalf("lookalike not loud: %+v", out)
	}
	out = Analyze([]models.Exchange{wave59Ex("alice", "GET",
		"https://localhost/app",
		`<link rel="alternate" hreflang="en" href="http://localhost/en">`)})
	if len(out) != 0 {
		t.Fatalf("hreflang loopback inventoried: %+v", out)
	}
}

func TestWave59SlashSpellingsAndPercentHost(t *testing.T) {
	for _, href := range []string{
		"http:evil.example/x.js", "http:/evil.example/x.js",
		"http:///evil.example/x.js", "http://%65vil.example/x.js",
	} {
		out := Analyze([]models.Exchange{wave59Ex("alice", "GET",
			"https://app.example.test/app",
			`<link rel="preload" as="script" href="`+href+`">`)})
		if len(out) != 1 || !out[0].Loud {
			t.Fatalf("%s -> %+v, want loud", href, out)
		}
	}
	out := Analyze([]models.Exchange{wave59Ex("alice", "GET",
		"https://app.example.test/app",
		`<link rel="preload" as="script" href="https:evil.example/x.js">`)})
	if len(out) != 0 {
		t.Fatalf("same-scheme spelling inventoried: %+v", out)
	}
}

func TestWave59BaseHrefRetargets(t *testing.T) {
	out := Analyze([]models.Exchange{wave59Ex("alice", "GET",
		"https://app.example.test/app",
		`<base href="http://evil.example/"><link rel="preload" as="script" href="x.js">`)})
	if len(out) != 1 || !out[0].Loud {
		t.Fatalf("base-retargeted preload: %+v", out)
	}
	out = Analyze([]models.Exchange{wave59Ex("alice", "GET",
		"https://app.example.test/app",
		`<base href="/static/"><base href="http://evil.example/">`+
			`<link rel="preload" as="script" href="x.js">`)})
	if len(out) != 0 {
		t.Fatalf("second base honoured: %+v", out)
	}
}

func TestWave59IdentityMethodTemplateNormalisation(t *testing.T) {
	out := Analyze([]models.Exchange{
		wave59Ex(" alice ", " get ", "https://app.example.test/a%0aFAKE",
			`<link rel="preconnect" href="https://cdn.example.test">`),
		wave59Ex("alice\nFAKE", "GET", "https://app.example.test/a%0aFAKE",
			`<link rel="preconnect" href="https://cdn.example.test">`),
		wave59Ex("", "GET", "https://app.example.test/a%0aFAKE",
			`<link rel="preconnect" href="https://cdn.example.test">`),
	})
	if len(out) != 1 || out[0].Hits != 3 || out[0].Method != "GET" {
		t.Fatalf("aggregation: %+v", out)
	}
	if len(out[0].Identities) != 1 || out[0].Identities[0] != "alice" {
		t.Fatalf("identities: %v", out[0].Identities)
	}
	if strings.Contains(out[0].Detail(), "\n") ||
		strings.Contains(out[0].Template, "\n") {
		t.Fatalf("injection: %q %q", out[0].Template, out[0].Detail())
	}
}

func TestWave59DeterminismHugeMalformed(t *testing.T) {
	body := strings.Repeat("\u212a", 32) +
		`<link rel="preconnect" href="https://cdn.example.test">` +
		strings.Repeat(`<link rel="stylesheet" href="/x.css">`, 5000)
	ex := []models.Exchange{wave59Ex("alice", "GET",
		"https://app.example.test/", body)}
	first, second := Analyze(ex), Analyze(ex)
	if len(first) != 1 || len(second) != 1 ||
		first[0].Detail() != second[0].Detail() {
		t.Fatalf("determinism: %+v vs %+v", first, second)
	}
	for _, b := range []string{"", "<link", "<link rel=", "\x00<link rel='preload'>"} {
		_ = Analyze([]models.Exchange{wave59Ex("alice", "GET",
			"https://app.example.test/", b)})
	}
}
