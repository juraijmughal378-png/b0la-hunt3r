package domsink

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func page(body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://app.example.test/dashboard", ResponseBody: body}
}

func TestSourceAndSinkLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<script>el.innerHTML = location.hash.slice(1);</script>`),
		page(`<script>document.write(document.referrer);</script>`),
	})
	by := verdicts(entries)
	e, ok := by[VerdictSourceAndSink]
	if !ok || !e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	joined := strings.Join(e.Sinks, ",") + "|" + strings.Join(e.Sources, ",")
	for _, want := range []string{"innerHTML", "document.write", "location.hash", "document.referrer"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("sinks/sources = %s, missing %s", joined, want)
		}
	}
}

func TestSinkOnlyQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<script>el.innerHTML = "<b>static</b>"; el.insertAdjacentHTML("beforeend", x);</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSinkOnly || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestEvalFamilyLoud(t *testing.T) {
	for _, body := range []string{
		`<script>eval(code);</script>`,
		`<script>var f = new Function("return 1");</script>`,
		`<script>setTimeout("tick()", 100);</script>`,
		`<script>setInterval('tick()', 100);</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictEvalFamily || !entries[0].Loud {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
	// Function-argument timers are the safe shape.
	if entries := Analyze([]models.Exchange{
		page(`<script>setTimeout(tick, 100); setInterval(() => tick(), 100);</script>`),
	}); len(entries) != 0 {
		t.Fatalf("function timers flagged: %+v", entries)
	}
}

func TestEvalPlusSourceAndHTMLSink(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<script>eval(window.name); el.outerHTML = window.name;</script>`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictEvalFamily]; !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictSourceAndSink]; !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if _, ok := by[VerdictSinkOnly]; ok {
		t.Fatalf("sink-only alongside source: %+v", entries)
	}
	// Loud entries sort before quiet ones.
	mixed := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/a", ResponseBody: `<script>el.innerHTML = x;</script>`},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://app.example.test/b", ResponseBody: `<script>eval(x);</script>`},
	})
	if len(mixed) != 2 || !mixed[0].Loud || mixed[1].Loud {
		t.Fatalf("sort = %+v", mixed)
	}
}

func TestSourcesAndNon2xx(t *testing.T) {
	for _, src := range []string{
		"location.search", "document.URL", "window.name", "event.data", "e.data",
	} {
		entries := Analyze([]models.Exchange{
			page(`<script>el.innerHTML = ` + src + `;</script>`),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictSourceAndSink {
			t.Fatalf("source %s entries = %+v", src, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 500,
			URL:          "https://app.example.test/dashboard",
			ResponseBody: `<script>el.innerHTML = location.hash;</script>`},
		page(`<p>no sinks here</p>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationAndDetailAndTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<script>document.writeln(location.search);</script>`),
		{IdentityLabel: "bob", Method: "get", Status: 201,
			URL:          "https://app.example.test/dashboard",
			ResponseBody: `<script>document.writeln(location.search);</script>`},
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 2 || len(entries[0].Statuses) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictSourceAndSink, VerdictEvalFamily, VerdictSinkOnly,
	} {
		e := Entry{Template: "/dashboard", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Sinks: []string{"innerHTML"}, Sources: []string{"location.hash"}}
		d := e.Detail()
		if !strings.Contains(d, "/dashboard") || !strings.Contains(d, "innerHTML") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
		if verdict != VerdictSinkOnly &&
			(!strings.Contains(d, "signal only") || !strings.Contains(d, "fix")) {
			t.Fatalf("%s loud detail lacks signal/fix wording: %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42"); got != "/users/{id}" {
		t.Fatalf("templateOf = %q", got)
	}
	if got := templateOf("://bad"); got != "/" {
		t.Fatalf("templateOf bad = %q", got)
	}
}
