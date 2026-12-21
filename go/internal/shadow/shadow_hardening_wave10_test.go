package shadow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave10 Z3: opaque URLs must not exercise a declared
// root, markup/query punctuation must not print in a
// template, and one identity label must not render as
// two identities.
func TestWave10OpaqueURLDoesNotMatchRoot(t *testing.T) {
	spec := parseSpec(t, `{"paths":{"/":{"get":{"responses":{}}}}}`)
	for _, raw := range []string{
		"mailto:alice@example.com",
		"data:text/plain,hello",
		"urn:isbn:9780132350884",
		"javascript:alert(1)",
	} {
		report := Analyze(spec, []models.Exchange{ex("alice", "GET", raw, 200)})
		if report.MatchedExchanges != 0 || report.ExercisedOps != 0 ||
			len(report.Zombie) != 1 {
			t.Errorf("%s matched root: %+v", raw, report)
		}
		if len(report.Shadow) != 1 || report.Shadow[0].Template != "/" {
			t.Errorf("%s shadow = %+v", raw, report.Shadow)
		}
	}
	// A special scheme spelled without slashes is the
	// authority form a browser reads: it matches.
	report := Analyze(spec, []models.Exchange{
		ex("alice", "GET", "https:lab.example/", 200),
	})
	if report.MatchedExchanges != 1 || len(report.Zombie) != 0 {
		t.Errorf("https:host/ should match root: %+v", report)
	}
}

func TestWave10MarkupAndQueryPunctuationRedacted(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("<img src=x onerror=alert(1)>", "GET",
			"https://lab/%3Cscript%3Ealert(1)%3C/script%3E", 200),
		ex("alice, bob", "GET", "https://lab/foo%23bar/baz%3Fq", 200),
		ex("alice|admin", "GET", "https://lab/plain", 200),
	})
	for _, route := range report.Shadow {
		joined := route.Template + route.Detail() +
			strings.Join(route.Identities, ",")
		for _, bad := range []string{"<script>", "<img", "onerror",
			"#bar", "?q", "alice, bob", "alice|admin"} {
			if strings.Contains(joined, bad) {
				t.Errorf("route %+v leaks %q", route, bad)
			}
		}
	}
	// Distinct punctuation routes stay distinct entries
	// even though both display as {redacted}.
	report = Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", "GET", "https://lab/a%3Cb", 200),
		ex("alice", "GET", "https://lab/c%3Ed", 200),
	})
	if len(report.Shadow) != 2 {
		t.Errorf("punctuation routes merged: %+v", report.Shadow)
	}
	// Hand-built hostile route: Detail escapes markup.
	detail := ShadowRoute{Method: "GET", Template: "/<b>x</b>",
		Verdict: VerdictShadowOpen, Successes: 1}.Detail()
	if strings.Contains(detail, "<b>") {
		t.Errorf("detail injects markup: %q", detail)
	}
}
