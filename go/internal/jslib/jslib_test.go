package jslib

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

func script(src string) string {
	return `<html><script src="` + src + `"></script></html>`
}

func TestOutdatedVulnerableLoud(t *testing.T) {
	for _, src := range []string{
		"https://cdn.example.test/jquery-3.4.1.min.js",
		"https://cdn.example.test/libs/jquery/3.4.1/jquery.min.js",
		"https://cdn.example.test/bootstrap-4.3.0.min.js",
		"https://cdn.example.test/bootstrap/3.4.1/js/bootstrap.min.js",
		"https://cdn.example.test/lodash-4.17.20.min.js",
		"https://cdn.example.test/handlebars-4.7.6.min.js",
	} {
		entries := Analyze([]models.Exchange{page(script(src))})
		if len(entries) != 1 || entries[0].Verdict != VerdictOutdatedVulnerable || !entries[0].Loud {
			t.Fatalf("src %s entries = %+v", src, entries)
		}
	}
}

func TestEOLLoud(t *testing.T) {
	for _, src := range []string{
		"https://cdn.example.test/angular-1.8.2.min.js",
		"https://cdn.example.test/angularjs/1.7.9/angular.min.js",
		"https://cdn.example.test/vue-2.6.14.min.js",
		"https://cdn.example.test/vue/2.7.16/vue.min.js",
	} {
		entries := Analyze([]models.Exchange{page(script(src))})
		if len(entries) != 1 || entries[0].Verdict != VerdictEOL || !entries[0].Loud {
			t.Fatalf("src %s entries = %+v", src, entries)
		}
	}
}

func TestDeprecatedAndVersionedQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(script("https://cdn.example.test/moment-2.29.4.min.js")),
		page(script("https://cdn.example.test/jquery-3.7.1.min.js")),
		page(script("https://cdn.example.test/bootstrap-5.3.3.min.js")),
		page(script("https://cdn.example.test/bootstrap-4.3.1.min.js")),
		page(script("https://cdn.example.test/lodash-4.17.21.min.js")),
		page(script("https://cdn.example.test/handlebars-4.7.8.min.js")),
		page(script("https://cdn.example.test/vue-3.4.21.min.js")),
		page(script("https://cdn.example.test/react-16.14.0.min.js")),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictDeprecated]; !ok || e.Loud ||
		len(e.Libraries) != 1 || e.Libraries[0] != "moment@2.29.4" {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictVersioned]; !ok || e.Loud || e.Hits != 7 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestThresholdBoundaries(t *testing.T) {
	cases := []struct {
		name, version, want string
	}{
		{"jquery", "3.5.0", VerdictVersioned},
		{"jquery", "3.4.9", VerdictOutdatedVulnerable},
		{"bootstrap", "4.3.1", VerdictVersioned},
		{"bootstrap", "5.0.0", VerdictVersioned},
		{"lodash", "4.17.21", VerdictVersioned},
		{"handlebars", "4.7.7", VerdictVersioned},
		{"vue", "3.0.0", VerdictVersioned},
		{"vue", "2.7.16", VerdictEOL},
		{"moment", "2.29.4", VerdictDeprecated},
		{"react", "18.3.1", VerdictVersioned},
	}
	for _, c := range cases {
		if got, _ := classify(c.name, c.version); got != c.want {
			t.Fatalf("classify(%s,%s) = %s, want %s", c.name, c.version, got, c.want)
		}
	}
	if compareVersion("3.10.0", "3.9.9") != 1 || compareVersion("3.5", "3.5.0") != 0 ||
		compareVersion("2.0.0", "10.0.0") != -1 {
		t.Fatal("compareVersion wrong")
	}
}

func TestNoFalsePositivesAndNon2xx(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(script("https://cdn.example.test/jquery-ui-1.12.1.min.js")),
		page(script("https://cdn.example.test/app.min.js")),
		page(`<p>jquery-1.0.0 mentioned in text, not a script</p>`),
		{IdentityLabel: "alice", Method: "GET", Status: 500,
			URL:          "https://app.example.test/dashboard",
			ResponseBody: script("https://cdn.example.test/jquery-3.4.1.min.js")},
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(script("https://cdn.example.test/jquery-3.4.1.min.js") +
			script("https://cdn.example.test/lodash-4.17.20.min.js")),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/dashboard",
			ResponseBody: script("https://cdn.example.test/jquery-3.4.1.min.js")},
	})
	if len(entries) != 1 || entries[0].Hits != 3 || len(entries[0].Libraries) != 2 ||
		len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictOutdatedVulnerable, VerdictEOL, VerdictDeprecated, VerdictVersioned,
	} {
		e := Entry{Template: "/dashboard", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Libraries: []string{"jquery@3.4.1"}}
		d := e.Detail()
		if !strings.Contains(d, "/dashboard") || !strings.Contains(d, "jquery@3.4.1") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
		loud := verdict == VerdictOutdatedVulnerable || verdict == VerdictEOL
		if loud && (!strings.Contains(d, "signal only") || !strings.Contains(d, "fix")) {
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
