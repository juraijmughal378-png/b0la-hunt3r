package injectmark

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

func TestProbeErrorCorrelated(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 500,
			URL:          "https://api.example.test/search?q=%27%20OR%201%3D1--%20",
			ResponseBody: `{"error":"You have an error in your SQL syntax; check the manual"}`},
	})
	by := verdicts(entries)
	e, ok := by[VerdictProbeError]
	if !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if len(e.Families) != 1 || e.Families[0] != "sql" {
		t.Fatalf("families = %v", e.Families)
	}
	if strings.Contains(e.Detail(), "SQL syntax; check") {
		t.Fatalf("signature text leaked: %s", e.Detail())
	}
}

func TestSoftErrorIn2xx(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://api.example.test/report",
			ResponseBody: `{"ok":false,"detail":"syntax error at or near \"FROM\" at character 12"}`},
	})
	by := verdicts(entries)
	e, ok := by[VerdictSoftError]
	if !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestErrorSignatureIn4xxWithoutProbeIsErrorleakTerritory(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 500,
			URL:          "https://api.example.test/report",
			ResponseBody: `{"error":"ORA-00942: table or view does not exist"}`},
	})
	if len(entries) != 0 {
		t.Fatalf("uncorrelated 5xx signature claimed: %+v", entries)
	}
}

func TestOperatorAccepted(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:          "https://api.example.test/login",
			RequestBody:  `{"user":"admin","password":{"$ne":null}}`,
			ResponseBody: `{"ok":true}`},
		{IdentityLabel: "bob", Method: "POST", Status: 400,
			URL:          "https://api.example.test/login",
			RequestBody:  `{"user":"admin","password":{"$ne":null}}`,
			ResponseBody: `{"error":"bad shape"}`},
	})
	by := verdicts(entries)
	e, ok := by[VerdictOperatorAccepted]
	if !ok || !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if len(e.Probes) != 1 || e.Probes[0] != "$ne" {
		t.Fatalf("probes = %v", e.Probes)
	}
}

func TestProbeRefusedQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 400,
			URL:          "https://api.example.test/search?q=1%20UNION%20SELECT%20password",
			ResponseBody: `{"error":"invalid input"}`},
	})
	by := verdicts(entries)
	e, ok := by[VerdictProbeRefused]
	if !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestTemplateProbeError(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:          "https://api.example.test/render",
			RequestBody:  `{"name":"{{ config.items() }}"}`,
			ResponseBody: `{"error":"jinja2.exceptions.UndefinedError: config is undefined"}`},
	})
	by := verdicts(entries)
	e, ok := by[VerdictProbeError]
	if !ok || len(e.Families) != 1 || e.Families[0] != "template" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestBenignApostropheIsNotAProbe(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:          "https://api.example.test/profile",
			RequestBody:  `{"name":"O'Brien","city":"Derry"}`,
			ResponseBody: `{"ok":true}`},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://api.example.test/search?q=rock%20and%20roll",
			ResponseBody: `{"results":[]}`},
	})
	if len(entries) != 0 {
		t.Fatalf("benign traffic flagged: %+v", entries)
	}
}

func TestGroupingSortAndFamilies(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://api.example.test/a",
			ResponseBody: `{"detail":"Invalid DN syntax"}`},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://api.example.test/a",
			ResponseBody: `{"detail":"invalid xpath expression"}`},
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Hits != 2 || len(e.Families) != 2 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestEmptyAndMalformed(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil = %+v", got)
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "://bad"},
	})
	for _, e := range got {
		if e.Template == "" {
			t.Fatalf("empty template: %+v", e)
		}
	}
}
