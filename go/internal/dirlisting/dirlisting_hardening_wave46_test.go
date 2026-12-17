package dirlisting

// Hardening wave 46 (2026-12-17): identity/method padding,
// unicode-lower offset safety, JSON bodies, NBSP/entity
// markers, template hygiene and determinism.

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const wave46Title = `<html><head><title>Index of /files</title></head><body>x</body></html>`

func TestWave46IdentityAndMethodPadding(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice\nFAKE-LINE", Method: " get ",
			URL: "https://app.example.test/files/", Status: 200, ResponseBody: wave46Title},
		{IdentityLabel: "\u200balice", Method: "GET",
			URL: "https://app.example.test/files/", Status: 200, ResponseBody: wave46Title},
	})
	if len(entries) != 1 || entries[0].Hits != 2 || entries[0].Method != "GET" {
		t.Fatalf("entries = %+v, want one grouped GET row", entries)
	}
	if !reflect.DeepEqual(entries[0].Identities, []string{"alice"}) {
		t.Fatalf("identities = %q, want [alice]", entries[0].Identities)
	}
	if strings.Contains(entries[0].Detail(), "FAKE") || strings.Contains(entries[0].Detail(), "\n") {
		t.Fatalf("detail injection: %q", entries[0].Detail())
	}
}

func TestWave46UnicodeLowerOffsets(t *testing.T) {
	// Kelvin sign / dotted capital I change byte length
	// under strings.ToLower; offsets taken from the lowered
	// copy must not misalign the raw-text skip.
	body := "\u212a\u0130<script>var s = '<title>Index of /x</title>';</script><p>hello</p>"
	if entries := Analyze(hardEx(200, body)); len(entries) != 0 {
		t.Fatalf("script-quoted title flagged: %+v", entries)
	}
	body = "\xff\xfe<script>var s = 'Index of /x';</script>Last modified"
	if entries := Analyze(hardEx(200, body)); len(entries) != 0 {
		t.Fatalf("invalid-UTF8 script body flagged: %+v", entries)
	}
	// A real listing after such characters still counts.
	body = "\u212a\u0130" + wave46Title
	if entries := Analyze(hardEx(200, body)); len(entries) != 1 {
		t.Fatalf("real listing missed after unicode prefix: %+v", entries)
	}
}

func TestWave46JSONBodyIsNotAListing(t *testing.T) {
	body := `{"html":"<title>Index of /files</title>"}`
	ex := models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/api/files", Status: 200, ResponseBody: body,
		ResponseHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Value: "application/json", Present: true},
		}}
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("JSON body flagged: %+v", entries)
	}
	ex.ResponseHeaders = nil
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("headerless JSON-shaped body flagged: %+v", entries)
	}
	ex.ResponseBody = wave46Title
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Value: "text/html; charset=utf-8", Present: true},
	}
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 1 {
		t.Fatalf("HTML listing missed: %+v", entries)
	}
}

func TestWave46NBSPAndEntityMarkers(t *testing.T) {
	body := "<pre>Index\u00a0of /files\n<a href='../'>../</a></pre>Last\u00a0modified"
	if entries := Analyze(hardEx(200, body)); len(entries) != 1 ||
		entries[0].Verdict != VerdictServed {
		t.Fatalf("NBSP nginx shape missed: %+v", entries)
	}
	for name, body := range map[string]string{
		"percent parent": `<a href="..%2f">Parent Directory</a><a href="a">a</a><a href="b">b</a>`,
		"entity parent":  `<a href="&#46;&#46;/">Parent Directory</a><a href="a">a</a><a href="b">b</a>`,
	} {
		if entries := Analyze(hardEx(200, body)); len(entries) != 1 ||
			entries[0].Verdict != VerdictParentLink {
			t.Fatalf("%s missed: %+v", name, entries)
		}
	}
}

func TestWave46TemplateHygieneAndDeterminism(t *testing.T) {
	exchanges := []models.Exchange{
		dlCovEx("GET", "https://app.example.test/files/42;jsessionid=SHORTSECRET/", 200, wave46Title),
		dlCovEx("GET", `https://app.example.test\files\42\`, 200, wave46Title),
		dlCovEx("GET", "https://app.example.test/%66iles/42/", 200, wave46Title),
	}
	entries := Analyze(exchanges)
	if len(entries) != 1 || entries[0].Template != "/files/{id}" || entries[0].Hits != 3 {
		t.Fatalf("entries = %+v, want one /files/{id} row, 3 hits", entries)
	}
	if strings.Contains(entries[0].Template+entries[0].Detail(), "SHORTSECRET") {
		t.Fatalf("matrix secret leaked: %+v", entries[0])
	}
	reversed := []models.Exchange{exchanges[2], exchanges[1], exchanges[0]}
	if got := Analyze(reversed); !reflect.DeepEqual(entries, got) {
		t.Fatalf("reversed input differs:\n%+v\n%+v", entries, got)
	}
}
