package dirlisting

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Extra wave 8: whitespace-split visible markers, absolute
// Parent Directory hrefs (Apache/IIS shapes), Jetty /
// serve-index titles, BOM JSON, template control hygiene.

func TestWave8WhitespaceSplitMarkers(t *testing.T) {
	for name, body := range map[string]string{
		"last modified newline": "<pre>Index of /files</pre><p>Last\nmodified</p>",
		"index double space":    "<pre>Index  of /files</pre><p>Last\tmodified</p>",
		"apache footer newline": "<pre>Index of /files</pre><address>Apache\nServer at app.example.test</address>",
		"nginx tab":             "<pre><a href='../'>../</a></pre>Last\tmodified",
	} {
		if entries := Analyze(hardEx(200, body)); len(entries) != 1 ||
			entries[0].Verdict != VerdictServed {
			t.Fatalf("%s missed: %+v", name, entries)
		}
	}
}

func TestWave8ParentLinkHrefShapes(t *testing.T) {
	for name, body := range map[string]string{
		"apache absolute": `<a href="/files/">Parent Directory</a><a href="a">a</a><a href="b">b</a>`,
		"iis bracketed":   `<a href="../">[To Parent Directory]</a><a href="a">a</a><a href="b">b</a>`,
		"tab in href":     "<a href=\"..\t/\">Parent Directory</a><a href=\"a\">a</a><a href=\"b\">b</a>",
	} {
		if entries := Analyze(hardEx(200, body)); len(entries) != 1 ||
			entries[0].Verdict != VerdictParentLink {
			t.Fatalf("%s missed: %+v", name, entries)
		}
	}
	for name, body := range map[string]string{
		"javascript": `<a href="javascript:void(0)">Parent Directory</a><a href="a">a</a><a href="b">b</a>`,
		"fragment":   `<a href="#top">Parent Directory</a><a href="a">a</a><a href="b">b</a>`,
	} {
		if entries := Analyze(hardEx(200, body)); len(entries) != 0 {
			t.Fatalf("%s nav link flagged: %+v", name, entries)
		}
	}
}

func TestWave8JettyAndServeIndexTitles(t *testing.T) {
	for name, body := range map[string]string{
		"jetty":       `<title>Directory: /files/</title><p>x</p>`,
		"serve-index": `<title>listing directory /files</title><p>x</p>`,
	} {
		if entries := Analyze(hardEx(200, body)); len(entries) != 1 ||
			entries[0].Verdict != VerdictServed {
			t.Fatalf("%s title missed: %+v", name, entries)
		}
		if entries := Analyze(hardEx(403, body)); len(entries) != 1 ||
			entries[0].Verdict != VerdictBlocked {
			t.Fatalf("%s 403 title missed: %+v", name, entries)
		}
	}
	if entries := Analyze(hardEx(200, `<title>Directory: our team</title>`)); len(entries) != 0 {
		t.Fatalf("prose directory title flagged: %+v", entries)
	}
}

func TestWave8BOMJSONAndTemplateControls(t *testing.T) {
	ex := models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/api/files", Status: 200,
		ResponseBody: "\ufeff{\"html\":\"<title>Index of /files</title>\"}"}
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("BOM JSON body flagged: %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		dlCovEx("GET", "https://app.example.test/fi%0ales/42/", 200, wave46Title),
		dlCovEx("GET", "https://app.example.test/files/42/", 200, wave46Title),
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		strings.Contains(entries[0].Template+entries[0].Detail(), "\n") {
		t.Fatalf("template control hygiene: %+v", entries)
	}
}
