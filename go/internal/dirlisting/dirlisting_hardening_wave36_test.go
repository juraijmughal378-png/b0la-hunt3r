package dirlisting

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Extra wave 36 (reviewer second pass): unclosed anchors
// and headings, h2 autoindex headings, zero-width marker
// spellings, abrupt comments, svg/math tooltips, non-HTML
// content types, method forging, decorated parent labels.

func TestWave36UnclosedAnchorAndHeading(t *testing.T) {
	for name, body := range map[string]string{
		"unclosed parent": `<a href="../">Parent Directory<a href="a">a</a><a href="b">b</a>`,
		"parent at eof":   `<a href="a">a</a><a href="b">b</a><a href="../">Parent Directory`,
		"arrow parent":    `<a href="../">← Parent Directory</a><a href="a">a</a><a href="b">b</a>`,
	} {
		if entries := Analyze(hardEx(200, body)); len(entries) != 1 ||
			entries[0].Verdict != VerdictParentLink {
			t.Errorf("%s missed: %+v", name, entries)
		}
	}
	for name, body := range map[string]string{
		"unclosed h1": `<h1>Index of /files<p>hello`,
		"h2 heading":  `<h2>Index of /files</h2><a href="a">a</a>`,
		"unclosed h2": `<h2>Directory listing for /files/`,
	} {
		if entries := Analyze(hardEx(200, body)); len(entries) != 1 ||
			entries[0].Verdict != VerdictServed {
			t.Errorf("%s missed: %+v", name, entries)
		}
	}
}

func TestWave36ZeroWidthAndAbruptComment(t *testing.T) {
	for name, body := range map[string]string{
		"zwsp between": "<title>Index\u200bof /files</title>",
		"zwsp inside":  "<title>In\u200bdex of /files</title>",
		"zwsp visible": "<pre>Index\u200bof /files</pre>Last\u200bmodified",
		"abrupt":       `<!--><title>Index of /files</title>`,
		"abrupt dash":  `<!---><title>Index of /files</title>`,
		"bang close":   `<!-- note --!><title>Index of /files</title>`,
		"real comment": `<!-- <title>Index of /hidden</title> --><p>ok</p>`,
	} {
		want := 1
		if name == "real comment" {
			want = 0
		}
		if entries := Analyze(hardEx(200, body)); len(entries) != want {
			t.Errorf("%s: got %+v, want %d entries", name, entries, want)
		}
	}
}

func TestWave36ForeignAndNonHTMLBodies(t *testing.T) {
	for name, body := range map[string]string{
		"svg title":  `<svg><title>Index of /files</title></svg><p>chart</p>`,
		"math title": `<math><title>Index of /files</title></math><p>x</p>`,
	} {
		if entries := Analyze(hardEx(200, body)); len(entries) != 0 {
			t.Errorf("%s flagged: %+v", name, entries)
		}
	}
	// A self-closing svg must not swallow the real listing.
	body := `<svg/><title>Index of /files</title>`
	if entries := Analyze(hardEx(200, body)); len(entries) != 1 {
		t.Fatalf("listing after self-closing svg missed: %+v", entries)
	}
	for _, ct := range []string{
		"text/plain", "application/javascript", "text/csv",
		"image/svg+xml", "application/xml", "application/json",
	} {
		ex := models.Exchange{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/files/", Status: 200,
			ResponseBody: wave46Title,
			ResponseHeaders: []models.HeaderRecord{
				{Name: "Content-Type", Value: ct, Present: true},
			}}
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
			t.Errorf("content-type %s flagged: %+v", ct, entries)
		}
	}
	// HTML and headerless listings still flag.
	for _, ct := range []string{"text/html; charset=utf-8", "application/xhtml+xml", ""} {
		ex := models.Exchange{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/files/", Status: 200,
			ResponseBody: wave46Title}
		if ct != "" {
			ex.ResponseHeaders = []models.HeaderRecord{
				{Name: "Content-Type", Value: ct, Present: true},
			}
		}
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 1 {
			t.Errorf("content-type %q missed: %+v", ct, entries)
		}
	}
}

func TestWave36MethodNotForgedOrEmpty(t *testing.T) {
	for _, method := range []string{"", "!!!"} {
		ex := models.Exchange{IdentityLabel: "alice", Method: method,
			URL: "https://app.example.test/files/", Status: 200,
			ResponseBody: wave46Title}
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
			t.Errorf("method %q minted entry: %+v", method, entries)
		}
	}
	ex := models.Exchange{IdentityLabel: "alice", Method: "GET,POST",
		URL: "https://app.example.test/files/", Status: 200,
		ResponseBody: wave46Title}
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Method != "GET" {
		t.Fatalf("forged method: %+v", entries)
	}
}
