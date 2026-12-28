package mediaguard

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

func page(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body}
}

func TestHTTPMediaSourceLoudOnHTTPS(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/watch",
			`<video src="http://media.example.test/v.mp4"></video>`+
				`<audio src='http://media.example.test/a.mp3'></audio>`+
				`<video><source src="http://media.example.test/v.webm"></video>`),
	})
	by := verdicts(entries)
	e, ok := by[VerdictHTTPMediaSource]
	if !ok || !e.Loud || e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	// http sources are also cross-origin here: quiet too.
	if e2, ok := by[VerdictCrossOriginMedia]; !ok || e2.Loud || e2.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Detail(), "media.example.test") {
			t.Fatalf("detail leaks host: %s", entry.Detail())
		}
		for _, shape := range entry.Shapes {
			if strings.Contains(shape, "example") {
				t.Fatalf("shape leaks host: %s", shape)
			}
		}
	}
}

func TestHTTPMediaOnHTTPPageNotLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("http://app.example.test/watch",
			`<video src="http://app.example.test/v.mp4"></video>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHTTPTrackLoudAnyPage(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/watch",
			`<video src="/v.mp4"><track kind="captions" src="http://media.example.test/c.vtt"></video>`),
		page("http://app.example.test/watch",
			`<video src="/v.mp4"><track src="http://media.example.test/c.vtt"></video>`),
	})
	// review 2026-12-28: https and http pages are distinct
	// origins, so their hits no longer pool into one entry.
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictHTTPTrack || !e.Loud || e.Hits != 1 {
			t.Fatalf("entries = %+v", entries)
		}
		if len(e.Shapes) != 1 || e.Shapes[0] != "track:http-source" {
			t.Fatalf("shapes = %v", e.Shapes)
		}
	}
}

func TestAutoplayWithSoundQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/watch",
			`<video autoplay src="/v.mp4"></video>`+
				`<audio autoplay="autoplay" src="/a.mp3"></audio>`+
				`<video autoplay muted src="/quiet.mp4"></video>`+
				`<video src="/plain.mp4"></video>`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictAutoplayWithSound || e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	want := []string{"audio:autoplay-unmuted", "video:autoplay-unmuted"}
	if len(e.Shapes) != 2 || e.Shapes[0] != want[0] || e.Shapes[1] != want[1] {
		t.Fatalf("shapes = %v", e.Shapes)
	}
}

func TestCrossOriginMediaQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/watch",
			`<video src="https://cdn.example.test/v.mp4"></video>`+
				`<audio src="//cdn.example.test/a.mp3"></audio>`+
				`<video src="https://app.example.test/same.mp4"></video>`+
				`<video src="/relative.mp4"></video>`+
				`<video src="data:video/mp4;base64,AAAA"></video>`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictCrossOriginMedia || e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/watch",
			`<video src="http://media.example.test/v.mp4"></video>`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/watch",
			ResponseBody: `<video src="http://media.example.test/v.mp4"></video>`},
	})
	by := verdicts(entries)
	if e := by[VerdictHTTPMediaSource]; e.Hits != 2 || len(e.Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if !entries[0].Loud {
		t.Fatalf("loud must sort first: %+v", entries)
	}
	if got := templateOf("https://app.example.test/users/42/watch"); got != "/users/{id}/watch" {
		t.Fatalf("templateOf = %q", got)
	}
}
