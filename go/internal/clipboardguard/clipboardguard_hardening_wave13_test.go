package clipboardguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave13 (extra): an object-literal key spelled location is
// not the page location; shorthand and ternary location
// values still are. Plus concat-all bracket spellings and
// sandboxed-srcdoc inertness regressions.

func w13Entries(body string) []Entry {
	return Analyze([]models.Exchange{{
		IdentityLabel: "a", Method: "GET", Status: 200,
		URL: "https://app.example.test/x", ResponseBody: body,
	}})
}

func TestWave13ObjectKeyLocationNotSource(t *testing.T) {
	for _, code := range []string{
		"navigator.clipboard.writeText({location: 1})",
		"navigator.clipboard.writeText({a: 1, location: 'x'})",
		"navigator.clipboard.writeText({location : 1})",
		"navigator.clipboard.writeText({location: location.href.length})", // href is a real source: see below
	} {
		got := w13Entries("<script>" + code + "</script>")
		if len(got) != 1 || got[0].Verdict != VerdictWrite {
			t.Fatalf("%q: %+v", code, got)
		}
		want := "clipboard:writeText"
		if code == "navigator.clipboard.writeText({location: location.href.length})" {
			want = "clipboard:writeText:location-source"
		}
		if len(got[0].Shapes) != 1 || got[0].Shapes[0] != want {
			t.Errorf("%q shapes %v, want [%s]", code, got[0].Shapes, want)
		}
	}
	for _, code := range []string{
		"navigator.clipboard.writeText({location})",
		"navigator.clipboard.writeText(a ? location : b)",
		"navigator.clipboard.writeText({x: location})",
		"navigator.clipboard.writeText(location)",
	} {
		got := w13Entries("<script>" + code + "</script>")
		if len(got) != 1 || len(got[0].Shapes) != 1 ||
			got[0].Shapes[0] != "clipboard:writeText:location-source" {
			t.Errorf("real location value %q: %+v", code, got)
		}
	}
}

func TestWave13ConcatAllAndSandboxedSrcdoc(t *testing.T) {
	got := w13Entries("<script>window['navig'+'ator']['clip'+'board']['read'+'Text']()</script>")
	if len(got) != 1 || got[0].Verdict != VerdictRead {
		t.Errorf("concat-all bracket read: %+v", got)
	}
	got = w13Entries(`<iframe sandbox srcdoc="<script>navigator.clipboard.readText()</script>"></iframe>`)
	if len(got) != 0 {
		t.Errorf("sandboxed srcdoc flagged: %+v", got)
	}
	got = w13Entries(`<iframe sandbox="allow-scripts" srcdoc="<script>navigator.clipboard.readText()</script>"></iframe>`)
	if len(got) != 1 || got[0].Verdict != VerdictRead {
		t.Errorf("allow-scripts srcdoc: %+v", got)
	}
}
