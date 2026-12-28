package upload

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Runnable/macro/shortcut extensions beyond the classic
// web-shell list judge as executable when served; an
// ordinary image stays a plain served upload.
func TestReview28RunnableExtensions(t *testing.T) {
	for _, name := range []string{
		"setup.msi", "run.com", "run.scr", "run.pif", "run.cpl",
		"run.jse", "run.vbe", "run.wsf", "link.lnk", "link.url",
		"doc.docm", "sheet.xlsm", "deck.pptm", "script.bash",
		"script.zsh", "app.wsgi", "page.rhtml", "page.mht",
		"page.xht", "app.apk", "disk.dmg",
	} {
		entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
			URL: "https://app.example/upload", Status: 200,
			RequestBody: "Content-Disposition: form-data; name=\"f\"; filename=\"" + name + "\""}})
		if len(entries) != 1 || entries[0].Verdict != VerdictExecutableUploadServed {
			t.Fatalf("name %q: %+v", name, entries)
		}
	}
	entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/upload", Status: 200,
		RequestBody: "Content-Disposition: form-data; name=\"f\"; filename=\"photo.png\""}})
	if len(entries) != 1 || entries[0].Verdict != VerdictUploadServed {
		t.Fatalf("control: %+v", entries)
	}
}
