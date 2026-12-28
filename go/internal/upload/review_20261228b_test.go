package upload

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Plugin/macro-add-in/script-module extensions beyond the
// first-pass list judge as executable when served; the
// macro-free Office spelling stays a plain upload.
func TestReview28bMoreRunnableExtensions(t *testing.T) {
	for _, name := range []string{
		"movie.swf", "app.xap", "mod.psm1", "keys.reg",
		"setup.inf", "widget.gadget", "app.application",
		"app.xbap", "addin.xlam", "addin.ppam",
		"slide.sldm", "deck.potm",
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
		RequestBody: "Content-Disposition: form-data; name=\"f\"; filename=\"report.docx\""}})
	if len(entries) != 1 || entries[0].Verdict != VerdictUploadServed {
		t.Fatalf("control: %+v", entries)
	}
}
