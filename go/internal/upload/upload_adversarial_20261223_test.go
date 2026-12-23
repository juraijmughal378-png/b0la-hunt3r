package upload

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-23 adversarial review (Lane Y): handler
// extensions that judged as benign uploads, control-byte
// traversal spellings, and secret-shaped path segments /
// email identities printing verbatim.

func TestAdversarialHandlerExtensionsServed(t *testing.T) {
	for _, name := range []string{
		"shell.asax", "shell.ascx", "shell.cshtml",
		"shell.vbhtml", "shell.jspf", "shell.jsw",
		"shell.erb", "shell.hta", "shell.cmd",
		"shell.ps1", "shell.vbs",
	} {
		entries := Analyze([]models.Exchange{{
			Method: "POST", URL: "https://app.example.test/upload",
			Status: 200, IdentityLabel: "alice",
			RequestBody: `filename="` + name + `"`,
		}})
		if len(entries) != 1 || entries[0].Verdict != VerdictExecutableUploadServed {
			t.Errorf("%s entries = %+v, want executable_upload_served", name, entries)
		}
	}
	// Pin: a benign final extension still judges benign.
	entries := Analyze([]models.Exchange{{
		Method: "POST", URL: "https://app.example.test/upload",
		Status: 200, IdentityLabel: "alice",
		RequestBody: `filename="photo.png"`,
	}})
	if len(entries) != 1 || entries[0].Verdict != VerdictUploadServed {
		t.Errorf("photo.png entries = %+v, want upload_served", entries)
	}
}

func TestAdversarialControlByteTraversal(t *testing.T) {
	for _, name := range []string{"..%00/evil.png", "..%0d/evil.png", "..%09\\evil.png"} {
		entries := Analyze([]models.Exchange{{
			Method: "POST", URL: "https://app.example.test/upload",
			Status: 200, IdentityLabel: "alice",
			RequestBody: `filename="` + name + `"`,
		}})
		if len(entries) != 1 || entries[0].Verdict != VerdictTraversalFilenameServed {
			t.Errorf("%s entries = %+v, want traversal_filename_served", name, entries)
		}
	}
	// Pin: overlong UTF-8 traversal still reads (the
	// control strip must not mangle those bytes).
	if !isTraversalFilename("..%c0%afevil.png") {
		t.Error("overlong ../ no longer traversal-shaped")
	}
}

func TestAdversarialSecretSegmentAndEmailIdentityRedacted(t *testing.T) {
	secret := "ghp_" + "abcdefghij"
	entries := Analyze([]models.Exchange{{
		Method: "POST", URL: "https://app.example.test/upload/" + secret,
		Status: 200, IdentityLabel: "alice@example.test",
		RequestBody: `filename="photo.png"`,
	}})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	joined := entries[0].Endpoint + " " + strings.Join(entries[0].Identities, ",") +
		" " + entries[0].Detail()
	if strings.Contains(joined, secret) || strings.Contains(joined, "alice@example.test") {
		t.Errorf("secret/email leaked: %s", joined)
	}
	// Hand-built entries scrub the same way in Detail.
	hand := Entry{
		Method: "POST", Verdict: VerdictUploadServed, Extension: "png",
		Endpoint:   "https://app.example.test/upload/sk-abcdefgh",
		Identities: []string{"alice@example.test"}, Hits: 1,
	}
	if d := hand.Detail(); strings.Contains(d, "sk-abcdefgh") ||
		strings.Contains(d, "alice@example.test") {
		t.Errorf("hand-built Detail leaked: %s", d)
	}
}
