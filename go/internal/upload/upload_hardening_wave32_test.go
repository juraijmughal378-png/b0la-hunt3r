package upload

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 32 reviewer second pass: shapes the first pass
// missed, each confirmed against the pre-fix code.
func TestWave32FilenameShapes(t *testing.T) {
	// Urlencoded body filename= is an upload shape even
	// off an upload-ish path.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/api/items", 200,
			"filename=shell.php&note=hi"),
	}))
	if e.Verdict != VerdictExecutableUploadServed || e.Extension != "php" {
		t.Fatalf("urlencoded filename: %+v", e)
	}
	// Framework JSON field spellings.
	for _, body := range []string{
		`{"originalFilename":"shell.php"}`,
		`{"originalname":"shell.php"}`,
		`{"filePath":"shell.php"}`,
	} {
		e = only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/api/items", 200, body),
		}))
		if e.Verdict != VerdictExecutableUploadServed {
			t.Fatalf("json field %s: %+v", body, e)
		}
	}
	// RFC 2231 continuation split across parameters.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 200,
			"Content-Disposition: form-data; name=\"f\"; filename*0=\"shell.\"; filename*1=\"php\"\r\n\r\nx"),
	}))
	if e.Verdict != VerdictExecutableUploadServed || e.Extension != "php" {
		t.Fatalf("continuation: %+v", e)
	}
	// NTFS named stream names the executable file.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 200,
			multipart("shell.php:evil")),
	}))
	if e.Verdict != VerdictExecutableUploadServed || e.Extension != "php" {
		t.Fatalf("named stream: %+v", e)
	}
	// Deployable archive is executable-class.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 200,
			multipart("app.war")),
	}))
	if e.Verdict != VerdictExecutableUploadServed {
		t.Fatalf("war: %+v", e)
	}
	// Handler-known final extension is not fallback:
	// shell.php.js routes to the JS handler.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 200,
			multipart("shell.php.js")),
	}))
	if e.Verdict != VerdictUploadServed || e.Extension != "js" {
		t.Fatalf("php.js: %+v", e)
	}
	// Overlong UTF-8 traversal spellings.
	for _, name := range []string{
		"..%c1%9c..%c1%9cshell.png",
		"%c0%ae%c0%ae%c0%afshell.png",
	} {
		e = only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 200,
				multipart(name)),
		}))
		if e.Verdict != VerdictTraversalFilenameServed {
			t.Fatalf("overlong %q: %+v", name, e)
		}
	}
}

func TestWave32HostAndIdentityFolding(t *testing.T) {
	// inet_aton loopback spellings group with localhost.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://0177.0.0.1/upload", 200, multipart("a.png")),
		ex("alice", "POST", "https://2130706433/upload", 200, multipart("b.png")),
		ex("alice", "POST", "https://127.1/upload", 200, multipart("c.png")),
		ex("alice", "POST", "https://localhost/upload", 200, multipart("d.png")),
	}))
	if e.Hits != 4 || e.Endpoint != "https://localhost/upload" {
		t.Fatalf("loose loopback: %+v", e)
	}
	// Case/fullwidth identity spellings are one identity.
	e = only(t, Analyze([]models.Exchange{
		ex("Alice", "POST", "https://app.example.test/upload", 200, multipart("a.png")),
		ex("ＡＬＩＣＥ", "POST", "https://app.example.test/upload", 200, multipart("b.png")),
	}))
	if len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("identity folding: %+v", e)
	}
}
