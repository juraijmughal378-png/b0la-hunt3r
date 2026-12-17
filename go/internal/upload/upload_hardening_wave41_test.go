package upload

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 41: adversarial spellings around executable/config
// uploads, multipart lookalikes, query-carried filenames,
// identity/endpoint control injection, traversal encodings
// and huge/malformed inputs.

func TestWave41ExecutableObfuscations(t *testing.T) {
	for _, name := range []string{
		"shell.php::$data",
		"shell.php:$DATA",
		"shell.php/",
		"shell.php//",
		"shell.php/.",
		"shell.php.zzzunknown",
		"shell.php.123",
		".htaccess",
		".htpasswd",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 200, multipart(name)),
		}))
		if e.Verdict != VerdictExecutableUploadServed {
			t.Errorf("%q verdict = %s (ext %q), want %s", name, e.Verdict, e.Extension, VerdictExecutableUploadServed)
		}
	}
	for _, name := range []string{"shell.php.png", "shell.php.txt", "archive.tar.gz", "notes.md"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 200, multipart(name)),
		}))
		if e.Verdict != VerdictUploadServed {
			t.Errorf("%q verdict = %s, want %s", name, e.Verdict, VerdictUploadServed)
		}
	}
}

func TestWave41MultipartLookalikesQuiet(t *testing.T) {
	for _, body := range []string{
		`Content-Disposition: form-data; name="x"; xfilename="shell.php"`,
		`Content-Disposition: form-data; name="x"; myfilename="shell.php"`,
		`Content-Disposition: form-data; name="x"; data-filename="shell.php"`,
		`Content-Disposition: form-data; name="x"; filename2="shell.php"`,
		`{"xfilename":"shell.php"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/api/items", 200, body),
		})
		if len(entries) != 0 {
			t.Errorf("lookalike body %q minted entries %+v", body, entries)
		}
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/api/items", 200,
			"Content-Disposition: form-data; name=\"f\";  FILENAME = \"shell.php\""),
	}))
	if e.Verdict != VerdictExecutableUploadServed {
		t.Fatalf("real filename marker verdict = %s", e.Verdict)
	}
}

func TestWave41QueryFilenameAndControlInjection(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload?filename=shell.php", 200, ""),
	}))
	if e.Verdict != VerdictExecutableUploadServed || e.Extension != "php" {
		t.Fatalf("query filename entry = %+v", e)
	}
	if strings.Contains(e.Endpoint, "shell") {
		t.Fatalf("query filename leaked into endpoint %q", e.Endpoint)
	}
	e = only(t, Analyze([]models.Exchange{
		ex(" alice ", "POST", "https://app.example.test/upload", 200, multipart("a.png")),
		ex("alice\x00", "POST", "https://app.example.test/upload", 200, multipart("a.png")),
		ex("alice\n# forged", "POST", "https://app.example.test/upload", 200, multipart("a.png")),
	}))
	if e.Hits != 3 {
		t.Fatalf("hits = %d, want 3: %+v", e.Hits, e)
	}
	for _, id := range e.Identities {
		if strings.ContainsAny(id, "\n\r\x00") {
			t.Fatalf("control character survived in identity %q", id)
		}
	}
	if strings.Contains(e.Detail(), "\n") {
		t.Fatalf("detail contains a forged line: %q", e.Detail())
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload/%0aforged", 200, multipart("a.png")),
	}))
	if strings.ContainsAny(e.Endpoint, "\n\r") || strings.Contains(e.Detail(), "\n") {
		t.Fatalf("endpoint control injection survived: %q", e.Endpoint)
	}
}

func TestWave41TraversalEncodingsAndLookalikes(t *testing.T) {
	for _, name := range []string{
		"..%c0%9cevil.png",
		"%2e%2e%5cevil.png",
		"....//evil.png",
		"..%252f..%252fevil.png",
		"~/evil.png",
		`\\server\share\evil.png`,
		"C:evil.png",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 200, multipart(name)),
		}))
		if e.Verdict != VerdictTraversalFilenameServed {
			t.Errorf("%q verdict = %s, want %s", name, e.Verdict, VerdictTraversalFilenameServed)
		}
	}
	for _, name := range []string{"my..file.png", "..png", "a..b.png", "...png", "photo..png"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 200, multipart(name)),
		}))
		if e.Verdict != VerdictUploadServed {
			t.Errorf("lookalike %q verdict = %s, want %s", name, e.Verdict, VerdictUploadServed)
		}
	}
}

func TestWave41HugeMalformedDeterminism(t *testing.T) {
	secret := "s3cr3t-filename-marker"
	var b strings.Builder
	for i := 0; i < 2000; i++ {
		b.WriteString(multipart(secret + ".png"))
	}
	in := []models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 200, b.String()),
		ex("alice", "POST", "https://app.example.test/upload", 200, `{"filename":`),
		ex("alice", "POST", "https://app.example.test/upload", 200, ""),
		ex("alice", "POST", "https://app.example.test/upload", 200,
			`{"filename":"`+strings.Repeat("a", 100000)+`.php"}`),
	}
	snapshot := make([]models.Exchange, len(in))
	copy(snapshot, in)
	first := Analyze(in)
	for i := 0; i < 10; i++ {
		if got := Analyze(in); !reflect.DeepEqual(first, got) {
			t.Fatalf("run %d not deterministic", i)
		}
	}
	if !reflect.DeepEqual(in, snapshot) {
		t.Fatalf("input mutated")
	}
	for _, e := range first {
		if strings.Contains(e.Detail(), secret) || strings.Contains(e.Endpoint, secret) {
			t.Fatalf("filename leaked: %+v", e)
		}
	}
	if got := extensionOf("a.abcdefghij"); got != "abcdefghij" {
		t.Errorf("10-char extension = %q", got)
	}
	if got := extensionOf("a.abcdefghijk"); got != "" {
		t.Errorf("11-char extension = %q, want empty", got)
	}
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("nil input = %v", entries)
	}
}
