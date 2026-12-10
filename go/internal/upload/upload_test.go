package upload

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, requestBody string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   requestBody,
	}
}

func multipart(filename string) string {
	return "------WebKitFormBoundary7MA4YWxkTrZu0gW\r\n" +
		"Content-Disposition: form-data; name=\"file\"; filename=\"" + filename + "\"\r\n" +
		"Content-Type: application/octet-stream\r\n\r\n<bytes>\r\n" +
		"------WebKitFormBoundary7MA4YWxkTrZu0gW--\r\n"
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestExecutableUploadServed(t *testing.T) {
	for _, ext := range []string{"php", "phtml", "asp", "aspx", "jsp", "exe", "sh", "bat"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 201, multipart("shell."+ext)),
		}))
		if e.Verdict != VerdictExecutableUploadServed {
			t.Fatalf(".%s verdict = %s", ext, e.Verdict)
		}
		if e.Extension != ext || e.Method != "POST" ||
			e.Endpoint != "https://app.example.test/upload" || e.Hits != 1 {
			t.Fatalf(".%s entry = %+v", ext, e)
		}
	}
	// Uppercase and double extensions judge by the final one.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 200, multipart("PHOTO.PNG.PHP")),
	}))
	if e.Verdict != VerdictExecutableUploadServed || e.Extension != "php" {
		t.Fatalf("entry = %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 200, multipart("shell.php.png")),
	}))
	if e.Verdict != VerdictUploadServed || e.Extension != "png" {
		t.Fatalf("entry = %+v", e)
	}
}

func TestSVGUploadServedSeparateFromExecutable(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/avatar", 200, multipart("portrait.svg")),
	}))
	if e.Verdict != VerdictSVGUploadServed || e.Extension != "svg" {
		t.Fatalf("entry = %+v", e)
	}
	if !strings.Contains(e.Detail(), "stored XSS") {
		t.Fatalf("detail = %s", e.Detail())
	}
}

func TestTraversalFilenameServed(t *testing.T) {
	for _, name := range []string{
		"../../evil.png",
		`..\..\evil.png`,
		"../evil.png",
		"/var/www/html/evil.png",
		`C:\inetpub\wwwroot\evil.png`,
		`\\fileserver\share\evil.png`,
		"%2e%2e%2fevil.png",
		"%252e%252e%252fevil.png", // double-encoded
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 201, multipart(name)),
		}))
		if e.Verdict != VerdictTraversalFilenameServed {
			t.Fatalf("filename %q verdict = %s", name, e.Verdict)
		}
		if e.Extension != "png" {
			t.Fatalf("filename %q extension = %q", name, e.Extension)
		}
	}
}

func TestExecutableOutranksTraversal(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 201, multipart("../../shell.php")),
	}))
	if e.Verdict != VerdictExecutableUploadServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
}

func TestUploadServedBenign(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 200, multipart("holiday.jpg")),
	}))
	if e.Verdict != VerdictUploadServed || e.Extension != "jpg" {
		t.Fatalf("entry = %+v", e)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestUploadRefusedOnly4xx(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 415, multipart("shell.php")),
		ex("bob", "POST", "https://app.example.test/upload", 400, multipart("other.php")),
	}))
	if e.Verdict != VerdictUploadRefused {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Hits != 2 || !reflect.DeepEqual(e.Statuses, []int{400, 415}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestUploadInconclusiveStatuses(t *testing.T) {
	for _, status := range []int{0, 302, 500} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", status, multipart("photo.png")),
		}))
		if e.Verdict != VerdictUploadInconclusive {
			t.Fatalf("status %d verdict = %s", status, e.Verdict)
		}
	}
	// A refusal mixed with a server error is not "only 4xx".
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 403, multipart("photo.png")),
		ex("alice", "POST", "https://app.example.test/upload", 500, multipart("photo.png")),
	}))
	if e.Verdict != VerdictUploadInconclusive {
		t.Fatalf("mixed verdict = %s", e.Verdict)
	}
}

func TestServedAfterRefusalIsServed(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 403, multipart("shell.php")),
		ex("bob", "POST", "https://app.example.test/upload", 201, multipart("shell.php")),
	}))
	if e.Verdict != VerdictExecutableUploadServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{201, 403}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestJSONFilenameFields(t *testing.T) {
	for _, body := range []string{
		`{"filename":"report.pdf","content":"aGVsbG8="}`,
		`{"file_name":"report.pdf"}`,
		`{"fileName":"report.pdf"}`,
		`{"avatar":"portrait.png"}`,
		`{"document":"report.pdf"}`,
		`{"user":{"profile":{"avatar":"portrait.png"}}}`,
		`{"attachments":[{"document":"report.pdf"}]}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "PATCH", "https://app.example.test/profile", 200, body),
		}))
		if e.Verdict != VerdictUploadServed {
			t.Fatalf("body %s verdict = %s", body, e.Verdict)
		}
	}
	// A JSON executable filename judges like a multipart one.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/api/files", 201, `{"filename":"shell.aspx"}`),
	}))
	if e.Verdict != VerdictExecutableUploadServed || e.Extension != "aspx" {
		t.Fatalf("entry = %+v", e)
	}
	// A traversal JSON filename with no extension is kept.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/api/files", 201, `{"filename":"../../etc/passwd"}`),
	}))
	if e.Verdict != VerdictTraversalFilenameServed || e.Extension != "" {
		t.Fatalf("entry = %+v", e)
	}
}

func TestJSONFieldWithoutExtensionIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "PATCH", "https://app.example.test/profile", 200, `{"avatar":"alice","document":"annual report"}`),
		ex("alice", "PATCH", "https://app.example.test/profile", 200, `{"avatar":"data:image/png;base64,iVBORw0KGgo="}`),
		ex("alice", "POST", "https://app.example.test/notes", 200, `{"title":"photo.png"}`),
		ex("alice", "POST", "https://app.example.test/notes", 200, `not json at all`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestUploadishPathsWithoutFilename(t *testing.T) {
	for _, path := range []string{
		"/upload", "/api/upload", "/uploads", "/import", "/api/imports",
		"/avatar", "/users/42/avatar", "/attachment", "/attachments",
		"/media", "/api/media/items", "/file-upload", "/uploadFile",
		"/UPLOAD",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test"+path, 201, "raw-bytes"),
		}))
		if e.Verdict != VerdictUploadServed || e.Extension != "" {
			t.Fatalf("path %s entry = %+v", path, e)
		}
	}
	// A file-like final segment supplies the extension.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "PUT", "https://app.example.test/media/shell.php", 201, "raw-bytes"),
	}))
	if e.Verdict != VerdictExecutableUploadServed || e.Extension != "php" {
		t.Fatalf("entry = %+v", e)
	}
	if e.Endpoint != "https://app.example.test/media/{file}" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
}

func TestNonUploadTrafficIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/media/photo.jpg", 200, ""),       // download
		ex("alice", "GET", "https://app.example.test/upload", 200, ""),                // form page
		ex("alice", "DELETE", "https://app.example.test/media/42", 204, ""),           // not an upload
		ex("alice", "POST", "https://app.example.test/important", 200, "{}"),          // "import" substring only
		ex("alice", "POST", "https://app.example.test/mediator", 200, "{}"),           // "media" substring only
		ex("alice", "POST", "https://app.example.test/login", 200, `{"user":"a"}`),    // ordinary REST
		ex("alice", "POST", "ftp://app.example.test/upload", 201, multipart("a.png")), // other scheme
		ex("alice", "POST", "/upload", 201, multipart("a.png")),                       // relative: no host
		ex("alice", "POST", "://not a url", 201, multipart("a.png")),                  // malformed
		ex("alice", "POST", "", 0, ""),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestMultipartFilenameForms(t *testing.T) {
	for _, body := range []string{
		`Content-Disposition: form-data; name="f"; filename="photo.png"`,
		`Content-Disposition: form-data; name="f"; filename='photo.png'`,
		`Content-Disposition: form-data; name="f"; filename=photo.png`,
		`Content-Disposition: form-data; name="f"; filename*=UTF-8''photo.png`,
		`Content-Disposition: form-data; name="f"; FILENAME="photo.png"`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/files", 201, body),
		}))
		if e.Verdict != VerdictUploadServed || e.Extension != "png" {
			t.Fatalf("body %q entry = %+v", body, e)
		}
	}
	// An empty filename (no file chosen) is not an upload
	// candidate on a non-upload path.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/files", 201,
			`Content-Disposition: form-data; name="f"; filename=""`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestFilenameNeverInDetailOrEndpoint(t *testing.T) {
	const secret = "alice-private-diary-scan"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 201, multipart(secret+".php")),
		ex("alice", "POST", "https://app.example.test/avatar", 200, multipart(secret+".svg")),
		ex("alice", "POST", "https://app.example.test/import", 201, multipart("../../"+secret+".png")),
		ex("alice", "POST", "https://app.example.test/media", 200, multipart(secret+".jpg")),
		ex("alice", "POST", "https://app.example.test/attachment", 415, multipart(secret+".exe")),
		ex("alice", "POST", "https://app.example.test/upload/"+secret+".gif", 200, "raw-bytes"),
	})
	if len(entries) != 6 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), secret) || strings.Contains(e.Endpoint, secret) {
			t.Fatalf("filename leaked in %+v / %s", e, e.Detail())
		}
		if e.Detail() == "" {
			t.Fatalf("empty detail for %+v", e)
		}
		// The extension is the one filename-derived fact kept.
		if e.Extension != "" && !strings.Contains(e.Detail(), "."+e.Extension) {
			t.Fatalf("detail should name the extension: %s", e.Detail())
		}
	}
}

func TestGroupingAndDedup(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "https://APP.example.test/users/42/upload?token=aaa", 201, multipart("one.png")),
		ex("alice", "post", "https://app.example.test/users/7/upload/", 200, multipart("two.png")),
		ex("alice", "POST", "https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/upload", 403, multipart("three.png")),
		ex("bob", "POST", "https://app.example.test/users/42/upload", 201, multipart("one.png")),
		// Same endpoint, different extension and method: own rows.
		ex("alice", "POST", "https://app.example.test/users/42/upload", 415, multipart("shell.php")),
		ex("alice", "PUT", "https://app.example.test/users/42/upload", 200, multipart("four.png")),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	// Served png POST group first among equals by endpoint,
	// then the PUT group, then the refused php group last.
	byKey := map[string]Entry{}
	for _, e := range entries {
		byKey[e.Method+" "+e.Extension] = e
	}
	post := byKey["POST png"]
	if post.Endpoint != "https://app.example.test/users/{id}/upload" || post.Hits != 4 {
		t.Fatalf("post entry = %+v", post)
	}
	if !reflect.DeepEqual(post.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(post.Statuses, []int{200, 201, 403}) ||
		post.Verdict != VerdictUploadServed {
		t.Fatalf("post entry = %+v", post)
	}
	if byKey["POST php"].Verdict != VerdictUploadRefused || byKey["POST php"].Hits != 1 {
		t.Fatalf("php entry = %+v", byKey["POST php"])
	}
	if byKey["PUT png"].Verdict != VerdictUploadServed || byKey["PUT png"].Hits != 1 {
		t.Fatalf("put entry = %+v", byKey["PUT png"])
	}
}

func TestMultipleFilesInOneExchange(t *testing.T) {
	body := multipart("photo.png") + multipart("shell.php") + multipart("photo.png")
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 201, body),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Verdict != VerdictExecutableUploadServed || entries[0].Hits != 1 {
		t.Fatalf("entries[0] = %+v", entries[0])
	}
	if entries[1].Extension != "png" || entries[1].Hits != 1 {
		t.Fatalf("entries[1] = %+v", entries[1])
	}
}

func TestUserinfoAndQueryStrippedFromEndpoint(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://alice:hunter2@app.example.test/upload?token=abc123", 201, multipart("photo.png")),
	}))
	if e.Endpoint != "https://app.example.test/upload" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
	if strings.Contains(e.Detail(), "hunter2") || strings.Contains(e.Detail(), "abc123") {
		t.Fatalf("detail leaks URL secrets: %s", e.Detail())
	}
}

func TestSortOrder(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://z.example.test/upload", 415, multipart("a.png")),    // refused
		ex("alice", "POST", "https://a.example.test/upload", 500, multipart("a.png")),    // inconclusive
		ex("alice", "POST", "https://m.example.test/upload", 200, multipart("a.png")),    // served
		ex("alice", "POST", "https://b.example.test/upload", 200, multipart("../a.png")), // traversal
		ex("alice", "POST", "https://c.example.test/upload", 200, multipart("a.svg")),    // svg
		ex("alice", "POST", "https://d.example.test/upload", 200, multipart("a.php")),    // executable
		ex("alice", "POST", "https://a.example.test/upload", 200, multipart("a.php")),    // executable, earlier endpoint
	})
	want := []struct{ verdict, endpoint string }{
		{VerdictExecutableUploadServed, "https://a.example.test/upload"},
		{VerdictExecutableUploadServed, "https://d.example.test/upload"},
		{VerdictSVGUploadServed, "https://c.example.test/upload"},
		{VerdictTraversalFilenameServed, "https://b.example.test/upload"},
		{VerdictUploadServed, "https://m.example.test/upload"},
		{VerdictUploadInconclusive, "https://a.example.test/upload"},
		{VerdictUploadRefused, "https://z.example.test/upload"},
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, w := range want {
		if entries[i].Verdict != w.verdict || entries[i].Endpoint != w.endpoint {
			t.Fatalf("entries[%d] = %s %s, want %s %s",
				i, entries[i].Verdict, entries[i].Endpoint, w.verdict, w.endpoint)
		}
	}
}

func TestDetailValueFreeForEveryVerdict(t *testing.T) {
	const secret = "never-print-me-98765"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://a.example.test/upload", 201, multipart(secret+".php")),
		ex("alice", "POST", "https://b.example.test/upload", 201, multipart(secret+".svg")),
		ex("alice", "POST", "https://c.example.test/upload", 201, multipart("../"+secret+".png")),
		ex("alice", "POST", "https://d.example.test/upload", 201, multipart(secret+".png")),
		ex("alice", "POST", "https://e.example.test/upload", 500, multipart(secret+".png")),
		ex("alice", "POST", "https://f.example.test/upload", 415, multipart(secret+".png")),
	})
	if len(entries) != 6 {
		t.Fatalf("entries = %+v", entries)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
		if strings.Contains(e.Detail(), secret) || strings.Contains(e.Endpoint, secret) {
			t.Fatalf("secret leaked in %+v / %s", e, e.Detail())
		}
		if e.Detail() == "" {
			t.Fatalf("empty detail for %+v", e)
		}
	}
	for _, verdict := range []string{
		VerdictExecutableUploadServed, VerdictSVGUploadServed,
		VerdictTraversalFilenameServed, VerdictUploadServed,
		VerdictUploadInconclusive, VerdictUploadRefused,
	} {
		if !seen[verdict] {
			t.Fatalf("verdict %s not exercised: %v", verdict, seen)
		}
	}
}

func TestEmptyInput(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries := Analyze([]models.Exchange{}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}
