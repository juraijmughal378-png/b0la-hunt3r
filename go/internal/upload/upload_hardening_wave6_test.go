package upload

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 6 (extra): secret-shaped host labels / identities /
// hand-built Detail fields, .env and web.config uploads,
// RFC 2231 continuations, filename[] query fields, compound
// upload paths, %u and fullwidth-slash traversal, BOM JSON.

func TestWave6HostLabelAndPortFolding(t *testing.T) {
	secret := "ghp_" + "0123456789abcdefghij"
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://"+secret+".example.test/upload", 200, multipart("a.png")),
	}))
	if strings.Contains(e.Endpoint, secret) || strings.Contains(e.Detail(), secret) {
		t.Fatalf("secret host label leaked into endpoint/detail")
	}
	if !strings.Contains(e.Endpoint, "{redacted}.example.test") {
		t.Fatalf("endpoint = %q, want redacted host label", e.Endpoint)
	}
	// Leading-zero default port and loopback spellings group
	// with their canonical forms.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test:0443/upload", 200, multipart("a.png")),
		ex("alice", "POST", "https://app.example.test/upload", 200, multipart("b.png")),
	}))
	if e.Hits != 2 || e.Endpoint != "https://app.example.test/upload" {
		t.Fatalf("leading-zero port not folded: %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://127.0.0.1/upload", 200, multipart("a.png")),
		ex("alice", "POST", "https://localhost/upload", 200, multipart("b.png")),
	}))
	if e.Hits != 2 || e.Endpoint != "https://localhost/upload" {
		t.Fatalf("loopback spellings not folded: %+v", e)
	}
}

func TestWave6IdentityAndDetailScrub(t *testing.T) {
	secret := "ghp_" + "0123456789abcdefghij"
	other := "ghp_" + "abcdefghij0123456789"
	e := only(t, Analyze([]models.Exchange{
		ex(secret, "POST", "https://app.example.test/upload", 200, multipart("a.png")),
		ex(other, "POST", "https://app.example.test/upload", 200, multipart("b.png")),
		ex("alice", "POST", "https://app.example.test/upload", 200, multipart("c.png")),
	}))
	if len(e.Identities) != 3 {
		t.Fatalf("identities = %q, want 3 distinct", e.Identities)
	}
	for _, id := range e.Identities {
		if strings.Contains(id, secret) || strings.Contains(id, other) {
			t.Fatalf("secret identity leaked")
		}
	}
	if strings.Contains(e.Detail(), secret) || strings.Contains(e.Detail(), other) {
		t.Fatalf("secret identity leaked into detail")
	}
	hand := Entry{
		Method: secret, Verdict: VerdictUploadServed, Extension: secret,
		Endpoint:   "https://user:hunter2@" + secret + ".example.test/upload?sig=abc123",
		Identities: []string{secret, "a\nb"}, Hits: 1, Statuses: []int{200},
	}
	d := hand.Detail()
	for _, leak := range []string{secret, "hunter2", "abc123", "\n"} {
		if strings.Contains(d, leak) {
			t.Fatalf("hand-built detail leaked %q", leak)
		}
	}
}

func TestWave6SensitiveAndObfuscatedExtensions(t *testing.T) {
	for _, name := range []string{".env", "web.config", "shell.php:", "app.env"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 200, multipart(name)),
		}))
		if e.Verdict != VerdictExecutableUploadServed {
			t.Errorf("%q verdict = %s (ext %q), want %s", name, e.Verdict, e.Extension, VerdictExecutableUploadServed)
		}
	}
	// A benign final extension still judges the upload.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 200, multipart("photo.env.png")),
	}))
	if e.Verdict != VerdictUploadServed || e.Extension != "png" {
		t.Fatalf("photo.env.png = %+v, want benign png", e)
	}
}

func TestWave6FilenameSpellings(t *testing.T) {
	// RFC 2231 continuation filename*0=.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 200,
			"Content-Disposition: form-data; name=\"f\"; filename*0=\"shell.php\"\r\n\r\nx"),
	}))
	if e.Verdict != VerdictExecutableUploadServed || e.Extension != "php" {
		t.Fatalf("filename*0 = %+v, want executable php", e)
	}
	// PHP array query field filename[]=.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload?filename[]=shell.php", 200, ""),
	}))
	if e.Verdict != VerdictExecutableUploadServed || e.Extension != "php" {
		t.Fatalf("filename[] = %+v, want executable php", e)
	}
	// BOM-prefixed JSON upload body.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/api", 200, "\ufeff{\"filename\":\"shell.php\"}"),
	}))
	if e.Verdict != VerdictExecutableUploadServed {
		t.Fatalf("BOM JSON = %+v, want executable", e)
	}
	// Compound upload paths with no recorded filename.
	for _, path := range []string{"/fileupload", "/uploadfile", "/uploader"} {
		e = only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test"+path, 200, "raw"),
		}))
		if e.Verdict != VerdictUploadServed {
			t.Errorf("%s verdict = %s, want %s", path, e.Verdict, VerdictUploadServed)
		}
	}
	for _, path := range []string{"/important", "/mediator"} {
		if entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test"+path, 200, "raw"),
		}); len(entries) != 0 {
			t.Errorf("%s inventoried: %+v, want quiet", path, entries)
		}
	}
	// IIS %u and fullwidth-slash traversal spellings.
	for _, name := range []string{
		"%u002e%u002e%u002fevil.png",
		"..／..／evil.png",
		"..＼..＼evil.png",
	} {
		e = only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 200, multipart(name)),
		}))
		if e.Verdict != VerdictTraversalFilenameServed {
			t.Errorf("%q verdict = %s, want %s", name, e.Verdict, VerdictTraversalFilenameServed)
		}
	}
}

func TestWave6DisplayHelperBranches(t *testing.T) {
	if got := displayMethod("{redacted}"); got != "{redacted}" {
		t.Errorf("displayMethod redacted = %q", got)
	}
	if got := displayMethod("  "); got != "" {
		t.Errorf("displayMethod blank = %q", got)
	}
	if got := displayMethod("post extra"); got != "POST" {
		t.Errorf("displayMethod first field = %q", got)
	}
	if got := displayMethod("averyverylongmethodname"); got != "{redacted}" {
		t.Errorf("displayMethod over-long = %q", got)
	}
	for in, want := range map[string]string{
		"PHP": "php", "": "{redacted}", "toolongextension": "{redacted}",
		"ph-p": "{redacted}",
	} {
		if got := displayExtension(in); got != want {
			t.Errorf("displayExtension(%q) = %q, want %q", in, got, want)
		}
	}
	secret := "ghp_" + "0123456789abcdefghij"
	for in, want := range map[string]string{
		"{redacted}":                          "{redacted}",
		"plain-endpoint":                      "plain-endpoint",
		secret:                                "{redacted}",
		"://missing-scheme":                   "{redacted}",
		"9bad://app.example.test/upload":      "{redacted}",
		"https://app.example.test":            "https://app.example.test",
		"https://app.example.test/{id}/x.png": "https://app.example.test/{id}/{file}",
		"https://app.example.test/upload?x=1": "https://app.example.test/upload",
	} {
		if got := displayEndpoint(in); got != want {
			t.Errorf("displayEndpoint(%q) = %q, want %q", in, got, want)
		}
	}
	if got := cleanIdentity("{redacted}~abcd1234"); got != "{redacted}~abcd1234" {
		t.Errorf("cleanIdentity redacted passthrough = %q", got)
	}
	if got := cleanIdentity(strings.Repeat("a", 65)); !strings.HasPrefix(got, "{redacted}~") {
		t.Errorf("cleanIdentity over-long = %q", got)
	}
	if got := decodePercentU("100%uZZZZ %u0041 plain"); got != "100%uZZZZ A plain" {
		t.Errorf("decodePercentU = %q", got)
	}
	if got := normaliseHost("https", "[::1]:8443"); got != "[localhost]:8443" && got != "localhost:8443" {
		t.Errorf("normaliseHost ipv6 loopback = %q", got)
	}
	if got := normaliseHost("https", "app.example.test:notaport"); got != "app.example.test:{redacted}" {
		t.Errorf("normaliseHost bad port = %q", got)
	}
	if !containsSecretShape("AKIA" + "0123456789ABCDEF") {
		t.Errorf("containsSecretShape missed AKIA shape")
	}
	if containsSecretShape("alice") {
		t.Errorf("containsSecretShape flagged plain identity")
	}
}
