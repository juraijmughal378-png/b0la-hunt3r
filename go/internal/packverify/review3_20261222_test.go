package packverify

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Review3 2026-12-22: a crafted filename carrying terminal
// escapes/newlines was printed raw in problem output
// (terminal/log injection via a shared pack directory).
func TestReview3EvilFilenameEscaped(t *testing.T) {
	dir := t.TempDir()
	evil := "evil\x1b[2J\x1b[HFAKE\nline"
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, evil)); err != nil {
		t.Fatal(err)
	}
	res := VerifyDir(dir)
	joined := strings.Join(res.Problems, "\n")
	if strings.ContainsRune(joined, '\x1b') {
		t.Errorf("raw ESC in problems %q", joined)
	}
	if strings.Contains(joined, "FAKE\nline") {
		t.Errorf("raw newline injection in problems %q", joined)
	}
	if _, err := BuildFromDir(dir); err == nil ||
		strings.ContainsRune(err.Error(), '\x1b') {
		t.Errorf("BuildFromDir error = %v, want escaped-name error", err)
	}
}

// Bidi/format characters in manifest names are refused,
// like control characters already were.
func TestReview3BidiNameRefused(t *testing.T) {
	if _, err := BuildManifest(map[string][]byte{
		"report\u202emd": []byte("x"),
	}); err == nil {
		t.Error("bidi filename accepted by BuildManifest")
	}
	m := Manifest{SchemaVersion: SchemaVersion, Algorithm: Algorithm,
		Files:       []FileEntry{{Name: "a\u202eb", Size: 1, SHA256: strings.Repeat("0", 64)}},
		ChainSHA256: strings.Repeat("0", 64)}
	res := VerifyFiles(m, map[string][]byte{"a\u202eb": []byte("x")})
	if res.Valid {
		t.Error("bidi manifest name verified")
	}
	for _, p := range res.Problems {
		if strings.ContainsRune(p, '\u202e') {
			t.Errorf("raw U+202E in problem %q", p)
		}
	}
}

// The pack as a whole is capped: file count in the
// directory and entries in the manifest.
func TestReview3PackCaps(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i <= MaxPackFiles; i++ {
		name := filepath.Join(dir, fmt.Sprintf("f%04d.txt", i))
		if err := os.WriteFile(name, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := BuildFromDir(dir); err == nil {
		t.Error("oversized pack directory accepted")
	}

	var b strings.Builder
	b.WriteString(`{"schema_version":1,"algorithm":"sha256-chain-v1","files":[`)
	for i := 0; i <= MaxPackFiles; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"name":"f%04d.txt","size":1,"sha256":%q}`,
			i, strings.Repeat("0", 64))
	}
	fmt.Fprintf(&b, `],"chain_sha256":%q}`, strings.Repeat("0", 64))
	if _, err := ParseManifest([]byte(b.String())); err == nil {
		t.Error("oversized manifest accepted")
	}
}

// The supplied directory path never rides into problems
// via wrapped OS errors.
func TestReview3DirPathNotEchoed(t *testing.T) {
	res := VerifyDir(filepath.Join(t.TempDir(), "no\x1b[2Jsuch"))
	joined := strings.Join(res.Problems, "\n")
	if strings.ContainsRune(joined, '\x1b') {
		t.Errorf("raw ESC from dir path in problems %q", joined)
	}
}
