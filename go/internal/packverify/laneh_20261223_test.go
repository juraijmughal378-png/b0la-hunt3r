package packverify

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Lane H (2026-12-23) adversarial review. Bugs found:
// the echo sanitiser was weaker than evidenceindex's
// (prefixed credential names, sessionid, sig/auth/key
// assignments, userinfo/query secrets, marker spellings
// with + # @ % separators or confusable letters,
// percent/entity-encoded and base64/hex-encoded markers,
// password-<value> names all echoed raw); VerifyFiles
// accepted over-cap files a matching edited manifest
// claimed, and emitted unbounded problems for an
// over-cap file map; COM¹/CONIN$ names sealed packs that
// cannot be extracted on Windows; directory reads
// re-resolved the pack path per file, so a mid-verify
// directory swap redirected the remaining reads.

func TestLaneHSecretAndMarkerNamesNeverEchoed(t *testing.T) {
	secret := "laneh-fake-value-99"
	hexBody := "0123456789abcdef0123456789abcdef"
	marker := "b0la-canary-" + hexBody
	names := []string{
		"csrf_token=" + secret + ".txt",
		"oauth_token=" + secret + ".txt",
		"webhook_secret=" + secret + ".txt",
		"encryption_key=" + secret + ".txt",
		"sessionid=" + secret + ".txt",
		"jsessionid=" + secret + ".txt",
		"sig=" + secret + ".txt",
		"signature=" + secret + ".txt",
		"auth=" + secret + ".txt",
		"key=" + secret + ".txt",
		"password-" + secret + ".txt",
		"b0la+canary-" + hexBody + ".txt",
		"b0la#canary-" + hexBody + ".txt",
		"b0la@canary-" + hexBody + ".txt",
		"b0la%2dcanary-" + hexBody + ".txt",
		"%62%30%6c%61-canary-" + hexBody + ".txt",
		"&#98;&#48;&#108;&#97;-canary-" + hexBody + ".txt",
		"b0la-cаnary-" + hexBody + ".txt", // Cyrillic а
		base64.StdEncoding.EncodeToString([]byte(marker)) + ".txt",
		hex.EncodeToString([]byte(marker)) + ".txt",
	}
	m, err := BuildManifest(packFiles(t))
	if err != nil {
		t.Fatal(err)
	}
	files := packFiles(t)
	for _, name := range names {
		files[name] = []byte("x")
	}
	res := VerifyFiles(m, files)
	if res.Valid {
		t.Fatal("pack with uncovered extra files verified")
	}
	joined := strings.Join(res.Problems, "\n")
	for _, leak := range []string{secret, hexBody, marker,
		base64.StdEncoding.EncodeToString([]byte(marker)),
		hex.EncodeToString([]byte(marker))} {
		if strings.Contains(joined, leak) {
			t.Fatalf("raw secret/marker echoed in problems: %q", joined)
		}
	}
	// The same names dropped into a sealed pack directory
	// must not echo through VerifyDir either.
	dir := writePackDir(t, packFiles(t), true)
	for _, name := range names[:6] {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res = VerifyDir(dir)
	joined = strings.Join(res.Problems, "\n")
	if res.Valid || strings.Contains(joined, secret) {
		t.Fatalf("VerifyDir = %+v, want invalid without secret echo", res)
	}
}

func TestLaneHVerifyFilesCapsAndProblemBound(t *testing.T) {
	m, err := BuildManifest(map[string][]byte{"report.md": []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	big := map[string][]byte{}
	for i := 0; i < 5000; i++ {
		big[fmt.Sprintf("f%05d.txt", i)] = []byte("x")
	}
	res := VerifyFiles(m, big)
	if res.Valid {
		t.Fatal("5000-file pack verified")
	}
	if len(res.Problems) > maxVerifyProblems+1 {
		t.Fatalf("problems = %d, want bounded by %d", len(res.Problems), maxVerifyProblems+1)
	}
	if !strings.Contains(strings.Join(res.Problems, "\n"), "problems truncated") {
		t.Fatalf("suppressed problems not reported: %v", res.Problems[:3])
	}
	if !strings.Contains(strings.Join(res.Problems, "\n"), "over the") {
		t.Fatalf("file-count cap not reported: %v", res.Problems[:3])
	}

	// An over-cap file whose size and hash match an
	// edited manifest must still fail: the verifier
	// refuses what the builder refuses to seal.
	data := make([]byte, MaxFileBytes+1)
	edited := Manifest{
		SchemaVersion: SchemaVersion,
		Algorithm:     Algorithm,
		Files: []FileEntry{{
			Name:   "report.md",
			Size:   int64(len(data)),
			SHA256: hashOf(data),
		}},
	}
	edited.ChainSHA256 = chainOf(edited.Files)
	res = VerifyFiles(edited, map[string][]byte{"report.md": data})
	if res.Valid || !strings.Contains(strings.Join(res.Problems, "\n"), "exceeds") {
		t.Fatalf("over-cap file verified: %+v", res)
	}
}

func TestLaneHReservedDeviceNamesRefused(t *testing.T) {
	for _, name := range []string{
		"COM¹.txt", "COM².txt", "COM³.txt",
		"LPT¹.txt", "LPT².txt", "LPT³.txt",
		"CONIN$.txt", "CONOUT$.txt", "conin$",
	} {
		if _, err := BuildManifest(map[string][]byte{name: []byte("x")}); err == nil {
			t.Errorf("BuildManifest accepted reserved name %q", name)
		}
	}
}

func TestLaneHDuplicateAndReorderedManifestEntries(t *testing.T) {
	files := packFiles(t)
	m, err := BuildManifest(files)
	if err != nil {
		t.Fatal(err)
	}
	// Duplicate entry with the chain recomputed over the
	// duplicates: chain alone cannot save it.
	dup := m
	dup.Files = append(append([]FileEntry{}, m.Files...), m.Files[0])
	dup.ChainSHA256 = chainOf(dup.Files)
	if res := VerifyFiles(dup, files); res.Valid {
		t.Fatal("duplicate manifest entry verified")
	}
	// Reordered entries with the chain recomputed for
	// the new order: canonical order is part of the bar.
	rev := m
	rev.Files = append([]FileEntry{}, m.Files...)
	for i, j := 0, len(rev.Files)-1; i < j; i, j = i+1, j-1 {
		rev.Files[i], rev.Files[j] = rev.Files[j], rev.Files[i]
	}
	rev.ChainSHA256 = chainOf(rev.Files)
	if res := VerifyFiles(rev, files); res.Valid {
		t.Fatal("reordered manifest entries verified")
	}
	// Same-size content swap between two artefacts.
	sameSize := map[string][]byte{
		"a.txt": []byte("aaaa"),
		"b.txt": []byte("bbbb"),
	}
	sm, err := BuildManifest(sameSize)
	if err != nil {
		t.Fatal(err)
	}
	swapped := map[string][]byte{
		"a.txt": []byte("bbbb"),
		"b.txt": []byte("aaaa"),
	}
	if res := VerifyFiles(sm, swapped); res.Valid {
		t.Fatal("same-size content swap verified")
	}
	// Renamed file (same content, new name) and an extra
	// file with identical content both break set equality.
	renamed := map[string][]byte{
		"a.txt": []byte("aaaa"),
		"c.txt": []byte("bbbb"),
	}
	if res := VerifyFiles(sm, renamed); res.Valid {
		t.Fatal("renamed pack file verified")
	}
	extra := map[string][]byte{
		"a.txt": []byte("aaaa"),
		"b.txt": []byte("bbbb"),
		"c.txt": []byte("bbbb"),
	}
	if res := VerifyFiles(sm, extra); res.Valid {
		t.Fatal("extra pack file verified")
	}
}

func TestLaneHSymlinkedPackDirResolvedOnce(t *testing.T) {
	dir := writePackDir(t, packFiles(t), true)
	link := filepath.Join(t.TempDir(), "pack-link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	// The operator's explicit choice of a symlinked pack
	// directory still verifies and builds; entries inside
	// remain symlink-refused (covered elsewhere).
	if res := VerifyDir(link); !res.Valid {
		t.Fatalf("VerifyDir(symlinked pack dir) = %+v", res)
	}
	if _, err := BuildFromDir(link); err != nil {
		t.Fatalf("BuildFromDir(symlinked pack dir): %v", err)
	}
	// A broken link and an empty path fail plainly,
	// without echoing the path.
	broken := filepath.Join(t.TempDir(), "broken-link")
	if err := os.Symlink(filepath.Join(t.TempDir(), "gone"), broken); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if res := VerifyDir(broken); res.Valid || len(res.Problems) == 0 {
		t.Fatalf("VerifyDir(broken link) = %+v", res)
	}
	if res := VerifyDir(""); res.Valid || len(res.Problems) == 0 {
		t.Fatalf("VerifyDir(\"\") = %+v", res)
	}
	if _, err := BuildFromDir(""); err == nil {
		t.Fatal("BuildFromDir(\"\") succeeded")
	}
}
