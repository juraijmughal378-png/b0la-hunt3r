package evidenceindex

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Hardening wave 27 (2026-12-17): a pack whose free-text
// fields (or marker_sha256 itself) carried the raw canary
// marker had it copied into the index Entry and printed by
// Markdown — the index became the leak.

const wave27Marker = "b0la-canary-0123456789abcdef0123456789abcdef"

func TestWave27RawMarkerNeverInEntryOrMarkdown(t *testing.T) {
	root := t.TempDir()
	pack := validPack()
	pack.Finding.Title = "leak " + wave27Marker
	pack.Oracle.Rule = wave27Marker
	pack.Identities.Owner = wave27Marker
	pack.Canary.MarkerSHA256 = wave27Marker // raw, not a hash
	writePack(t, filepath.Join(root, "leaky"), pack)

	entries, err := Scan(root)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	e := entries[0]
	if e.Valid {
		t.Fatal("leaky pack indexed as valid")
	}
	joined := strings.Join([]string{e.Dir, e.Title, e.Owner, e.AccessedAs,
		e.MarkerSHA256, e.Verdict, e.Rule, strings.Join(e.Problems, ";")}, "|")
	if strings.Contains(joined, wave27Marker) {
		t.Fatalf("entry carries raw marker: %+v", e)
	}
	if e.MarkerSHA256 != "" {
		t.Fatalf("non-hash marker_sha256 copied into entry: %q", e.MarkerSHA256)
	}
	if md := Markdown(entries); strings.Contains(md, wave27Marker) {
		t.Fatalf("markdown leaks raw marker:\n%s", md)
	}
}

func TestWave27MarkdownRedactsManuallyBuiltEntries(t *testing.T) {
	md := Markdown([]Entry{{
		Dir: "/packs/" + wave27Marker, Title: wave27Marker,
		MarkerSHA256: wave27Marker, Valid: false,
		Problems: []string{"saw " + wave27Marker},
	}})
	if strings.Contains(md, wave27Marker) {
		t.Fatalf("markdown leaks raw marker from manual entry:\n%s", md)
	}
}

func TestWave27ScanDeterministicAndRootShapes(t *testing.T) {
	if _, err := Scan(""); err == nil {
		t.Fatal("Scan(empty root) accepted")
	}
	root := t.TempDir()
	writePack(t, filepath.Join(root, "b-pack"), validPack())
	writePack(t, filepath.Join(root, "a-pack"), validPack())
	first, err := Scan(root + string(os.PathSeparator))
	if err != nil {
		t.Fatal(err)
	}
	second, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("Scan not deterministic:\n%+v\n%+v", first, second)
	}
	if len(first) != 2 || first[0].Dir >= first[1].Dir {
		t.Fatalf("entries not sorted: %+v", first)
	}
	// Root itself reached through a symlink is the caller's
	// explicit choice and scans; symlinked subdirectories
	// inside it are still not followed.
	link := filepath.Join(t.TempDir(), "root-link")
	if err := os.Symlink(root, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	viaLink, err := Scan(link)
	if err != nil || len(viaLink) != 2 {
		t.Fatalf("Scan(symlinked root) = %+v, %v", viaLink, err)
	}
}

func TestWave27CorruptPackShapesAreInvalidEntries(t *testing.T) {
	root := t.TempDir()
	for name, raw := range map[string][]byte{
		"empty":          {},
		"whitespace":     []byte("  \n"),
		"null":           []byte("null"),
		"array":          []byte("[]"),
		"duplicate-keys": []byte(`{"schema_version":2,"schema_version":1}`),
		"truncated":      []byte(`{"schema_version":1`),
	} {
		writeRaw(t, filepath.Join(root, name), raw)
	}
	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 6 {
		t.Fatalf("want 6 entries, got %+v", entries)
	}
	for _, e := range entries {
		if e.Valid || len(e.Problems) == 0 || e.Title != "" {
			t.Errorf("corrupt pack %s indexed as %+v", e.Dir, e)
		}
	}
	if md := Markdown(entries); !strings.Contains(md, "- Invalid: 6") {
		t.Fatalf("markdown counts wrong:\n%s", md)
	}
}

func TestWave27UnreadablePackIsEntryNotScanError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "locked")
	writePack(t, dir, validPack())
	if err := os.Chmod(filepath.Join(dir, PackFile), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, PackFile), 0o644) })
	entries, err := Scan(root)
	if err != nil || len(entries) != 1 || entries[0].Valid || len(entries[0].Problems) == 0 {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
}
