package packverify

import (
	"fmt"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Wave 2D (2026-12-22): a FIFO manifest.json must not
// hang VerifyDir. readPackDir refuses non-regular pack
// files before opening them, but the manifest branch
// opened manifest.json directly — os.Open on a FIFO
// blocks until a writer appears, so a hostile pack
// directory wedged verification forever.
func TestWave2DFIFOManifestDoesNotBlock(t *testing.T) {
	dir := writePackDir(t, packFiles(t), false)
	if err := syscall.Mkfifo(filepath.Join(dir, ManifestFile), 0o644); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan Result, 1)
	go func() { done <- VerifyDir(dir) }()
	select {
	case res := <-done:
		if res.Valid {
			t.Fatal("FIFO manifest verified as valid")
		}
		if joined := strings.Join(res.Problems, "\n"); !strings.Contains(joined, ManifestFile) {
			t.Fatalf("problems must name the manifest: %v", res.Problems)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("VerifyDir blocked opening FIFO manifest.json")
	}
}

// BuildManifest must refuse what its own ParseManifest /
// VerifyFiles would reject: a builder that seals an
// unverifiable manifest is a sealing bug, not a pack the
// verifier should have to catch later.
func TestWave2DBuildManifestCaps(t *testing.T) {
	many := map[string][]byte{}
	for i := 0; i <= MaxPackFiles; i++ {
		many[fmt.Sprintf("f%04d.txt", i)] = []byte("x")
	}
	if _, err := BuildManifest(many); err == nil {
		t.Errorf("BuildManifest accepted %d files over the %d cap", len(many), MaxPackFiles)
	}
	if _, err := BuildManifest(map[string][]byte{
		"big.bin": make([]byte, MaxFileBytes+1),
	}); err == nil {
		t.Error("BuildManifest accepted a file over the per-file cap")
	}
	total := map[string][]byte{}
	for i := 0; i < 5; i++ {
		total[fmt.Sprintf("part%d.bin", i)] = make([]byte, 52<<20)
	}
	if _, err := BuildManifest(total); err == nil {
		t.Error("BuildManifest accepted a pack over the total cap")
	}
}

// Names that cannot survive a round trip through JSON or
// a case-insensitive / Windows filesystem must not seal:
// invalid UTF-8 is rewritten to U+FFFD by encoding/json
// (two distinct names can collide), trailing dots/spaces
// and reserved stems are stripped or refused by Windows
// (report.md. collides with report.md), and names over
// the 255-byte filesystem limit cannot be extracted.
func TestWave2DBuildManifestRejectsUnportableNames(t *testing.T) {
	for _, name := range []string{
		"bad\xff.md",
		strings.Repeat("a", 256),
		"report.md.",
		"report.md ",
		"CON",
		"con.txt",
		"AUX.md",
		"nul",
		"COM1.txt",
		"lpt9.md",
	} {
		if _, err := BuildManifest(map[string][]byte{name: []byte("x")}); err == nil {
			t.Errorf("BuildManifest accepted unportable name %q", name)
		}
	}
	// Case-fold duplicates collide on case-insensitive
	// filesystems: sealing both means one silently
	// overwrites the other on extraction.
	if _, err := BuildManifest(map[string][]byte{
		"Report.md": []byte("a"),
		"report.md": []byte("b"),
	}); err == nil {
		t.Error("BuildManifest accepted case-fold duplicate names")
	}
}

// The verifier side of the same bar: a hand-built manifest
// listing case-fold duplicates (with a recomputed chain,
// so only the collision is wrong) must not verify.
func TestWave2DVerifyFilesRejectsCaseFoldDuplicates(t *testing.T) {
	files := map[string][]byte{"Report.md": []byte("a"), "report.md": []byte("b")}
	m := Manifest{SchemaVersion: SchemaVersion, Algorithm: Algorithm}
	for _, name := range []string{"Report.md", "report.md"} {
		m.Files = append(m.Files, FileEntry{
			Name: name, Size: int64(len(files[name])), SHA256: hashOf(files[name]),
		})
	}
	m.ChainSHA256 = chainOf(m.Files)
	if res := VerifyFiles(m, files); res.Valid {
		t.Fatal("case-fold duplicate manifest verified")
	}
}

// Duplicate JSON keys are parser-ambiguous (Go takes the
// last, other parsers take the first): a manifest whose
// meaning depends on which parser reads it must be
// refused, at the top level and inside file entries.
func TestWave2DParseManifestRejectsDuplicateKeys(t *testing.T) {
	hash := strings.Repeat("0", 64)
	entry := fmt.Sprintf(`{"name":"a.txt","size":1,"sha256":%q}`, hash)
	for _, raw := range []string{
		fmt.Sprintf(`{"schema_version":1,"schema_version":1,"algorithm":%q,"files":[%s],"chain_sha256":%q}`,
			Algorithm, entry, hash),
		fmt.Sprintf(`{"schema_version":1,"algorithm":%q,"files":[%s],"files":[],"chain_sha256":%q}`,
			Algorithm, entry, hash),
		fmt.Sprintf(`{"schema_version":1,"algorithm":%q,"files":[{"name":"a.txt","name":"b.txt","size":1,"sha256":%q}],"chain_sha256":%q}`,
			Algorithm, hash, hash),
	} {
		if _, err := ParseManifest([]byte(raw)); err == nil {
			t.Errorf("ParseManifest accepted duplicate keys: %s", raw)
		}
	}
}

// A manifest is a few hundred bytes per entry at most;
// an unbounded one (huge whitespace or strings) must be
// refused before it is decoded into memory and echoed
// into problem output.
func TestWave2DParseManifestSizeCap(t *testing.T) {
	m, err := BuildManifest(map[string][]byte{"a.txt": []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	padded := append([]byte(strings.Repeat(" ", 2<<20)), raw...)
	if _, err := ParseManifest(padded); err == nil {
		t.Error("ParseManifest accepted a >2MiB manifest")
	}
}

// Problem lines must stay bounded even when the manifest
// fields they quote are attacker-sized.
func TestWave2DVerifyFilesProblemEchoBounded(t *testing.T) {
	m := Manifest{
		SchemaVersion: SchemaVersion,
		Algorithm:     strings.Repeat("A", 100000),
		Files:         []FileEntry{{Name: "a.txt", Size: 1, SHA256: strings.Repeat("0", 64)}},
		ChainSHA256:   strings.Repeat("0", 64),
	}
	res := VerifyFiles(m, map[string][]byte{"a.txt": []byte("x")})
	for _, p := range res.Problems {
		if len(p) > 512 {
			t.Errorf("problem line is %d bytes, want bounded: %.80q...", len(p), p)
		}
	}
}
