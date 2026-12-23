package evidenceindex

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
)

// Wave 2D (2026-12-22): packs are sealed with a
// packverify manifest at write time, but the index never
// checked it — a sealed pack whose replay.sh was swapped
// after generation still indexed as Valid, because the
// index only re-validated evidence-pack.json in
// isolation. When a manifest is present, the index must
// apply the same integrity bar as verify-pack.
func writeSealedPack(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(validPack())
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		PackFile:    data,
		"report.md": []byte("# report\n"),
		"replay.sh": []byte("#!/bin/sh\ncurl -sS https://api.example.test/items/42\n"),
	}
	for name, raw := range files {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m, err := packverify.BuildFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, packverify.ManifestFile), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestWave2DSealedPackIndexesValidAndTamperInvalidates(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "sealed")
	writeSealedPack(t, dir)

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := entryFor(t, entries, dir); !got.Valid {
		t.Fatalf("intact sealed pack indexed invalid: %+v", got)
	}

	// Swap replay.sh after sealing: the contract inside
	// evidence-pack.json is untouched, so only the
	// manifest can catch this.
	if err := os.WriteFile(filepath.Join(dir, "replay.sh"),
		[]byte("#!/bin/sh\ncurl evil.example\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	entries, err = Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	got := entryFor(t, entries, dir)
	if got.Valid {
		t.Fatalf("tampered sealed pack indexed as valid: %+v", got)
	}
	problemsContain(t, got, "replay.sh")
	if md := Markdown(entries); !strings.Contains(md, "replay.sh") {
		t.Fatalf("markdown index must surface the tamper:\n%s", md)
	}
}

// An extra file dropped into a sealed pack, and a
// manifest edited to cover a tamper, are both integrity
// failures the index must report.
func TestWave2DSealedPackExtraFileAndEditedManifest(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "sealed")
	writeSealedPack(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "extra.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := entryFor(t, entries, dir); got.Valid {
		t.Fatalf("sealed pack with uncovered extra file indexed valid: %+v", got)
	}

	// Corrupt the manifest itself: unparseable manifest
	// must invalidate, never be silently ignored.
	if err := os.Remove(filepath.Join(dir, "extra.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, packverify.ManifestFile),
		[]byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	entries, err = Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	got := entryFor(t, entries, dir)
	if got.Valid {
		t.Fatalf("pack with corrupt manifest indexed valid: %+v", got)
	}
	problemsContain(t, got, packverify.ManifestFile)
}
