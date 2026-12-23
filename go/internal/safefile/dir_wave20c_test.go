package safefile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Wave 20C (2026-12-22): the evidence-pack writer
// checked the pack directory by path, then wrote by
// path, so a symlink planted at (or swapped onto) the
// pack directory redirected every artefact and the
// manifest seal into the link's target. Dir anchors the
// directory by descriptor; these tests pin that no
// write escapes through a link at the directory, at an
// artefact name, or via a path replaced after anchoring.

func TestWave20CCreateDirRefusesPlantedSymlink(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "pack")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if d, err := CreateDir(link, 0o755); err == nil {
		d.Close()
		t.Fatal("CreateDir followed a planted pack-dir symlink")
	}
	if d, err := OpenDir(link); err == nil {
		d.Close()
		t.Fatal("OpenDir followed a planted pack-dir symlink")
	}
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("outside dir gained entries: %v", entries)
	}
}

func TestWave20CCreateDirCreatesNestedAndReopensEmpty(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "b", "pack")
	d, err := CreateDir(dir, 0o755)
	if err != nil {
		t.Fatalf("CreateDir nested: %v", err)
	}
	if err := d.WriteFileAtomic("report.md", []byte("# r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	names, err := d.Names()
	if err != nil || len(names) != 1 || names[0] != "report.md" {
		t.Fatalf("Names = %v, %v", names, err)
	}
	d.Close()

	// Existing real directory reopens; existing regular
	// file at the pack path is refused, not truncated.
	d2, err := CreateDir(dir, 0o755)
	if err != nil {
		t.Fatalf("CreateDir existing dir: %v", err)
	}
	d2.Close()
	filePath := filepath.Join(t.TempDir(), "pack")
	if err := os.WriteFile(filePath, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if d, err := CreateDir(filePath, 0o755); err == nil {
		d.Close()
		t.Fatal("CreateDir accepted a regular file as the pack dir")
	}
	raw, err := os.ReadFile(filePath)
	if err != nil || string(raw) != "x" {
		t.Fatalf("regular file at pack path was modified: %q, %v", raw, err)
	}
}

// The core swap race: the pack path is replaced by a
// symlink to an outside directory AFTER the directory
// was anchored. Writes must still land in the anchored
// inode, never in the link target.
func TestWave20CAnchoredWritesSurviveDirSwap(t *testing.T) {
	base := t.TempDir()
	pack := filepath.Join(base, "pack")
	d, err := CreateDir(pack, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	real := filepath.Join(base, "pack-real")
	if err := os.Rename(pack, real); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "outside")
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, pack); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := d.WriteFileAtomic("replay.sh", []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("anchored write after swap: %v", err)
	}
	f, err := d.OpenWrite("manifest.json", 0o644)
	if err != nil {
		t.Fatalf("anchored manifest write after swap: %v", err)
	}
	if _, err := f.WriteString("{}\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("write escaped through swapped pack-dir symlink: %v", entries)
	}
	for _, name := range []string{"replay.sh", "manifest.json"} {
		if _, err := os.Lstat(filepath.Join(real, name)); err != nil {
			t.Fatalf("%s did not land in the anchored dir: %v", name, err)
		}
	}
	info, err := os.Stat(filepath.Join(real, "replay.sh"))
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("replay.sh mode = %v, %v; want 0755", info.Mode(), err)
	}
}

// A symlink planted at an artefact name inside the pack
// dir is replaced by the rename, never followed.
func TestWave20CWriteFileAtomicReplacesArtefactSymlink(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside.txt")
	if err := os.WriteFile(outside, []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := CreateDir(filepath.Join(base, "pack"), 0o755)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := os.Symlink(outside, filepath.Join(base, "pack", "report.md")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := d.WriteFileAtomic("report.md", []byte("# pack\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(outside)
	if err != nil || string(raw) != "keep\n" {
		t.Fatalf("artefact write escaped through symlink: %q, %v", raw, err)
	}
	info, err := os.Lstat(filepath.Join(base, "pack", "report.md"))
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("report.md is not a regular file after write: %v, %v", info, err)
	}
	// No temp entry is left behind.
	names, err := d.Names()
	if err != nil || len(names) != 1 {
		t.Fatalf("pack dir entries = %v, %v; want only report.md", names, err)
	}
}

func TestWave20CDirEntryGuards(t *testing.T) {
	base := t.TempDir()
	d, err := CreateDir(filepath.Join(base, "pack"), 0o755)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, name := range []string{"", ".", "..", "../evil", "a/b", `a\b`} {
		if err := d.WriteFileAtomic(name, []byte("x"), 0o644); err == nil {
			t.Errorf("WriteFileAtomic(%q) accepted a non-plain name", name)
		}
		if _, err := d.ReadRegular(name, 1024); err == nil {
			t.Errorf("ReadRegular(%q) accepted a non-plain name", name)
		}
	}
	if _, err := os.Lstat(filepath.Join(base, "evil")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("traversal name wrote outside the pack dir (err=%v)", err)
	}
	// Symlink entry: OpenWrite and ReadRegular refuse,
	// StatEntry does not report the target.
	outside := filepath.Join(base, "outside.txt")
	if err := os.Symlink(outside, filepath.Join(base, "pack", "manifest.json")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if f, err := d.OpenWrite("manifest.json", 0o644); err == nil {
		f.Close()
		t.Fatal("OpenWrite followed an artefact symlink")
	}
	if _, err := d.ReadRegular("manifest.json", 1024); err == nil {
		t.Fatal("ReadRegular followed an artefact symlink")
	}
	if _, err := d.StatEntry("manifest.json"); err == nil {
		t.Fatal("StatEntry reported a symlink entry as usable")
	}
	if _, err := os.Lstat(outside); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("write escaped through artefact symlink (err=%v)", err)
	}
	if _, err := d.StatEntry("missing.json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("StatEntry(missing) err = %v; want ErrNotExist", err)
	}
}
