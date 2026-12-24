package safefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Lane D (2026-12-23) adversarial review. Bugs found:
// Dir operations after Close acted on the raw descriptor
// number, which another open may have reused; directory
// listings were unbounded before callers' file caps ran;
// OpenWrite truncated at open, destroying a hardlinked
// outside file before any check could refuse it; there
// was no anchored exclusive-create for sealing a
// manifest without overwriting; atomic writes could
// carry setuid mode bits and did not sync the directory.

func TestLaneDClosedDirRefusesOperations(t *testing.T) {
	d, err := CreateDir(filepath.Join(t.TempDir(), "pack"), 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.WriteFileAtomic("report.md", []byte("# r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("second Close = %v, want ErrClosed", err)
	}
	if _, err := d.Names(); err == nil {
		t.Fatal("Names after Close succeeded")
	}
	if _, err := d.NamesLimit(4); err == nil {
		t.Fatal("NamesLimit after Close succeeded")
	}
	if _, err := d.StatEntry("report.md"); err == nil {
		t.Fatal("StatEntry after Close succeeded")
	}
	if _, err := d.ReadRegular("report.md", 1024); err == nil {
		t.Fatal("ReadRegular after Close succeeded")
	}
	if f, err := d.OpenWrite("manifest.json", 0o644); err == nil {
		f.Close()
		t.Fatal("OpenWrite after Close succeeded")
	}
	if err := d.WriteFileAtomic("x.txt", []byte("x"), 0o644); err == nil {
		t.Fatal("WriteFileAtomic after Close succeeded")
	}
	if err := d.WriteFileExclusive("x.txt", []byte("x"), 0o644); err == nil {
		t.Fatal("WriteFileExclusive after Close succeeded")
	}
}

func TestLaneDNamesLimitBoundsListing(t *testing.T) {
	base := t.TempDir()
	d, err := CreateDir(filepath.Join(base, "pack"), 0o755)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for i := 0; i < 10; i++ {
		name := filepath.Join(base, "pack", fmt.Sprintf("f%02d.txt", i))
		if err := os.WriteFile(name, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	names, err := d.NamesLimit(10)
	if err != nil || len(names) != 10 {
		t.Fatalf("NamesLimit(10) = %d names, %v", len(names), err)
	}
	names, err = d.NamesLimit(3)
	if !errors.Is(err, ErrTooManyEntries) || len(names) != 3 {
		t.Fatalf("NamesLimit(3) = %d names, %v; want 3 + ErrTooManyEntries", len(names), err)
	}
	if _, err := d.NamesLimit(-1); err == nil {
		t.Fatal("NamesLimit(-1) accepted")
	}
	// Limit still works after a truncated listing (the
	// descriptor is re-seeked each call).
	if names, err := d.NamesLimit(10); err != nil || len(names) != 10 {
		t.Fatalf("NamesLimit after truncation = %d, %v", len(names), err)
	}
}

func TestLaneDWriteFileExclusive(t *testing.T) {
	base := t.TempDir()
	d, err := CreateDir(filepath.Join(base, "pack"), 0o755)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.WriteFileExclusive("manifest.json", []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(base, "pack", "manifest.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("exclusive manifest mode = %v, %v; want 0600", info, err)
	}
	// Existing regular entry: refused, bytes untouched.
	if err := d.WriteFileExclusive("manifest.json", []byte("evil"), 0o600); !errors.Is(err, os.ErrExist) {
		t.Fatalf("exclusive over existing = %v, want ErrExist", err)
	}
	raw, _ := os.ReadFile(filepath.Join(base, "pack", "manifest.json"))
	if string(raw) != "{}\n" {
		t.Fatalf("existing manifest clobbered: %q", raw)
	}
	// Planted symlink and FIFO entries: refused, never
	// followed or written into.
	outside := filepath.Join(base, "outside.txt")
	if err := os.WriteFile(outside, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(base, "pack", "link.json")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := d.WriteFileExclusive("link.json", []byte("evil"), 0o600); err == nil {
		t.Fatal("exclusive over symlink succeeded")
	}
	if err := syscall.Mkfifo(filepath.Join(base, "pack", "fifo.json"), 0o644); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	if err := d.WriteFileExclusive("fifo.json", []byte("evil"), 0o600); err == nil {
		t.Fatal("exclusive over FIFO succeeded")
	}
	raw, _ = os.ReadFile(outside)
	if string(raw) != "keep\n" {
		t.Fatalf("outside file modified through link: %q", raw)
	}
}

func TestLaneDOpenWriteRefusesHardlink(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside.txt")
	if err := os.WriteFile(outside, []byte("keep-me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Path form.
	linked := filepath.Join(base, "manifest.json")
	if err := os.Link(outside, linked); err != nil {
		t.Skipf("hardlink unavailable: %v", err)
	}
	if f, err := OpenWrite(linked, 0o644); err == nil {
		f.WriteString("seal")
		f.Close()
		t.Fatal("OpenWrite accepted a hardlinked entry")
	} else if !errors.Is(err, ErrHardlinked) {
		t.Fatalf("OpenWrite hardlink error = %v, want ErrHardlinked", err)
	}
	// Anchored form.
	d, err := CreateDir(filepath.Join(base, "pack"), 0o755)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := os.Link(outside, filepath.Join(base, "pack", "manifest.json")); err != nil {
		t.Fatal(err)
	}
	if f, err := d.OpenWrite("manifest.json", 0o644); err == nil {
		f.WriteString("seal")
		f.Close()
		t.Fatal("Dir.OpenWrite accepted a hardlinked entry")
	}
	raw, _ := os.ReadFile(outside)
	if string(raw) != "keep-me\n" {
		t.Fatalf("hardlinked outside file truncated/written: %q", raw)
	}
	// A plain existing file still truncates and writes.
	plain := filepath.Join(base, "plain.txt")
	if err := os.WriteFile(plain, []byte("old-content"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := OpenWrite(plain, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("new"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	raw, _ = os.ReadFile(plain)
	if string(raw) != "new" {
		t.Fatalf("plain OpenWrite = %q, want truncated rewrite", raw)
	}
}

func TestLaneDWriteFileAtomicHardlinkAndModeBits(t *testing.T) {
	base := t.TempDir()
	d, err := CreateDir(filepath.Join(base, "pack"), 0o755)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	outside := filepath.Join(base, "outside.txt")
	if err := os.WriteFile(outside, []byte("keep-me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, filepath.Join(base, "pack", "manifest.json")); err != nil {
		t.Skipf("hardlink unavailable: %v", err)
	}
	// Rename replaces the hardlinked entry itself; the
	// outside inode is untouched. Setuid bits in perm
	// are stripped, never minted onto the artefact.
	if err := d.WriteFileAtomic("manifest.json", []byte("{}\n"), os.ModeSetuid|0o644); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(outside)
	if string(raw) != "keep-me\n" {
		t.Fatalf("outside file modified via hardlink: %q", raw)
	}
	info, err := os.Stat(filepath.Join(base, "pack", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSetuid != 0 || info.Mode().Perm() != 0o644 {
		t.Fatalf("manifest mode = %v, want plain 0644", info.Mode())
	}
	raw, _ = os.ReadFile(filepath.Join(base, "pack", "manifest.json"))
	if string(raw) != "{}\n" {
		t.Fatalf("manifest content = %q", raw)
	}
}
