package canaryfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Hardening wave 27 (2026-12-17): error strings echoed the
// caller-supplied path verbatim, so a path containing the
// raw marker leaked it into logs; Write happily planted the
// secret inside a world-writable (non-sticky) directory
// where anyone could unlink/replace it.

func TestWave27ErrorPathsRedactRawMarker(t *testing.T) {
	dir := t.TempDir()
	marker := mint(t)
	path := filepath.Join(dir, marker+".txt")
	if err := Write(path, marker, false); err != nil {
		t.Fatal(err)
	}
	err := Write(path, mint(t), false) // ErrExists, path in message
	if !errors.Is(err, ErrExists) || strings.Contains(err.Error(), marker) {
		t.Fatalf("ErrExists leaks raw marker via path: %v", err)
	}
	// Invalid content at a marker-named path.
	bad := filepath.Join(dir, marker+"-bad.txt")
	if err := os.WriteFile(bad, []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(bad); err == nil || strings.Contains(err.Error(), marker) {
		t.Fatalf("Read error leaks raw marker via path: %v", err)
	}
	// Missing marker-named file: the wrapped os error carries
	// the path too.
	missing := filepath.Join(dir, marker+"-missing.txt")
	if _, err := Read(missing); err == nil || strings.Contains(err.Error(), marker) {
		t.Fatalf("Read(missing) leaks raw marker via path: %v", err)
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Read(missing) lost ErrNotExist wrapping: %v", err)
	}
	if ok, detail := CheckPermissions(missing); ok || strings.Contains(detail, marker) {
		t.Fatalf("CheckPermissions detail leaks raw marker: %v %q", ok, detail)
	}
	if ok, detail := CheckPermissions(path); !ok || strings.Contains(detail, marker) {
		t.Fatalf("CheckPermissions = %v %q", ok, detail)
	}
}

func TestWave27WriteRefusesOtherWritableParent(t *testing.T) {
	base := t.TempDir()
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	marker := mint(t)
	if err := Write(filepath.Join(open, "marker.txt"), marker, false); err == nil {
		t.Fatal("Write into other-writable non-sticky dir accepted")
	}
	if _, err := os.Stat(filepath.Join(open, "marker.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refused write left a marker file behind")
	}
	// Sticky world-writable (like /tmp) protects the owner's
	// file from deletion by others: allowed.
	sticky := filepath.Join(base, "sticky")
	if err := os.Mkdir(sticky, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(sticky, "marker.txt")
	if err := Write(p, marker, false); err != nil {
		t.Fatalf("Write into sticky dir refused: %v", err)
	}
	if got, err := Read(p); err != nil || got != marker {
		t.Fatalf("Read sticky = %q,%v", got, err)
	}
}

func TestWave27ReadBoundaryShapes(t *testing.T) {
	dir := t.TempDir()
	marker := mint(t)
	other := mint(t)
	for name, content := range map[string]string{
		"two markers":   marker + "\n" + other + "\n",
		"marker + NUL":  marker + "\x00\n",
		"empty":         "",
		"only space":    "  \n",
		"marker + junk": marker + " extra\n",
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".txt")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := Read(p); err == nil {
			t.Errorf("Read(%s) = %q, want error", name, got)
		}
	}
	// Exactly at the size cap (marker padded with spaces to
	// 4096 bytes) reads; one byte over refuses.
	p := filepath.Join(dir, "cap.txt")
	padded := marker + strings.Repeat(" ", 4096-len(marker))
	if err := os.WriteFile(p, []byte(padded), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(p); err != nil || got != marker {
		t.Fatalf("Read(at cap) = %q,%v", got, err)
	}
	if err := os.WriteFile(p, []byte(padded+" "), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(p); err == nil {
		t.Fatal("Read(over cap) accepted")
	}
}

func TestWave27PathTraversalAndDanglingSymlink(t *testing.T) {
	base := t.TempDir()
	sub := filepath.Join(base, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := mint(t)
	// ".." in the caller path resolves inside the tree; the
	// marker lands at the cleaned location only.
	p := filepath.Join(sub, "..", "marker.txt")
	if err := Write(p, marker, false); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(filepath.Join(base, "marker.txt")); err != nil || got != marker {
		t.Fatalf("Read(cleaned) = %q,%v", got, err)
	}
	// Dangling symlink: no-force refuses and must not create
	// the symlink target; force replaces the link itself.
	target := filepath.Join(base, "elsewhere.txt")
	link := filepath.Join(base, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := Write(link, mint(t), false); !errors.Is(err, ErrExists) {
		t.Fatalf("Write(dangling symlink, no force) = %v, want ErrExists", err)
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("no-force write created the symlink target")
	}
	second := mint(t)
	if err := Write(link, second, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("force write followed the symlink and created its target")
	}
	if got, err := Read(link); err != nil || got != second {
		t.Fatalf("Read(force-written link) = %q,%v", got, err)
	}
}

func TestWave27ConcurrentForceWritesWholeMarker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marker.txt")
	const writers = 16
	markers := make([]string, writers)
	for i := range markers {
		markers[i] = mint(t)
	}
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := Write(path, markers[i], true); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	got, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, m := range markers {
		found = found || got == m
	}
	if !found {
		t.Fatalf("final marker %q is not one whole writer marker", got)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 {
		t.Fatalf("temp files left behind: %v %v", entries, err)
	}
	if ok, detail := CheckPermissions(path); !ok {
		t.Fatalf("final permissions: %s", detail)
	}
}
