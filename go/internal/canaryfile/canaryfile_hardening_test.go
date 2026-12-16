package canaryfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Hardening wave 15 (2026-12-16): the no-overwrite guarantee
// was check-then-rename, so concurrent writers without force
// all passed the existence check and silently overwrote each
// other; Read loaded an unbounded file (a huge or special
// file could exhaust memory / block); and CheckPermissions
// followed symlinks, reporting the target's mode for a path
// that is not itself a regular file.

func TestHardeningConcurrentWriteNoForceExactlyOneWins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marker.txt")
	const writers = 16
	markers := make([]string, writers)
	for i := range markers {
		markers[i] = mint(t)
	}
	errs := make([]error, writers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			errs[i] = Write(path, markers[i], false)
		}(i)
	}
	close(start)
	wg.Wait()
	wins := 0
	winner := ""
	for i, err := range errs {
		if err == nil {
			wins++
			winner = markers[i]
		} else if !errors.Is(err, ErrExists) {
			t.Errorf("writer %d error = %v, want ErrExists", i, err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d writers succeeded without force, want exactly 1", wins)
	}
	if got, err := Read(path); err != nil || got != winner {
		t.Fatalf("stored marker = %q,%v; want the sole winner", got, err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

func TestHardeningReadRejectsHugeAndNonRegular(t *testing.T) {
	dir := t.TempDir()
	marker := mint(t)
	// A marker buried in a megabyte of whitespace is not a
	// marker file; Read must bound what it loads.
	huge := filepath.Join(dir, "huge.txt")
	if err := os.WriteFile(huge,
		[]byte(strings.Repeat(" ", 1<<20)+marker+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(huge); err == nil {
		t.Fatalf("Read(huge) = %q, want error", got)
	}
	// A directory is not a marker file.
	if _, err := Read(dir); err == nil {
		t.Fatal("Read(directory) succeeded")
	}
	if ok, _ := CheckPermissions(dir); ok {
		t.Fatal("CheckPermissions(directory) = true")
	}
	// A UTF-8 BOM (Windows editor) before the marker is
	// tolerated like other surrounding whitespace.
	bom := filepath.Join(dir, "bom.txt")
	if err := os.WriteFile(bom, []byte("\xef\xbb\xbf"+marker+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(bom); err != nil || got != marker {
		t.Fatalf("Read(BOM) = %q,%v", got, err)
	}
}

func TestHardeningSymlinkMarkerFileRefused(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.txt")
	marker := mint(t)
	if err := Write(target, marker, false); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	// The link itself is not a regular 0600 file, however
	// locked-down its current target is: it can be repointed.
	if ok, detail := CheckPermissions(link); ok {
		t.Fatalf("CheckPermissions(symlink) = true (%s)", detail)
	}
	if got, err := Read(link); err == nil {
		t.Fatalf("Read(symlink) = %q, want refusal", got)
	}
	// The real file still reads and checks clean.
	if got, err := Read(target); err != nil || got != marker {
		t.Fatalf("Read(real) = %q,%v", got, err)
	}
	if ok, detail := CheckPermissions(target); !ok {
		t.Fatalf("CheckPermissions(real) = false (%s)", detail)
	}
}

func TestHardeningWriteErrorShapes(t *testing.T) {
	dir := t.TempDir()
	marker := mint(t)
	if err := Write("", marker, false); err == nil {
		t.Error("Write(empty path) succeeded")
	}
	if err := Write(dir, marker, true); err == nil {
		t.Error("Write(directory path) succeeded")
	}
	// Parent component is a regular file.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(filepath.Join(blocker, "marker.txt"), marker, false); err == nil {
		t.Error("Write under a file succeeded")
	}
	if _, err := Read(""); err == nil {
		t.Error("Read(empty path) succeeded")
	}
	// Force-writing over a symlink replaces the link itself,
	// never the file it points at.
	target := filepath.Join(dir, "target.txt")
	if err := os.WriteFile(target, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link2.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := Write(link, marker, true); err != nil {
		t.Fatalf("force Write over symlink: %v", err)
	}
	if raw, _ := os.ReadFile(target); string(raw) != "keep me" {
		t.Fatalf("symlink target overwritten: %q", raw)
	}
	if got, err := Read(link); err != nil || got != marker {
		t.Fatalf("Read(force-written link path) = %q,%v", got, err)
	}
	// Execute / setuid bits are too open even at 0600 base.
	if err := os.Chmod(link, 0o700); err != nil {
		t.Fatal(err)
	}
	if ok, _ := CheckPermissions(link); ok {
		t.Error("CheckPermissions(0700) = true")
	}
	if err := os.Chmod(link, 0o600|os.ModeSetuid); err == nil {
		if info, _ := os.Stat(link); info.Mode()&os.ModeSetuid != 0 {
			if ok, _ := CheckPermissions(link); ok {
				t.Error("CheckPermissions(setuid 0600) = true")
			}
		}
	}
}
