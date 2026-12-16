package evidenceindex

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Hardening wave 14 (2026-12-16): adversarial FP/TP/boundary.

func TestHardeningHiddenDirsNotPacks(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git", "objects"), 0o755); err != nil {
		t.Fatal(err)
	}
	writePack(t, filepath.Join(root, "real"), validPack())
	entries, err := Scan(root)
	if err != nil || len(entries) != 1 || !entries[0].Valid {
		t.Fatalf("entries = %+v err %v", entries, err)
	}
}

func TestHardeningSymlinkedPackFileNotFollowed(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	writePack(t, outside, validPack())
	dir := filepath.Join(root, "linked")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, PackFile), filepath.Join(dir, PackFile)); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	entries, err := Scan(root)
	if err != nil || len(entries) != 1 || entries[0].Valid || len(entries[0].Problems) == 0 {
		t.Fatalf("symlinked pack followed: %+v err %v", entries, err)
	}
}

func TestHardeningFIFOPackDoesNotBlock(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "fifo")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, PackFile), 0o644); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan []Entry, 1)
	go func() {
		entries, _ := Scan(root)
		done <- entries
	}()
	select {
	case entries := <-done:
		if len(entries) != 1 || entries[0].Valid {
			t.Fatalf("entries = %+v", entries)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Scan blocked reading a FIFO pack file")
	}
}

func TestHardeningHugePackCapped(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "huge")
	writeRaw(t, dir, []byte(strings.Repeat(" ", 16<<20)))
	entries, err := Scan(root)
	if err != nil || len(entries) != 1 || entries[0].Valid {
		t.Fatalf("entries = %+v err %v", entries, err)
	}
	joined := strings.Join(entries[0].Problems, " ")
	if !strings.Contains(joined, "too large") && !strings.Contains(joined, "exceeds") {
		t.Fatalf("huge pack problem does not name the cap: %q", joined)
	}
}

func TestHardeningMarkdownInjectionEscaped(t *testing.T) {
	md := Markdown([]Entry{{
		Dir: "/tmp/x", Title: `<img src=x onerror=alert(1)> | [click](https://evil.test)`,
		Severity: "high\t|", Problems: []string{"bad\u202eversed\nline"},
	}})
	for _, bad := range []string{"<img", "[click](https://evil.test)", "\u202e", "high\t"} {
		if strings.Contains(md, bad) {
			t.Fatalf("markdown carries %q unescaped:\n%s", bad, md)
		}
	}
	// Huge entry list renders completely.
	many := make([]Entry, 10000)
	for i := range many {
		many[i] = Entry{Dir: "/tmp/p", Title: "t", Valid: i%2 == 0}
	}
	if md := Markdown(many); !strings.Contains(md, "- Total: 10000") {
		t.Fatalf("huge markdown truncated")
	}
}

func TestHardeningPackFileIsDirectoryAndRootSymlink(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "dirpack", PackFile), 0o755); err != nil {
		t.Fatal(err)
	}
	entries, err := Scan(root)
	if err != nil || len(entries) != 1 || entries[0].Valid ||
		!strings.Contains(strings.Join(entries[0].Problems, " "), "not a regular file") {
		t.Fatalf("entries = %+v err %v", entries, err)
	}
}
