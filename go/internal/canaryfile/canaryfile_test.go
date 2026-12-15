package canaryfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

func mint(t *testing.T) string {
	t.Helper()
	m, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestWriteReadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marker.txt")
	marker := mint(t)

	if err := Write(path, marker, false); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got, err := Read(path)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got != marker {
		t.Fatalf("Read = %q, want the written marker", got)
	}

	// On disk it is exactly marker + newline, mode 0600.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != marker+"\n" {
		t.Fatalf("file content = %q, want marker + newline", raw)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %04o, want 0600", info.Mode().Perm())
	}
	if ok, detail := CheckPermissions(path); !ok {
		t.Fatalf("CheckPermissions = false (%s), want true", detail)
	}

	// No temp file may be left behind in the directory.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "marker.txt" {
		t.Fatalf("directory entries = %v, want only marker.txt", entries)
	}
}

func TestWriteRefusesOverwriteWithoutForce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marker.txt")
	first, second := mint(t), mint(t)

	if err := Write(path, first, false); err != nil {
		t.Fatalf("first Write: %v", err)
	}
	err := Write(path, second, false)
	if err == nil {
		t.Fatal("overwrite without force must fail")
	}
	if !errors.Is(err, ErrExists) {
		t.Fatalf("overwrite error = %v, want ErrExists", err)
	}
	// The original marker is untouched.
	got, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != first {
		t.Fatal("refused overwrite changed the stored marker")
	}
}

func TestWriteForceOverwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marker.txt")
	first, second := mint(t), mint(t)

	if err := Write(path, first, false); err != nil {
		t.Fatalf("first Write: %v", err)
	}
	// Loosen the old file first: force-replace must still
	// land at 0600, not inherit the old permissions.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, second, true); err != nil {
		t.Fatalf("force Write: %v", err)
	}
	got, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != second {
		t.Fatal("force overwrite did not store the new marker")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode after force overwrite = %04o, want 0600", info.Mode().Perm())
	}
}

func TestWriteRefusesInvalidMarker(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{
		"",
		"not-a-marker",
		"b0la-canary-xyz",
		"b0la-canary-" + strings.Repeat("A", 32),
		"b0la-canary-" + strings.Repeat("a", 31),
	} {
		path := filepath.Join(dir, "marker.txt")
		err := Write(path, bad, false)
		if err == nil {
			t.Fatalf("Write(%q) must fail", bad)
		}
		if !errors.Is(err, canary.ErrInvalidMarker) {
			t.Fatalf("Write(%q) error = %v, want ErrInvalidMarker", bad, err)
		}
		if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("invalid marker %q left a file behind", bad)
		}
	}
}

func TestReadRejectsInvalidContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marker.txt")
	if err := os.WriteFile(path, []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); !errors.Is(err, canary.ErrInvalidMarker) {
		t.Fatalf("Read invalid content error = %v, want ErrInvalidMarker", err)
	}
	if _, err := Read(filepath.Join(t.TempDir(), "missing.txt")); err == nil {
		t.Fatal("Read of missing file must fail")
	}

	// Extra surrounding whitespace is trimmed, not fatal.
	marker := mint(t)
	if err := os.WriteFile(path, []byte("  "+marker+" \n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Read(path)
	if err != nil || got != marker {
		t.Fatalf("Read with whitespace = %q, %v", got, err)
	}
}

func TestCheckPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marker.txt")
	if err := Write(path, mint(t), false); err != nil {
		t.Fatalf("Write: %v", err)
	}

	if ok, detail := CheckPermissions(path); !ok || detail == "" {
		t.Fatalf("0600: CheckPermissions = %v, %q; want true with detail", ok, detail)
	}

	// Stricter than 0600 is still acceptable.
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	if ok, detail := CheckPermissions(path); !ok {
		t.Fatalf("0400: CheckPermissions = false (%s), want true", detail)
	}

	// Any group/other access fails, with the mode named.
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o777} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		ok, detail := CheckPermissions(path)
		if ok {
			t.Fatalf("mode %04o: CheckPermissions = true, want false", mode)
		}
		if detail == "" {
			t.Fatalf("mode %04o: empty detail", mode)
		}
	}

	if ok, detail := CheckPermissions(filepath.Join(t.TempDir(), "missing.txt")); ok || detail == "" {
		t.Fatalf("missing file: CheckPermissions = %v, %q; want false with detail", ok, detail)
	}
}

func TestWriteCreatesParentDir0700(t *testing.T) {
	base := t.TempDir()
	parent := filepath.Join(base, "a", "b", "c")
	path := filepath.Join(parent, "marker.txt")
	marker := mint(t)

	if err := Write(path, marker, false); err != nil {
		t.Fatalf("Write with missing parents: %v", err)
	}
	for _, dir := range []string{
		filepath.Join(base, "a"),
		filepath.Join(base, "a", "b"),
		parent,
	} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() {
			t.Fatalf("%s is not a directory", dir)
		}
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("dir %s mode = %04o, want 0700", dir, info.Mode().Perm())
		}
	}
	got, err := Read(path)
	if err != nil || got != marker {
		t.Fatalf("Read from created parents = %q, %v", got, err)
	}
}
